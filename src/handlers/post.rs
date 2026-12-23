use crate::{
    axum_trait_impls::extractors::{AuthInvite, AuthUser},
    certificates::{
        DeviceRegistration,
        helper_functions::{issue_leaf, validate_registration},
    },
    responses::error_t::*,
};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use fred::interfaces::KeysInterface;
use jsonwebtoken::{Validation, crypto::verify, decode};
use serde::Deserialize;
use time::{Duration, OffsetDateTime, SignedDuration};
use tls_codec::{Serialize, VLByteSlice};
use uuid::Uuid;

use crate::{axum_trait_impls::creation::encode_to_jwt, responses::error_t::GenericErr, types::*};

use argon2::{
    Algorithm::Argon2id,
    Argon2,
    password_hash::{Error::Internal, PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

#[derive(serde::Serialize, Deserialize)]
pub struct UserTokenObj {
    pub user_data: User,
    pub token_data: TokenPair,
}

#[derive(Deserialize)]
pub struct PrivLevel {
    pub prv_level: PrivilegeT,
}

#[derive(serde::Serialize, Deserialize)]
pub struct SingleJwtObj {
    pub token: String,
}

#[derive(serde::Serialize, Deserialize)]
pub struct TokenPair {
    pub access_tkn: String,
    pub refresh_tkn: String,
}

#[derive(serde::Serialize, Deserialize)]
pub struct DsCreds {
    pub ds_id: Uuid,
    pub device_id: Uuid,
}

#[derive(Deserialize)]
pub struct LoginCred {
    pub username: String,
    pub password: String,
}
#[derive(serde::Serialize)]
pub struct DeviceCredential {
    pub device_id: Uuid,
    pub credential_type: String,
    pub credential: String,
    pub key_id: String,
    pub not_after: i64,
}

#[derive(Deserialize)]
pub struct SignupCred {
    pub nickname: String,
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct CreateDevice {
    pub public_key: String,
    pub device_name: String,
}

pub async fn login(
    State(mut state): State<AppState>,
    Json(data): Json<LoginCred>,
) -> Result<Res<UserTokenObj>, GenericErr> {
    let user: User = state
        .pg_interface
        .select_one((&["username"], &[data.username]), LogicalOp::AND)
        .await
        .map_err(|_| GenericErr::Auth(AuthError::InvalidCredentials))?;

    let password_in_db =
        PasswordHash::new(&user.password).map_err(|_| InternalError::DecodeEncodeErr)?;

    if Argon2::default()
        .verify_password(data.password.as_bytes(), &password_in_db)
        .is_ok()
    {
        let now_utc = OffsetDateTime::now_utc();

        let refersh_uuid = Uuid::new_v4();

        let access = encode_to_jwt(
            AuthClaims {
                sub: user.id,
                jti: Uuid::new_v4(),
                rjti: Some(refersh_uuid),
                iat: now_utc.clone().unix_timestamp() as u64,
                exp: (now_utc.clone() + Duration::minutes(10)).unix_timestamp() as u64,
                tkn_type: TokenType::Access,
            },
            &state,
        )
        .map_err(|e| GenericErr::Internal(e))?;

        let refresh = encode_to_jwt(
            AuthClaims {
                sub: user.id,
                jti: Uuid::new_v4(),
                rjti: None,
                iat: now_utc.clone().unix_timestamp() as u64,
                exp: (now_utc.clone() + Duration::days(3)).unix_timestamp() as u64,
                tkn_type: TokenType::Refresh,
            },
            &state,
        )
        .map_err(|e| GenericErr::Internal(e))?;

        let dta = UserTokenObj {
            user_data: user,
            token_data: TokenPair {
                access_tkn: access,
                refresh_tkn: refresh,
            },
        };

        return Ok(Res {
            status: StatusCode::OK,
            success: true,
            msg: String::new(),
            data: Some(dta),
        });
    } else {
        return Err(GenericErr::Auth(AuthError::InvalidCredentials));
    }
}

pub async fn refresh(
    State(mut state): State<AppState>,
    Json(data): Json<SingleJwtObj>,
) -> Result<Res<TokenPair>, GenericErr> {
    let tkn_data = decode::<AuthClaims>(
        &data.token,
        &state.jwt_okp.decoding,
        &Validation::new(jsonwebtoken::Algorithm::EdDSA),
    )
    .map_err(|_| GenericErr::Auth(AuthError::InvalidToken))?;

    if tkn_data.claims.tkn_type != TokenType::Refresh {
        return Err(GenericErr::Auth(AuthError::WrongTokenType));
    }

    let existence_key = format!("{BLACKLIST_STR}{}", tkn_data.claims.jti);
    let is_revoked: i64 = state
        .kvs_client
        .exists(existence_key)
        .await
        .map_err(|_| GenericErr::Internal(InternalError::RedisError))?;

    if is_revoked == 1 {
        return Err(GenericErr::Auth(AuthError::ExpiredToken));
    }

    state
        .pg_interface
        .select_one::<Uuid, User>((&["id"], &[tkn_data.claims.sub]), LogicalOp::AND)
        .await
        .map_err(|e| GenericErr::Internal(e))?;

    let now_utc = OffsetDateTime::now_utc();

    let refersh_uuid = Uuid::new_v4();

    let access = encode_to_jwt(
        AuthClaims {
            sub: tkn_data.claims.sub,
            jti: Uuid::new_v4(),
            rjti: Some(refersh_uuid),
            iat: now_utc.clone().unix_timestamp() as u64,
            exp: (now_utc.clone() + Duration::minutes(10)).unix_timestamp() as u64,
            tkn_type: TokenType::Access,
        },
        &state,
    )
    .map_err(|e| GenericErr::Internal(e))?;

    let refresh = encode_to_jwt(
        AuthClaims {
            sub: tkn_data.claims.sub,
            jti: Uuid::new_v4(),
            rjti: None,
            iat: now_utc.clone().unix_timestamp() as u64,
            exp: (now_utc.clone() + Duration::days(3)).unix_timestamp() as u64,
            tkn_type: TokenType::Refresh,
        },
        &state,
    )
    .map_err(|e| GenericErr::Internal(e))?;

    let set_key = format!("{BLACKLIST_STR}{}", tkn_data.claims.jti);
    let ttl = tkn_data.claims.exp as i64 - OffsetDateTime::now_utc().unix_timestamp() + 60;

    if ttl <= 0 {
        return Err(GenericErr::Auth(AuthError::InvalidToken));
    }

    state
        .kvs_client
        .set::<(), _, _>(
            set_key,
            1,
            Some(fred::types::Expiration::EX(ttl)),
            Some(fred::types::SetOptions::NX),
            false,
        )
        .await
        .map_err(|_| GenericErr::Internal(InternalError::RedisError))?;

    let res = TokenPair {
        access_tkn: access,
        refresh_tkn: refresh,
    };

    return Ok(Res {
        status: StatusCode::OK,
        success: true,
        msg: String::new(),
        data: Some(res),
    });
}

pub async fn sign_up(
    auth: AuthInvite,
    mut state: State<AppState>,
    Json(data): Json<SignupCred>,
) -> Result<Res<UserTokenObj>, GenericErr> {
    let key = format!("{INVITES_BLACKLIST_STR}{}", auth.claims.jti);

    if data.nickname.trim().len() < 3 {
        return Err(GenericErr::Auth(AuthError::InvalidNickname));
    }

    if data.username.trim().len() < 3 || data.password.trim().len() < 3 {
        return Err(GenericErr::Internal(
            InternalError::InvalidAccountCredentials,
        ));
    }
    let mut tr = state
        .pg_interface
        .begin_transaction()
        .await
        .map_err(|e| GenericErr::Internal(e))?;

    let hashed_password = Argon2::default()
        .hash_password(&data.password.as_bytes())
        .map_err(|_| InternalError::DecodeEncodeErr)?
        .to_string();

    let user: User = tr
        .insert_one(
            User {
                id: PLACE_HOLDER_UUID,
                prv: auth.claims.priv_level,
                home_ds: Uuid::new_v4(),
                nickname: data.nickname,
                username: data.username,
                password: hashed_password,
                changes: 0,
                pfp: None,
            },
            BindVal::ND,
        )
        .await
        .map_err(|e| GenericErr::Internal(e))?;

    let now_utc = OffsetDateTime::now_utc();

    let refersh_uuid = Uuid::new_v4();

    let access = encode_to_jwt(
        AuthClaims {
            sub: user.id,
            jti: Uuid::new_v4(),
            rjti: Some(refersh_uuid),
            iat: now_utc.clone().unix_timestamp() as u64,
            exp: (now_utc.clone() + Duration::minutes(10)).unix_timestamp() as u64,
            tkn_type: TokenType::Access,
        },
        &state,
    )
    .map_err(|e| GenericErr::Internal(e))?;

    let refresh = encode_to_jwt(
        AuthClaims {
            sub: user.id,
            jti: Uuid::new_v4(),
            rjti: None,
            iat: now_utc.clone().unix_timestamp() as u64,
            exp: (now_utc.clone() + Duration::days(3)).unix_timestamp() as u64,
            tkn_type: TokenType::Refresh,
        },
        &state,
    )
    .map_err(|e| GenericErr::Internal(e))?;

    tr.commit().await.map_err(|e| GenericErr::Internal(e))?;

    let res = UserTokenObj {
        user_data: user,
        token_data: TokenPair {
            access_tkn: access,
            refresh_tkn: refresh,
        },
    };

    let ttl = auth.claims.exp as i64 - OffsetDateTime::now_utc().unix_timestamp() + 60;

    if ttl <= 0 {
        return Err(GenericErr::Auth(AuthError::InvalidToken));
    }

    state
        .kvs_client
        .set::<(), &String, i8>(
            &key,
            1,
            Some(fred::types::Expiration::EX(ttl)),
            Some(fred::types::SetOptions::NX),
            false,
        )
        .await
        .map_err(|_| GenericErr::Internal(InternalError::RedisError))?;

    Ok(Res {
        status: StatusCode::OK,
        success: true,
        msg: String::new(),
        data: Some(res),
    })
}

pub async fn mint_ds_token(
    auth: AuthUser,
    State(mut state): State<AppState>,
    Json(data): Json<DsCreds>,
) -> Result<Res<SingleJwtObj>, InternalError> {
    state
        .pg_interface
        .select_one::<Uuid, Device>((&["id"], &[data.device_id]), LogicalOp::AND)
        .await?;

    let now = OffsetDateTime::now_utc();
    let claims = DsClaims {
        sub: auth.user_id,
        aud: data.ds_id,
        device_id: data.device_id,
        iat: now.clone().unix_timestamp() as u64,
        exp: (now + Duration::minutes(10)).unix_timestamp() as u64,
    };

    let ds_token = encode_to_jwt(claims, &state)?;

    return Ok(Res {
        status: StatusCode::OK,
        success: true,
        msg: String::new(),
        data: Some(SingleJwtObj { token: ds_token }),
    });
}

pub async fn create_new_user_invite(
    auth: AuthUser,
    State(mut state): State<AppState>,
    Json(data): Json<PrivLevel>,
) -> Result<Res<SingleJwtObj>, GenericErr> {
    let user: User = state
        .pg_interface
        .select_one((&["id"], &vec![auth.user_id]), LogicalOp::AND)
        .await
        .map_err(|e| GenericErr::Internal(e))?;

    if user.prv != PrivilegeT::Proprietor {
        return Err(GenericErr::Auth(AuthError::InvalidPrivilige));
    }

    let now_utc = OffsetDateTime::now_utc();
    let claims = PrivClaims {
        priv_level: data.prv_level,
        jti: Uuid::new_v4(),
        iat: now_utc.clone().unix_timestamp() as u64,
        exp: (now_utc + Duration::minutes(30)).unix_timestamp() as u64,
    };

    let inv_jwt = encode_to_jwt(claims, &state).map_err(|e| GenericErr::Internal(e))?;

    return Ok(Res {
        status: StatusCode::CREATED,
        success: true,
        msg: String::new(),
        data: Some(SingleJwtObj { token: inv_jwt }),
    });
}

pub async fn add_device(
    auth: AuthUser,
    State(mut state): State<AppState>,
    Json(data): Json<CreateDevice>,
) -> Result<Res<DeviceCredential>, GenericErr> {
    let pubkey_bytes: [u8; 32] = B64_ENGINE
        .decode(data.public_key)
        .map_err(|_| InternalError::DecodeEncodeErr)?
        .try_into()
        .map_err(|_| InternalError::DecodeEncodeErr)?;

    let verifying_key =
        VerifyingKey::from_bytes(&pubkey_bytes).map_err(|_| InternalError::DecodeEncodeErr)?;

    let now = OffsetDateTime::now_utc().unix_timestamp();
    let signer = state.pki.get_im_key(now).ok_or(InternalError::NoMatches)?;

    let device_id = Uuid::now_v7();

    let leaf = issue_leaf(
        signer,
        auth.user_id,
        device_id,
        &verifying_key,
        now,
        SignedDuration::days(1).as_seconds_f64() as i64,
    )?;

    let mut tr = state.pg_interface.begin_transaction().await?;

    tr.select_one::<Uuid, User>((&["id"], &[auth.user_id]), LogicalOp::AND)
        .await?;

    tr.insert_one(
        Device {
            id: device_id,
            user_id: auth.user_id,
            name: data.device_name,
            cert_der: leaf.leaf_der.clone(),
            sig_pubkey: pubkey_bytes.to_vec(),
            cert_serial: leaf.serial,
            cert_not_after: leaf.not_after,
            key_id: leaf.key_id.clone(),
            is_revoked: false,
        },
        BindVal::ALL,
    )
    .await?;

    tr.commit().await?;

    let chain: Vec<VLByteSlice> = vec![
        VLByteSlice(&leaf.leaf_der),
        VLByteSlice(&leaf.intermediate_der),
    ];
    let chain_bytes = chain
        .tls_serialize_detached()
        .map_err(|_| InternalError::DecodeEncodeErr)?;

    let res = DeviceCredential {
        device_id: device_id,
        credential_type: "x509".to_string(),
        credential: B64_ENGINE.encode(chain_bytes),
        key_id: leaf.key_id,
        not_after: leaf.not_after,
    };

    return Ok(Res {
        status: StatusCode::OK,
        success: true,
        msg: String::new(),
        data: Some(res),
    });
}

pub async fn set_ds(
    _auth: AuthUser,
    State(mut state): State<AppState>,
    Path(base_url): Path<String>,
) -> Result<Res<()>, InternalError> {
    let ds: DsInfo = state
        .https_client
        .get(&base_url)
        .send()
        .await
        .map_err(|_| InternalError::BadRequest)?
        .json()
        .await
        .map_err(|_| InternalError::DecodeEncodeErr)?;

    state
        .pg_interface
        .insert_one(
            Ds {
                id: PLACE_HOLDER_UUID,
                base_url: base_url,
                name: ds.name,
                max_key_pkgs: ds.max_key_pkgs as i16,
            },
            BindVal::ND,
        )
        .await?;

    return Ok(Res {
        status: StatusCode::OK,
        success: true,
        msg: String::new(),
        data: None,
    });
}
