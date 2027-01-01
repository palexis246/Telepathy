//! Axum HTTP & WebSocket route handlers for Telepathy.

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use telepathy_entitlements::{check_attachment_allowed, resolve_capabilities, sign_entitlement};
use telepathy_protocol::{
    ClaimKeyPackageResponse, CreateCallRequest, EntitlementClaims, EntitlementTier,
    PresignDownloadRequest, PresignDownloadResponse, PresignUploadRequest, PresignUploadResponse,
    RtcCredentials, SignalingFrame, SignedEntitlementToken, SubmitCommitRequest,
    SubmitCommitResponse, SubmitMessageRequest, SubmitMessageResponse, SyncBatch,
    UploadKeyPackagesRequest,
};
use uuid::Uuid;

use crate::AppState;
use crate::auth::{AuthUser, SessionClaims, hash_password, issue_token, verify_password, verify_token};
use crate::r2::{PresignMethod, presign_r2_url};
use crate::store::{RepoError, UserRecord};

fn map_repo_err(err: RepoError) -> (StatusCode, Json<ErrorBody>) {
    let status = match &err {
        RepoError::AlreadyExists(_) => StatusCode::CONFLICT,
        RepoError::NotFound(_) => StatusCode::NOT_FOUND,
        RepoError::Forbidden(_) => StatusCode::FORBIDDEN,
        RepoError::EpochConflict { .. } => StatusCode::CONFLICT,
        RepoError::Database(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(ErrorBody { error: err.to_string() }))
}

#[derive(Serialize)]
pub struct ErrorBody {
    pub error: String,
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub instance_mode: telepathy_protocol::InstanceMode,
    pub rtc_provider: telepathy_protocol::RtcProviderKind,
}

pub async fn healthz(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        instance_mode: state.config.instance_mode,
        rtc_provider: state.rtc.kind(),
    })
}

// -----------------------------------------------------------------------------
// Authentication
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub display_name: String,
    pub password: String,
    pub device_id: Option<String>,
    pub invite_code: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub device_id: Option<String>,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub user_id: String,
    pub username: String,
    pub display_name: String,
    pub device_id: String,
    pub access_token: String,
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), (StatusCode, Json<ErrorBody>)> {
    if state.config.invite_only_registration {
        let expected = state.config.initial_invite_code.as_deref().unwrap_or("");
        let provided = req.invite_code.as_deref().unwrap_or("");
        if expected.is_empty() || provided != expected {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorBody {
                    error: "invalid or missing invite code".into(),
                }),
            ));
        }
    }

    let username = req.username.trim().to_lowercase();
    if username.len() < 3 || req.password.len() < 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "username (>=3 chars) and password (>=8 chars) required".into(),
            }),
        ));
    }

    let user_id = format!("usr_{}", Uuid::now_v7().simple());
    let device_id = req
        .device_id
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| format!("dev_{}", Uuid::now_v7().simple()));

    let user = UserRecord {
        id: user_id.clone(),
        username: username.clone(),
        display_name: req.display_name.trim().to_owned(),
        password_hash: hash_password(&req.password),
        tier: EntitlementTier::Community,
    };
    state.repo.create_user(user.clone()).await.map_err(map_repo_err)?;

    let claims = SessionClaims {
        sub: user_id.clone(),
        username: username.clone(),
        device_id: device_id.clone(),
        exp: Utc::now().timestamp() + 86_400 * 30,
    };
    let access_token = issue_token(&claims, &state.config.jwt_signing_secret).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody { error: e }),
        )
    })?;

    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user_id,
            username,
            display_name: user.display_name,
            device_id,
            access_token,
        }),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, (StatusCode, Json<ErrorBody>)> {
    let user = state
        .repo
        .find_user_by_username(&req.username)
        .await
        .map_err(map_repo_err)?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "invalid credentials".into(),
                }),
            )
        })?;

    if !verify_password(&req.password, &user.password_hash) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorBody {
                error: "invalid credentials".into(),
            }),
        ));
    }

    let device_id = req
        .device_id
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| format!("dev_{}", Uuid::now_v7().simple()));
    let claims = SessionClaims {
        sub: user.id.clone(),
        username: user.username.clone(),
        device_id: device_id.clone(),
        exp: Utc::now().timestamp() + 86_400 * 30,
    };
    let access_token = issue_token(&claims, &state.config.jwt_signing_secret).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody { error: e }),
        )
    })?;

    Ok(Json(AuthResponse {
        user_id: user.id,
        username: user.username,
        display_name: user.display_name,
        device_id,
        access_token,
    }))
}

// -----------------------------------------------------------------------------
// Open-Core Entitlements
// -----------------------------------------------------------------------------

pub async fn get_my_entitlements(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<SignedEntitlementToken>, (StatusCode, Json<ErrorBody>)> {
    let user = state
        .repo
        .find_user_by_id(&auth.user_id)
        .await
        .map_err(map_repo_err)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorBody {
                    error: "user not found".into(),
                }),
            )
        })?;

    let now_ms = Utc::now().timestamp_millis();
    let capabilities = resolve_capabilities(user.tier, state.config.instance_mode);
    let claims = EntitlementClaims {
        user_id: user.id,
        tier: user.tier,
        instance_mode: state.config.instance_mode,
        capabilities,
        issued_at_ms: now_ms,
        expires_at_ms: now_ms + state.config.entitlement_token_ttl_secs * 1000,
    };
    let signed = sign_entitlement(claims, &state.config.entitlement_signing_private_key_b64)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: e.to_string(),
                }),
            )
        })?;
    Ok(Json(signed))
}

// -----------------------------------------------------------------------------
// Zero-Content Push Token Registry
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterPushTokenRequest {
    pub platform: String,
    pub push_provider: Option<String>,
    pub push_token: Option<String>,
    pub voip_token: Option<String>,
}

pub async fn register_push_token(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RegisterPushTokenRequest>,
) -> Result<StatusCode, (StatusCode, Json<ErrorBody>)> {
    state
        .repo
        .register_push_token(
            &auth.user_id,
            &auth.device_id,
            &req.platform,
            req.push_provider.as_deref(),
            req.push_token.as_deref(),
            req.voip_token.as_deref(),
        )
        .await
        .map_err(map_repo_err)?;
    Ok(StatusCode::NO_CONTENT)
}

// -----------------------------------------------------------------------------
// MLS Delivery Service (Zero-Knowledge Ciphertext Relay + Epoch Sequencer)
// -----------------------------------------------------------------------------

#[derive(Serialize)]
pub struct UploadKeyPackagesResponse {
    pub stored: usize,
}

pub async fn upload_key_packages(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> Result<Json<UploadKeyPackagesResponse>, (StatusCode, Json<ErrorBody>)> {
    let stored = state
        .repo
        .upload_key_packages(&auth.user_id, &req.device_id, &req.key_packages_b64)
        .await
        .map_err(map_repo_err)?;
    Ok(Json(UploadKeyPackagesResponse { stored }))
}

pub async fn claim_key_package(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(target_user_id): Path<String>,
) -> Result<Json<ClaimKeyPackageResponse>, (StatusCode, Json<ErrorBody>)> {
    let kp = state
        .repo
        .claim_key_package(&target_user_id)
        .await
        .map_err(map_repo_err)?;
    Ok(Json(kp))
}

#[derive(Serialize)]
pub struct GroupSummaryResponse {
    pub thread_id: String,
    pub title: String,
    pub is_group: bool,
    pub current_epoch: u64,
    pub member_count: usize,
    pub members: Vec<String>,
}

pub async fn list_groups(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<Vec<GroupSummaryResponse>>, (StatusCode, Json<ErrorBody>)> {
    let groups = state
        .repo
        .list_groups_for_user(&auth.user_id)
        .await
        .map_err(map_repo_err)?;
    let out = groups
        .into_iter()
        .map(|g| GroupSummaryResponse {
            thread_id: g.id,
            title: g.title,
            is_group: g.is_group,
            current_epoch: g.current_epoch,
            member_count: g.members.len(),
            members: g.members,
        })
        .collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateGroupRequest {
    pub title: String,
    pub is_group: bool,
    pub member_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct CreateGroupResponse {
    pub thread_id: String,
    pub title: String,
    pub current_epoch: u64,
    pub members: Vec<String>,
}

pub async fn create_group(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<CreateGroupResponse>), (StatusCode, Json<ErrorBody>)> {
    let group_id = format!("grp_{}", Uuid::now_v7().simple());
    let rec = state
        .repo
        .create_group(
            &group_id,
            req.title.trim(),
            req.is_group,
            &auth.user_id,
            &req.member_ids,
        )
        .await
        .map_err(map_repo_err)?;
    Ok((
        StatusCode::CREATED,
        Json(CreateGroupResponse {
            thread_id: rec.id,
            title: rec.title,
            current_epoch: rec.current_epoch,
            members: rec.members,
        }),
    ))
}

pub async fn submit_commit(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(group_id): Path<String>,
    Json(req): Json<SubmitCommitRequest>,
) -> Result<Json<SubmitCommitResponse>, (StatusCode, Json<ErrorBody>)> {
    let (resp, commit_env) = state
        .repo
        .submit_commit(
            &group_id,
            &auth.user_id,
            req.expected_epoch,
            &req.commit_b64,
            req.welcome_b64.as_deref(),
            &req.recipient_user_ids,
        )
        .await
        .map_err(map_repo_err)?;

    let _ = state.ws_tx.send(SignalingFrame::Envelope(commit_env));
    Ok(Json(resp))
}

pub async fn submit_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(group_id): Path<String>,
    Json(req): Json<SubmitMessageRequest>,
) -> Result<Json<SubmitMessageResponse>, (StatusCode, Json<ErrorBody>)> {
    let (resp, maybe_env) = state
        .repo
        .submit_message(
            &group_id,
            &auth.user_id,
            &req.message_id,
            req.mls_epoch,
            req.kind,
            &req.ciphertext_b64,
        )
        .await
        .map_err(map_repo_err)?;

    if let Some(env) = maybe_env {
        let _ = state.ws_tx.send(SignalingFrame::Envelope(env));
    }
    Ok(Json(resp))
}

#[derive(Deserialize)]
pub struct SyncQuery {
    pub after_seq: Option<i64>,
    pub limit: Option<usize>,
}

pub async fn sync_inbox(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<SyncQuery>,
) -> Result<Json<SyncBatch>, (StatusCode, Json<ErrorBody>)> {
    let after_seq = q.after_seq.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let batch = state
        .repo
        .sync_envelopes(&auth.user_id, after_seq, limit)
        .await
        .map_err(map_repo_err)?;
    Ok(Json(batch))
}

// -----------------------------------------------------------------------------
// Cloudflare R2 Direct Encrypted Media Presigning (Zero Mac mini Disk Usage)
// -----------------------------------------------------------------------------

pub async fn presign_upload(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PresignUploadRequest>,
) -> Result<Json<PresignUploadResponse>, (StatusCode, Json<ErrorBody>)> {
    let user = state
        .repo
        .find_user_by_id(&auth.user_id)
        .await
        .map_err(map_repo_err)?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "user not found".into(),
                }),
            )
        })?;

    let caps = resolve_capabilities(user.tier, state.config.instance_mode);
    if !check_attachment_allowed(&caps, req.content_length)
        || req.content_length > state.config.r2.max_object_bytes
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(ErrorBody {
                error: format!(
                    "object size {} exceeds allowed quota",
                    req.content_length
                ),
            }),
        ));
    }

    let object_key = format!("blobs/{}", Uuid::now_v7().simple());
    state
        .repo
        .record_media_object(
            &object_key,
            &req.thread_id,
            &auth.user_id,
            req.content_length,
            &req.content_type,
            req.sha256_hex.as_deref(),
        )
        .await
        .map_err(map_repo_err)?;

    let now = Utc::now();
    let ttl = state.config.r2.presign_upload_ttl_secs;
    let upload_url = presign_r2_url(&state.config.r2, PresignMethod::Put, &object_key, ttl, now)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: e.to_string(),
                }),
            )
        })?;

    Ok(Json(PresignUploadResponse {
        object_key,
        upload_url,
        expires_at_ms: now.timestamp_millis() + (ttl as i64) * 1000,
        max_bytes: state.config.r2.max_object_bytes,
    }))
}

pub async fn presign_download(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PresignDownloadRequest>,
) -> Result<Json<PresignDownloadResponse>, (StatusCode, Json<ErrorBody>)> {
    state
        .repo
        .verify_media_access(&req.object_key, &req.thread_id, &auth.user_id)
        .await
        .map_err(map_repo_err)?;

    let now = Utc::now();
    let ttl = state.config.r2.presign_download_ttl_secs;
    let download_url =
        presign_r2_url(&state.config.r2, PresignMethod::Get, &req.object_key, ttl, now).map_err(
            |e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorBody {
                        error: e.to_string(),
                    }),
                )
            },
        )?;

    Ok(Json(PresignDownloadResponse {
        object_key: req.object_key,
        download_url,
        expires_at_ms: now.timestamp_millis() + (ttl as i64) * 1000,
    }))
}

// -----------------------------------------------------------------------------
// Real-Time Calls (WebRTC + SFrame Signaling)
// -----------------------------------------------------------------------------

pub async fn create_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateCallRequest>,
) -> Result<Json<RtcCredentials>, (StatusCode, Json<ErrorBody>)> {
    if !state
        .repo
        .is_group_member(&req.thread_id, &auth.user_id)
        .await
        .map_err(map_repo_err)?
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorBody {
                error: "not a group member".into(),
            }),
        ));
    }

    let call_id = format!("call_{}", Uuid::now_v7().simple());
    let creds = state
        .rtc
        .issue_credentials(&call_id, &req.thread_id, &auth.user_id, req.mls_epoch)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(ErrorBody {
                    error: e.to_string(),
                }),
            )
        })?;

    let _ = state.ws_tx.send(SignalingFrame::CallInvite {
        call_id,
        thread_id: req.thread_id,
        caller_id: auth.user_id,
        with_video: req.with_video,
        mls_epoch: req.mls_epoch,
    });

    Ok(Json(creds))
}

#[derive(Deserialize)]
pub struct JoinCallRequest {
    pub thread_id: String,
    pub mls_epoch: u64,
}

pub async fn join_call(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(call_id): Path<String>,
    Json(req): Json<JoinCallRequest>,
) -> Result<Json<RtcCredentials>, (StatusCode, Json<ErrorBody>)> {
    if !state
        .repo
        .is_group_member(&req.thread_id, &auth.user_id)
        .await
        .map_err(map_repo_err)?
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorBody {
                error: "not a group member".into(),
            }),
        ));
    }

    let creds = state
        .rtc
        .issue_credentials(&call_id, &req.thread_id, &auth.user_id, req.mls_epoch)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                Json(ErrorBody {
                    error: e.to_string(),
                }),
            )
        })?;

    Ok(Json(creds))
}

// -----------------------------------------------------------------------------
// WebSocket Hub (/v1/ws)
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct WsAuthQuery {
    pub token: Option<String>,
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(q): Query<WsAuthQuery>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let token = q
        .token
        .as_deref()
        .ok_or((StatusCode::UNAUTHORIZED, "missing ws token"))?;
    let claims = verify_token(token, &state.config.jwt_signing_secret)
        .ok_or((StatusCode::UNAUTHORIZED, "invalid ws token"))?;

    Ok(ws.on_upgrade(move |socket| handle_ws_connection(socket, state, claims.sub)))
}

async fn handle_ws_connection(socket: WebSocket, state: AppState, user_id: String) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.ws_tx.subscribe();
    let repo = state.repo.clone();

    let send_task = tokio::spawn(async move {
        while let Ok(frame) = rx.recv().await {
            let allow = match &frame {
                SignalingFrame::Envelope(env) => repo
                    .is_group_member(&env.thread_id, &user_id)
                    .await
                    .unwrap_or(false),
                SignalingFrame::CallInvite { thread_id, .. }
                | SignalingFrame::Typing { thread_id, .. } => repo
                    .is_group_member(thread_id, &user_id)
                    .await
                    .unwrap_or(false),
                SignalingFrame::WebRtcSignal { target_user_id, .. } => target_user_id == &user_id,
                SignalingFrame::Heartbeat { .. } => true,
            };
            if allow {
                if let Ok(text) = serde_json::to_string(&frame) {
                    if sender.send(WsMessage::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let tx = state.ws_tx.clone();
    while let Some(Ok(msg)) = receiver.next().await {
        if let WsMessage::Text(text) = msg {
            if let Ok(frame) = serde_json::from_str::<SignalingFrame>(&text) {
                match frame {
                    SignalingFrame::Typing { .. }
                    | SignalingFrame::WebRtcSignal { .. }
                    | SignalingFrame::Heartbeat { .. } => {
                        let _ = tx.send(frame);
                    }
                    _ => {}
                }
            }
        }
    }

    send_task.abort();
}
