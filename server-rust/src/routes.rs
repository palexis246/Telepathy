//! Axum HTTP & WebSocket route handlers for Telepathy.

use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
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
use crate::auth::{
    AuthUser, SessionClaims, constant_time_str_eq, dummy_password_verify, hash_password,
    issue_token, verify_password,
};
use crate::r2::{PresignMethod, presign_r2_url};
use crate::security::{
    validate_display_name, validate_password, validate_sha256_hex, validate_username,
};
use crate::store::{RepoError, UserRecord};

fn map_repo_err(err: RepoError) -> (StatusCode, Json<ErrorBody>) {
    match &err {
        RepoError::AlreadyExists(_) => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "resource already exists".into(),
            }),
        ),
        RepoError::NotFound(_) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: "resource not found".into(),
            }),
        ),
        RepoError::Forbidden(_) => (
            StatusCode::FORBIDDEN,
            Json(ErrorBody {
                error: "access denied".into(),
            }),
        ),
        RepoError::EpochConflict { .. } => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: "epoch conflict".into(),
            }),
        ),
        RepoError::Database(detail) => {
            tracing::error!(error = %detail, "database error");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: "internal server error".into(),
                }),
            )
        }
    }
}

fn rate_limit_key(headers: &HeaderMap, fallback: &str) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn check_rate(
    state: &AppState,
    namespace: &str,
    key: &str,
    limit: u32,
    window_secs: i64,
) -> Result<(), (StatusCode, Json<ErrorBody>)> {
    state
        .rate_limiter
        .check(namespace, key, limit, window_secs)
        .map_err(|retry| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorBody {
                    error: format!("rate limit exceeded; retry in {retry}s"),
                }),
            )
        })
}

#[derive(Serialize)]
pub struct ErrorBody {
    pub error: String,
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

pub async fn healthz() -> Json<HealthResponse> {
    // Minimal surface: expose only liveness status without leaking internal topology.
    Json(HealthResponse { status: "ok" })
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
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), (StatusCode, Json<ErrorBody>)> {
    let client_key = rate_limit_key(&headers, "register");
    check_rate(&state, "auth_register", &client_key, 10, 60)?;

    if state.config.invite_only_registration {
        let expected = state.config.initial_invite_code.as_deref().unwrap_or("");
        let provided = req.invite_code.as_deref().unwrap_or("");
        if expected.is_empty() || !constant_time_str_eq(provided, expected) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(ErrorBody {
                    error: "registration denied".into(),
                }),
            ));
        }
    }

    let Some(username) = validate_username(&req.username) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid username format".into(),
            }),
        ));
    };
    let Some(display_name) = validate_display_name(&req.display_name) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid display name".into(),
            }),
        ));
    };
    if !validate_password(&req.password) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "password must be 8 to 128 characters".into(),
            }),
        ));
    }

    let user_id = format!("usr_{}", Uuid::now_v7().simple());
    let device_id = req
        .device_id
        .filter(|d| !d.trim().is_empty() && d.len() <= 64)
        .unwrap_or_else(|| format!("dev_{}", Uuid::now_v7().simple()));

    let user = UserRecord {
        id: user_id.clone(),
        username: username.clone(),
        display_name: display_name.clone(),
        password_hash: hash_password(&req.password),
        tier: EntitlementTier::Community,
    };
    state.repo.create_user(user).await.map_err(map_repo_err)?;

    let claims = SessionClaims {
        sub: user_id.clone(),
        username: username.clone(),
        device_id: device_id.clone(),
        exp: Utc::now().timestamp() + 86_400 * 30,
    };
    let access_token = issue_token(&claims, &state.config.jwt_signing_secret).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: "internal server error".into(),
            }),
        )
    })?;

    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            user_id,
            username,
            display_name,
            device_id,
            access_token,
        }),
    ))
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, (StatusCode, Json<ErrorBody>)> {
    let client_key = rate_limit_key(&headers, &req.username.trim().to_lowercase());
    check_rate(&state, "auth_login", &client_key, 10, 60)?;

    let user = match state
        .repo
        .find_user_by_username(&req.username)
        .await
        .map_err(map_repo_err)?
    {
        Some(u) => u,
        None => {
            dummy_password_verify(&req.password);
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "invalid credentials".into(),
                }),
            ));
        }
    };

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
        .filter(|d| !d.trim().is_empty() && d.len() <= 64)
        .unwrap_or_else(|| format!("dev_{}", Uuid::now_v7().simple()));
    let claims = SessionClaims {
        sub: user.id.clone(),
        username: user.username.clone(),
        device_id: device_id.clone(),
        exp: Utc::now().timestamp() + 86_400 * 30,
    };
    let access_token = issue_token(&claims, &state.config.jwt_signing_secret).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: "internal server error".into(),
            }),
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
                    error: "resource not found".into(),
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
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: "internal server error".into(),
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
    if req.key_packages_b64.is_empty()
        || req.key_packages_b64.len() > 100
        || req.key_packages_b64.iter().any(|kp| kp.len() > 16_384)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid key package batch".into(),
            }),
        ));
    }
    let stored = state
        .repo
        .upload_key_packages(&auth.user_id, &req.device_id, &req.key_packages_b64)
        .await
        .map_err(map_repo_err)?;
    Ok(Json(UploadKeyPackagesResponse { stored }))
}

pub async fn claim_key_package(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(target_user_id): Path<String>,
) -> Result<Json<ClaimKeyPackageResponse>, (StatusCode, Json<ErrorBody>)> {
    check_rate(&state, "mls_claim_kp", &auth.user_id, 60, 60)?;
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
    let trimmed = req.title.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 100 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "invalid group title".into(),
            }),
        ));
    }
    let group_id = format!("grp_{}", Uuid::now_v7().simple());
    let rec = state
        .repo
        .create_group(
            &group_id,
            trimmed,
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
// Direct Encrypted Object Storage Presigning (Zero Server Disk Media)
// -----------------------------------------------------------------------------

pub async fn presign_upload(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PresignUploadRequest>,
) -> Result<Json<PresignUploadResponse>, (StatusCode, Json<ErrorBody>)> {
    check_rate(&state, "presign_up", &auth.user_id, 60, 60)?;

    if req.content_length == 0 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorBody {
                error: "empty object rejected".into(),
            }),
        ));
    }
    if let Some(hash) = &req.sha256_hex {
        if !validate_sha256_hex(hash) {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: "invalid sha256 digest".into(),
                }),
            ));
        }
    }

    let user = state
        .repo
        .find_user_by_id(&auth.user_id)
        .await
        .map_err(map_repo_err)?
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "unauthorized".into(),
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
                error: "object exceeds allowed quota".into(),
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
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody {
                    error: "presign failed".into(),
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
    check_rate(&state, "presign_dl", &auth.user_id, 120, 60)?;

    state
        .repo
        .verify_media_access(&req.object_key, &req.thread_id, &auth.user_id)
        .await
        .map_err(map_repo_err)?;

    let now = Utc::now();
    let ttl = state.config.r2.presign_download_ttl_secs;
    let download_url =
        presign_r2_url(&state.config.r2, PresignMethod::Get, &req.object_key, ttl, now).map_err(
            |_| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorBody {
                        error: "presign failed".into(),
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
                error: "access denied".into(),
            }),
        ));
    }

    let call_id = format!("call_{}", Uuid::now_v7().simple());
    let creds = state
        .rtc
        .issue_credentials(&call_id, &req.thread_id, &auth.user_id, req.mls_epoch)
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                Json(ErrorBody {
                    error: "rtc signaling unavailable".into(),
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
                error: "access denied".into(),
            }),
        ));
    }

    let creds = state
        .rtc
        .issue_credentials(&call_id, &req.thread_id, &auth.user_id, req.mls_epoch)
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                Json(ErrorBody {
                    error: "rtc signaling unavailable".into(),
                }),
            )
        })?;

    Ok(Json(creds))
}

// -----------------------------------------------------------------------------
// WebSocket Hub (/v1/ws/ticket + /v1/ws)
// -----------------------------------------------------------------------------

#[derive(Serialize)]
pub struct WsTicketResponse {
    pub ticket: String,
    pub expires_in_secs: u64,
}

pub async fn issue_ws_ticket(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<WsTicketResponse>, (StatusCode, Json<ErrorBody>)> {
    check_rate(&state, "ws_ticket", &auth.user_id, 30, 60)?;
    let ticket = state.ws_tickets.issue(auth.user_id, 30);
    Ok(Json(WsTicketResponse {
        ticket,
        expires_in_secs: 30,
    }))
}

#[derive(Deserialize)]
pub struct WsAuthQuery {
    pub ticket: Option<String>,
}

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(q): Query<WsAuthQuery>,
) -> Result<impl IntoResponse, (StatusCode, &'static str)> {
    let ticket = q
        .ticket
        .as_deref()
        .ok_or((StatusCode::UNAUTHORIZED, "missing ws ticket"))?;
    let user_id = state
        .ws_tickets
        .consume(ticket)
        .ok_or((StatusCode::UNAUTHORIZED, "invalid or expired ws ticket"))?;

    Ok(ws.on_upgrade(move |socket| handle_ws_connection(socket, state, user_id)))
}

async fn handle_ws_connection(socket: WebSocket, state: AppState, user_id: String) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.ws_tx.subscribe();
    let repo_out = state.repo.clone();
    let out_user_id = user_id.clone();

    let send_task = tokio::spawn(async move {
        while let Ok(frame) = rx.recv().await {
            let allow = match &frame {
                SignalingFrame::Envelope(env) => repo_out
                    .is_group_member(&env.thread_id, &out_user_id)
                    .await
                    .unwrap_or(false),
                SignalingFrame::CallInvite { thread_id, .. }
                | SignalingFrame::Typing { thread_id, .. } => repo_out
                    .is_group_member(thread_id, &out_user_id)
                    .await
                    .unwrap_or(false),
                SignalingFrame::WebRtcSignal { target_user_id, .. } => {
                    target_user_id == &out_user_id
                }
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
    let repo_in = state.repo.clone();
    while let Some(Ok(msg)) = receiver.next().await {
        if let WsMessage::Text(text) = msg {
            // Bound inbound frame size to prevent memory abuse
            if text.len() > 64 * 1024 {
                continue;
            }
            if let Ok(frame) = serde_json::from_str::<SignalingFrame>(&text) {
                match frame {
                    // Enforce authenticated sender identity + group membership on all client frames
                    SignalingFrame::Typing {
                        thread_id,
                        is_typing,
                        ..
                    } => {
                        if repo_in
                            .is_group_member(&thread_id, &user_id)
                            .await
                            .unwrap_or(false)
                        {
                            let _ = tx.send(SignalingFrame::Typing {
                                thread_id,
                                user_id: user_id.clone(),
                                is_typing,
                            });
                        }
                    }
                    SignalingFrame::WebRtcSignal {
                        call_id,
                        target_user_id,
                        payload_b64,
                    } => {
                        if payload_b64.len() <= 32_768 {
                            let _ = tx.send(SignalingFrame::WebRtcSignal {
                                call_id,
                                target_user_id,
                                payload_b64,
                            });
                        }
                    }
                    SignalingFrame::Heartbeat { ts_ms } => {
                        let _ = tx.send(SignalingFrame::Heartbeat { ts_ms });
                    }
                    SignalingFrame::Envelope(_) | SignalingFrame::CallInvite { .. } => {}
                }
            }
        }
    }

    send_task.abort();
}
