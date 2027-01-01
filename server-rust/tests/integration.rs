use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use telepathy_entitlements::{public_key_from_seed_b64, verify_entitlement};
use telepathy_protocol::{
    InstanceMode, RtcProviderKind, SignedEntitlementToken, SyncBatch,
};
use telepathy_server::config::{R2Config, RtcConfig, ServerConfig};
use telepathy_server::store::InMemoryServerRepo;
use telepathy_server::{AppState, build_router};
use tower::ServiceExt;

fn test_config(seed_b64: String) -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://test-node.ts.net".into(),
        cors_allowed_origins: vec!["http://127.0.0.1:8765".into()],
        database_url: None,
        instance_mode: InstanceMode::PrivateUnrestricted,
        entitlement_signing_private_key_b64: seed_b64,
        entitlement_token_ttl_secs: 3600,
        jwt_signing_secret: "test_jwt_secret_not_for_production_0123456789abcdef".into(),
        invite_only_registration: true,
        initial_invite_code: Some("FAMILY-2027".into()),
        r2: R2Config {
            bucket_name: "telepathy-media-encrypted".into(),
            access_key_id: "R2TESTKEY".into(),
            secret_access_key: "R2TESTSECRET".into(),
            endpoint_url: "https://testacct.r2.cloudflarestorage.com".into(),
            presign_upload_ttl_secs: 900,
            presign_download_ttl_secs: 900,
            max_object_bytes: 512 * 1024 * 1024,
        },
        rtc: RtcConfig {
            provider: RtcProviderKind::LocalDev,
            cf_realtime_app_id: None,
            cf_realtime_api_token: None,
            cf_turn_key_id: None,
            cf_turn_api_token: None,
            cf_turn_credential_ttl_secs: 3600,
            livekit_url: None,
            livekit_api_key: None,
            livekit_api_secret: None,
        },
    }
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let req = if let Some(payload) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };

    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, val)
}

#[tokio::test]
async fn end_to_end_auth_entitlements_mls_r2_and_rtc_flow() {
    let seed_b64 = B64.encode([0x77u8; 32]);
    let pub_b64 = public_key_from_seed_b64(&seed_b64).unwrap();
    let state = AppState::new(test_config(seed_b64), Arc::new(InMemoryServerRepo::default()));
    let app = build_router(state);

    // 1. Health check exposes zero secrets
    let (status, health) = send_json(&app, "GET", "/healthz", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["status"], "ok");

    // 2. Invite-gated registration rejects wrong code, accepts valid code
    let (status, _) = send_json(
        &app,
        "POST",
        "/v1/auth/register",
        None,
        Some(json!({
            "username": "alice",
            "display_name": "Alice",
            "password": "strongpassword123",
            "invite_code": "WRONG"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, alice_auth) = send_json(
        &app,
        "POST",
        "/v1/auth/register",
        None,
        Some(json!({
            "username": "alice",
            "display_name": "Alice",
            "password": "strongpassword123",
            "invite_code": "FAMILY-2027"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alice_token = alice_auth["access_token"].as_str().unwrap().to_owned();

    let (status, bob_auth) = send_json(
        &app,
        "POST",
        "/v1/auth/register",
        None,
        Some(json!({
            "username": "bob",
            "display_name": "Bob",
            "password": "strongpassword456",
            "invite_code": "FAMILY-2027"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bob_id = bob_auth["user_id"].as_str().unwrap().to_owned();
    let bob_token = bob_auth["access_token"].as_str().unwrap().to_owned();

    // 3. Ed25519 signed entitlements verify cleanly offline and are unrestricted in private mode
    let (status, ent_json) =
        send_json(&app, "GET", "/v1/entitlements/me", Some(&alice_token), None).await;
    assert_eq!(status, StatusCode::OK);
    let signed: SignedEntitlementToken = serde_json::from_value(ent_json).unwrap();
    let claims = verify_entitlement(&signed, &pub_b64, signed.claims.issued_at_ms + 1000, false)
        .expect("entitlement signature must verify offline");
    assert!(claims.capabilities.unrestricted_instance);

    // 4. MLS KeyPackage upload + claim + group creation + atomic epoch Commit ordering
    let (status, _) = send_json(
        &app,
        "POST",
        "/v1/mls/key-packages",
        Some(&bob_token),
        Some(json!({
            "device_id": "dev_bob_1",
            "key_packages_b64": ["S1BfQk9CXzE="]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, claimed) = send_json(
        &app,
        "GET",
        &format!("/v1/mls/key-packages/{bob_id}"),
        Some(&alice_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claimed["key_package_b64"], "S1BfQk9CXzE=");

    let (status, grp) = send_json(
        &app,
        "POST",
        "/v1/mls/groups",
        Some(&alice_token),
        Some(json!({
            "title": "Famiglia",
            "is_group": true,
            "member_ids": [bob_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let group_id = grp["thread_id"].as_str().unwrap().to_owned();

    // Commit epoch 0 -> 1 succeeds; stale commit epoch 0 returns 409 CONFLICT
    let (status, commit_ok) = send_json(
        &app,
        "POST",
        &format!("/v1/mls/groups/{group_id}/commits"),
        Some(&alice_token),
        Some(json!({
            "expected_epoch": 0,
            "commit_b64": "Q09NTUlUXzE=",
            "welcome_b64": "V0VMQ09NRV8x",
            "recipient_user_ids": [bob_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(commit_ok["new_epoch"], 1);

    let (status, _) = send_json(
        &app,
        "POST",
        &format!("/v1/mls/groups/{group_id}/commits"),
        Some(&alice_token),
        Some(json!({
            "expected_epoch": 0,
            "commit_b64": "U1RBTEVfQ09NTUlU",
            "welcome_b64": null,
            "recipient_user_ids": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 5. Idempotent ciphertext message submission & cursor sync
    let msg_payload = json!({
        "message_id": "msg_idem_001",
        "mls_epoch": 1,
        "kind": "application",
        "ciphertext_b64": "Q0lQSEVSVEVYVF9NTFM="
    });
    let (status, m1) = send_json(
        &app,
        "POST",
        &format!("/v1/mls/groups/{group_id}/messages"),
        Some(&alice_token),
        Some(msg_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(m1["deduplicated"], false);

    let (status, m2) = send_json(
        &app,
        "POST",
        &format!("/v1/mls/groups/{group_id}/messages"),
        Some(&alice_token),
        Some(msg_payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(m2["deduplicated"], true);
    assert_eq!(m1["server_seq"], m2["server_seq"]);

    let (status, sync_val) = send_json(
        &app,
        "GET",
        "/v1/mls/sync?after_seq=0&limit=50",
        Some(&bob_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let batch: SyncBatch = serde_json::from_value(sync_val).unwrap();
    assert_eq!(batch.envelopes.len(), 3); // commit + welcome + application msg

    // 6. Cloudflare R2 presigned upload & download (zero server disk usage)
    let (status, up) = send_json(
        &app,
        "POST",
        "/v1/media/presign-upload",
        Some(&alice_token),
        Some(json!({
            "thread_id": group_id,
            "content_length": 1048576,
            "content_type": "application/octet-stream",
            "sha256_hex": "deadbeef"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let object_key = up["object_key"].as_str().unwrap().to_owned();
    let upload_url = up["upload_url"].as_str().unwrap();
    assert!(upload_url.contains("r2.cloudflarestorage.com"));
    assert!(upload_url.contains("X-Amz-Signature="));

    let (status, dl) = send_json(
        &app,
        "POST",
        "/v1/media/presign-download",
        Some(&bob_token),
        Some(json!({
            "thread_id": group_id,
            "object_key": object_key
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(dl["download_url"].as_str().unwrap().contains("X-Amz-Signature="));

    // 7. WebRTC + SFrame call signaling session creation
    let (status, call) = send_json(
        &app,
        "POST",
        "/v1/rtc/calls",
        Some(&alice_token),
        Some(json!({
            "thread_id": group_id,
            "with_video": true,
            "mls_epoch": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(call["sframe_mls_epoch"], 1);
    assert!(!call["ice_servers"].as_array().unwrap().is_empty());
}
