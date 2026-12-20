use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use passgate_core::{
    Caveat, HybridKeypair, LeasePollResponse, LeaseRequestPayload, LeaseRequestResponse,
    LeaseStatus, Macaroon, RevokeRequest, RootKey, SignedLeaseRequest,
};
use passgate_server::{
    build_internal_router, build_public_router, build_router, AppState, ServerConfig,
    UpstreamTarget,
};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

#[tokio::test]
async fn full_e2e_hybrid_lease_attenuation_proxy_and_revoke() {
    // 1. Start mock upstream server asserting real Bearer secret arrives and pg1... never leaks
    let expected_secret = "sk-real-upstream-secret-never-sent-to-agent";
    let upstream_app = Router::new().route(
        "/v1/chat/completions",
        post(move |headers: HeaderMap, body: Bytes| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(auth, format!("Bearer {expected_secret}"));
            assert!(!auth.contains("pg1."));
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "echo_model": v["model"] })),
            )
        }),
    );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(up_listener, upstream_app).await.unwrap();
    });

    // 2. Start passgate-server with registered hybrid P-256 + ML-DSA-65 device key
    let kp = HybridKeypair::generate("w3-dev").unwrap();
    let mut devices = HashMap::new();
    devices.insert(kp.device_id.clone(), kp.public_key());

    let mut upstreams = HashMap::new();
    upstreams.insert(
        "openrouter".to_string(),
        UpstreamTarget {
            name: "openrouter".to_string(),
            base_url: format!("http://{up_addr}"),
            bearer_token: Zeroizing::new(expected_secret.to_string()),
        },
    );

    let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg_addr = pg_listener.local_addr().unwrap();
    let base_url = format!("http://localhost:{}", pg_addr.port());

    let state_path = std::env::temp_dir().join(format!(
        "passgate-state-test-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&state_path);
    let root_key = RootKey::generate();

    let state = AppState::new(ServerConfig {
        public_base_url: base_url.clone(),
        rp_id: "localhost".to_string(),
        max_lease_ttl_secs: 86400,
        root_key: root_key.clone(),
        devices: devices.clone(),
        upstreams: upstreams.clone(),
        admin_token: Some(Zeroizing::new("test-admin-secret".to_string())),
        bootstrap_token: None,
        state_file: Some(state_path.clone()),
        enable_register: false,
        public_rate_limit_per_min: 60,
    })
    .unwrap();
    tokio::spawn(async move {
        axum::serve(pg_listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 3. Device signs 24h lease request with P-256 + ML-DSA-65
    let payload = LeaseRequestPayload {
        device_id: "w3-dev".to_string(),
        nonce: "nonce-1234567890".to_string(),
        target: "openrouter".to_string(),
        requested_ttl_secs: 86400,
        caveats: vec![],
        ts_unix: now,
    };
    let payload_json = serde_json::to_string(&payload).unwrap();
    let sig = kp.sign(payload_json.as_bytes()).unwrap();

    let req_resp: LeaseRequestResponse = client
        .post(format!("{base_url}/v1/lease/request"))
        .json(&SignedLeaseRequest {
            payload_json,
            signature: sig,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 4. Approve lease -> poll 24h root Macaroon
    client
        .post(format!("{base_url}/v1/admin/approve/{}", req_resp.challenge_id))
        .header("x-passgate-token", "test-admin-secret")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let poll: LeasePollResponse = client
        .get(format!("{base_url}/v1/lease/poll/{}", req_resp.challenge_id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll.status, LeaseStatus::Approved);
    let root_wire = poll.macaroon.unwrap();
    let root_jti = poll.jti.unwrap();

    // 5. Coordinator offline-attenuates a narrow worker sub-Macaroon (model + max_req=2)
    let root_mac = Macaroon::decode(&root_wire).unwrap();
    let worker_mac = root_mac
        .attenuate(&[
            Caveat::Exp(now + 1800),
            Caveat::Model("google/gemini-4-neon".into()),
            Caveat::MaxReq(2),
        ])
        .unwrap();
    let worker_wire = worker_mac.encode().unwrap();

    // 6. Allowed model succeeds twice (and upstream got the real secret)
    for _ in 0..2 {
        let r = client
            .post(format!("{base_url}/proxy/openrouter/v1/chat/completions"))
            .bearer_auth(&worker_wire)
            .json(&serde_json::json!({ "model": "google/gemini-4-neon" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let j: serde_json::Value = r.json().await.unwrap();
        assert_eq!(j["echo_model"], "google/gemini-4-neon");
    }

    // 7. 3rd request over max_req=2 must fail with 403
    let r3 = client
        .post(format!("{base_url}/proxy/openrouter/v1/chat/completions"))
        .bearer_auth(&worker_wire)
        .json(&serde_json::json!({ "model": "google/gemini-4-neon" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::FORBIDDEN);

    // 8. Disallowed model on a fresh sub-Macaroon must fail with 403
    let worker2 = root_mac
        .attenuate(&[Caveat::Model("google/gemini-4-neon".into())])
        .unwrap()
        .encode()
        .unwrap();
    let r_bad_model = client
        .post(format!("{base_url}/proxy/openrouter/v1/chat/completions"))
        .bearer_auth(&worker2)
        .json(&serde_json::json!({ "model": "openai/expensive-model" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_model.status(), StatusCode::FORBIDDEN);

    // 9. Instant revocation kills BOTH root Macaroon and attenuated worker sub-Macaroon (401)
    client
        .post(format!("{base_url}/v1/lease/revoke"))
        .header("x-passgate-token", "test-admin-secret")
        .json(&RevokeRequest { jti: root_jti })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    for tok in [&root_wire, &worker2] {
        let rr = client
            .post(format!("{base_url}/proxy/openrouter/v1/chat/completions"))
            .bearer_auth(tok)
            .json(&serde_json::json!({ "model": "google/gemini-4-neon" }))
            .send()
            .await
            .unwrap();
        assert_eq!(rr.status(), StatusCode::UNAUTHORIZED);
    }

    // 10. Restart server with same root_key + state_file -> revocation MUST survive restart
    let pg2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pg2_port = pg2_listener.local_addr().unwrap().port();
    let base2 = format!("http://localhost:{pg2_port}");
    let state2 = AppState::new(ServerConfig {
        public_base_url: base2.clone(),
        rp_id: "localhost".to_string(),
        max_lease_ttl_secs: 86400,
        root_key,
        devices,
        upstreams,
        admin_token: Some(Zeroizing::new("test-admin-secret".to_string())),
        bootstrap_token: None,
        state_file: Some(state_path.clone()),
        enable_register: false,
        public_rate_limit_per_min: 60,
    })
    .unwrap();
    tokio::spawn(async move {
        axum::serve(pg2_listener, build_router(state2)).await.unwrap();
    });
    let r_after_restart = client
        .post(format!("{base2}/proxy/openrouter/v1/chat/completions"))
        .bearer_auth(&root_wire)
        .json(&serde_json::json!({ "model": "google/gemini-4-neon" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_after_restart.status(), StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_file(&state_path);
}

#[tokio::test]
async fn dual_listener_isolation_register_gate_and_rate_limit() {
    let kp = HybridKeypair::generate("w3-dev").unwrap();
    let mut devices = HashMap::new();
    devices.insert(kp.device_id.clone(), kp.public_key());

    let internal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let internal_addr = internal_listener.local_addr().unwrap();
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public_listener.local_addr().unwrap();

    let mut upstreams = HashMap::new();
    upstreams.insert(
        "openrouter".to_string(),
        UpstreamTarget {
            name: "openrouter".to_string(),
            base_url: "http://127.0.0.1:9".to_string(),
            bearer_token: Zeroizing::new("dummy".to_string()),
        },
    );

    let state = AppState::new(ServerConfig {
        public_base_url: format!("http://localhost:{}", public_addr.port()),
        rp_id: "localhost".to_string(),
        max_lease_ttl_secs: 86400,
        root_key: RootKey::generate(),
        devices: devices.clone(),
        upstreams,
        admin_token: Some(Zeroizing::new("admin-secret".to_string())),
        bootstrap_token: Some(Zeroizing::new("boot-secret".to_string())),
        state_file: None,
        enable_register: false,
        public_rate_limit_per_min: 10,
    })
    .unwrap();

    let st_int = state.clone();
    tokio::spawn(async move {
        axum::serve(internal_listener, build_internal_router(st_int))
            .await
            .unwrap();
    });
    tokio::spawn(async move {
        axum::serve(public_listener, build_public_router(state))
            .await
            .unwrap();
    });

    let client = reqwest::Client::new();
    let pub_base = format!("http://{public_addr}");
    let int_base = format!("http://{internal_addr}");

    // 1. Public listener MUST return 404 for all internal/admin/proxy/register routes
    for path in [
        "/healthz",
        "/proxy/openrouter/api/v1/chat/completions",
        "/v1/admin/approve/fake-id",
        "/v1/lease/request",
        "/v1/lease/poll/fake-id",
        "/v1/lease/revoke",
        "/register",
        "/v1/passkey/register/start",
    ] {
        let r = client.get(format!("{pub_base}{path}")).send().await.unwrap();
        assert_eq!(
            r.status(),
            StatusCode::NOT_FOUND,
            "public listener must not expose {path}"
        );
        assert_eq!(r.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(r.headers().get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    }

    // 2. Create real challenge on internal listener -> public /approve/{id} returns 200 + strict headers
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = LeaseRequestPayload {
        device_id: "w3-dev".to_string(),
        nonce: "nonce-dual-001".to_string(),
        target: "openrouter".to_string(),
        requested_ttl_secs: 3600,
        caveats: vec![],
        ts_unix: now,
    };
    let payload_json = serde_json::to_string(&payload).unwrap();
    let sig = kp.sign(payload_json.as_bytes()).unwrap();
    let req_resp: LeaseRequestResponse = client
        .post(format!("{int_base}/v1/lease/request"))
        .json(&SignedLeaseRequest {
            payload_json,
            signature: sig,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let approve_resp = client
        .get(format!("{pub_base}/approve/{}", req_resp.challenge_id))
        .send()
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);
    assert!(approve_resp.headers().contains_key("content-security-policy"));
    let html = approve_resp.text().await.unwrap();
    assert!(html.contains("Approve with Passkey"));
    assert!(!html.contains("pg1."));

    // 3. Exceeding public_rate_limit_per_min (10) MUST trigger 429 Too Many Requests
    // We already sent 9 requests (8 x 404 + 1 x /approve); 10th passes, 11th must be 429
    let r10 = client
        .get(format!("{pub_base}/approve/{}", req_resp.challenge_id))
        .send()
        .await
        .unwrap();
    assert_eq!(r10.status(), StatusCode::OK);
    let r11 = client
        .get(format!("{pub_base}/approve/{}", req_resp.challenge_id))
        .send()
        .await
        .unwrap();
    assert_eq!(r11.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. Separate listener with enable_register=true serves GET /register (200)
    let reg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let reg_state = AppState::new(ServerConfig {
        public_base_url: format!("http://localhost:{}", reg_addr.port()),
        rp_id: "localhost".to_string(),
        max_lease_ttl_secs: 86400,
        root_key: RootKey::generate(),
        devices,
        upstreams: HashMap::new(),
        admin_token: None,
        bootstrap_token: Some(Zeroizing::new("boot-secret".to_string())),
        state_file: None,
        enable_register: true,
        public_rate_limit_per_min: 30,
    })
    .unwrap();
    tokio::spawn(async move {
        axum::serve(reg_listener, build_public_router(reg_state))
            .await
            .unwrap();
    });
    let reg_resp = client
        .get(format!("http://{reg_addr}/register"))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), StatusCode::OK);
    assert_eq!(reg_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(reg_resp.text().await.unwrap().contains("Register Owner Passkey"));
}

#[tokio::test]
async fn approved_lease_is_cut_to_max_lease_ttl_secs() {
    // A device may ask for any length; the approved lease never outlasts the server cap.
    let kp = HybridKeypair::generate("cap-dev").unwrap();
    let mut devices = HashMap::new();
    devices.insert(kp.device_id.clone(), kp.public_key());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let state = AppState::new(ServerConfig {
        public_base_url: base_url.clone(),
        rp_id: "localhost".to_string(),
        max_lease_ttl_secs: 3600,
        root_key: RootKey::generate(),
        devices,
        upstreams: HashMap::from([(
            "openrouter".to_string(),
            UpstreamTarget {
                name: "openrouter".to_string(),
                base_url: "http://127.0.0.1:9".to_string(),
                bearer_token: Zeroizing::new("unused".to_string()),
            },
        )]),
        admin_token: Some(Zeroizing::new("test-admin-secret".to_string())),
        bootstrap_token: None,
        state_file: None,
        enable_register: false,
        public_rate_limit_per_min: 60,
    })
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();
    for (nonce, requested, granted, shown) in [
        ("nonce-cap-0001", 7 * 86400, 3600, "1.0h"),
        ("nonce-cap-0002", 1800, 1800, "0.5h"),
    ] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload_json = serde_json::to_string(&LeaseRequestPayload {
            device_id: "cap-dev".to_string(),
            nonce: nonce.to_string(),
            target: "openrouter".to_string(),
            requested_ttl_secs: requested,
            caveats: vec![],
            ts_unix: now,
        })
        .unwrap();
        let signature = kp.sign(payload_json.as_bytes()).unwrap();
        let req: LeaseRequestResponse = client
            .post(format!("{base_url}/v1/lease/request"))
            .json(&SignedLeaseRequest {
                payload_json,
                signature,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        // The approval page shows the length that will be granted.
        let page = client
            .get(format!("{base_url}/approve/{}", req.challenge_id))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            page.contains(&format!("<b>Duration:</b> {shown}")),
            "approval page for {requested}s should show {shown}"
        );
        client
            .post(format!("{base_url}/v1/admin/approve/{}", req.challenge_id))
            .header("x-passgate-token", "test-admin-secret")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let poll: LeasePollResponse = client
            .get(format!("{base_url}/v1/lease/poll/{}", req.challenge_id))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll.status, LeaseStatus::Approved);
        let exp = poll.expires_at.unwrap();
        assert!(
            exp >= now + granted && exp <= now + granted + 5,
            "requested {requested}s, expected about {granted}s, got {}s",
            exp - now
        );
        let mac = Macaroon::decode(&poll.macaroon.unwrap()).unwrap();
        assert_eq!(mac.effective_exp(), Some(exp));
    }
}
