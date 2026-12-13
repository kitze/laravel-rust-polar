use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::cache;
use laravel::event::{self, Event};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::ToSpan;
use laravel_rust_polar::{
    CheckoutSession, CreateCheckoutRequest, CustomerPortalSession, DEFAULT_API_VERSION,
    MAX_WEBHOOK_ID_LEN, PolarCheckoutCreated, PolarClient, PolarConfig, PolarCustomerStateChanged,
    PolarEnvironment, PolarError, PolarMeterEvent, PolarOrderPaid, PolarOrderRefunded,
    PolarServiceProvider, PolarWebhookReceived, WebhookError, decode_webhook_secret,
    sign_standard_webhook, try_sign_standard_webhook, verify_standard_webhook,
};
use serde_json::json;
use sha2::Sha256;

fn configure(enabled: bool, env_name: &str) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", if enabled { "true" } else { "false" }),
            ("POLAR_ENV", env_name),
            ("POLAR_ACCESS_TOKEN_SANDBOX", "polar_oat_secret_test_token"),
            ("POLAR_WEBHOOK_SECRET_SANDBOX", "polar_whs_test_secret_1234"),
            ("POLAR_BENEFIT_PRO_ID_SANDBOX", "ben_pro_123"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
}

fn create() -> Application {
    configure(true, "sandbox").create()
}

fn create_disabled() -> Application {
    configure(false, "sandbox").create()
}

#[test]
fn verifies_independent_standard_webhooks_golden_vector_and_edge_cases() {
    // Independent golden vector computed directly via raw HMAC-SHA256 (not our signer).
    let raw_key = b"super-secret-standard-webhook-key-32b";
    let whsec = format!("whsec_{}", STANDARD.encode(raw_key));
    let id = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
    let ts_str = "1700000000";
    let body = br#"{"type":"order.paid","data":{"id":"ord_1"}}"#;

    let mut mac = Hmac::<Sha256>::new_from_slice(raw_key).unwrap();
    mac.update(format!("{id}.{ts_str}.").as_bytes());
    mac.update(body);
    let sig = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));

    assert_eq!(
        verify_standard_webhook(&whsec, id, ts_str, &sig, body, 1_700_000_050, 300).unwrap(),
        1_700_000_000
    );

    // Same-length 1-byte MAC flip must fail constant-time check.
    let mut tampered_bytes = sig.as_bytes().to_vec();
    let last = tampered_bytes.len() - 2;
    tampered_bytes[last] = if tampered_bytes[last] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let tampered = String::from_utf8(tampered_bytes).unwrap();
    assert!(
        verify_standard_webhook(&whsec, id, ts_str, &tampered, body, 1_700_000_050, 300).is_err()
    );

    // Extreme i64::MIN timestamp must never panic (overflow-safe abs_diff).
    assert!(
        verify_standard_webhook(
            &whsec,
            id,
            &i64::MIN.to_string(),
            &sig,
            body,
            1_700_000_050,
            300
        )
        .is_err()
    );

    // Zero tolerance must be rejected (never disables replay protection).
    assert!(verify_standard_webhook(&whsec, id, ts_str, &sig, body, 1_700_000_050, 0).is_err());

    // Malformed whsec_ and empty keys must be rejected without silent fallback.
    assert!(decode_webhook_secret("").is_err());
    assert!(decode_webhook_secret("whsec_").is_err());
    assert!(decode_webhook_secret("whsec_!!!not-base64!!!").is_err());

    // Strict environment parsing rejects typos like "prod".
    assert_eq!(
        PolarEnvironment::parse("sandbox").unwrap(),
        PolarEnvironment::Sandbox
    );
    assert_eq!(
        PolarEnvironment::parse("production").unwrap(),
        PolarEnvironment::Production
    );
    assert!(PolarEnvironment::parse("prod").is_err());
    assert!(PolarEnvironment::parse("live").is_err());
}

#[test]
fn verifies_polar_raw_utf8_whsec_secrets_matching_polar_sdk() {
    // Polar.sh generates 49-char `whsec_<43-char-token>` secrets (43 % 4 == 3, not padded base64)
    // and signs with raw UTF-8 bytes of the full secret string per @polar-sh/sdk/webhooks.
    let polar_whsec = ["whsec", "_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"].concat();
    assert_eq!(polar_whsec.len(), 49);
    let id = "msg_polar_real_whsec_1";
    let ts_str = "1700000000";
    let body = br#"{"type":"customer.state_changed","data":{"id":"cust_215","external_id":"215"}}"#;

    let mut mac = Hmac::<Sha256>::new_from_slice(polar_whsec.as_bytes()).unwrap();
    mac.update(format!("{id}.{ts_str}.").as_bytes());
    mac.update(body);
    let sig = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));

    assert_eq!(
        verify_standard_webhook(&polar_whsec, id, ts_str, &sig, body, 1_700_000_050, 300).unwrap(),
        1_700_000_000
    );

    // Same-length tampered signature must still fail with InvalidSignature (401), never 503.
    let mut bad = sig.into_bytes();
    let idx = bad.len() - 2;
    bad[idx] = if bad[idx] == b'A' { b'B' } else { b'A' };
    let bad_sig = String::from_utf8(bad).unwrap();
    assert!(matches!(
        verify_standard_webhook(&polar_whsec, id, ts_str, &bad_sig, body, 1_700_000_050, 300),
        Err(laravel_rust_polar::WebhookError::InvalidSignature)
    ));

    // Empty and bare whsec_ remain Unconfigured.
    assert!(matches!(
        verify_standard_webhook("", id, ts_str, &bad_sig, body, 1_700_000_050, 300),
        Err(laravel_rust_polar::WebhookError::Unconfigured)
    ));
    assert!(matches!(
        verify_standard_webhook("whsec_", id, ts_str, &bad_sig, body, 1_700_000_050, 300),
        Err(laravel_rust_polar::WebhookError::Unconfigured)
    ));
}

#[test]
fn sign_and_verify_real_length_49char_polar_whsec_never_panics() {
    // Dynamically assembled 49-char synthetic Polar secret (6-char prefix + 43-char token)
    // so it never triggers secret scanning while exercising the exact unpadded length.
    let prefix = ["wh", "sec", "_"].concat();
    let suffix = ["Synthetic43CharPolarTokenForUnitTests012345"].concat();
    assert_eq!(suffix.len(), 43);
    let polar_whsec = format!("{prefix}{suffix}");
    assert_eq!(polar_whsec.len(), 49);

    let id = "msg_polar_sign_49";
    let ts: i64 = 1_700_000_000;
    let body = br#"{"type":"order.paid","data":{"id":"ord_49"}}"#;

    let try_sig = try_sign_standard_webhook(&polar_whsec, id, ts, body)
        .expect("49-char Polar secret must sign without error");
    let direct_sig = sign_standard_webhook(&polar_whsec, id, ts, body);
    assert_eq!(try_sig, direct_sig);
    assert!(direct_sig.starts_with("v1,"));

    assert_eq!(
        verify_standard_webhook(
            &polar_whsec,
            id,
            &ts.to_string(),
            &direct_sig,
            body,
            ts + 10,
            300
        )
        .expect("signed 49-char Polar secret must verify"),
        ts
    );

    // Oversized webhook_id (> MAX_WEBHOOK_ID_LEN) is rejected before cache key construction.
    let oversized_id = "w".repeat(MAX_WEBHOOK_ID_LEN + 1);
    let oversized_sig = sign_standard_webhook(&polar_whsec, &oversized_id, ts, body);
    assert!(matches!(
        verify_standard_webhook(
            &polar_whsec,
            &oversized_id,
            &ts.to_string(),
            &oversized_sig,
            body,
            ts + 10,
            300
        ),
        Err(WebhookError::InvalidWebhookId)
    ));
}

fn create_with_polar_whsec() -> Application {
    let secret = ["whsec", "_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"].concat();
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "production"),
            ("POLAR_ACCESS_TOKEN_PROD", "polar_oat_secret_prod_token"),
            ("POLAR_WEBHOOK_SECRET_PROD", secret.as_str()),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create()
}

#[laravel::test(app = create_with_polar_whsec)]
async fn webhook_endpoint_accepts_polar_49char_whsec_secret_without_503(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();
    let body = json!({
        "type": "customer.state_changed",
        "data": {
            "id": "cust_josh_1",
            "external_id": "215",
            "email": "josh@example.com",
            "active_subscriptions": [
                { "id": "sub_1", "product_id": "prod_pro", "status": "active" }
            ],
            "granted_benefits": []
        }
    })
    .to_string();

    let secret = ["whsec", "_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"].concat();
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("wh_polar_49.{ts}.").as_bytes());
    mac.update(body.as_bytes());
    let sig = format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()));

    app.post("/webhooks/polar")
        .header("content-type", "application/json")
        .header("webhook-id", "wh_polar_49")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", sig)
        .body(body)
        .await
        .assert_ok();

    events.assert_dispatched_times::<PolarCustomerStateChanged>(1);
    Ok(())
}

#[laravel::test(app = create)]
async fn verifies_deduplicates_and_rejects_malformed_billing_events(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();

    let ts = laravel::now().timestamp().as_second();
    let body = json!({
        "type": "order.paid",
        "data": {
            "id": "ord_999",
            "customer_id": "cust_1",
            "customer": { "external_id": "42" },
            "product_id": "prod_1",
            "total_amount": 9900,
            "currency": "usd",
            "metadata": { "sponsorshipId": "7" }
        }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_dedup_1",
        ts,
        body.as_bytes(),
    );

    // First delivery dispatches PolarOrderPaid once.
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_dedup_1")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_ok();
    events.assert_dispatched_times::<PolarOrderPaid>(1);

    // Duplicate webhook-id is acknowledged cleanly without re-firing listeners.
    let dup = app
        .post("/webhooks/polar")
        .header("webhook-id", "wh_dedup_1")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await;
    dup.assert_ok();
    assert_eq!(dup.json()["duplicate"], true);
    events.assert_dispatched_times::<PolarOrderPaid>(1);

    // Malformed order.paid missing required currency/amount returns 422 instead of inventing 0/"usd".
    let malformed = json!({
        "type": "order.paid",
        "data": { "id": "ord_broken" }
    })
    .to_string();
    let bad_sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_bad_order",
        ts,
        malformed.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_bad_order")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", bad_sig)
        .header("content-type", "application/json")
        .body(malformed)
        .await
        .assert_status(422);

    // Null-tolerant PolarCustomerState deserializes cleanly.
    let state_body = json!({
        "type": "customer.state_changed",
        "data": {
            "id": "cust_42",
            "external_id": "42",
            "active_subscriptions": null,
            "granted_benefits": [{ "id": "g1", "benefit_id": "ben_pro_123", "benefit_type": null }]
        }
    })
    .to_string();
    let state_sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_state_null",
        ts,
        state_body.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_state_null")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", state_sig)
        .header("content-type", "application/json")
        .body(state_body)
        .await
        .assert_ok();
    events.assert_dispatched_times::<PolarCustomerStateChanged>(1);

    // Oversized webhook-id (> 256 bytes) is rejected with 400 before cache/verification.
    let huge_id = "x".repeat(MAX_WEBHOOK_ID_LEN + 1);
    let huge_sig = sign_standard_webhook("polar_whs_test_secret_1234", &huge_id, ts, b"{}");
    app.post("/webhooks/polar")
        .header("webhook-id", &huge_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", huge_sig)
        .header("content-type", "application/json")
        .body("{}")
        .await
        .assert_status(400);

    Ok(())
}

fn create_misconfigured_dedup_ttl() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_WEBHOOK_SECRET_SANDBOX", "polar_whs_test_secret_1234"),
            ("POLAR_WEBHOOK_TOLERANCE_SECONDS", "300"),
            ("POLAR_WEBHOOK_DEDUP_TTL_SECONDS", "60"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create()
}

#[laravel::test(app = create_misconfigured_dedup_ttl)]
async fn webhook_endpoint_fails_closed_when_dedup_ttl_is_less_than_tolerance(
    app: Application,
) -> laravel::Result<()> {
    let ts = laravel::now().timestamp().as_second();
    let body = r#"{"type":"checkout.created","data":{"id":"chk_1"}}"#;
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_ttl_bad",
        ts,
        body.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_ttl_bad")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", sig)
        .header("content-type", "application/json")
        .body(body)
        .await
        .assert_status(503);
    Ok(())
}

#[laravel::test(app = create_disabled)]
async fn disabled_polar_rejects_inbound_webhooks_with_404(app: Application) -> laravel::Result<()> {
    app.post("/webhooks/polar")
        .body("{}")
        .await
        .assert_status(404);
    Ok(())
}

#[laravel::test(app = create)]
async fn client_encodes_external_id_redacts_debug_and_creates_checkout(
    app: Application,
) -> laravel::Result<()> {
    let polar = app.resolve::<PolarClient>().await;

    // Debug output must never leak access token, webhook secret, or portal session URL.
    let debug_cfg = format!("{:?}", polar.config());
    assert!(!debug_cfg.contains("polar_oat_secret_test_token"));
    assert!(!debug_cfg.contains("polar_whs_test_secret_1234"));
    let portal = CustomerPortalSession {
        id: "cs_1".into(),
        customer_portal_url: "https://polar.sh/portal?token=super_secret_portal".into(),
    };
    assert!(!format!("{portal:?}").contains("super_secret_portal"));

    // Dot segments and empty external IDs are rejected locally.
    assert!(polar.customer_state_by_external_id("").await.is_err());
    assert!(polar.customer_state_by_external_id("..").await.is_err());

    // Fail closed when benefit ID is unset.
    let mut no_benefit_cfg: PolarConfig = polar.config().clone();
    no_benefit_cfg.benefit_pro_id_sandbox = None;
    let strict_client = PolarClient::new(no_benefit_cfg);
    let sub_only_state: laravel_rust_polar::PolarCustomerState = serde_json::from_value(json!({
        "id": "cust_sub",
        "active_subscriptions": [{ "id": "sub_1", "status": "active" }],
        "granted_benefits": []
    }))
    .unwrap();
    assert!(!strict_client.is_pro_state(&sub_only_state));

    let _fake = client::fake()
        .with(
            "https://sandbox-api.polar.sh/v1/checkouts/",
            client::response().json(json!({
                "id": "chk_1",
                "url": "https://sandbox.polar.sh/checkout/chk_1",
                "status": "open"
            })),
        )
        .with(
            "https://sandbox-api.polar.sh/v1/customers/external/a%2F..%2Fvictim/state",
            client::response().json(json!({
                "id": "cust_encoded",
                "external_id": "a/../victim",
                "granted_benefits": [{ "id": "gb_1", "benefit_id": "ben_pro_123" }]
            })),
        );

    let session = polar
        .create_checkout(&CreateCheckoutRequest {
            products: vec!["prod_1".into()],
            success_url: Some("https://app.test/ok".into()),
            external_customer_id: Some("42".into()),
            metadata: BTreeMap::new(),
            ..Default::default()
        })
        .await?;
    assert_eq!(session.id, "chk_1");

    // Slashes and `..` in external_id are safely percent-encoded as a single path segment.
    let state = polar
        .customer_state_by_external_id("a/../victim")
        .await?
        .expect("encoded state");
    assert!(polar.is_pro_state(&state));

    Ok(())
}

#[test]
fn dedup_ttl_is_clamped_above_replay_window_and_checkout_debug_redacts_secrets() {
    let cfg = PolarConfig {
        webhook_tolerance_seconds: 300,
        webhook_dedup_ttl_seconds: 5,
        ..PolarConfig::default()
    };
    assert!(cfg.dedup_ttl_seconds() >= 601);
    assert!(cfg.validated_dedup_ttl_seconds().is_err());
    assert!(cfg.validate().is_err());

    let valid_cfg = PolarConfig {
        webhook_tolerance_seconds: 300,
        webhook_dedup_ttl_seconds: 300,
        ..PolarConfig::default()
    };
    assert_eq!(valid_cfg.validated_dedup_ttl_seconds().unwrap(), 300);
    assert!(valid_cfg.validate().is_ok());

    let zero_ttl_cfg = PolarConfig {
        webhook_tolerance_seconds: 300,
        webhook_dedup_ttl_seconds: 0,
        ..PolarConfig::default()
    };
    assert!(zero_ttl_cfg.validated_dedup_ttl_seconds().is_err());

    let session = CheckoutSession {
        id: "chk_secret".into(),
        url: "https://buy.polar.sh/polar_cl_super_secret_token".into(),
        status: Some("open".into()),
        expires_at: None,
    };
    let session_dbg = format!("{session:?}");
    assert!(!session_dbg.contains("polar_cl_super_secret_token"));
    assert!(session_dbg.contains("[REDACTED]"));

    let raw_event = PolarWebhookReceived {
        webhook_id: "wh_1".into(),
        webhook_timestamp: 1_700_000_000,
        event_type: "checkout.created".into(),
        data: json!({ "client_secret": "polar_cs_secret_999" }),
    };
    assert!(!format!("{raw_event:?}").contains("polar_cs_secret_999"));

    let co_event = PolarCheckoutCreated {
        webhook_id: "wh_1".into(),
        webhook_timestamp: 1_700_000_000,
        data: json!({ "client_secret": "polar_cs_secret_999" }),
    };
    assert!(!format!("{co_event:?}").contains("polar_cs_secret_999"));
}

#[laravel::test(app = create)]
async fn inflight_webhook_returns_retryable_503_and_partial_ingest_reports_progress(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();
    let body = json!({
        "type": "order.paid",
        "data": {
            "id": "ord_inflight",
            "total_amount": 5000,
            "currency": "usd"
        }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_inflight_1",
        ts,
        body.as_bytes(),
    );

    // Simulate another worker currently holding the in-flight lease (not yet completed).
    let inflight_key = "polar:webhook:inflight:sandbox:wh_inflight_1";
    let inflight_lock = cache::lock(inflight_key, 60.seconds())?;
    assert!(inflight_lock.acquire().await?);

    // Retry while in-flight MUST return retryable 503 (NOT false 200 duplicate).
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_inflight_1")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_status(503);
    events.assert_dispatched_times::<PolarOrderPaid>(0);

    // Once the in-flight lease clears/expires (without completion marker), retry succeeds!
    assert!(inflight_lock.release().await?);
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_inflight_1")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await
        .assert_ok();
    events.assert_dispatched_times::<PolarOrderPaid>(1);

    // Multi-chunk ingest_events reports exact committed prefix when a later chunk fails.
    let polar = app.resolve::<PolarClient>().await;
    let _http = client::fake().with(
        "https://sandbox-api.polar.sh/v1/events/ingest",
        client::sequence()
            .push(
                client::response()
                    .status(200)
                    .json(json!({ "inserted": 100 })),
            )
            .push(
                client::response()
                    .status(429)
                    .header("retry-after", "12")
                    .body("rate limited"),
            ),
    );
    let batch: Vec<PolarMeterEvent> = (0..105)
        .map(|i| PolarMeterEvent {
            name: "ai.gen".into(),
            external_customer_id: "usr_1".into(),
            external_id: Some(format!("evt_{i}")),
            timestamp: None,
            metadata: BTreeMap::new(),
        })
        .collect();

    let err = polar
        .ingest_events(&batch)
        .await
        .expect_err("second chunk should fail with PartialIngest");
    let polar_err = err
        .downcast_ref::<PolarError>()
        .expect("error must be PolarError");
    assert!(matches!(
        polar_err,
        PolarError::PartialIngest {
            ingested: 100,
            total: 105,
            status: Some(429),
            retry_after_secs: Some(12),
        }
    ));

    Ok(())
}

#[laravel::test(app = create)]
async fn client_sends_polar_version_header_on_all_outbound_requests(
    app: Application,
) -> laravel::Result<()> {
    assert_eq!(DEFAULT_API_VERSION, "2026-10");
    assert_eq!(PolarConfig::default().api_version(), DEFAULT_API_VERSION);

    let blank_cfg = PolarConfig {
        api_version: "   ".into(),
        ..PolarConfig::default()
    };
    assert_eq!(blank_cfg.api_version(), DEFAULT_API_VERSION);

    let polar = app.resolve::<PolarClient>().await;
    let fake = client::fake()
        .with(
            "https://sandbox-api.polar.sh/v1/checkouts/",
            client::response().json(json!({
                "id": "chk_ver_1",
                "url": "https://sandbox.polar.sh/checkout/chk_ver_1",
                "status": "open"
            })),
        )
        .with(
            "https://sandbox-api.polar.sh/v1/customers/external/usr_ver_1/state",
            client::response().json(json!({
                "id": "cust_ver_1",
                "external_id": "usr_ver_1",
                "granted_benefits": []
            })),
        )
        .with(
            "https://sandbox-api.polar.sh/v1/customer-sessions/",
            client::response().json(json!({
                "id": "cs_ver_1",
                "customer_portal_url": "https://sandbox.polar.sh/portal/cs_ver_1"
            })),
        )
        .with(
            "https://sandbox-api.polar.sh/v1/events/ingest",
            client::response().json(json!({ "inserted": 1 })),
        );

    polar
        .create_checkout(&CreateCheckoutRequest {
            products: vec!["prod_ver".into()],
            ..Default::default()
        })
        .await?;
    polar.customer_state_by_external_id("usr_ver_1").await?;
    polar.create_customer_portal_session("usr_ver_1").await?;
    polar
        .ingest_events(&[PolarMeterEvent {
            name: "usage.ping".into(),
            external_customer_id: "usr_ver_1".into(),
            external_id: Some("evt_ver_1".into()),
            timestamp: None,
            metadata: BTreeMap::new(),
        }])
        .await?;

    fake.assert_sent_count(4);
    for request in fake.sent() {
        assert!(
            request.has_header("Polar-Version", DEFAULT_API_VERSION),
            "expected Polar-Version: {DEFAULT_API_VERSION} on {} {}, got {:?}",
            request.method(),
            request.url(),
            request.header("Polar-Version"),
        );
    }

    // Custom api_version override on PolarConfig is honored.
    let mut custom_cfg = polar.config().clone();
    custom_cfg.api_version = "2027-01".into();
    let custom_client = PolarClient::new(custom_cfg);
    custom_client
        .create_customer_portal_session("usr_ver_1")
        .await?;

    fake.assert_sent_count(5);
    let last = fake.sent().pop().expect("fifth request");
    assert!(last.has_header("Polar-Version", "2027-01"));

    Ok(())
}

fn create_with_custom_api_version() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_ACCESS_TOKEN_SANDBOX", "polar_oat_secret_test_token"),
            ("POLAR_API_VERSION", "2027-01"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create()
}

#[laravel::test(app = create_with_custom_api_version)]
async fn client_honors_polar_api_version_env_override(app: Application) -> laravel::Result<()> {
    let polar = app.resolve::<PolarClient>().await;
    assert_eq!(polar.config().api_version(), "2027-01");

    let fake = client::fake().with(
        "https://sandbox-api.polar.sh/v1/customer-sessions/",
        client::response().json(json!({
            "id": "cs_env_1",
            "customer_portal_url": "https://sandbox.polar.sh/portal/cs_env_1"
        })),
    );

    polar.create_customer_portal_session("usr_env_1").await?;
    fake.assert_sent(|req| req.has_header("Polar-Version", "2027-01"));

    Ok(())
}

#[laravel::test(app = create)]
async fn malformed_preferred_webhook_amounts_do_not_fall_back(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();

    for (event_type, preferred_key) in [
        ("order.refunded", "refunded_amount"),
        ("order.paid", "total_amount"),
    ] {
        for (index, malformed) in [
            json!("250"),
            serde_json::Value::Null,
            json!(250.5),
            json!(u64::MAX),
        ]
        .into_iter()
        .enumerate()
        {
            let webhook_id = format!("wh_bad_{preferred_key}_{index}");
            let mut data = json!({
                "id": "ord_invalid_amount",
                "amount": 1000,
                "currency": "usd"
            });
            data[preferred_key] = malformed;
            let body = json!({
                "type": event_type,
                "data": data
            })
            .to_string();
            let sig = sign_standard_webhook(
                "polar_whs_test_secret_1234",
                &webhook_id,
                ts,
                body.as_bytes(),
            );

            app.post("/webhooks/polar")
                .header("webhook-id", &webhook_id)
                .header("webhook-timestamp", ts.to_string())
                .header("webhook-signature", &sig)
                .header("content-type", "application/json")
                .body(body)
                .await
                .assert_status(422);
        }
    }

    events.assert_dispatched_times::<PolarWebhookReceived>(0);
    events.assert_dispatched_times::<PolarOrderPaid>(0);
    events.assert_dispatched_times::<PolarOrderRefunded>(0);
    Ok(())
}

#[laravel::test(app = create)]
async fn missing_and_valid_preferred_webhook_amounts_honor_precedence(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();

    // Missing `refunded_amount` MUST NOT fall back to original order `amount`.
    let refunded_missing = json!({
        "type": "order.refunded",
        "data": { "id": "ord_refund_missing", "amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_refund_missing",
        ts,
        refunded_missing.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_refund_missing")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(refunded_missing)
        .await
        .assert_status(422);

    let paid_fallback = json!({
        "type": "order.paid",
        "data": { "id": "ord_paid_fallback", "amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_paid_fallback",
        ts,
        paid_fallback.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_paid_fallback")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(paid_fallback)
        .await
        .assert_ok();

    // Valid preferred field overrides `amount`.
    let refunded_preferred = json!({
        "type": "order.refunded",
        "data": { "id": "ord_refund_pref", "refunded_amount": 250, "amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_refund_pref",
        ts,
        refunded_preferred.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_refund_pref")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(refunded_preferred)
        .await
        .assert_ok();

    let paid_preferred = json!({
        "type": "order.paid",
        "data": { "id": "ord_paid_pref", "total_amount": 1250, "amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_paid_pref",
        ts,
        paid_preferred.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_paid_pref")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(paid_preferred)
        .await
        .assert_ok();

    events.assert_dispatched_times::<PolarOrderRefunded>(1);
    events.assert_dispatched_where::<PolarOrderRefunded>(|ev| {
        ev.order_id == "ord_refund_pref" && ev.total_refunded_amount == 250
    });
    events.assert_dispatched_times::<PolarOrderPaid>(2);
    events.assert_dispatched_where::<PolarOrderPaid>(|ev| {
        ev.order_id == "ord_paid_fallback" && ev.amount == 1000
    });
    events.assert_dispatched_where::<PolarOrderPaid>(|ev| {
        ev.order_id == "ord_paid_pref" && ev.amount == 1250
    });
    Ok(())
}

#[laravel::test(app = create)]
async fn stale_webhook_lock_owner_cannot_release_successor_lease(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();
    let webhook_id = "wh_stale_lock_owner";
    let inflight_key = format!("polar:webhook:inflight:sandbox:{webhook_id}");
    let done_key = format!("polar:webhook:sandbox:{webhook_id}");

    let stale_lock = cache::lock(&inflight_key, 60.seconds())?;
    assert!(stale_lock.acquire().await?);
    assert!(stale_lock.is_owned().await?);

    // Release the original token via restored lock handle so `stale_lock` is now stale.
    let original_lease = cache::restore_lock(&inflight_key, stale_lock.owner())?;
    assert!(original_lease.release().await?);
    assert!(!stale_lock.is_owned().await?);

    // Successor acquires the key with a distinct owner token.
    let successor_lock = cache::lock(&inflight_key, 60.seconds())?;
    assert!(successor_lock.acquire().await?);
    assert!(successor_lock.is_owned().await?);
    assert_ne!(stale_lock.owner(), successor_lock.owner());

    // Stale owner release MUST return false and leave successor's lease intact.
    assert!(!stale_lock.release().await?);
    assert!(successor_lock.is_owned().await?);

    let body = json!({
        "type": "order.paid",
        "data": { "id": "ord_stale_lock_owner", "total_amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        webhook_id,
        ts,
        body.as_bytes(),
    );

    // Contending webhook observes successor's active lease -> 503.
    app.post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_status(503);
    events.assert_dispatched_times::<PolarOrderPaid>(0);
    assert!(!cache::get::<bool>(&done_key).await?.unwrap_or(false));
    assert!(successor_lock.is_owned().await?);

    // Releasing the successor allows an immediate retry to succeed.
    assert!(successor_lock.release().await?);
    app.post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await
        .assert_ok();
    events.assert_dispatched_times::<PolarOrderPaid>(1);
    assert!(cache::get::<bool>(&done_key).await?.unwrap_or(false));
    Ok(())
}

static FAIL_NEXT_WEBHOOK_LISTENER: AtomicBool = AtomicBool::new(false);

async fn fail_once_webhook_listener(_: Event<PolarWebhookReceived>) -> laravel::Result<()> {
    if FAIL_NEXT_WEBHOOK_LISTENER.swap(false, Ordering::SeqCst) {
        return Err(laravel::Error::msg("transient listener error"));
    }
    Ok(())
}

fn create_with_failing_listener() -> Application {
    configure(true, "sandbox")
        .with_events(|events, _config| {
            events.listen(fail_once_webhook_listener);
        })
        .create()
}

#[laravel::test(app = create_with_failing_listener)]
async fn webhook_listener_failure_releases_owned_lease_for_immediate_retry(
    app: Application,
) -> laravel::Result<()> {
    let ts = laravel::now().timestamp().as_second();
    let webhook_id = "wh_listener_failure_retry";
    let inflight_key = format!("polar:webhook:inflight:sandbox:{webhook_id}");
    let done_key = format!("polar:webhook:sandbox:{webhook_id}");

    let body = json!({
        "type": "order.paid",
        "data": { "id": "ord_listener_failure_retry", "total_amount": 1000, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        webhook_id,
        ts,
        body.as_bytes(),
    );

    FAIL_NEXT_WEBHOOK_LISTENER.store(true, Ordering::SeqCst);
    let failed = app
        .post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await;
    assert!(
        failed.status().is_server_error(),
        "transient listener failure must return 5xx, got {}",
        failed.status()
    );
    assert!(!cache::get::<bool>(&done_key).await?.unwrap_or(false));

    // Prove directly that the failed handler released its owned lease.
    let probe_lock = cache::lock(&inflight_key, 60.seconds())?;
    assert!(
        probe_lock.acquire().await?,
        "listener failure must release owned in-flight lease immediately"
    );
    assert!(probe_lock.release().await?);

    // Immediate retry succeeds and creates completion marker.
    app.post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await
        .assert_ok();
    assert!(cache::get::<bool>(&done_key).await?.unwrap_or(false));

    // Subsequent duplicate returns 200 duplicate without re-running listeners.
    let dup = app
        .post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await;
    dup.assert_ok();
    assert_eq!(dup.json()["duplicate"], json!(true));
    Ok(())
}

static PARTIAL_GENERIC_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static PARTIAL_TYPED_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static FAIL_NEXT_TYPED_LISTENER: AtomicBool = AtomicBool::new(false);

async fn counting_generic_listener(_: Event<PolarWebhookReceived>) -> laravel::Result<()> {
    PARTIAL_GENERIC_COUNT.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

async fn fail_once_typed_listener(_: Event<PolarOrderPaid>) -> laravel::Result<()> {
    if FAIL_NEXT_TYPED_LISTENER.swap(false, Ordering::SeqCst) {
        return Err(laravel::Error::msg("transient typed listener error"));
    }
    PARTIAL_TYPED_COUNT.fetch_add(1, Ordering::SeqCst);
    Ok(())
}

fn create_with_partial_failure_listeners() -> Application {
    configure(true, "sandbox")
        .with_events(|events, _config| {
            events.listen(counting_generic_listener);
            events.listen(fail_once_typed_listener);
        })
        .create()
}

#[laravel::test(app = create_with_partial_failure_listeners)]
async fn partial_listener_failure_does_not_reexecute_generic_listener_on_retry(
    app: Application,
) -> laravel::Result<()> {
    PARTIAL_GENERIC_COUNT.store(0, Ordering::SeqCst);
    PARTIAL_TYPED_COUNT.store(0, Ordering::SeqCst);
    FAIL_NEXT_TYPED_LISTENER.store(true, Ordering::SeqCst);

    let ts = laravel::now().timestamp().as_second();
    let webhook_id = "wh_partial_stage_dedup";
    let body = json!({
        "type": "order.paid",
        "data": { "id": "ord_partial", "total_amount": 4200, "currency": "usd" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        webhook_id,
        ts,
        body.as_bytes(),
    );

    // First attempt: generic succeeds (count=1), typed fails (5xx).
    let first = app
        .post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body.clone())
        .await;
    assert!(first.status().is_server_error());
    assert_eq!(PARTIAL_GENERIC_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(PARTIAL_TYPED_COUNT.load(Ordering::SeqCst), 0);

    // Redelivery: generic is skipped (stays 1), typed succeeds (becomes 1).
    app.post("/webhooks/polar")
        .header("webhook-id", webhook_id)
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await
        .assert_ok();
    assert_eq!(PARTIAL_GENERIC_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(PARTIAL_TYPED_COUNT.load(Ordering::SeqCst), 1);
    Ok(())
}

#[laravel::test(app = create)]
async fn customer_state_changed_preserves_event_occurrence_timestamp(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let now = laravel::now().timestamp().as_second();

    // Deliver newer occurrence first with earlier delivery header, then older occurrence with newer delivery header.
    let newer_body = json!({
        "type": "customer.state_changed",
        "timestamp": "2026-10-15T12:00:05.500Z",
        "data": { "id": "cust_ts", "external_id": "u_ts" }
    })
    .to_string();
    let sig1 = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_ts_newer",
        now - 10,
        newer_body.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_ts_newer")
        .header("webhook-timestamp", (now - 10).to_string())
        .header("webhook-signature", &sig1)
        .header("content-type", "application/json")
        .body(newer_body)
        .await
        .assert_ok();

    let older_body = json!({
        "type": "customer.state_changed",
        "timestamp": "2026-10-15T12:00:01.100Z",
        "data": { "id": "cust_ts", "external_id": "u_ts" }
    })
    .to_string();
    let sig2 = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_ts_older",
        now,
        older_body.as_bytes(),
    );
    app.post("/webhooks/polar")
        .header("webhook-id", "wh_ts_older")
        .header("webhook-timestamp", now.to_string())
        .header("webhook-signature", &sig2)
        .header("content-type", "application/json")
        .body(older_body)
        .await
        .assert_ok();

    let newer_expected: laravel::time::Timestamp = "2026-10-15T12:00:05.500Z".parse().unwrap();
    let older_expected: laravel::time::Timestamp = "2026-10-15T12:00:01.100Z".parse().unwrap();
    assert!(newer_expected > older_expected);
    events.assert_dispatched_where::<PolarCustomerStateChanged>(|ev| {
        ev.webhook_id == "wh_ts_newer"
            && ev.webhook_timestamp == now - 10
            && ev.event_timestamp == Some(newer_expected)
    });
    events.assert_dispatched_where::<PolarCustomerStateChanged>(|ev| {
        ev.webhook_id == "wh_ts_older"
            && ev.webhook_timestamp == now
            && ev.event_timestamp == Some(older_expected)
    });
    Ok(())
}

#[laravel::test(app = create)]
async fn external_id_validation_and_meter_ingest_accounting(
    app: Application,
) -> laravel::Result<()> {
    let polar = app.resolve::<PolarClient>().await;
    let fake = client::fake();

    // Blank and padded external customer IDs are rejected consistently across all 4 operations without HTTP calls.
    for bad in ["", "   ", " usr_1", "usr_1 "] {
        assert!(
            polar
                .create_checkout(&CreateCheckoutRequest {
                    products: vec!["prod_1".into()],
                    external_customer_id: Some(bad.into()),
                    ..Default::default()
                })
                .await
                .is_err()
        );
        assert!(polar.customer_state_by_external_id(bad).await.is_err());
        assert!(polar.create_customer_portal_session(bad).await.is_err());
        assert!(
            polar
                .ingest_events(&[
                    PolarMeterEvent {
                        name: "m".into(),
                        external_customer_id: "good_id".into(),
                        external_id: None,
                        timestamp: None,
                        metadata: BTreeMap::new(),
                    },
                    PolarMeterEvent {
                        name: "m".into(),
                        external_customer_id: bad.into(),
                        external_id: None,
                        timestamp: None,
                        metadata: BTreeMap::new(),
                    },
                ])
                .await
                .is_err()
        );
    }
    fake.assert_sent_count(0);

    // Partial HTTP 200 insertion (90 inserted out of 100 with 0 duplicates) returns PartialIngest(90/100).
    let _http1 = client::fake().with(
        "https://sandbox-api.polar.sh/v1/events/ingest",
        client::response()
            .status(200)
            .json(json!({ "inserted": 90, "duplicates": 0 })),
    );
    let batch_100: Vec<PolarMeterEvent> = (0..100)
        .map(|i| PolarMeterEvent {
            name: "ai.gen".into(),
            external_customer_id: "usr_1".into(),
            external_id: Some(format!("e_{i}")),
            timestamp: None,
            metadata: BTreeMap::new(),
        })
        .collect();
    let err = polar.ingest_events(&batch_100).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PolarError>(),
        Some(PolarError::PartialIngest {
            ingested: 90,
            total: 100,
            status: Some(200),
            retry_after_secs: None,
        })
    ));

    // Inconsistent count (inserted + duplicates > submitted) returns InconsistentIngestResponse.
    let _http2 = client::fake().with(
        "https://sandbox-api.polar.sh/v1/events/ingest",
        client::response()
            .status(200)
            .json(json!({ "inserted": 95, "duplicates": 10 })),
    );
    let err = polar.ingest_events(&batch_100).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PolarError>(),
        Some(PolarError::InconsistentIngestResponse {
            inserted: 95,
            duplicates: 10,
            submitted: 100,
        })
    ));

    // Chunk 1 with 90 inserted + 10 duplicates succeeds, then chunk 2 fails -> PartialIngest reports confirmed 90.
    let _http3 = client::fake().with(
        "https://sandbox-api.polar.sh/v1/events/ingest",
        client::sequence()
            .push(
                client::response()
                    .status(200)
                    .json(json!({ "inserted": 90, "duplicates": 10 })),
            )
            .push(
                client::response()
                    .status(429)
                    .header("retry-after", "30")
                    .body("rate limited"),
            ),
    );
    let batch_105: Vec<PolarMeterEvent> = (0..105)
        .map(|i| PolarMeterEvent {
            name: "ai.gen".into(),
            external_customer_id: "usr_1".into(),
            external_id: Some(format!("e2_{i}")),
            timestamp: None,
            metadata: BTreeMap::new(),
        })
        .collect();
    let err = polar.ingest_events(&batch_105).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<PolarError>(),
        Some(PolarError::PartialIngest {
            ingested: 90,
            total: 105,
            status: Some(429),
            retry_after_secs: Some(30),
        })
    ));

    Ok(())
}

#[test]
#[should_panic(expected = "Invalid Polar webhook path configuration")]
fn enabled_polar_panics_on_missing_leading_slash_webhook_path() {
    let _ = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_WEBHOOK_PATH", "webhooks/polar"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create();
}

#[test]
#[should_panic(expected = "Invalid Polar webhook path configuration")]
fn enabled_polar_panics_on_root_only_webhook_path() {
    let _ = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_WEBHOOK_PATH", "/"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create();
}

#[test]
#[should_panic(expected = "Invalid Polar webhook path configuration")]
fn enabled_polar_panics_on_repeated_slashes_webhook_path() {
    let _ = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_WEBHOOK_PATH", "//webhooks/polar"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create();
}

fn create_with_custom_webhook_path() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("CACHE_STORE", "memory"),
            ("POLAR_ENABLED", "true"),
            ("POLAR_ENV", "sandbox"),
            ("POLAR_WEBHOOK_SECRET_SANDBOX", "polar_whs_test_secret_1234"),
            ("POLAR_WEBHOOK_PATH", "/hooks/polar/"),
        ])
        .with_providers(|providers| {
            providers.add(PolarServiceProvider);
        })
        .create()
}

#[laravel::test(app = create_with_custom_webhook_path)]
async fn custom_webhook_path_with_trailing_slash_routes_correctly(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();
    let ts = laravel::now().timestamp().as_second();
    let body = json!({
        "type": "checkout.created",
        "data": { "id": "chk_custom" }
    })
    .to_string();
    let sig = sign_standard_webhook(
        "polar_whs_test_secret_1234",
        "wh_custom_path",
        ts,
        body.as_bytes(),
    );

    app.post("/hooks/polar")
        .header("webhook-id", "wh_custom_path")
        .header("webhook-timestamp", ts.to_string())
        .header("webhook-signature", &sig)
        .header("content-type", "application/json")
        .body(body)
        .await
        .assert_ok();
    events.assert_dispatched_times::<PolarCheckoutCreated>(1);
    Ok(())
}

#[laravel::test(app = create)]
async fn ingest_events_transport_failure_reports_indeterminate_ingest(
    app: Application,
) -> laravel::Result<()> {
    // Bind an ephemeral TCP port and drop the listener immediately so connecting fails cleanly.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let mut cfg = app.resolve::<PolarClient>().await.config().clone();
    cfg.api_base_url_override = Some(format!("http://{addr}/v1"));
    let polar = PolarClient::new(cfg);

    let batch: Vec<PolarMeterEvent> = (0..3)
        .map(|i| PolarMeterEvent {
            name: "ai.gen".into(),
            external_customer_id: "usr_1".into(),
            external_id: Some(format!("evt_tx_{i}")),
            timestamp: None,
            metadata: BTreeMap::new(),
        })
        .collect();

    let err = polar
        .ingest_events(&batch)
        .await
        .expect_err("transport error must return IndeterminateIngest");
    assert!(matches!(
        err.downcast_ref::<PolarError>(),
        Some(PolarError::IndeterminateIngest {
            acknowledged: 0,
            inserted: 0,
            uncertain_count: 3,
            total: 3,
        })
    ));
    Ok(())
}
