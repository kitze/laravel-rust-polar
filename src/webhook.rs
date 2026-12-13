use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use laravel::cache;
use laravel::config::Section;
use laravel::errors::Status;
use laravel::prelude::*;
use laravel::time::ToSpan;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::config::{MAX_WEBHOOK_TOLERANCE_SECS, MIN_WEBHOOK_TOLERANCE_SECS, PolarConfig};
use crate::events::{
    PolarCheckoutCreated, PolarCustomerStateChanged, PolarOrderPaid, PolarOrderRefunded,
    PolarSubscriptionCanceled, PolarSubscriptionRevoked, PolarWebhookReceived,
};
use crate::types::PolarCustomerState;

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted length (in bytes) of the `webhook-id` header before building cache keys.
pub const MAX_WEBHOOK_ID_LEN: usize = 256;

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum WebhookError {
    #[error("Polar billing is disabled.")]
    #[status(404)]
    Disabled,

    #[error("Polar webhook secret or environment is invalid or not configured.")]
    #[status(503)]
    Unconfigured,

    #[error("Missing required Standard Webhooks headers.")]
    #[status(400)]
    MissingHeaders,

    #[error("Webhook ID header is invalid or exceeds the maximum allowed length.")]
    #[status(400)]
    InvalidWebhookId,

    #[error("Webhook timestamp is invalid or outside the allowed replay window.")]
    #[status(400)]
    InvalidTimestamp,

    #[error("Webhook signature verification failed.")]
    #[status(401)]
    InvalidSignature,

    #[error("Webhook body is not valid JSON.")]
    #[status(400)]
    InvalidPayload,

    #[error("Webhook payload is missing required fields for this event type.")]
    #[status(422)]
    InvalidEventData,

    #[error("Webhook delivery is already in progress; retry shortly.")]
    #[status(503)]
    DeliveryInProgress,
}

#[derive(Debug, Deserialize)]
struct WebhookEnvelope {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(default)]
    timestamp: Option<String>,
    data: Value,
}

enum ParsedTypedEvent {
    CheckoutCreated(PolarCheckoutCreated),
    OrderPaid(PolarOrderPaid),
    OrderRefunded(PolarOrderRefunded),
    CustomerStateChanged(PolarCustomerStateChanged),
    SubscriptionCanceled(PolarSubscriptionCanceled),
    SubscriptionRevoked(PolarSubscriptionRevoked),
    Unknown,
}

/// Returns all valid HMAC key derivations for a webhook secret:
/// - Polar's official `@polar-sh/sdk/webhooks` behavior: raw UTF-8 bytes of the full secret
///   string (including `whsec_...` tokens that Polar emits as unpadded/raw strings and signs via
///   `new Webhook(Buffer.from(secret, "utf-8").toString("base64"))`), plus `polar_whs_...`.
/// - Standard Webhooks `whsec_<base64>` behavior: decoded key bytes when the suffix is valid
///   padded or unpadded Base64.
///
/// Rejects empty secrets and bare `"whsec_"` without fallback.
pub fn candidate_webhook_keys(secret: &str) -> Result<Vec<Vec<u8>>, WebhookError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(WebhookError::Unconfigured);
    }
    let mut keys = Vec::with_capacity(2);
    if let Some(encoded) = trimmed.strip_prefix("whsec_") {
        let encoded_trimmed = encoded.trim();
        if encoded_trimmed.is_empty() {
            return Err(WebhookError::Unconfigured);
        }
        keys.push(trimmed.as_bytes().to_vec());
        let decoded = STANDARD
            .decode(encoded_trimmed)
            .or_else(|_| STANDARD_NO_PAD.decode(encoded_trimmed.trim_end_matches('=')));
        if let Ok(decoded_bytes) = decoded
            && !decoded_bytes.is_empty()
            && decoded_bytes.as_slice() != trimmed.as_bytes()
        {
            keys.push(decoded_bytes);
        }
    } else {
        keys.push(trimmed.as_bytes().to_vec());
    }
    Ok(keys)
}

/// Strictly decodes a Standard Webhooks (`whsec_<base64>`) or Polar raw (`polar_whs_...`) secret.
/// Rejects empty secrets, empty decoded keys, and malformed `whsec_` base64 without fallback.
pub fn decode_webhook_secret(secret: &str) -> Result<Vec<u8>, WebhookError> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(WebhookError::Unconfigured);
    }
    let key = if let Some(encoded) = trimmed.strip_prefix("whsec_") {
        let encoded_trimmed = encoded.trim();
        if encoded_trimmed.is_empty() {
            return Err(WebhookError::Unconfigured);
        }
        STANDARD
            .decode(encoded_trimmed)
            .map_err(|_| WebhookError::Unconfigured)?
    } else {
        trimmed.as_bytes().to_vec()
    };

    if key.is_empty() {
        return Err(WebhookError::Unconfigured);
    }
    Ok(key)
}

fn sign_raw_timestamp(key: &[u8], webhook_id: &str, timestamp_raw: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any non-empty key");
    mac.update(webhook_id.as_bytes());
    mac.update(b".");
    mac.update(timestamp_raw.as_bytes());
    mac.update(b".");
    mac.update(body);
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    format!("v1,{signature}")
}

/// Sign a payload using Standard Webhooks (`v1,<base64-hmac-sha256>`).
/// Panics only if `secret` is invalid/empty; prefer [`try_sign_standard_webhook`] for untrusted config.
pub fn sign_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
) -> String {
    try_sign_standard_webhook(secret, webhook_id, timestamp, body)
        .expect("valid non-empty webhook secret")
}

pub fn try_sign_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    body: &[u8],
) -> Result<String, WebhookError> {
    let keys = candidate_webhook_keys(secret)?;
    let primary_key = keys.first().ok_or(WebhookError::Unconfigured)?;
    Ok(sign_raw_timestamp(
        primary_key,
        webhook_id,
        &timestamp.to_string(),
        body,
    ))
}

fn validate_webhook_id(raw: &str) -> Result<&str, WebhookError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WebhookError::MissingHeaders);
    }
    if trimmed.len() > MAX_WEBHOOK_ID_LEN || trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(WebhookError::InvalidWebhookId);
    }
    Ok(trimmed)
}

/// Verify a Standard Webhooks signature header against the exact raw request body.
/// Returns the parsed Unix timestamp on success.
pub fn verify_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp_str: &str,
    signature_header: &str,
    body: &[u8],
    now_unix: i64,
    tolerance_seconds: u64,
) -> Result<i64, WebhookError> {
    validate_webhook_id(webhook_id)?;
    if !(MIN_WEBHOOK_TOLERANCE_SECS..=MAX_WEBHOOK_TOLERANCE_SECS).contains(&tolerance_seconds) {
        return Err(WebhookError::Unconfigured);
    }

    let ts_raw = timestamp_str.trim();
    let timestamp: i64 = ts_raw.parse().map_err(|_| WebhookError::InvalidTimestamp)?;

    // Overflow-safe absolute difference (handles i64::MIN / i64::MAX cleanly).
    if now_unix.abs_diff(timestamp) > tolerance_seconds {
        return Err(WebhookError::InvalidTimestamp);
    }

    let keys = candidate_webhook_keys(secret)?;
    let expected_sigs: Vec<Vec<u8>> = keys
        .iter()
        .map(|key| {
            let expected = sign_raw_timestamp(key, webhook_id, ts_raw, body);
            expected
                .strip_prefix("v1,")
                .unwrap_or(&expected)
                .as_bytes()
                .to_vec()
        })
        .collect();

    let matched = signature_header
        .split_whitespace()
        .filter_map(|part| part.strip_prefix("v1,"))
        .any(|candidate| {
            let candidate_bytes = candidate.as_bytes();
            expected_sigs.iter().any(|expected_sig| {
                candidate_bytes.len() == expected_sig.len()
                    && bool::from(candidate_bytes.ct_eq(expected_sig))
            })
        });

    if matched {
        Ok(timestamp)
    } else {
        Err(WebhookError::InvalidSignature)
    }
}

pub async fn handle(config: Section<PolarConfig>, request: Request) -> laravel::Result<Response> {
    if !config.enabled {
        return Err(WebhookError::Disabled.into());
    }

    let env = config.environment().map_err(|err| {
        tracing::error!(error = %err, "Invalid POLAR_ENV configuration");
        WebhookError::Unconfigured
    })?;
    let tolerance = config.tolerance_seconds().map_err(|err| {
        tracing::error!(error = %err, "Invalid POLAR_WEBHOOK_TOLERANCE_SECONDS");
        WebhookError::Unconfigured
    })?;
    config.validated_dedup_ttl_seconds().map_err(|err| {
        tracing::error!(error = %err, "Invalid POLAR_WEBHOOK_DEDUP_TTL_SECONDS");
        WebhookError::Unconfigured
    })?;
    let secret = config.webhook_secret().ok_or(WebhookError::Unconfigured)?;

    let body = request.content().ok_or(WebhookError::InvalidPayload)?;
    let raw_webhook_id = request
        .header("webhook-id")
        .ok_or(WebhookError::MissingHeaders)?;
    let webhook_id = validate_webhook_id(raw_webhook_id)?.to_owned();
    let timestamp_header = request
        .header("webhook-timestamp")
        .ok_or(WebhookError::MissingHeaders)?;
    let signature = request
        .header("webhook-signature")
        .ok_or(WebhookError::MissingHeaders)?;

    let webhook_timestamp = verify_standard_webhook(
        secret,
        &webhook_id,
        timestamp_header,
        signature,
        body.as_ref(),
        laravel::now().timestamp().as_second(),
        tolerance,
    )
    .inspect_err(|err| {
        tracing::warn!(webhook_id = %webhook_id, error = %err, "Polar webhook verification failed");
    })?;

    let envelope: WebhookEnvelope =
        serde_json::from_slice(body.as_ref()).map_err(|_| WebhookError::InvalidPayload)?;

    let event_timestamp = match envelope.timestamp.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(
            raw.parse::<laravel::time::Timestamp>()
                .map_err(|_| WebhookError::InvalidEventData)?,
        ),
    };

    // Validate known billing events BEFORE claiming dedup key or dispatching any listener.
    let typed = parse_typed_event(
        &webhook_id,
        webhook_timestamp,
        event_timestamp,
        &envelope.event_type,
        envelope.data.clone(),
    )?;

    // Separate short in-flight lease from completed-delivery marker so a dropped/crashed
    // handler never swallows retries for 24h and concurrent retries get a retryable 503
    // rather than a false 200 duplicate acknowledgement before listeners finish.
    const INFLIGHT_LEASE_SECS: u64 = 60;
    let done_key = format!("polar:webhook:{}:{webhook_id}", env.as_str());
    let generic_done_key = format!("polar:webhook:generic:{}:{webhook_id}", env.as_str());
    let inflight_key = format!("polar:webhook:inflight:{}:{webhook_id}", env.as_str());

    if cache::get::<bool>(&done_key).await?.unwrap_or(false) {
        tracing::info!(
            webhook_id = %webhook_id,
            event_type = %envelope.event_type,
            "Skipping duplicate Polar webhook delivery"
        );
        return Ok(Json(json!({ "received": true, "duplicate": true })).into_response());
    }

    let inflight_lock = cache::lock(&inflight_key, (INFLIGHT_LEASE_SECS as i64).seconds())?;

    if !inflight_lock.acquire().await? {
        if cache::get::<bool>(&done_key).await?.unwrap_or(false) {
            tracing::info!(
                webhook_id = %webhook_id,
                event_type = %envelope.event_type,
                "Skipping duplicate Polar webhook delivery"
            );
            return Ok(Json(json!({ "received": true, "duplicate": true })).into_response());
        }
        tracing::warn!(
            webhook_id = %webhook_id,
            event_type = %envelope.event_type,
            "Polar webhook delivery already in progress; returning retryable 503"
        );
        return Err(WebhookError::DeliveryInProgress.into());
    }

    // Keep every fallible post-acquire operation inside this block so all Result
    // paths attempt an owner-checked release before returning to the caller.
    let outcome: laravel::Result<Response> = async {
        // Re-check completion marker after acquiring the in-flight lease to close the narrow race
        // where a prior delivery finished right before our claim.
        if cache::get::<bool>(&done_key).await?.unwrap_or(false) {
            tracing::info!(
                webhook_id = %webhook_id,
                event_type = %envelope.event_type,
                "Skipping duplicate Polar webhook delivery"
            );
            return Ok(Json(json!({ "received": true, "duplicate": true })).into_response());
        }

        let dedup_ttl = Duration::from_secs(config.dedup_ttl_seconds());

        // Track generic-event completion separately so a later typed-listener failure
        // does not re-execute already-succeeded generic listeners on webhook redelivery.
        if !cache::get::<bool>(&generic_done_key).await?.unwrap_or(false) {
            if let Err(err) = (PolarWebhookReceived {
                webhook_id: webhook_id.clone(),
                webhook_timestamp,
                event_type: envelope.event_type.clone(),
                data: envelope.data,
            })
            .dispatch()
            .await
            {
                tracing::error!(
                    webhook_id = %webhook_id,
                    event_type = %envelope.event_type,
                    error = %err,
                    "Polar generic webhook listener failed"
                );
                return Err(err);
            }

            if !inflight_lock.is_owned().await? {
                tracing::warn!(
                    webhook_id = %webhook_id,
                    event_type = %envelope.event_type,
                    "Polar webhook in-flight lease lost after generic dispatch"
                );
                return Err(WebhookError::DeliveryInProgress.into());
            }

            cache::put(&generic_done_key, true, dedup_ttl).await?;
        }

        if let Err(err) = dispatch_parsed(typed).await {
            tracing::error!(
                webhook_id = %webhook_id,
                event_type = %envelope.event_type,
                error = %err,
                "Polar typed webhook listener failed"
            );
            return Err(err);
        }

        // Dispatch may have outlived our lease. Do not mark the delivery complete
        // if another worker has acquired ownership or our lease has expired.
        if !inflight_lock.is_owned().await? {
            tracing::warn!(
                webhook_id = %webhook_id,
                event_type = %envelope.event_type,
                "Polar webhook in-flight lease lost before completion"
            );
            return Err(WebhookError::DeliveryInProgress.into());
        }

        cache::put(&done_key, true, dedup_ttl).await?;

        Ok(Json(json!({ "received": true })).into_response())
    }
    .await;

    // Release only our owner token. Never remove a successor's lease, and
    // never replace the original processing result with a cleanup error.
    match inflight_lock.release().await {
        Ok(released) => {
            if !released && outcome.is_err() {
                tracing::warn!(
                    webhook_id = %webhook_id,
                    "Polar webhook in-flight lease was already lost or expired before release"
                );
            }
        }
        Err(release_err) => {
            tracing::error!(
                webhook_id = %webhook_id,
                error = %release_err,
                "Failed to release Polar webhook in-flight lease"
            );
        }
    }

    outcome
}

fn parse_typed_event(
    webhook_id: &str,
    webhook_timestamp: i64,
    event_timestamp: Option<laravel::time::Timestamp>,
    event_type: &str,
    data: Value,
) -> Result<ParsedTypedEvent, WebhookError> {
    match event_type {
        "checkout.created" => Ok(ParsedTypedEvent::CheckoutCreated(PolarCheckoutCreated {
            webhook_id: webhook_id.to_owned(),
            webhook_timestamp,
            data,
        })),
        "order.paid" => {
            let order_id = req_str(&data, "id")?;
            let amount = req_i64_any(&data, &["total_amount", "amount"])?;
            let currency = req_str(&data, "currency")?;
            let customer_id = opt_str(&data, "customer_id");
            let external_customer_id = data.get("customer").and_then(|c| opt_str(c, "external_id"));
            let product_id = opt_str(&data, "product_id");
            let checkout_id = opt_str(&data, "checkout_id");
            let metadata = data.get("metadata").cloned().unwrap_or_else(|| json!({}));

            Ok(ParsedTypedEvent::OrderPaid(PolarOrderPaid {
                webhook_id: webhook_id.to_owned(),
                webhook_timestamp,
                order_id,
                customer_id,
                external_customer_id,
                product_id,
                checkout_id,
                amount,
                currency,
                metadata,
                raw: data,
            }))
        }
        "order.refunded" => {
            let order_id = req_str(&data, "id")?;
            // Require explicit `refunded_amount`; never substitute original order `amount`.
            let total_refunded_amount = data
                .get("refunded_amount")
                .and_then(Value::as_i64)
                .ok_or(WebhookError::InvalidEventData)?;
            let currency = req_str(&data, "currency")?;
            let customer_id = opt_str(&data, "customer_id");
            let product_id = opt_str(&data, "product_id");
            let metadata = data.get("metadata").cloned().unwrap_or_else(|| json!({}));

            Ok(ParsedTypedEvent::OrderRefunded(PolarOrderRefunded {
                webhook_id: webhook_id.to_owned(),
                webhook_timestamp,
                order_id,
                customer_id,
                product_id,
                total_refunded_amount,
                currency,
                metadata,
                raw: data,
            }))
        }
        "customer.state_changed" => {
            let state: PolarCustomerState =
                serde_json::from_value(data.clone()).map_err(|err| {
                    tracing::error!(
                        webhook_id = %webhook_id,
                        error = %err,
                        "Failed to deserialize PolarCustomerState from verified webhook"
                    );
                    WebhookError::InvalidEventData
                })?;
            Ok(ParsedTypedEvent::CustomerStateChanged(
                PolarCustomerStateChanged {
                    webhook_id: webhook_id.to_owned(),
                    webhook_timestamp,
                    event_timestamp,
                    state,
                    raw: data,
                },
            ))
        }
        "subscription.canceled" => {
            let subscription_id = req_str(&data, "id")?;
            let external_customer_id = data.get("customer").and_then(|c| opt_str(c, "external_id"));
            Ok(ParsedTypedEvent::SubscriptionCanceled(
                PolarSubscriptionCanceled {
                    webhook_id: webhook_id.to_owned(),
                    webhook_timestamp,
                    subscription_id,
                    external_customer_id,
                    raw: data,
                },
            ))
        }
        "subscription.revoked" => {
            let subscription_id = req_str(&data, "id")?;
            let external_customer_id = data.get("customer").and_then(|c| opt_str(c, "external_id"));
            Ok(ParsedTypedEvent::SubscriptionRevoked(
                PolarSubscriptionRevoked {
                    webhook_id: webhook_id.to_owned(),
                    webhook_timestamp,
                    subscription_id,
                    external_customer_id,
                    raw: data,
                },
            ))
        }
        other => {
            tracing::debug!(webhook_id = %webhook_id, event_type = %other, "Unhandled Polar event type; dispatched generic event only");
            Ok(ParsedTypedEvent::Unknown)
        }
    }
}

async fn dispatch_parsed(event: ParsedTypedEvent) -> laravel::Result<()> {
    match event {
        ParsedTypedEvent::CheckoutCreated(e) => e.dispatch().await?,
        ParsedTypedEvent::OrderPaid(e) => e.dispatch().await?,
        ParsedTypedEvent::OrderRefunded(e) => e.dispatch().await?,
        ParsedTypedEvent::CustomerStateChanged(e) => e.dispatch().await?,
        ParsedTypedEvent::SubscriptionCanceled(e) => e.dispatch().await?,
        ParsedTypedEvent::SubscriptionRevoked(e) => e.dispatch().await?,
        ParsedTypedEvent::Unknown => {}
    }
    Ok(())
}

fn opt_str(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn req_str(value: &Value, key: &str) -> Result<String, WebhookError> {
    opt_str(value, key).ok_or(WebhookError::InvalidEventData)
}

fn req_i64_any(value: &Value, keys: &[&str]) -> Result<i64, WebhookError> {
    for key in keys {
        if let Some(field) = value.get(*key) {
            return field.as_i64().ok_or(WebhookError::InvalidEventData);
        }
    }
    Err(WebhookError::InvalidEventData)
}

#[cfg(test)]
mod monetary_field_tests {
    use super::{WebhookError, req_i64_any};
    use serde_json::{Value, json};

    #[test]
    fn malformed_preferred_amount_does_not_fall_back() {
        for preferred_key in ["refunded_amount", "total_amount"] {
            for malformed in [json!("250"), Value::Null, json!(250.5), json!(u64::MAX)] {
                let mut data = json!({
                    "amount": 1000
                });

                data[preferred_key] = malformed;

                assert!(
                    matches!(
                        req_i64_any(&data, &[preferred_key, "amount"]),
                        Err(WebhookError::InvalidEventData)
                    ),
                    "malformed {preferred_key} must not fall back: {data}"
                );
            }
        }
    }

    #[test]
    fn missing_preferred_amount_uses_valid_fallback() {
        let data = json!({
            "amount": 1000
        });

        for preferred_key in ["refunded_amount", "total_amount"] {
            assert!(matches!(
                req_i64_any(&data, &[preferred_key, "amount"]),
                Ok(1000)
            ));
        }
    }

    #[test]
    fn valid_preferred_amount_takes_precedence() {
        for preferred_key in ["refunded_amount", "total_amount"] {
            let mut data = json!({
                "amount": 1000
            });

            data[preferred_key] = json!(250);

            assert!(matches!(
                req_i64_any(&data, &[preferred_key, "amount"]),
                Ok(250)
            ));
        }
    }

    #[test]
    fn zero_preferred_amount_is_authoritative() {
        for preferred_key in ["refunded_amount", "total_amount"] {
            let mut data = json!({
                "amount": 1000
            });

            data[preferred_key] = json!(0);

            assert!(matches!(
                req_i64_any(&data, &[preferred_key, "amount"]),
                Ok(0)
            ));
        }
    }

    #[test]
    fn missing_all_amount_fields_is_invalid() {
        assert!(matches!(
            req_i64_any(&json!({}), &["refunded_amount", "amount"]),
            Err(WebhookError::InvalidEventData)
        ));
    }
}
