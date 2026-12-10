#![forbid(unsafe_code)]
//! Polar billing integration for Laravel for Rust.
//!
//! Provides a typed [`PolarClient`], Standard Webhooks HMAC-SHA256 verification and
//! cache-backed deduplication at `POST /webhooks/polar`, and typed Laravel events.

pub mod client;
pub mod config;
pub mod events;
pub mod types;
pub mod webhook;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::client::{PolarClient, PolarError};
pub use crate::config::{DEFAULT_API_VERSION, PolarConfig, PolarEnvironment};
pub use crate::events::{
    PolarCheckoutCreated, PolarCustomerStateChanged, PolarOrderPaid, PolarOrderRefunded,
    PolarSubscriptionCanceled, PolarSubscriptionRevoked, PolarWebhookReceived,
};
pub use crate::types::{
    CheckoutSession, CreateCheckoutRequest, CustomerPortalSession, PolarCustomerMeter,
    PolarCustomerState, PolarGrantedBenefit, PolarMeterEvent, PolarSubscription,
};
pub use crate::webhook::{
    MAX_WEBHOOK_ID_LEN, WebhookError, candidate_webhook_keys, decode_webhook_secret,
    sign_standard_webhook, try_sign_standard_webhook, verify_standard_webhook,
};

pub struct PolarServiceProvider;

impl ServiceProvider for PolarServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let polar_cfg = app.config().section::<PolarConfig>().clone();
        if polar_cfg.enabled
            && let Err(err) = polar_cfg.validate()
        {
            tracing::error!(error = %err, "Invalid Polar configuration detected at boot");
        }

        app.singleton(async |app| {
            let config = app.config().section::<PolarConfig>().clone();
            Ok(PolarClient::new(config))
        });

        let webhook_path = polar_cfg
            .normalized_webhook_path()
            .unwrap_or_else(|_| "/webhooks/polar".into());
        app.routing().routes(move |route| {
            route.post(&webhook_path, webhook::handle);
        });
    }
}
