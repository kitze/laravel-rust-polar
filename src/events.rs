use std::fmt;

use laravel::event::Event;
use serde_json::Value;

use crate::types::PolarCustomerState;

/// Dispatched for every verified, non-duplicate Polar webhook delivery.
#[derive(Clone, Event)]
pub struct PolarWebhookReceived {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub event_type: String,
    pub data: Value,
}

impl fmt::Debug for PolarWebhookReceived {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolarWebhookReceived")
            .field("webhook_id", &self.webhook_id)
            .field("webhook_timestamp", &self.webhook_timestamp)
            .field("event_type", &self.event_type)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Event)]
pub struct PolarCheckoutCreated {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub data: Value,
}

impl fmt::Debug for PolarCheckoutCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolarCheckoutCreated")
            .field("webhook_id", &self.webhook_id)
            .field("webhook_timestamp", &self.webhook_timestamp)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Event)]
pub struct PolarOrderPaid {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub order_id: String,
    pub customer_id: Option<String>,
    pub external_customer_id: Option<String>,
    pub product_id: Option<String>,
    pub checkout_id: Option<String>,
    /// Order total in minor currency units (e.g. cents).
    pub amount: i64,
    pub currency: String,
    pub metadata: Value,
    pub raw: Value,
}

/// Dispatched for `order.refunded`. Note that `total_refunded_amount` is the
/// cumulative refunded total reported by Polar on the order (not a per-refund delta).
#[derive(Debug, Clone, Event)]
pub struct PolarOrderRefunded {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub order_id: String,
    pub customer_id: Option<String>,
    pub product_id: Option<String>,
    pub total_refunded_amount: i64,
    pub currency: String,
    pub metadata: Value,
    pub raw: Value,
}

/// Dispatched for `customer.state_changed`. For out-of-order safety, compare
/// `event_timestamp` (the provider's event occurrence time, when present) rather than
/// `webhook_timestamp` (the delivery header time), or refetch authoritative state via
/// `PolarClient::customer_state_by_external_id`.
#[derive(Debug, Clone, Event)]
pub struct PolarCustomerStateChanged {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub event_timestamp: Option<laravel::time::Timestamp>,
    pub state: PolarCustomerState,
    pub raw: Value,
}

/// Subscription marked canceled (usually remains active until period end).
#[derive(Debug, Clone, Event)]
pub struct PolarSubscriptionCanceled {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub subscription_id: String,
    pub external_customer_id: Option<String>,
    pub raw: Value,
}

/// Subscription revoked immediately (entitlement lost).
#[derive(Debug, Clone, Event)]
pub struct PolarSubscriptionRevoked {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
    pub subscription_id: String,
    pub external_customer_id: Option<String>,
    pub raw: Value,
}
