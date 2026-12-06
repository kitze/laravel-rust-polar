use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct CreateCheckoutRequest {
    pub products: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub success_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_customer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discount_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<i64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CheckoutSession {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl fmt::Debug for CheckoutSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckoutSession")
            .field("id", &self.id)
            .field("url", &"[REDACTED]")
            .field("status", &self.status)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CustomerPortalSession {
    pub id: String,
    pub customer_portal_url: String,
}

impl fmt::Debug for CustomerPortalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomerPortalSession")
            .field("id", &self.id)
            .field("customer_portal_url", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolarSubscription {
    pub id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub status: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub amount: i64,
    #[serde(default, deserialize_with = "null_to_default")]
    pub currency: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub recurring_interval: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub cancel_at_period_end: bool,
    #[serde(default)]
    pub current_period_end: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub ends_at: Option<String>,
    #[serde(default)]
    pub product_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolarGrantedBenefit {
    pub id: String,
    pub benefit_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub benefit_type: String,
    #[serde(default)]
    pub granted_at: Option<String>,
    #[serde(default)]
    pub properties: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolarCustomerMeter {
    pub id: String,
    pub meter_id: String,
    #[serde(default, deserialize_with = "null_to_default")]
    pub credited_units: i64,
    #[serde(default, deserialize_with = "null_to_default")]
    pub consumed_units: f64,
    #[serde(default, deserialize_with = "null_to_default")]
    pub balance: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolarCustomerState {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub active_subscriptions: Vec<PolarSubscription>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub granted_benefits: Vec<PolarGrantedBenefit>,
    #[serde(default, deserialize_with = "null_to_default")]
    pub active_meters: Vec<PolarCustomerMeter>,
}

impl PolarCustomerState {
    pub fn has_benefit(&self, benefit_id: &str) -> bool {
        !benefit_id.trim().is_empty()
            && self
                .granted_benefits
                .iter()
                .any(|grant| grant.benefit_id == benefit_id)
    }

    pub fn has_active_subscription(&self) -> bool {
        self.active_subscriptions
            .iter()
            .any(|sub| matches!(sub.status.as_str(), "active" | "trialing"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolarMeterEvent {
    pub name: String,
    pub external_customer_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
}
