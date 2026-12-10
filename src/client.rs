use std::fmt;

use laravel::errors::Status;
use laravel::http::client;
use serde::Serialize;
use url::Url;

use crate::config::PolarConfig;
use crate::types::{
    CheckoutSession, CreateCheckoutRequest, CustomerPortalSession, PolarCustomerState,
    PolarMeterEvent,
};

const MAX_LOGGED_BODY_CHARS: usize = 256;
const POLAR_VERSION_HEADER: &str = "Polar-Version";

#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum PolarError {
    #[error("Polar billing is disabled.")]
    #[status(503)]
    Disabled,

    #[error("Polar configuration is invalid: {0}")]
    #[status(500)]
    InvalidConfig(String),

    #[error("Polar access token is not configured for the active environment.")]
    #[status(500)]
    MissingToken,

    #[error("Invalid Polar request argument: {0}")]
    #[status(422)]
    InvalidInput(String),

    #[error("Polar API authentication failed.")]
    #[status(502)]
    Unauthorized,

    #[error("Polar rejected the request payload (HTTP 422).")]
    #[status(422)]
    UnprocessableEntity,

    #[error("Polar API rate limit exceeded.")]
    #[status(429)]
    RateLimited { retry_after_secs: Option<u64> },

    #[error("Polar API request '{operation}' failed with upstream status {status}.")]
    #[status(502)]
    ApiError {
        operation: &'static str,
        status: u16,
    },

    #[error("Polar event ingestion partially succeeded ({ingested}/{total} events ingested) before failing.")]
    #[status(502)]
    PartialIngest {
        ingested: usize,
        total: usize,
        status: Option<u16>,
        retry_after_secs: Option<u64>,
    },
}

#[derive(Clone)]
pub struct PolarClient {
    config: PolarConfig,
}

impl fmt::Debug for PolarClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolarClient")
            .field("config", &self.config)
            .finish()
    }
}

#[derive(Serialize)]
struct PortalSessionBody<'a> {
    external_customer_id: &'a str,
}

#[derive(Serialize)]
struct IngestEventsBody<'a> {
    events: &'a [PolarMeterEvent],
}

impl PolarClient {
    pub fn new(config: PolarConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &PolarConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Checks whether the customer holds a specific Polar benefit grant.
    pub fn has_benefit(&self, state: &PolarCustomerState, benefit_id: &str) -> bool {
        state.has_benefit(benefit_id)
    }

    /// Fails closed when no Pro benefit ID is configured for the active environment.
    pub fn is_pro_state(&self, state: &PolarCustomerState) -> bool {
        match self.config.pro_benefit_id() {
            Some(benefit_id) => state.has_benefit(benefit_id),
            None => {
                tracing::warn!(
                    env = %self.config.env,
                    "is_pro_state called without POLAR_BENEFIT_PRO_ID configured; failing closed"
                );
                false
            }
        }
    }

    pub async fn create_checkout(
        &self,
        request: &CreateCheckoutRequest,
    ) -> laravel::Result<CheckoutSession> {
        if request.products.is_empty() || request.products.iter().any(|p| p.trim().is_empty()) {
            return Err(PolarError::InvalidInput("products must contain at least one product ID".into()).into());
        }
        let (base, token) = self.require_base_and_token()?;
        let url = format!("{base}/checkouts/");
        let response = client::post(&url)
            .token(token)
            .header(POLAR_VERSION_HEADER, self.config.api_version())
            .accept_json()
            .json(request)
            .await?;

        Self::ensure_success("create_checkout", &response)?;
        Ok(response.json()?)
    }

    pub async fn customer_state_by_external_id(
        &self,
        external_id: &str,
    ) -> laravel::Result<Option<PolarCustomerState>> {
        let trimmed = external_id.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
            return Err(
                PolarError::InvalidInput("external_id must be a valid non-empty identifier".into())
                    .into(),
            );
        }
        let (base, token) = self.require_base_and_token()?;
        let mut parsed = Url::parse(base)
            .map_err(|e| PolarError::InvalidConfig(format!("invalid Polar API base URL: {e}")))?;
        {
            let mut segments = parsed
                .path_segments_mut()
                .map_err(|()| PolarError::InvalidConfig("Polar API base URL cannot be a base".into()))?;
            segments.push("customers");
            segments.push("external");
            segments.push(trimmed);
            segments.push("state");
        }

        let response = client::get(parsed.as_str())
            .token(token)
            .header(POLAR_VERSION_HEADER, self.config.api_version())
            .accept_json()
            .await?;

        if response.status() == 404 {
            return Ok(None);
        }

        Self::ensure_success("customer_state_by_external_id", &response)?;
        Ok(Some(response.json()?))
    }

    pub async fn create_customer_portal_session(
        &self,
        external_customer_id: &str,
    ) -> laravel::Result<CustomerPortalSession> {
        let trimmed = external_customer_id.trim();
        if trimmed.is_empty() {
            return Err(
                PolarError::InvalidInput("external_customer_id must not be empty".into()).into(),
            );
        }
        let (base, token) = self.require_base_and_token()?;
        let url = format!("{base}/customer-sessions/");
        let response = client::post(&url)
            .token(token)
            .header(POLAR_VERSION_HEADER, self.config.api_version())
            .accept_json()
            .json(&PortalSessionBody {
                external_customer_id: trimmed,
            })
            .await?;

        Self::ensure_success("create_customer_portal_session", &response)?;
        Ok(response.json()?)
    }

    pub async fn ingest_events(&self, events: &[PolarMeterEvent]) -> laravel::Result<()> {
        if events.is_empty() {
            return Ok(());
        }

        let (base, token) = self.require_base_and_token()?;
        let url = format!("{base}/events/ingest");
        let total = events.len();
        let mut ingested = 0usize;

        for chunk in events.chunks(100) {
            let response = match client::post(&url)
                .token(token)
                .header(POLAR_VERSION_HEADER, self.config.api_version())
                .accept_json()
                .json(&IngestEventsBody { events: chunk })
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    if ingested > 0 {
                        tracing::error!(
                            ingested,
                            total,
                            error = %err,
                            "Polar ingest_events transport failed mid-batch"
                        );
                        return Err(PolarError::PartialIngest {
                            ingested,
                            total,
                            status: None,
                            retry_after_secs: None,
                        }
                        .into());
                    }
                    return Err(err.into());
                }
            };

            if let Err(err) = Self::ensure_success("ingest_events", &response) {
                if ingested > 0 {
                    let (status, retry_after_secs) = match &err {
                        PolarError::Unauthorized => (Some(response.status().as_u16()), None),
                        PolarError::UnprocessableEntity => (Some(422), None),
                        PolarError::RateLimited { retry_after_secs } => {
                            (Some(429), *retry_after_secs)
                        }
                        PolarError::ApiError { status, .. } => (Some(*status), None),
                        _ => (Some(response.status().as_u16()), None),
                    };
                    return Err(PolarError::PartialIngest {
                        ingested,
                        total,
                        status,
                        retry_after_secs,
                    }
                    .into());
                }
                return Err(err.into());
            }

            ingested += chunk.len();
        }

        Ok(())
    }

    fn require_base_and_token(&self) -> Result<(&str, &str), PolarError> {
        if !self.config.enabled {
            return Err(PolarError::Disabled);
        }
        let base = self
            .config
            .api_base_url()
            .map_err(PolarError::InvalidConfig)?;
        let token = self.config.access_token().ok_or(PolarError::MissingToken)?;
        Ok((base, token))
    }

    fn ensure_success(
        operation: &'static str,
        response: &client::Response,
    ) -> Result<(), PolarError> {
        if response.successful() {
            return Ok(());
        }
        let status = response.status().as_u16();
        let body_snippet: String = response
            .text()
            .chars()
            .take(MAX_LOGGED_BODY_CHARS)
            .collect();
        tracing::warn!(
            operation,
            status,
            body_snippet = %body_snippet,
            "Polar API call returned non-success status"
        );
        match status {
            401 | 403 => Err(PolarError::Unauthorized),
            422 => Err(PolarError::UnprocessableEntity),
            429 => {
                let retry_after_secs = response
                    .header("retry-after")
                    .and_then(|v| v.trim().parse::<u64>().ok());
                Err(PolarError::RateLimited { retry_after_secs })
            }
            _ => Err(PolarError::ApiError { operation, status }),
        }
    }
}
