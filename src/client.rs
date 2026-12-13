use std::fmt;

use laravel::errors::Status;
use laravel::http::client;
use serde::{Deserialize, Serialize};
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

    #[error("Polar event ingestion outcome is indeterminate ({acknowledged}/{total} acknowledged, {uncertain_count} uncertain).")]
    #[status(502)]
    IndeterminateIngest {
        acknowledged: usize,
        inserted: usize,
        uncertain_count: usize,
        total: usize,
    },

    #[error("Polar event ingestion returned inconsistent counts (inserted={inserted}, duplicates={duplicates}, submitted={submitted}).")]
    #[status(502)]
    InconsistentIngestResponse {
        inserted: usize,
        duplicates: usize,
        submitted: usize,
    },
}

#[derive(Debug, Deserialize)]
struct IngestResponse {
    inserted: usize,
    #[serde(default)]
    duplicates: usize,
}

fn validate_external_id(id: &str) -> Result<&str, PolarError> {
    if id.is_empty() || id.trim() != id {
        return Err(PolarError::InvalidInput(
            "external customer ID must be non-empty and have no surrounding whitespace".into(),
        ));
    }
    Ok(id)
}

/// Parses an HTTP `Retry-After` header value (delay-seconds or RFC 9110 HTTP-date)
/// relative to `now_unix` (Unix seconds). Elapsed dates clamp to `Some(0)`.
pub(crate) fn parse_retry_after(raw: &str, now_unix: i64) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }
    let target_unix = parse_http_date_unix(trimmed)?;
    Some(u64::try_from(target_unix.saturating_sub(now_unix).max(0)).unwrap_or(0))
}

fn parse_month(s: &str) -> Option<u32> {
    match s {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn parse_hms(s: &str) -> Option<(u32, u32, u32)> {
    let mut parts = s.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let sec: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h > 23 || m > 59 || sec > 60 {
        return None;
    }
    Some((h, m, sec.min(59)))
}

fn parse_http_date_unix(s: &str) -> Option<i64> {
    let tokens: Vec<&str> = s.split_whitespace().collect();
    let (year, month, day, hms) = if tokens.len() == 6 && tokens[5] == "GMT" && tokens[0].ends_with(',') {
        // IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
        let day: u32 = tokens[1].parse().ok()?;
        let month = parse_month(tokens[2])?;
        let year: i64 = tokens[3].parse().ok()?;
        (year, month, day, tokens[4])
    } else if tokens.len() == 4 && tokens[3] == "GMT" && tokens[0].ends_with(',') {
        // RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
        let mut dmy = tokens[1].split('-');
        let day: u32 = dmy.next()?.parse().ok()?;
        let month = parse_month(dmy.next()?)?;
        let yy: i64 = dmy.next()?.parse().ok()?;
        if dmy.next().is_some() || !(0..=99).contains(&yy) {
            return None;
        }
        let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
        (year, month, day, tokens[2])
    } else if tokens.len() == 5 {
        // asctime: "Sun Nov  6 08:49:37 1994"
        let month = parse_month(tokens[1])?;
        let day: u32 = tokens[2].parse().ok()?;
        let year: i64 = tokens[4].parse().ok()?;
        (year, month, day, tokens[3])
    } else {
        return None;
    };

    let (h, m, sec) = parse_hms(hms)?;
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)?
        .checked_add(i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(sec))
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
        if let Some(ref ext_id) = request.external_customer_id {
            validate_external_id(ext_id)?;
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
        let valid_id = validate_external_id(external_id)?;
        if valid_id == "." || valid_id == ".." {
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
            segments.push(valid_id);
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
        let valid_id = validate_external_id(external_customer_id)?;
        let (base, token) = self.require_base_and_token()?;
        let url = format!("{base}/customer-sessions/");
        let response = client::post(&url)
            .token(token)
            .header(POLAR_VERSION_HEADER, self.config.api_version())
            .accept_json()
            .json(&PortalSessionBody {
                external_customer_id: valid_id,
            })
            .await?;

        Self::ensure_success("create_customer_portal_session", &response)?;
        Ok(response.json()?)
    }

    pub async fn ingest_events(&self, events: &[PolarMeterEvent]) -> laravel::Result<()> {
        if events.is_empty() {
            return Ok(());
        }

        // Validate every event locally before sending the first chunk to avoid partial uploads.
        for event in events {
            validate_external_id(&event.external_customer_id)?;
        }

        let (base, token) = self.require_base_and_token()?;
        let url = format!("{base}/events/ingest");
        let total = events.len();
        let mut acknowledged = 0usize;
        let mut confirmed_inserted = 0usize;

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
                    tracing::error!(
                        acknowledged,
                        inserted = confirmed_inserted,
                        uncertain_count = chunk.len(),
                        total,
                        error = %err,
                        "Polar ingest_events transport failed; chunk outcome is indeterminate"
                    );
                    return Err(PolarError::IndeterminateIngest {
                        acknowledged,
                        inserted: confirmed_inserted,
                        uncertain_count: chunk.len(),
                        total,
                    }
                    .into());
                }
            };

            if let Err(err) = Self::ensure_success("ingest_events", &response) {
                if acknowledged > 0 {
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
                        ingested: confirmed_inserted,
                        total,
                        status,
                        retry_after_secs,
                    }
                    .into());
                }
                return Err(err.into());
            }

            let parsed: IngestResponse = response.json().map_err(|err| {
                tracing::error!(error = %err, "Failed to decode Polar ingest_events response body");
                PolarError::ApiError {
                    operation: "ingest_events",
                    status: response.status().as_u16(),
                }
            })?;

            let accounted = parsed.inserted.checked_add(parsed.duplicates);
            if accounted.is_none_or(|sum| sum > chunk.len()) {
                return Err(PolarError::InconsistentIngestResponse {
                    inserted: parsed.inserted,
                    duplicates: parsed.duplicates,
                    submitted: chunk.len(),
                }
                .into());
            }

            confirmed_inserted += parsed.inserted;
            if accounted != Some(chunk.len()) {
                return Err(PolarError::PartialIngest {
                    ingested: confirmed_inserted,
                    total,
                    status: Some(response.status().as_u16()),
                    retry_after_secs: None,
                }
                .into());
            }

            acknowledged += chunk.len();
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
                let now_unix = laravel::time::Timestamp::now().as_second();
                let retry_after_secs = response
                    .header("retry-after")
                    .and_then(|v| parse_retry_after(v, now_unix));
                Err(PolarError::RateLimited { retry_after_secs })
            }
            _ => Err(PolarError::ApiError { operation, status }),
        }
    }
}

#[cfg(test)]
mod retry_after_tests {
    use super::parse_retry_after;

    #[test]
    fn parses_numeric_and_http_date_retry_after_values() {
        // 1994-11-06T08:49:37Z == 784_111_777
        let target = 784_111_777_i64;
        assert_eq!(parse_retry_after("120", target), Some(120));
        assert_eq!(parse_retry_after(" 0 ", target), Some(0));
        // Future IMF-fixdate (30s ahead)
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", target - 30),
            Some(30)
        );
        // Past IMF-fixdate clamps to 0
        assert_eq!(
            parse_retry_after("Sun, 06 Nov 1994 08:49:37 GMT", target + 100),
            Some(0)
        );
        // RFC 850 & asctime formats
        assert_eq!(
            parse_retry_after("Sunday, 06-Nov-94 08:49:37 GMT", target - 15),
            Some(15)
        );
        assert_eq!(
            parse_retry_after("Sun Nov  6 08:49:37 1994", target - 10),
            Some(10)
        );
        // Malformed and blank values return None
        assert_eq!(parse_retry_after("", target), None);
        assert_eq!(parse_retry_after("not-a-date", target), None);
        assert_eq!(parse_retry_after("-5", target), None);
    }
}
