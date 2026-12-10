use std::fmt;

use laravel::config::Section;

pub const DEFAULT_API_VERSION: &str = "2026-10";
pub const MIN_WEBHOOK_TOLERANCE_SECS: u64 = 1;
pub const MAX_WEBHOOK_TOLERANCE_SECS: u64 = 3600;
pub const DEFAULT_WEBHOOK_DEDUP_TTL_SECS: u64 = 86_400;

/// Strict Polar API environment selection (never silently falls back to sandbox on typos).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolarEnvironment {
    Sandbox,
    Production,
}

impl PolarEnvironment {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sandbox" => Ok(Self::Sandbox),
            "production" => Ok(Self::Production),
            other => Err(format!(
                "Invalid POLAR_ENV value '{other}'; expected 'sandbox' or 'production'."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Production => "production",
        }
    }

    pub fn api_base_url(self) -> &'static str {
        match self {
            Self::Production => "https://api.polar.sh/v1",
            Self::Sandbox => "https://sandbox-api.polar.sh/v1",
        }
    }
}

#[derive(Clone, Section)]
pub struct PolarConfig {
    #[env("POLAR_ENABLED", default = false)]
    pub enabled: bool,

    #[env("POLAR_ENV", default = "sandbox")]
    pub env: String,

    #[env("POLAR_ACCESS_TOKEN_SANDBOX")]
    pub access_token_sandbox: Option<String>,

    #[env("POLAR_ACCESS_TOKEN_PROD")]
    pub access_token_prod: Option<String>,

    #[env("POLAR_WEBHOOK_SECRET_SANDBOX")]
    pub webhook_secret_sandbox: Option<String>,

    #[env("POLAR_WEBHOOK_SECRET_PROD")]
    pub webhook_secret_prod: Option<String>,

    #[env("POLAR_BENEFIT_PRO_ID_SANDBOX")]
    pub benefit_pro_id_sandbox: Option<String>,

    #[env("POLAR_BENEFIT_PRO_ID_PROD")]
    pub benefit_pro_id_prod: Option<String>,

    #[env("POLAR_WEBHOOK_PATH", default = "/webhooks/polar")]
    pub webhook_path: String,

    #[env("POLAR_WEBHOOK_TOLERANCE_SECONDS", default = 300)]
    pub webhook_tolerance_seconds: i64,

    #[env("POLAR_WEBHOOK_DEDUP_TTL_SECONDS", default = 86400)]
    pub webhook_dedup_ttl_seconds: i64,

    #[env("POLAR_API_BASE_URL")]
    pub api_base_url_override: Option<String>,

    #[env("POLAR_API_VERSION", default = "2026-10")]
    pub api_version: String,
}

impl fmt::Debug for PolarConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolarConfig")
            .field("enabled", &self.enabled)
            .field("env", &self.env)
            .field(
                "access_token_sandbox",
                &self.access_token_sandbox.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "access_token_prod",
                &self.access_token_prod.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "webhook_secret_sandbox",
                &self.webhook_secret_sandbox.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "webhook_secret_prod",
                &self.webhook_secret_prod.as_ref().map(|_| "[REDACTED]"),
            )
            .field("benefit_pro_id_sandbox", &self.benefit_pro_id_sandbox)
            .field("benefit_pro_id_prod", &self.benefit_pro_id_prod)
            .field("webhook_path", &self.webhook_path)
            .field("webhook_tolerance_seconds", &self.webhook_tolerance_seconds)
            .field("webhook_dedup_ttl_seconds", &self.webhook_dedup_ttl_seconds)
            .field("api_version", &self.api_version)
            .finish()
    }
}

impl PolarConfig {
    pub fn environment(&self) -> Result<PolarEnvironment, String> {
        PolarEnvironment::parse(&self.env)
    }

    pub fn is_production(&self) -> bool {
        matches!(self.environment(), Ok(PolarEnvironment::Production))
    }

    pub fn api_base_url(&self) -> Result<&str, String> {
        if let Some(custom) = self
            .api_base_url_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(custom.trim_end_matches('/'));
        }
        Ok(self.environment()?.api_base_url())
    }

    pub fn api_version(&self) -> &str {
        let trimmed = self.api_version.trim();
        if trimmed.is_empty() {
            DEFAULT_API_VERSION
        } else {
            trimmed
        }
    }

    pub fn tolerance_seconds(&self) -> Result<u64, String> {
        let secs = u64::try_from(self.webhook_tolerance_seconds).map_err(|_| {
            "POLAR_WEBHOOK_TOLERANCE_SECONDS must be a positive integer between 1 and 3600."
                .to_owned()
        })?;
        if !(MIN_WEBHOOK_TOLERANCE_SECS..=MAX_WEBHOOK_TOLERANCE_SECS).contains(&secs) {
            return Err(format!(
                "POLAR_WEBHOOK_TOLERANCE_SECONDS must be between {MIN_WEBHOOK_TOLERANCE_SECS} and {MAX_WEBHOOK_TOLERANCE_SECS}."
            ));
        }
        Ok(secs)
    }

    pub fn validated_dedup_ttl_seconds(&self) -> Result<u64, String> {
        let tolerance = self.tolerance_seconds()?;
        let ttl = u64::try_from(self.webhook_dedup_ttl_seconds).map_err(|_| {
            "POLAR_WEBHOOK_DEDUP_TTL_SECONDS must be a positive integer.".to_owned()
        })?;
        if ttl == 0 {
            return Err("POLAR_WEBHOOK_DEDUP_TTL_SECONDS must be greater than zero.".to_owned());
        }
        if ttl < tolerance {
            return Err(format!(
                "POLAR_WEBHOOK_DEDUP_TTL_SECONDS ({ttl}) must be at least POLAR_WEBHOOK_TOLERANCE_SECONDS ({tolerance})."
            ));
        }
        Ok(ttl)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.environment()?;
        self.normalized_webhook_path()?;
        self.tolerance_seconds()?;
        self.validated_dedup_ttl_seconds()?;
        Ok(())
    }

    pub fn dedup_ttl_seconds(&self) -> u64 {
        // Deduplication entries must outlive the entire bidirectional replay window
        // ([-tolerance, +tolerance], i.e. 2 * tolerance + 1) so captured webhooks cannot be
        // replayed while their signature timestamp is still accepted.
        let min_ttl = self
            .tolerance_seconds()
            .unwrap_or(MAX_WEBHOOK_TOLERANCE_SECS)
            .saturating_mul(2)
            .saturating_add(1);
        u64::try_from(self.webhook_dedup_ttl_seconds)
            .ok()
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_WEBHOOK_DEDUP_TTL_SECS)
            .max(min_ttl)
    }

    pub fn access_token(&self) -> Option<&str> {
        let env = self.environment().ok()?;
        let token = match env {
            PolarEnvironment::Production => self.access_token_prod.as_deref(),
            PolarEnvironment::Sandbox => self.access_token_sandbox.as_deref(),
        };

        token.map(str::trim).filter(|value| !value.is_empty())
    }

    pub fn webhook_secret(&self) -> Option<&str> {
        let env = self.environment().ok()?;
        let secret = match env {
            PolarEnvironment::Production => self.webhook_secret_prod.as_deref(),
            PolarEnvironment::Sandbox => self.webhook_secret_sandbox.as_deref(),
        };

        secret.map(str::trim).filter(|value| !value.is_empty())
    }

    pub fn pro_benefit_id(&self) -> Option<&str> {
        let env = self.environment().ok()?;
        let benefit = match env {
            PolarEnvironment::Production => self.benefit_pro_id_prod.as_deref(),
            PolarEnvironment::Sandbox => self.benefit_pro_id_sandbox.as_deref(),
        };

        benefit.map(str::trim).filter(|value| !value.is_empty())
    }

    pub fn normalized_webhook_path(&self) -> Result<String, String> {
        let trimmed = self.webhook_path.trim();
        if !trimmed.starts_with('/') || trimmed.contains("//") || trimmed.len() < 2 {
            return Err(format!(
                "Invalid POLAR_WEBHOOK_PATH '{trimmed}'; must start with '/'."
            ));
        }
        Ok(trimmed.trim_end_matches('/').to_owned())
    }
}
