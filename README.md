# laravel-rust-polar

Polar billing client, Standard Webhooks HMAC-SHA256 verification, cache-backed delivery deduplication, and typed Laravel events for **Laravel for Rust** (`laravel-rust >= 0.1.6`).

## Features

- Typed `PolarClient`: `create_checkout`, `customer_state_by_external_id` (percent-encoded path segments), `create_customer_portal_session`, and chunked `ingest_events`.
- Strict `PolarEnvironment` parsing (`sandbox` or `production`; rejects typos rather than silently falling back to sandbox).
- Inbound `POST /webhooks/polar` handler:
  - Constant-time Standard Webhooks (`whsec_<base64>` and `polar_whs_...`) HMAC-SHA256 verification over raw body bytes.
  - Overflow-safe replay window checks (`POLAR_WEBHOOK_TOLERANCE_SECONDS`, 1–3600s).
  - Atomic duplicate suppression via Laravel's configured cache store (`laravel::cache::add`), automatically releasing claims if a listener fails so Polar retries succeed.
  - Strict validation of known billing payloads (`order.paid`, `order.refunded`, `customer.state_changed`, `subscription.canceled`, `subscription.revoked`) before dispatch — never fabricates IDs, amounts, or currencies.
  - Exposes `webhook_timestamp` on every event for out-of-order protection.
- Redacted `Debug` implementations on configs, clients, and customer portal sessions.
- `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-polar = { git = "https://github.com/kitze/laravel-rust-polar" }
```

Register `PolarServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_polar::PolarServiceProvider);
    })
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `POLAR_ENABLED` | `false` | Kill switch for both outbound client calls and inbound webhooks (`404` when `false`). |
| `POLAR_ENV` | `sandbox` | Strict: `sandbox` or `production`. |
| `POLAR_ACCESS_TOKEN_SANDBOX` / `_PROD` | — | Polar API bearer token for active environment. |
| `POLAR_WEBHOOK_SECRET_SANDBOX` / `_PROD` | — | Standard Webhooks secret (`whsec_...` or `polar_whs_...`). |
| `POLAR_BENEFIT_PRO_ID_SANDBOX` / `_PROD` | — | Benefit ID checked by `PolarClient::is_pro_state` (fails closed if unset). |
| `POLAR_WEBHOOK_PATH` | `/webhooks/polar` | Mounted POST webhook path. |
| `POLAR_WEBHOOK_TOLERANCE_SECONDS` | `300` | Replay window (1..=3600s). |
| `POLAR_WEBHOOK_DEDUP_TTL_SECONDS` | `86400` | Cache TTL for `webhook-id` deduplication. |

## License

MIT — see [LICENSE](LICENSE).
