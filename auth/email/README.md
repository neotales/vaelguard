# neotales-x-auth-email

Vendored, vendor-neutral email proof delivery hook with optional `lettre` SMTP transport for `neotales-x-auth` (`publish = false`).

## Role in Workspace

Vendored email delivery adapter in `auth/` (`publish = false` inherited from workspace) for email verification, password reset, and email-OTP tokens. Enforces `#![forbid(unsafe_code)]` via workspace lints.

## Responsibilities & Key Types

- **`Message`** — Holds `recipient`, `template` (`Purpose::as_str()`: `"verify_email"`, `"reset_password"`, `"email_otp"`), and a single `Zeroizing<String>` `token` (`token()`) with redacted `Debug` (`Message([REDACTED])`).
- **`Sender` & `send_proof`** — Async delivery trait (`impl<F, Fut> Sender for F`) and helper `send_proof(sender, recipient, purpose, token)` returning an opaque `SendError` without leaking tokens or recipient content.
- **`SmtpSender` (`smtp` feature)** — Optional `lettre` async SMTP sender (`SmtpSender::new(host, port, from, security, credentials)`) supporting `SmtpSecurity::Plain` or `SmtpSecurity::StartTls` (`tokio1-rustls-tls` with web PKI roots) and redacted `SmtpCredentials`.

## Security Invariants

- **Single-field token**: `Message` carries the proof token in one field inside `Zeroizing<String>` and never includes password hashes or other credentials.
- **Opaque errors**: `SendError` carries no message body, SMTP response text, or token bytes.
- **Retry semantics**: Delivery cancellation or failure may occur after transmission; failed sends do not invalidate the issued proof.

## Feature Flags & Configuration

- **`smtp`** — Enables `lettre`, `SmtpSender`, `SmtpCredentials`, and `SmtpSecurity`.
- **`password`**, **`session`** — Workspace feature-alignment flags.

No environment variables are read directly; callers pass SMTP host, port, `from` mailbox, `SmtpSecurity`, and optional `SmtpCredentials` explicitly.

## Usage

`Sender` is implemented for any matching async closure (`Fn(Message) -> Future<Output = Result<(), SendError>>`), or callers can construct `SmtpSender::new(...)` when the `smtp` feature is enabled:

```rust,ignore
use neotales_x_auth_core::Purpose;
use neotales_x_auth_email::{Message, SendError, send_proof};

let sender = |msg: Message| async move {
    let _ = (msg.recipient, msg.template, msg.token());
    Ok::<(), SendError>(())
};
send_proof(&sender, "user@example.com", Purpose::VerifyEmail, "one-time-token").await?;
```

## Verification

Unit compilation and lints run offline; `tests/delivery.rs` uses `testcontainers` (Docker):

```sh
cargo clippy -p neotales-x-auth-email --all-targets --all-features --locked -- -D warnings
cargo test -p neotales-x-auth-email --lib --locked
cargo test -p neotales-x-auth-email --all-features --locked   # requires Docker for testcontainers
```

## Related Crates

- Root overview: [`README.md`](../../README.md)
- Core contracts (`Purpose`): [`neotales-x-auth-core`](../core/README.md)
- Auth workflows: [`neotales-x-auth`](../auth/README.md)
- Axum auth router (`on_proof` hook): [`neotales-x-auth-axum`](../axum/README.md)
