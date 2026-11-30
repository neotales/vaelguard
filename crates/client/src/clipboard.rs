//! Timed clipboard manager with per-instance keyed-BLAKE3 verification and history exclusion.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac as _};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use vaelsguard_core::{KeyBytes, SecretText};
use zeroize::Zeroizing;

use crate::error::ClientError;

/// Async clipboard backend abstraction.
#[async_trait]
pub trait ClipboardBackend: Send + Sync {
    /// Place `text` onto the clipboard (marking it excluded from history where supported).
    async fn set_secret_text(&self, text: &SecretText) -> Result<(), ClientError>;

    /// Read current UTF-8 text from the clipboard, if any.
    async fn get_text(&self) -> Result<Option<SecretText>, ClientError>;

    /// Clear the clipboard contents.
    async fn clear(&self) -> Result<(), ClientError>;
}

/// Deterministic in-memory clipboard backend for headless tests.
#[derive(Default)]
pub struct InMemoryClipboard {
    content: Mutex<Option<Zeroizing<String>>>,
}

impl InMemoryClipboard {
    /// Construct an empty in-memory clipboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl fmt::Debug for InMemoryClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryClipboard")
            .field("content", &"[redacted]")
            .finish()
    }
}

#[async_trait]
impl ClipboardBackend for InMemoryClipboard {
    async fn set_secret_text(&self, text: &SecretText) -> Result<(), ClientError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| ClientError::Io("clipboard lock poisoned"))?;
        let mut buf = Zeroizing::new(String::with_capacity(text.len()));
        buf.push_str(text.as_str());
        *guard = Some(buf);
        Ok(())
    }

    async fn get_text(&self) -> Result<Option<SecretText>, ClientError> {
        let guard = self
            .content
            .lock()
            .map_err(|_| ClientError::Io("clipboard lock poisoned"))?;
        match guard.as_ref() {
            Some(s) => Ok(Some(
                SecretText::from_utf8(s.as_bytes()).map_err(|_| ClientError::Decode)?,
            )),
            None => Ok(None),
        }
    }

    async fn clear(&self) -> Result<(), ClientError> {
        let mut guard = self
            .content
            .lock()
            .map_err(|_| ClientError::Io("clipboard lock poisoned"))?;
        *guard = None;
        Ok(())
    }
}

/// OS clipboard backend powered by `arboard` inside `tokio::task::spawn_blocking`.
///
/// Sets `.exclude_from_history()` on Linux/macOS/Windows and uses `clipboard.clear()`.
pub struct SystemClipboard {
    #[cfg(unix)]
    handle: Arc<Mutex<Option<arboard::Clipboard>>>,
}

impl SystemClipboard {
    /// Construct a system clipboard backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            handle: Arc::new(Mutex::new(None)),
        }
    }
}

impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SystemClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemClipboard").finish_non_exhaustive()
    }
}

#[async_trait]
impl ClipboardBackend for SystemClipboard {
    async fn set_secret_text(&self, text: &SecretText) -> Result<(), ClientError> {
        let mut copy = Zeroizing::new(String::with_capacity(text.len()));
        copy.push_str(text.as_str());

        #[cfg(unix)]
        {
            let handle = Arc::clone(&self.handle);
            tokio::task::spawn_blocking(move || {
                let mut guard = handle
                    .lock()
                    .map_err(|_| ClientError::Io("clipboard mutex poisoned"))?;
                if guard.is_none() {
                    let cb = arboard::Clipboard::new()
                        .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                    *guard = Some(cb);
                }
                let cb = guard
                    .as_mut()
                    .ok_or(ClientError::Unavailable("system clipboard unavailable"))?;

                #[cfg(all(
                    unix,
                    not(any(
                        target_os = "macos",
                        target_os = "android",
                        target_os = "emscripten"
                    ))
                ))]
                {
                    use arboard::SetExtLinux as _;
                    cb.set()
                        .exclude_from_history()
                        .text(copy.as_str())
                        .map_err(|_| ClientError::Unavailable("clipboard write failed"))
                }
                #[cfg(target_os = "macos")]
                {
                    use arboard::SetExtApple as _;
                    cb.set()
                        .exclude_from_history()
                        .text(copy.as_str())
                        .map_err(|_| ClientError::Unavailable("clipboard write failed"))
                }
                #[cfg(any(target_os = "android", target_os = "emscripten"))]
                {
                    cb.set_text(copy.as_str())
                        .map_err(|_| ClientError::Unavailable("clipboard write failed"))
                }
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }

        #[cfg(windows)]
        {
            tokio::task::spawn_blocking(move || {
                use arboard::SetExtWindows as _;
                let mut cb = arboard::Clipboard::new()
                    .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                cb.set()
                    .exclude_from_history()
                    .text(copy.as_str())
                    .map_err(|_| ClientError::Unavailable("clipboard write failed"))
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }
    }

    async fn get_text(&self) -> Result<Option<SecretText>, ClientError> {
        #[cfg(unix)]
        {
            let handle = Arc::clone(&self.handle);
            tokio::task::spawn_blocking(move || {
                let mut guard = handle
                    .lock()
                    .map_err(|_| ClientError::Io("clipboard mutex poisoned"))?;
                if guard.is_none() {
                    let cb = arboard::Clipboard::new()
                        .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                    *guard = Some(cb);
                }
                let cb = guard
                    .as_mut()
                    .ok_or(ClientError::Unavailable("system clipboard unavailable"))?;
                match cb.get_text() {
                    Ok(s) => {
                        let s = Zeroizing::new(s);
                        Ok(Some(
                            SecretText::from_utf8(s.as_bytes()).map_err(|_| ClientError::Decode)?,
                        ))
                    }
                    Err(arboard::Error::ContentNotAvailable) => Ok(None),
                    Err(_) => Err(ClientError::Unavailable("clipboard read failed")),
                }
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }

        #[cfg(windows)]
        {
            tokio::task::spawn_blocking(move || {
                let mut cb = arboard::Clipboard::new()
                    .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                match cb.get_text() {
                    Ok(s) => {
                        let s = Zeroizing::new(s);
                        Ok(Some(
                            SecretText::from_utf8(s.as_bytes()).map_err(|_| ClientError::Decode)?,
                        ))
                    }
                    Err(arboard::Error::ContentNotAvailable) => Ok(None),
                    Err(_) => Err(ClientError::Unavailable("clipboard read failed")),
                }
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }
    }

    async fn clear(&self) -> Result<(), ClientError> {
        #[cfg(unix)]
        {
            let handle = Arc::clone(&self.handle);
            tokio::task::spawn_blocking(move || {
                let mut guard = handle
                    .lock()
                    .map_err(|_| ClientError::Io("clipboard mutex poisoned"))?;
                if guard.is_none() {
                    let cb = arboard::Clipboard::new()
                        .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                    *guard = Some(cb);
                }
                let cb = guard
                    .as_mut()
                    .ok_or(ClientError::Unavailable("system clipboard unavailable"))?;
                cb.clear()
                    .map_err(|_| ClientError::Unavailable("clipboard clear failed"))
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }

        #[cfg(windows)]
        {
            tokio::task::spawn_blocking(move || {
                let mut cb = arboard::Clipboard::new()
                    .map_err(|_| ClientError::Unavailable("system clipboard unavailable"))?;
                cb.clear()
                    .map_err(|_| ClientError::Unavailable("clipboard clear failed"))
            })
            .await
            .map_err(|_| ClientError::Io("clipboard task failed"))?
        }
    }
}

/// Digest algorithm used by [`TimedClipboard`] to verify clipboard ownership before auto-clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClipboardDigestMode {
    /// Keyed BLAKE3 (`blake3::keyed_hash`, default).
    #[default]
    Blake3,
    /// `HMAC-SHA256` (strict FIPS-approved mode).
    HmacSha256,
}

struct ClipboardLease {
    lease_id: u64,
    digest_mode: ClipboardDigestMode,
    expected_mac: Zeroizing<[u8; 32]>,
    timer_task: Option<JoinHandle<()>>,
}

struct TimedClipboardInner {
    backend: Arc<dyn ClipboardBackend>,
    mac_key: KeyBytes,
    digest_mode: ClipboardDigestMode,
    next_lease_id: u64,
    active: Option<ClipboardLease>,
}

/// Timed clipboard manager holding only a per-instance random 32-byte keyed-BLAKE3 key and
/// the active lease's keyed-BLAKE3 digest (never retaining copied plaintext in memory).
#[derive(Clone)]
pub struct TimedClipboard {
    state: Arc<AsyncMutex<TimedClipboardInner>>,
}

impl fmt::Debug for TimedClipboard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimedClipboard")
            .field("mac_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl TimedClipboard {
    /// Construct a new [`TimedClipboard`] wrapping `backend` with a fresh 32-byte keyed-BLAKE3 key.
    ///
    /// # Errors
    /// Returns [`ClientError::Io`] if OS CSPRNG initialization fails.
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Result<Self, ClientError> {
        Self::new_with_mode(backend, ClipboardDigestMode::Blake3)
    }

    /// Construct a new [`TimedClipboard`] using an explicit [`ClipboardDigestMode`] (`Blake3` or
    /// `HmacSha256`).
    ///
    /// # Errors
    /// Returns [`ClientError::Io`] if OS CSPRNG initialization fails.
    pub fn new_with_mode(
        backend: Arc<dyn ClipboardBackend>,
        digest_mode: ClipboardDigestMode,
    ) -> Result<Self, ClientError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw).map_err(|_| ClientError::Io("rng failure"))?;
        Ok(Self {
            state: Arc::new(AsyncMutex::new(TimedClipboardInner {
                backend,
                mac_key: KeyBytes::from_zeroizing(raw),
                digest_mode,
                next_lease_id: 1,
                active: None,
            })),
        })
    }

    /// Construct a FIPS-compliant [`TimedClipboard`] using `HMAC-SHA256` lease verification.
    ///
    /// # Errors
    /// Returns [`ClientError::Io`] if OS CSPRNG initialization fails.
    pub fn new_fips(backend: Arc<dyn ClipboardBackend>) -> Result<Self, ClientError> {
        Self::new_with_mode(backend, ClipboardDigestMode::HmacSha256)
    }

    /// Return the currently configured [`ClipboardDigestMode`].
    pub async fn digest_mode(&self) -> ClipboardDigestMode {
        let inner = self.state.lock().await;
        inner.digest_mode
    }

    /// Update the [`ClipboardDigestMode`] for subsequent clipboard leases (existing active leases
    /// retain their original digest mode until cleared).
    pub async fn set_digest_mode(&self, mode: ClipboardDigestMode) {
        let mut inner = self.state.lock().await;
        inner.digest_mode = mode;
    }

    fn keyed_hash(mode: ClipboardDigestMode, key: &KeyBytes, bytes: &[u8]) -> Zeroizing<[u8; 32]> {
        match mode {
            ClipboardDigestMode::Blake3 => {
                let digest = blake3::keyed_hash(key.expose(), bytes);
                Zeroizing::new(*digest.as_bytes())
            }
            ClipboardDigestMode::HmacSha256 => {
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.expose())
                    .expect("32-byte key always valid for HMAC-SHA256");
                mac.update(bytes);
                let bytes: [u8; 32] = mac.finalize().into_bytes().into();
                Zeroizing::new(bytes)
            }
        }
    }

    /// Copy `secret` to the clipboard and schedule automatic MAC-verified clearing after `ttl`.
    ///
    /// Never retains `secret` in daemon/manager memory after writing to the backend.
    ///
    /// # Errors
    /// Returns [`ClientError`] if writing to the clipboard backend fails.
    pub async fn set_secret(&self, secret: &SecretText, ttl: Duration) -> Result<u64, ClientError> {
        let mut inner = self.state.lock().await;
        if let Some(mut prev) = inner.active.take()
            && let Some(task) = prev.timer_task.take()
        {
            task.abort();
        }
        inner.backend.set_secret_text(secret).await?;
        let mode = inner.digest_mode;
        let expected_mac = Self::keyed_hash(mode, &inner.mac_key, secret.as_bytes());
        let lease_id = inner.next_lease_id;
        inner.next_lease_id = inner.next_lease_id.saturating_add(1);

        let state_clone = Arc::clone(&self.state);
        let timer_task = tokio::spawn(async move {
            tokio::time::sleep(ttl).await;
            let _ = clear_if_lease_matches(&state_clone, Some(lease_id)).await;
        });

        inner.active = Some(ClipboardLease {
            lease_id,
            digest_mode: mode,
            expected_mac,
            timer_task: Some(timer_task),
        });
        Ok(lease_id)
    }

    /// Immediately clear the clipboard if the active lease's keyed-BLAKE3 digest still matches
    /// the current clipboard contents (refusing to clobber newer user text).
    ///
    /// # Errors
    /// Returns [`ClientError`] if clearing the backend fails.
    pub async fn clear_now(&self) -> Result<(), ClientError> {
        clear_if_lease_matches(&self.state, None).await
    }

    /// Synchronously clear the clipboard if an active lease is armed (intended for `Drop` paths).
    pub fn clear_now_blocking(&self) {
        let needs_clear = match self.state.try_lock() {
            Ok(mut inner) => {
                if let Some(ref mut active) = inner.active {
                    if let Some(task) = active.timer_task.take() {
                        task.abort();
                    }
                    true
                } else {
                    false
                }
            }
            Err(_) => true,
        };
        if !needs_clear {
            return;
        }
        let cb = self.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = rt.block_on(async move {
                    tokio::time::timeout(Duration::from_secs(2), cb.clear_now()).await
                });
            }
        })
        .join();
    }

    /// Returns `true` if a clipboard auto-clear lease is currently armed.
    pub async fn has_active_lease(&self) -> bool {
        let inner = self.state.lock().await;
        inner.active.is_some()
    }
}

async fn clear_if_lease_matches(
    state: &Arc<AsyncMutex<TimedClipboardInner>>,
    expected_lease_id: Option<u64>,
) -> Result<(), ClientError> {
    let mut inner = state.lock().await;
    let Some(ref active) = inner.active else {
        return Ok(());
    };
    if let Some(req_id) = expected_lease_id
        && active.lease_id != req_id
    {
        return Ok(());
    }
    let mut lease = inner.active.take().unwrap();
    if let Some(task) = lease.timer_task.take()
        && expected_lease_id.is_none()
    {
        task.abort();
    }

    if let Some(current) = inner.backend.get_text().await? {
        let actual_mac =
            TimedClipboard::keyed_hash(lease.digest_mode, &inner.mac_key, current.as_bytes());
        if bool::from(actual_mac.as_slice().ct_eq(lease.expected_mac.as_slice())) {
            inner.backend.clear().await?;
        }
    }
    Ok(())
}
