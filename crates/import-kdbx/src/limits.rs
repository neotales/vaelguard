//! Hostile-input ceilings for KDBX load and save.

use neotales_keepass::KdbxReadLimits;

/// Maximum KDBX input and decompressed payload accepted by [`server_limits`].
pub const MAX_KDBX_INPUT_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum Argon2 memory, in kibibytes, accepted by [`server_limits`].
pub const MAX_ARGON2_MEMORY_KIB: u32 = 65_536;

/// Maximum Argon2 passes accepted by [`server_limits`].
pub const MAX_ARGON2_TIME: u32 = 8;

/// Maximum XML nesting depth accepted by [`server_limits`].
pub const MAX_XML_DEPTH: usize = 32;

pub(crate) const MAX_ARGON2_WORK_KIB_PASSES: u64 = 65_536 * 8;

pub(crate) const MAX_TEXT_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_CUSTOM_FIELDS: usize = 64;
pub(crate) const MAX_ATTACHMENTS_PER_ENTRY: usize = 32;
pub(crate) const MAX_TAGS: usize = 64;
pub(crate) const MAX_NAME_BYTES: usize = 512;

/// Resource limits for untrusted KDBX bytes.
///
/// Starts from [`KdbxReadLimits::default`] and lowers the input, decompression,
/// binary, XML, and Argon2 ceilings. The result is validated before it is
/// returned. Hostile files must fail closed inside these bounds, before a
/// larger allocation or a longer KDF.
///
/// # Panics
///
/// Panics if the constructed limits are internally incoherent. That is a
/// programming error in this function, not a property of caller input.
#[must_use]
pub fn server_limits() -> KdbxReadLimits {
    let defaults = KdbxReadLimits::default();
    let limits = KdbxReadLimits {
        max_input_bytes: MAX_KDBX_INPUT_BYTES,
        max_decompressed_bytes: MAX_KDBX_INPUT_BYTES,
        max_xml_chars: MAX_KDBX_INPUT_BYTES,
        max_binary_bytes: MAX_KDBX_INPUT_BYTES,
        max_binary_record_bytes: usize::try_from(MAX_KDBX_INPUT_BYTES)
            .expect("input ceiling fits usize"),
        max_argon2_memory_kib: MAX_ARGON2_MEMORY_KIB,
        max_argon2_time: MAX_ARGON2_TIME,
        max_argon2_work_kib_passes: MAX_ARGON2_WORK_KIB_PASSES,
        max_xml_depth: MAX_XML_DEPTH,
        ..defaults
    };
    limits
        .validate()
        .expect("server KDBX limits are non-zero and primitive-safe");
    limits
}
