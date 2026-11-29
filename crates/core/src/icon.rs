//! Built-in icon registry and bounded PNG/JPEG -> stripped canonical PNG normalization.

use std::fmt;
use std::io::Cursor;

use png::{
    BitDepth, ColorType, Compression, DecodeOptions, Decoder, Encoder, Limits, Transformations,
};
use sha2::{Digest, Sha256};
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions as JpegDecoderOptions;
use zune_jpeg::JpegDecoder;

/// Maximum input and normalized output icon size (`128 KiB`).
pub const MAX_ICON_BYTES: usize = 131_072;
/// Maximum icon width or height in pixels (`256`).
pub const MAX_ICON_DIMENSION: u32 = 256;
/// Decoder memory limit before reading image info (`256 * 256 * 8` bytes).
const PNG_DECODE_LIMIT_BYTES: usize = 256 * 256 * 8;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const JPEG_MAGIC: [u8; 3] = [0xFF, 0xD8, 0xFF];

/// Curated registry of 16 built-in icon slugs.
pub const BUILTIN_ICONS: [&str; 16] = [
    "dragon", "shield", "key", "lock", "ssh", "cert", "passkey", "server", "db", "cloud", "globe",
    "terminal", "folder", "note", "card", "tag",
];

/// Returns `true` if `slug` is in [`BUILTIN_ICONS`].
#[must_use]
pub fn is_builtin_icon(slug: &str) -> bool {
    BUILTIN_ICONS.contains(&slug)
}

/// Canonical stripped RGBA8 PNG icon produced by [`validate_and_normalize_icon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedIcon {
    /// Canonical stripped RGBA8 PNG bytes (`1..=131_072` bytes).
    pub png_bytes: Vec<u8>,
    /// Validated width (`1..=256`).
    pub width: u16,
    /// Validated height (`1..=256`).
    pub height: u16,
    /// SHA-256 digest of `png_bytes`.
    pub sha256: [u8; 32],
}

/// Sanitized error returned by [`validate_and_normalize_icon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconError {
    /// Input byte slice is empty.
    Empty,
    /// Input or normalized PNG exceeds `131_072` bytes (`128 KiB`).
    TooLarge,
    /// Magic bytes do not match PNG or JPEG.
    UnsupportedFormat,
    /// Width or height is `0` or exceeds `256`.
    InvalidDimensions,
    /// Animated PNG (`acTL`/`fcTL`) is not allowed.
    AnimatedNotAllowed,
    /// Image decoding or memory limits failed.
    DecodeFailed,
    /// Canonical PNG re-encoding failed.
    EncodeFailed,
}

impl fmt::Display for IconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("icon payload is empty"),
            Self::TooLarge => f.write_str("icon exceeds 128 KiB limit"),
            Self::UnsupportedFormat => {
                f.write_str("unsupported icon format (expected PNG or JPEG)")
            }
            Self::InvalidDimensions => f.write_str("icon dimensions must be within 1..=256 pixels"),
            Self::AnimatedNotAllowed => f.write_str("animated PNG icons are not allowed"),
            Self::DecodeFailed => f.write_str("failed to decode icon image"),
            Self::EncodeFailed => f.write_str("failed to encode canonical PNG icon"),
        }
    }
}

impl std::error::Error for IconError {}

/// Validate an untrusted PNG or JPEG byte slice and normalize it to a stripped canonical
/// 8-bit RGBA PNG (`<= 128 KiB`, `1..=256` width and height, zero EXIF/ICC/text/APNG/trailing bytes).
///
/// # Errors
/// Returns [`IconError`] if size, magic bytes, dimensions, animation, decoding, or re-encoding checks fail.
pub fn validate_and_normalize_icon(raw: &[u8]) -> Result<NormalizedIcon, IconError> {
    if raw.is_empty() {
        return Err(IconError::Empty);
    }
    if raw.len() > MAX_ICON_BYTES {
        return Err(IconError::TooLarge);
    }

    let (width, height, rgba8) = if raw.starts_with(&PNG_MAGIC) {
        decode_png_to_rgba8(raw)?
    } else if raw.starts_with(&JPEG_MAGIC) {
        decode_jpeg_to_rgba8(raw)?
    } else {
        return Err(IconError::UnsupportedFormat);
    };

    let png_bytes = encode_canonical_png(width, height, &rgba8)?;
    if png_bytes.len() > MAX_ICON_BYTES {
        return Err(IconError::TooLarge);
    }
    let sha256: [u8; 32] = Sha256::digest(&png_bytes).into();
    let w_u16 = u16::try_from(width).map_err(|_| IconError::InvalidDimensions)?;
    let h_u16 = u16::try_from(height).map_err(|_| IconError::InvalidDimensions)?;

    Ok(NormalizedIcon {
        png_bytes,
        width: w_u16,
        height: h_u16,
        sha256,
    })
}

fn decode_png_to_rgba8(raw: &[u8]) -> Result<(u32, u32, Vec<u8>), IconError> {
    let mut opts = DecodeOptions::default();
    opts.set_ignore_checksums(false);
    opts.set_skip_ancillary_crc_failures(false);
    opts.set_ignore_text_chunk(true);
    opts.set_ignore_iccp_chunk(true);

    let mut decoder = Decoder::new_with_options(Cursor::new(raw), opts);
    decoder.set_limits(Limits {
        bytes: PNG_DECODE_LIMIT_BYTES,
    });
    decoder.set_transformations(
        Transformations::EXPAND | Transformations::STRIP_16 | Transformations::ALPHA,
    );

    let header = decoder
        .read_header_info()
        .map_err(|_| IconError::DecodeFailed)?;
    let width = header.width;
    let height = header.height;
    if width == 0 || height == 0 || width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION {
        return Err(IconError::InvalidDimensions);
    }
    if header.animation_control.is_some() || header.frame_control.is_some() {
        return Err(IconError::AnimatedNotAllowed);
    }

    let mut reader = decoder.read_info().map_err(|_| IconError::DecodeFailed)?;
    if reader.info().animation_control.is_some() || reader.info().frame_control.is_some() {
        return Err(IconError::AnimatedNotAllowed);
    }
    let buf_len = reader
        .output_buffer_size()
        .ok_or(IconError::InvalidDimensions)?;
    if buf_len > PNG_DECODE_LIMIT_BYTES {
        return Err(IconError::InvalidDimensions);
    }

    let mut buf = vec![0u8; buf_len];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|_| IconError::DecodeFailed)?;
    if info.width != width || info.height != height || info.bit_depth != BitDepth::Eight {
        return Err(IconError::DecodeFailed);
    }
    reader.finish().map_err(|_| IconError::DecodeFailed)?;
    let data = &buf[..info.buffer_size()];
    let pixel_count = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or(IconError::InvalidDimensions)?;

    let rgba8 = match info.color_type {
        ColorType::Rgba => {
            if data.len() != pixel_count * 4 {
                return Err(IconError::DecodeFailed);
            }
            data.to_vec()
        }
        ColorType::Rgb => {
            if data.len() != pixel_count * 3 {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data.as_chunks::<3>().0 {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        ColorType::GrayscaleAlpha => {
            if data.len() != pixel_count * 2 {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in data.as_chunks::<2>().0 {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        ColorType::Grayscale => {
            if data.len() != pixel_count {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &g in data {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        ColorType::Indexed => return Err(IconError::DecodeFailed),
    };

    Ok((width, height, rgba8))
}

fn decode_jpeg_to_rgba8(raw: &[u8]) -> Result<(u32, u32, Vec<u8>), IconError> {
    if raw.len() < 4 || !raw.ends_with(&[0xFF, 0xD9]) {
        return Err(IconError::DecodeFailed);
    }
    let options = JpegDecoderOptions::default()
        .set_strict_mode(true)
        .set_max_width(MAX_ICON_DIMENSION as usize)
        .set_max_height(MAX_ICON_DIMENSION as usize)
        .jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(raw), options);
    decoder
        .decode_headers()
        .map_err(|_| IconError::DecodeFailed)?;

    let info = decoder.info().ok_or(IconError::DecodeFailed)?;
    let width = u32::from(info.width);
    let height = u32::from(info.height);
    if width == 0 || height == 0 || width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION {
        return Err(IconError::InvalidDimensions);
    }

    let out_size = decoder
        .output_buffer_size()
        .ok_or(IconError::InvalidDimensions)?;
    if out_size > PNG_DECODE_LIMIT_BYTES {
        return Err(IconError::InvalidDimensions);
    }

    let pixels = decoder.decode().map_err(|_| IconError::DecodeFailed)?;
    let out_cs = decoder.output_colorspace().ok_or(IconError::DecodeFailed)?;
    let pixel_count = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or(IconError::InvalidDimensions)?;

    let rgba8 = match out_cs {
        ColorSpace::RGBA => {
            if pixels.len() != pixel_count * 4 {
                return Err(IconError::DecodeFailed);
            }
            pixels
        }
        ColorSpace::RGB => {
            if pixels.len() != pixel_count * 3 {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in pixels.as_chunks::<3>().0 {
                out.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
            out
        }
        ColorSpace::Luma => {
            if pixels.len() != pixel_count {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &g in &pixels {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        ColorSpace::LumaA => {
            if pixels.len() != pixel_count * 2 {
                return Err(IconError::DecodeFailed);
            }
            let mut out = Vec::with_capacity(pixel_count * 4);
            for px in pixels.as_chunks::<2>().0 {
                out.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
            }
            out
        }
        _ => return Err(IconError::DecodeFailed),
    };

    Ok((width, height, rgba8))
}

fn encode_canonical_png(width: u32, height: u32, rgba8: &[u8]) -> Result<Vec<u8>, IconError> {
    let encoded = encode_with_compression(width, height, rgba8, Compression::Balanced)?;
    if encoded.len() <= MAX_ICON_BYTES {
        return Ok(encoded);
    }
    encode_with_compression(width, height, rgba8, Compression::High)
}

fn encode_with_compression(
    width: u32,
    height: u32,
    rgba8: &[u8],
    compression: Compression,
) -> Result<Vec<u8>, IconError> {
    let mut out = Vec::new();
    {
        let mut encoder = Encoder::new(&mut out, width, height);
        encoder.set_color(ColorType::Rgba);
        encoder.set_depth(BitDepth::Eight);
        encoder.set_compression(compression);
        let mut writer = encoder
            .write_header()
            .map_err(|_| IconError::EncodeFailed)?;
        writer
            .write_image_data(rgba8)
            .map_err(|_| IconError::EncodeFailed)?;
    }
    Ok(out)
}
