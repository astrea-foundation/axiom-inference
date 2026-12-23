//! Bounded inline images carried inside the authenticated request payload.
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{
    ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits,
    codecs::png::{CompressionType, FilterType, PngEncoder},
};
use serde::{Deserialize, Serialize};
use std::io::Cursor;

pub const MAX_IMAGE_EDGE: u32 = 1024;
pub const MAX_IMAGE_PIXELS: u64 = 1024 * 1024;
pub const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
pub const MAX_REFERENCES: usize = 5;
pub const MAX_REFERENCE_PIXELS: u64 = 2048 * 2048;
pub const MAX_IMAGE_REFERENCE_TOTAL_PIXELS: u64 = 1_350_000;
pub const MAX_VIDEO_REFERENCE_PIXELS: u64 = 768 * 768;

/// Dynamic per-reference pixel budget for multi-reference image edits so joint
/// DiT attention stays within ~1.35 MP of total reference pixels while single
/// references retain full 1024² fidelity via linear-light premultiplied Lanczos3.
pub fn image_reference_pixel_budget(reference_count: usize) -> u64 {
    match reference_count {
        0 | 1 => 1024 * 1024,
        2 => 768 * 768,
        3 => 640 * 640,
        4 => 576 * 576,
        _ => 512 * 512,
    }
}
pub const MAX_REFERENCE_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_GENERATED_PIXELS: u64 = 2048 * 2048;
pub const MAX_GENERATED_BYTES: usize = 20 * 1024 * 1024;
pub const REFERENCE_WEBP_QUALITY: f32 = 92.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferenceFormat {
    Png,
    Webp,
}

/// Generated output has a different bound from the smaller vision copy.
pub fn validate_generated_png(raw: &[u8], width: u32, height: u32) -> Result<()> {
    ensure!(
        raw.len() <= MAX_GENERATED_BYTES
            && (256..=8192).contains(&width)
            && (256..=8192).contains(&height)
            && width.is_multiple_of(32)
            && height.is_multiple_of(32)
            && u64::from(width) * u64::from(height) <= MAX_GENERATED_PIXELS,
        "generated image resource limit"
    );
    let source = reader(raw, 8192, 64 * 1024 * 1024)?;
    ensure!(
        source.format() == Some(ImageFormat::Png),
        "generated PNG required"
    );
    let image = source.decode().context("generated image decoding failed")?;
    ensure!(
        image.width() == width && image.height() == height,
        "generated image dimensions differ"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineImage {
    pub mime_type: String,
    pub data: String,
    pub width: u32,
    pub height: u32,
}

fn decoded(data: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        data.len() <= max_bytes.div_ceil(3) * 4,
        "input image byte limit"
    );
    let raw = STANDARD.decode(data)?;
    ensure!(
        raw.len() <= max_bytes && STANDARD.encode(&raw) == data,
        "canonical bounded input image required"
    );
    Ok(raw)
}

fn reader(raw: &[u8], edge: u32, allocation: u64) -> Result<ImageReader<Cursor<&[u8]>>> {
    let mut reader = ImageReader::new(Cursor::new(raw)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(edge);
    limits.max_image_height = Some(edge);
    limits.max_alloc = Some(allocation);
    reader.limits(limits);
    Ok(reader)
}

/// Strict container check accepting only single-frame, metadata-free WebP images.
pub fn clean_webp(bytes: &[u8]) -> bool {
    let Some(riff_header) = bytes.get(..12) else {
        return false;
    };
    if &riff_header[..4] != b"RIFF" || &riff_header[8..12] != b"WEBP" {
        return false;
    }
    let riff_size = u32::from_le_bytes([
        riff_header[4],
        riff_header[5],
        riff_header[6],
        riff_header[7],
    ]);
    let Some(expected_len) = usize::try_from(riff_size)
        .ok()
        .and_then(|s| s.checked_add(8))
    else {
        return false;
    };
    if expected_len != bytes.len() || bytes.len() < 20 {
        return false;
    }

    let mut offset = 12usize;
    let mut has_image_chunk = false;
    while offset < bytes.len() {
        let Some(header) = bytes.get(offset..offset + 8) else {
            return false;
        };
        let fourcc = &header[..4];
        if !matches!(fourcc, b"VP8 " | b"VP8L" | b"VP8X" | b"ALPH") {
            return false;
        }
        let Ok(size) = usize::try_from(u32::from_le_bytes([
            header[4], header[5], header[6], header[7],
        ])) else {
            return false;
        };
        let Some(payload_start) = offset.checked_add(8) else {
            return false;
        };
        let Some(payload_end) = payload_start.checked_add(size) else {
            return false;
        };
        let Some(next) = payload_end.checked_add(size % 2) else {
            return false;
        };
        if payload_end > bytes.len() || next > bytes.len() {
            return false;
        }
        if fourcc == b"VP8X" {
            // Only the Alpha flag (0x10) may be set; animation/EXIF/XMP/ICC bits stay clear.
            if size != 10
                || bytes[payload_start] & !0x10 != 0
                || bytes[payload_start + 1..payload_start + 4] != [0, 0, 0]
            {
                return false;
            }
        }
        if matches!(fourcc, b"VP8 " | b"VP8L") {
            has_image_chunk = true;
        }
        offset = next;
    }
    offset == bytes.len() && has_image_chunk
}

fn packed_rgb(pixels: &image::RgbaImage) -> Vec<u8> {
    let mut rgb = Vec::with_capacity(pixels.pixels().len() * 3);
    for pixel in pixels.pixels() {
        rgb.extend_from_slice(&pixel.0[..3]);
    }
    rgb
}

fn encode_reference_png(pixels: &image::RgbaImage) -> Result<Vec<u8>> {
    let opaque = pixels.pixels().all(|p| p[3] == 255);
    let mut output = Vec::new();
    let encoder =
        PngEncoder::new_with_quality(&mut output, CompressionType::Default, FilterType::Adaptive);
    if opaque {
        let rgb = packed_rgb(pixels);
        encoder.write_image(
            &rgb,
            pixels.width(),
            pixels.height(),
            ExtendedColorType::Rgb8,
        )?;
    } else {
        encoder.write_image(
            pixels.as_raw(),
            pixels.width(),
            pixels.height(),
            ExtendedColorType::Rgba8,
        )?;
    }
    Ok(output)
}

// Preserve sharp color boundaries on flat art while retaining quality 92 for rich palettes.
// Sample at most 4096 points across the frame with a deterministic jitter per bin
// so that e.g. a vertical stripe does not always land on the same column.
fn small_palette(pixels: &image::RgbaImage) -> bool {
    let mut colors = std::collections::HashSet::with_capacity(257);
    let stride = (pixels.as_raw().len() / 4).div_ceil(4096);
    for (i, chunk) in pixels.as_raw().chunks(stride * 4).enumerate() {
        let offset = (i.wrapping_mul(0x9e37_79b9) % (chunk.len() / 4)) * 4;
        // Alpha ramps add no new foreground colors. Fully transparent pixels
        // may contain arbitrary RGB left behind by an editor.
        if chunk[offset + 3] == 0 {
            continue;
        }
        colors.insert(&chunk[offset..offset + 3]);
        if colors.len() > 256 {
            return false;
        }
    }
    true
}

fn encode_reference_webp(pixels: &image::RgbaImage) -> Result<Vec<u8>> {
    let opaque = pixels.pixels().all(|p| p[3] == 255);
    let lossless = small_palette(pixels);
    let encoded = if opaque {
        let rgb = packed_rgb(pixels);
        webp::Encoder::from_rgb(&rgb, pixels.width(), pixels.height())
            .encode_simple(lossless, REFERENCE_WEBP_QUALITY)
    } else {
        webp::Encoder::from_rgba(pixels.as_raw(), pixels.width(), pixels.height())
            .encode_simple(lossless, REFERENCE_WEBP_QUALITY)
    }
    .map_err(|err| anyhow::anyhow!("reference WebP encoding failed: {err:?}"))?;
    let bytes = encoded.to_vec();
    ensure!(clean_webp(&bytes), "encoded WebP failed validation");
    Ok(bytes)
}

/// Compare adjacent grid points jointly. Penalize both shape error and distance
/// from the capped size, symmetrically for portrait and landscape inputs.
fn reference_grid(width: u32, height: u32, budget: u64) -> (u32, u32) {
    let scale = (budget as f64 / (f64::from(width) * f64::from(height)))
        .sqrt()
        .min(1.0);
    let target = |side| f64::from(side) * scale;
    let neighbors = |side| {
        let units = target(side) / 32.0;
        let low = (units.floor() as u32).max(1) * 32;
        let high = (units.ceil() as u32).max(1) * 32;
        [low, high]
    };
    let mut best = (32, 32);
    let mut score = f64::INFINITY;
    for w in neighbors(width) {
        for h in neighbors(height) {
            if u64::from(w) * u64::from(h) > budget {
                continue;
            }
            let x = (f64::from(w) / target(width)).ln();
            let y = (f64::from(h) / target(height)).ln();
            let error = (x - y).abs() + 0.25 * (x.abs() + y.abs());
            if error < score {
                score = error;
                best = (w, h);
            }
        }
    }
    best
}

fn oriented_pixels(raw: &[u8]) -> Result<image::DynamicImage> {
    let mut decoder = reader(raw, 8192, 128 * 1024 * 1024)?.into_decoder()?;
    let orientation = decoder.orientation()?;
    let mut pixels = image::DynamicImage::from_decoder(decoder)?;
    pixels.apply_orientation(orientation);
    Ok(pixels)
}

impl InlineImage {
    /// Generation references retain up to 2048² pixels, independently of chat
    /// vision thumbnails. Resize once onto Comfy's grid and strip metadata.
    pub fn from_reference_upload(mime_type: &str, data: &str) -> Result<Self> {
        Self::from_reference_upload_with(
            mime_type,
            data,
            MAX_REFERENCE_PIXELS,
            ReferenceFormat::Png,
        )
    }

    /// Normalize an image generation/edit reference using the dynamic multi-reference
    /// pixel budget and linear-light premultiplied-alpha Lanczos3 resampling.
    pub fn from_image_reference_upload(
        mime_type: &str,
        data: &str,
        reference_count: usize,
        output_format: ReferenceFormat,
    ) -> Result<Self> {
        Self::from_reference_upload_with(
            mime_type,
            data,
            image_reference_pixel_budget(reference_count),
            output_format,
        )
    }

    /// Normalize a video generation reference, capped to H3's equal-area pixel budget.
    pub fn from_video_reference_upload(
        mime_type: &str,
        data: &str,
        output_format: ReferenceFormat,
    ) -> Result<Self> {
        Self::from_reference_upload_with(mime_type, data, MAX_VIDEO_REFERENCE_PIXELS, output_format)
    }

    pub fn from_reference_upload_with(
        mime_type: &str,
        data: &str,
        max_pixels: u64,
        output_format: ReferenceFormat,
    ) -> Result<Self> {
        ensure!(
            (32 * 32..=MAX_REFERENCE_PIXELS).contains(&max_pixels),
            "invalid reference pixel budget"
        );
        let raw = decoded(data, MAX_REFERENCE_BYTES)?;
        let format =
            ImageFormat::from_mime_type(mime_type).context("unsupported reference type")?;
        ensure!(
            matches!(
                format,
                ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP | ImageFormat::Gif
            ),
            "unsupported reference type"
        );
        let source = reader(&raw, 8192, 128 * 1024 * 1024)?;
        ensure!(
            source.format() == Some(format),
            "reference MIME/content mismatch"
        );
        let (width, height) = source.into_dimensions()?;
        ensure!(
            width > 0 && height > 0 && u64::from(width) * u64::from(height) <= 32 * 1024 * 1024,
            "source reference pixel limit"
        );
        let pixels = oriented_pixels(&raw)?;
        let (width, height) = reference_grid(pixels.width(), pixels.height(), max_pixels);
        let pixels = fit_reference(&pixels, width, height);
        let (encoded, output_mime) = match output_format {
            ReferenceFormat::Png => (encode_reference_png(&pixels)?, "image/png"),
            ReferenceFormat::Webp => (encode_reference_webp(&pixels)?, "image/webp"),
        };
        let image = Self {
            mime_type: output_mime.into(),
            data: STANDARD.encode(encoded),
            width,
            height,
        };
        image.validate_reference()?;
        Ok(image)
    }
    /// Normalize a local upload before encryption. Large images are reduced to
    /// the installed vision bounds; animation uses the first decoded frame.
    pub fn from_upload(mime_type: &str, data: &str) -> Result<Self> {
        let raw = decoded(data, MAX_REFERENCE_BYTES)?;
        let format = match mime_type {
            "image/png" => ImageFormat::Png,
            "image/jpeg" => ImageFormat::Jpeg,
            "image/webp" => ImageFormat::WebP,
            "image/gif" => ImageFormat::Gif,
            _ => anyhow::bail!("unsupported input image format"),
        };
        let source = reader(&raw, 8192, 128 * 1024 * 1024)?;
        ensure!(
            source.format() == Some(format),
            "input image MIME/content mismatch"
        );
        let (width, height) = source.into_dimensions()?;
        ensure!(
            width > 0 && height > 0 && u64::from(width) * u64::from(height) <= 32 * 1024 * 1024,
            "source image pixel limit"
        );
        let image = oriented_pixels(&raw).context("input image decoding failed")?;
        let image = if image.width() > MAX_IMAGE_EDGE || image.height() > MAX_IMAGE_EDGE {
            image.thumbnail(MAX_IMAGE_EDGE, MAX_IMAGE_EDGE)
        } else {
            image
        };
        let format = if format == ImageFormat::Jpeg {
            ImageFormat::Jpeg
        } else {
            ImageFormat::Png
        };
        let mut output = Cursor::new(Vec::new());
        image.write_to(&mut output, format)?;
        let image = Self {
            mime_type: if format == ImageFormat::Jpeg {
                "image/jpeg"
            } else {
                "image/png"
            }
            .into(),
            data: STANDARD.encode(output.into_inner()),
            width: image.width(),
            height: image.height(),
        };
        image.validate()?;
        Ok(image)
    }

    /// Recheck dimensions, complete decoding and byte bounds in the worker.
    /// A client-supplied width, MIME label or base64 prefix is not trusted.
    pub fn validate(&self) -> Result<u64> {
        ensure!(
            matches!(self.mime_type.as_str(), "image/png" | "image/jpeg"),
            "normalized PNG or JPEG required"
        );
        self.validate_bounded(MAX_IMAGE_EDGE, MAX_IMAGE_PIXELS, MAX_IMAGE_BYTES)
    }

    pub fn validate_reference(&self) -> Result<u64> {
        ensure!(
            matches!(self.mime_type.as_str(), "image/png" | "image/webp"),
            "PNG or WebP reference required"
        );
        self.validate_bounded(8192, MAX_REFERENCE_PIXELS, MAX_REFERENCE_BYTES)
    }

    fn validate_bounded(&self, edge: u32, pixels: u64, max_bytes: usize) -> Result<u64> {
        ensure!(
            self.width > 0
                && self.height > 0
                && self.width <= edge
                && self.height <= edge
                && self.pixels() <= pixels,
            "input image dimensions exceed capability"
        );
        let raw = decoded(&self.data, max_bytes)?;
        let expected = match self.mime_type.as_str() {
            "image/png" => ImageFormat::Png,
            "image/jpeg" => ImageFormat::Jpeg,
            "image/webp" => {
                ensure!(clean_webp(&raw), "clean single-frame WebP required");
                ImageFormat::WebP
            }
            _ => anyhow::bail!("normalized PNG, JPEG, or WebP required"),
        };
        let source = reader(&raw, edge, 128 * 1024 * 1024)?;
        ensure!(
            source.format() == Some(expected),
            "input image MIME/content mismatch"
        );
        let image = source.decode().context("input image decoding failed")?;
        ensure!(
            image.width() == self.width && image.height() == self.height,
            "input image dimensions differ from authenticated metadata"
        );
        Ok(u64::from(self.width) * u64::from(self.height))
    }

    pub fn pixels(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime_type, self.data)
    }
}

// Tiny images and extreme ratios can be far from any grid point. Pad with
// transparency when snapping to the grid would stretch the artwork by over 2%.
fn fit_reference(source: &image::DynamicImage, width: u32, height: u32) -> image::RgbaImage {
    let sx = f64::from(width) / f64::from(source.width());
    let sy = f64::from(height) / f64::from(source.height());
    if sx.max(sy) <= 1.02 * sx.min(sy) {
        return resize_rgba(source, width, height);
    }
    let scale = sx.min(sy).min(1.0);
    let w = ((f64::from(source.width()) * scale).round() as u32).clamp(1, width);
    let h = ((f64::from(source.height()) * scale).round() as u32).clamp(1, height);
    let mut canvas = image::RgbaImage::new(width, height);
    image::imageops::replace(
        &mut canvas,
        &resize_rgba(source, w, h),
        i64::from((width - w) / 2),
        i64::from((height - h) / 2),
    );
    canvas
}

/// Lanczos filtering expects linear light and premultiplied alpha. Filtering
/// straight RGBA mixes hidden colors into edges and creates dark/color halos.
fn resize_rgba(source: &image::DynamicImage, width: u32, height: u32) -> image::RgbaImage {
    let source = source.to_rgba8();
    if source.dimensions() == (width, height) {
        return source;
    }
    let linear: [f32; 256] = std::array::from_fn(|i| {
        let value = i as f32 / 255.0;
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    });
    let premultiplied = image::Rgba32FImage::from_fn(source.width(), source.height(), |x, y| {
        let pixel = source.get_pixel(x, y).0;
        let alpha = f32::from(pixel[3]) / 255.0;
        image::Rgba([
            linear[usize::from(pixel[0])] * alpha,
            linear[usize::from(pixel[1])] * alpha,
            linear[usize::from(pixel[2])] * alpha,
            alpha,
        ])
    });
    let resized = image::imageops::resize(
        &premultiplied,
        width,
        height,
        image::imageops::FilterType::Lanczos3,
    );
    image::RgbaImage::from_fn(width, height, |x, y| {
        let pixel = resized.get_pixel(x, y).0;
        let alpha = pixel[3].clamp(0.0, 1.0);
        if alpha <= 1e-6 {
            return image::Rgba([0, 0, 0, 0]);
        }
        let srgb = |value: f32| {
            let value = (value / alpha).clamp(0.0, 1.0);
            let value = if value <= 0.0031308 {
                value * 12.92
            } else {
                1.055 * value.powf(1.0 / 2.4) - 0.055
            };
            (value * 255.0).round() as u8
        };
        image::Rgba([
            srgb(pixel[0]),
            srgb(pixel[1]),
            srgb(pixel[2]),
            (alpha * 255.0).round() as u8,
        ])
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn png(width: u32, height: u32) -> String {
        let mut out = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            width,
            height,
            image::Rgb([0, 0, 255]),
        ))
        .write_to(&mut out, ImageFormat::Png)
        .unwrap();
        STANDARD.encode(out.into_inner())
    }

    #[test]
    fn uploads_are_normalized_with_aspect_ratio_and_rechecked() {
        let image = InlineImage::from_upload("image/png", &png(1280, 720)).unwrap();
        assert_eq!((image.width, image.height), (1024, 576));
        assert_eq!(image.validate().unwrap(), 1024 * 576);
        assert!(image.data_url().starts_with("data:image/png;base64,"));
    }

    #[test]
    fn remote_urls_wrong_mime_truncation_and_forged_dimensions_fail() {
        assert!(InlineImage::from_upload("image/png", "https://attacker.example/image").is_err());
        let raw = png(16, 16);
        assert_eq!(
            InlineImage::from_upload("image/png", &raw).unwrap().width,
            16
        );
        assert!(InlineImage::from_upload("image/jpeg", &raw).is_err());
        let mut image = InlineImage::from_upload("image/png", &raw).unwrap();
        image.width = 32;
        assert!(image.validate().is_err());
        image.width = 16;
        image.data.truncate(16);
        assert!(image.validate().is_err());
    }

    #[test]
    fn references_keep_2k_detail_without_expanding_chat_vision_bounds() {
        let reference = InlineImage::from_reference_upload("image/png", &png(2048, 2048)).unwrap();
        assert_eq!((reference.width, reference.height), (2048, 2048));
        assert_eq!(
            reference.validate_reference().unwrap(),
            MAX_REFERENCE_PIXELS
        );
        assert!(reference.validate().is_err());
        let chat = InlineImage::from_upload("image/png", &reference.data).unwrap();
        assert_eq!((chat.width, chat.height), (1024, 1024));
        let raw = STANDARD.decode(&reference.data).unwrap();
        validate_generated_png(&raw, 2048, 2048).unwrap();
        assert!(validate_generated_png(&raw, 2080, 2048).is_err());
    }

    #[test]
    fn reference_resize_preserves_aspect_and_stays_on_the_model_grid() {
        let reference = InlineImage::from_reference_upload("image/png", &png(3000, 4000)).unwrap();
        assert_eq!((reference.width, reference.height), (1760, 2336));
        assert!(reference.pixels() <= MAX_REFERENCE_PIXELS);
        assert!(reference.width.is_multiple_of(32) && reference.height.is_multiple_of(32));
        let small = InlineImage::from_reference_upload("image/png", &png(512, 256)).unwrap();
        assert_eq!((small.width, small.height), (512, 256));
    }

    #[test]
    fn lanczos_resize_uses_linear_light_and_ignores_hidden_transparent_colors() {
        let source = image::DynamicImage::ImageRgba8(image::RgbaImage::from_fn(2, 1, |x, _| {
            if x == 0 {
                image::Rgba([255, 0, 0, 0])
            } else {
                image::Rgba([0, 0, 255, 255])
            }
        }));
        let result = resize_rgba(&source, 1, 1);
        let pixel = result.get_pixel(0, 0).0;
        assert_eq!(&pixel[..3], &[0, 0, 255]);
        assert!((127..=128).contains(&pixel[3]));
        let source = image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(2, 1, |x, _| {
            image::Rgb([if x == 0 { 0 } else { 255 }; 3])
        }));
        let result = resize_rgba(&source, 1, 1);
        assert!((187..=189).contains(&result.get_pixel(0, 0)[0]));
    }

    fn noisy_rgba_png(width: u32, height: u32, transparent: bool) -> String {
        let img = image::RgbaImage::from_fn(width, height, |x, y| {
            let mut h = x
                .wrapping_mul(0x9E37_79B9)
                .wrapping_add(y.wrapping_mul(0x85EB_CA6B));
            h ^= h >> 13;
            h = h.wrapping_mul(0xC2B2_AE35);
            let r = (h & 0xff) as u8;
            let g = ((h >> 8) & 0xff) as u8;
            let b = ((h >> 16) & 0xff) as u8;
            let a = if transparent && (x + y) % 5 == 0 {
                160
            } else {
                255
            };
            image::Rgba([r, g, b, a])
        });
        let mut out = Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut out, ImageFormat::Png)
            .unwrap();
        STANDARD.encode(out.into_inner())
    }

    fn build_webp_with_chunk(chunk_id: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let pad = payload.len() % 2;
        let riff_len = 4 + 8 + payload.len() + pad;
        let mut out = Vec::with_capacity(8 + riff_len);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(riff_len as u32).to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(&chunk_id);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if pad == 1 {
            out.push(0);
        }
        out
    }

    #[test]
    fn reference_png_strips_opaque_alpha_and_compresses_smaller_than_rgba_fast() {
        let noisy_b64 = noisy_rgba_png(512, 512, false);
        let legacy_len = STANDARD.decode(&noisy_b64).unwrap().len();

        let ref_png = InlineImage::from_reference_upload("image/png", &noisy_b64).unwrap();
        assert_eq!(ref_png.mime_type, "image/png");
        let raw = STANDARD.decode(&ref_png.data).unwrap();
        let decoder = image::codecs::png::PngDecoder::new(Cursor::new(&raw)).unwrap();
        assert_eq!(decoder.color_type(), image::ColorType::Rgb8);
        assert!(
            raw.len() < legacy_len,
            "expected optimized RGB PNG ({}) smaller than legacy RGBA Fast PNG ({legacy_len})",
            raw.len()
        );

        let alpha_b64 = noisy_rgba_png(128, 128, true);
        let ref_alpha = InlineImage::from_reference_upload("image/png", &alpha_b64).unwrap();
        let alpha_raw = STANDARD.decode(&ref_alpha.data).unwrap();
        let alpha_dec = image::codecs::png::PngDecoder::new(Cursor::new(&alpha_raw)).unwrap();
        assert_eq!(alpha_dec.color_type(), image::ColorType::Rgba8);
    }

    #[test]
    fn reference_grid_preserves_presets_and_tiny_art() {
        for (w, h) in [
            (960, 640),
            (896, 672),
            (1024, 576),
            (576, 1024),
            (640, 960),
            (672, 896),
            (768, 768),
        ] {
            assert_eq!(reference_grid(w, h, u64::from(w) * u64::from(h)), (w, h));
        }
        assert_eq!(reference_grid(288, 255, MAX_REFERENCE_PIXELS), (288, 256));
        assert_eq!(reference_grid(255, 288, MAX_REFERENCE_PIXELS), (256, 288));
        for (w, h) in [(8192, 1), (33, 33), (1, 1), (31, 300), (8192, 2048)] {
            for cap in [1024, MAX_VIDEO_REFERENCE_PIXELS, MAX_REFERENCE_PIXELS] {
                let (x, y) = reference_grid(w, h, cap);
                assert!(
                    x >= 32
                        && y >= 32
                        && x % 32 == 0
                        && y % 32 == 0
                        && u64::from(x) * u64::from(y) <= cap
                );
            }
        }
        let input = image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
            24,
            8,
            image::Rgba([255; 4]),
        ));
        let result = fit_reference(&input, 32, 32);
        assert_eq!(result.pixels().filter(|p| p[3] == 255).count(), 24 * 8);
    }

    #[test]
    fn flat_color_webp_preserves_thin_red_and_blue_stripes() {
        let input = image::RgbaImage::from_fn(1024, 576, |x, _| {
            if x < 100 {
                image::Rgba([0; 4])
            } else if x % 4 < 2 {
                image::Rgba([255, 0, 0, 255])
            } else {
                image::Rgba([0, 0, 255, 255])
            }
        });
        let encoded = encode_reference_webp(&input).unwrap();
        assert_eq!(image::load_from_memory(&encoded).unwrap().to_rgba8(), input);
    }

    #[test]
    fn alpha_ramps_do_not_turn_two_color_art_into_a_photo() {
        let input = image::RgbaImage::from_fn(1024, 576, |x, y| {
            let alpha = (y % 255 + 1) as u8;
            if x % 4 < 2 {
                image::Rgba([255, 0, 0, alpha])
            } else {
                image::Rgba([0, 0, 255, alpha])
            }
        });
        assert!(small_palette(&input));
        let encoded = encode_reference_webp(&input).unwrap();
        assert_eq!(image::load_from_memory(&encoded).unwrap().to_rgba8(), input);
    }

    #[test]
    fn video_references_cap_to_h3_area_and_hit_exact_32px_canvases() {
        let portrait = InlineImage::from_video_reference_upload(
            "image/png",
            &png(1216, 1824),
            ReferenceFormat::Png,
        )
        .unwrap();
        assert_eq!((portrait.width, portrait.height), (608, 928));
        assert!(portrait.pixels() <= MAX_VIDEO_REFERENCE_PIXELS);

        let landscape = InlineImage::from_video_reference_upload(
            "image/png",
            &png(1920, 1080),
            ReferenceFormat::Png,
        )
        .unwrap();
        assert_eq!((landscape.width, landscape.height), (1024, 576));
        assert_eq!(landscape.pixels(), MAX_VIDEO_REFERENCE_PIXELS);

        let tall = InlineImage::from_video_reference_upload(
            "image/png",
            &png(1080, 1920),
            ReferenceFormat::Png,
        )
        .unwrap();
        assert_eq!((tall.width, tall.height), (576, 1024));

        let square = InlineImage::from_video_reference_upload(
            "image/png",
            &png(1536, 1536),
            ReferenceFormat::Png,
        )
        .unwrap();
        assert_eq!((square.width, square.height), (768, 768));
    }

    #[test]
    fn webp_references_round_trip_compress_and_reject_chat_or_metadata_chunks() {
        let noisy_b64 = noisy_rgba_png(512, 512, false);
        let png_ref = InlineImage::from_reference_upload_with(
            "image/png",
            &noisy_b64,
            MAX_REFERENCE_PIXELS,
            ReferenceFormat::Png,
        )
        .unwrap();
        let webp_ref = InlineImage::from_reference_upload_with(
            "image/png",
            &noisy_b64,
            MAX_REFERENCE_PIXELS,
            ReferenceFormat::Webp,
        )
        .unwrap();
        assert_eq!(webp_ref.mime_type, "image/webp");
        assert_eq!(webp_ref.validate_reference().unwrap(), 512 * 512);
        assert!(webp_ref.validate().is_err());
        let png_len = STANDARD.decode(&png_ref.data).unwrap().len();
        let webp_len = STANDARD.decode(&webp_ref.data).unwrap().len();
        assert!(
            webp_len * 2 < png_len,
            "expected WebP ({webp_len}B) to be under half PNG ({png_len}B) on textured input"
        );

        let alpha_b64 = noisy_rgba_png(128, 128, true);
        let alpha_webp = InlineImage::from_reference_upload_with(
            "image/png",
            &alpha_b64,
            MAX_REFERENCE_PIXELS,
            ReferenceFormat::Webp,
        )
        .unwrap();
        assert_eq!(alpha_webp.validate_reference().unwrap(), 128 * 128);
        let alpha_raw = STANDARD.decode(&alpha_webp.data).unwrap();
        assert!(clean_webp(&alpha_raw));

        // Append an EXIF chunk to a valid WebP and verify clean_webp + validate_reference reject it.
        let base_webp = STANDARD.decode(&webp_ref.data).unwrap();
        assert!(clean_webp(&base_webp));
        let mut with_exif = base_webp.clone();
        with_exif.extend_from_slice(b"EXIF\x04\x00\x00\x00abcd");
        let new_riff_len = (with_exif.len() - 8) as u32;
        with_exif[4..8].copy_from_slice(&new_riff_len.to_le_bytes());
        assert!(!clean_webp(&with_exif));
        let forged = InlineImage {
            mime_type: "image/webp".into(),
            data: STANDARD.encode(with_exif),
            width: 512,
            height: 512,
        };
        assert!(forged.validate_reference().is_err());

        // Reject standalone metadata/animation chunks and VP8X with EXIF/animation flags.
        assert!(!clean_webp(&build_webp_with_chunk(*b"ANIM", &[0; 6])));
        let mut bad_vp8x = build_webp_with_chunk(*b"VP8X", &[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        bad_vp8x.extend_from_slice(&base_webp[12..]);
        let bad_riff = (bad_vp8x.len() - 8) as u32;
        bad_vp8x[4..8].copy_from_slice(&bad_riff.to_le_bytes());
        assert!(!clean_webp(&bad_vp8x));
    }

    #[test]
    fn dynamic_image_reference_budget_scales_total_pixels_under_cap_on_32px_grid() {
        let large = png(2048, 2048);
        for count in 1..=5 {
            let normalized = InlineImage::from_image_reference_upload(
                "image/png",
                &large,
                count,
                ReferenceFormat::Webp,
            )
            .unwrap();
            assert_eq!(normalized.width % 32, 0);
            assert_eq!(normalized.height % 32, 0);
            assert!(normalized.pixels() <= image_reference_pixel_budget(count));
            assert!(normalized.pixels() * count as u64 <= MAX_IMAGE_REFERENCE_TOTAL_PIXELS);
        }
        // Single reference keeps full 1024x1024 detail.
        let one =
            InlineImage::from_image_reference_upload("image/png", &large, 1, ReferenceFormat::Png)
                .unwrap();
        assert_eq!((one.width, one.height), (1024, 1024));
        // Five references cap each to 512x512 (1.31 MP total).
        let five =
            InlineImage::from_image_reference_upload("image/png", &large, 5, ReferenceFormat::Png)
                .unwrap();
        assert_eq!((five.width, five.height), (512, 512));
    }

    #[test]
    fn uploads_apply_rotation_and_mirroring_before_dropping_metadata() {
        let pixels =
            image::RgbImage::from_fn(64, 32, |x, _| image::Rgb([if x < 32 { 0 } else { 255 }; 3]));
        let mut jpeg = Cursor::new(Vec::new());
        pixels.write_to(&mut jpeg, ImageFormat::Jpeg).unwrap();
        for orientation in [2, 6] {
            let mut source = jpeg.get_ref().clone();
            let mut exif =
                b"\xff\xe1\x00\x22Exif\0\0II\x2a\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0"
                    .to_vec();
            exif.extend_from_slice(&[orientation, 0, 0, 0, 0, 0, 0, 0]);
            source.splice(2..2, exif);
            let encoded = STANDARD.encode(source);
            for upload in [
                InlineImage::from_upload("image/jpeg", &encoded).unwrap(),
                InlineImage::from_reference_upload("image/jpeg", &encoded).unwrap(),
            ] {
                let raw = STANDARD.decode(upload.data).unwrap();
                let result = image::load_from_memory(&raw).unwrap().to_rgb8();
                assert_eq!(
                    result.dimensions(),
                    if orientation == 2 { (64, 32) } else { (32, 64) }
                );
                assert_eq!(result.get_pixel(4, 4)[0] > 128, orientation == 2);
                assert!(
                    ImageReader::new(Cursor::new(raw))
                        .with_guessed_format()
                        .unwrap()
                        .into_decoder()
                        .unwrap()
                        .exif_metadata()
                        .unwrap()
                        .is_none()
                );
            }
        }
    }
}
