//! Publisher-signed dynamic Direct client configuration.
//!
//! Clients pin the offline Ed25519 publisher key, verifier executable digest,
//! account origin/issuer key and minimum policy sequence at install time. This
//! signed document lets clients discover worker rotations (new origin,
//! connect_ip, model_manifest, capabilities, prices or higher policy sequence)
//! from an untrusted API mirror without weakening attestation or trusting the
//! API server to choose a worker.
use crate::{
    DIRECT_CONFIG_DOMAIN, SignedDocument, hex_bytes, origin,
    pricing::{MAX_MONEY, Price},
    verify,
    video::VideoPreset,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const MAX_DIRECT_CONFIG_LIFETIME_SECS: u64 = 365 * 86400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectClientConfigDocument {
    pub schema: String,
    pub sequence: u64,
    pub issued_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ip: Option<IpAddr>,
    pub model_manifest: String,
    pub minimum_policy_sequence: u64,
    pub account_origin: String,
    pub account_issuer_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_price: Option<Price>,
    pub image_price: Price,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_price: Option<Price>,
    pub maximum_charge_microusd: u64,
    pub chat: bool,
    pub vision: bool,
    pub tools: bool,
    pub image_generation: bool,
    pub video_generation: bool,
    /// The publisher qualified the five-second square, landscape and portrait presets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub video_multi_aspect: bool,
    /// Optional explicit list of qualified five-second video presets supported by this worker.
    /// When omitted, `video_multi_aspect: true` continues to imply 1:1, 16:9 and 9:16.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub video_presets: Vec<VideoPreset>,
    /// The publisher qualified WebP image/video reference uploads on this worker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reference_webp: bool,
    /// The publisher qualified raw binary (`application/octet-stream`) `/v1/exchange` uploads on this worker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub binary_exchange: bool,
    /// The publisher qualified Fast (8-step) and Quality (25-step) image modes on this worker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_quality_modes: bool,
    /// Feature flag enabling experimental Ultra (2048², 25-step) image generation on this worker.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub image_ultra_enabled: bool,
}

impl DirectClientConfigDocument {
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires| now < expires)
    }

    pub fn validate(
        &self,
        minimum_sequence: u64,
        now: u64,
        permit_expired_for_rollback: bool,
    ) -> Result<()> {
        ensure!(
            self.schema == DIRECT_CONFIG_DOMAIN,
            "wrong direct client config schema"
        );
        ensure!(
            self.sequence >= minimum_sequence.max(1) && self.sequence <= MAX_MONEY,
            "direct client config sequence rolled back or out of bounds"
        );
        ensure!(
            self.issued_at <= now.saturating_add(30),
            "direct client config issued in the future"
        );
        if let Some(expires) = self.expires_at {
            ensure!(
                expires > self.issued_at
                    && expires - self.issued_at <= MAX_DIRECT_CONFIG_LIFETIME_SECS,
                "invalid direct client config lifetime"
            );
            ensure!(
                permit_expired_for_rollback || now < expires,
                "direct client config expired"
            );
        }
        origin(&self.origin, false)?;
        hex_bytes(&self.model_manifest, 32)?;
        ensure!(
            (1..=MAX_MONEY).contains(&self.minimum_policy_sequence),
            "invalid direct minimum policy sequence"
        );
        origin(&self.account_origin, false)?;
        hex_bytes(&self.account_issuer_key, 32)?;
        ensure!(
            self.chat || self.image_generation || self.video_generation,
            "direct client config requires at least one primary capability"
        );
        ensure!(
            (!self.vision && !self.tools) || self.chat,
            "vision and tools require chat capability"
        );
        if self.chat {
            self.chat_price
                .as_ref()
                .context("chat price required")?
                .validate()?;
        } else if let Some(price) = &self.chat_price {
            price.validate()?;
        }
        self.image_price.validate()?;
        VideoPreset::validate_configured(
            self.video_generation,
            self.video_multi_aspect,
            &self.video_presets,
        )?;
        ensure!(
            !self.reference_webp || self.image_generation || self.video_generation,
            "WebP references require image or video generation"
        );
        ensure!(
            !self.image_quality_modes || self.image_generation,
            "image quality modes require image generation"
        );
        ensure!(
            !self.image_ultra_enabled || self.image_quality_modes,
            "image ultra mode requires image quality modes"
        );
        if self.video_generation {
            let price = self.video_price.as_ref().context("video price required")?;
            price.validate_video()?;
        } else if let Some(price) = &self.video_price {
            price.validate()?;
        }
        ensure!(
            self.maximum_charge_microusd <= MAX_MONEY,
            "invalid direct maximum charge"
        );
        Ok(())
    }
}

pub fn verify_direct_client_config(
    doc: &SignedDocument,
    publisher_key_hex: &str,
    minimum_sequence: u64,
    now: u64,
    permit_expired_for_rollback: bool,
) -> Result<DirectClientConfigDocument> {
    let key_bytes: [u8; 32] = hex_bytes(publisher_key_hex, 32)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid publisher key length"))?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
        .context("invalid publisher verifying key")?;
    let parsed: DirectClientConfigDocument = verify(doc, &verifying_key, DIRECT_CONFIG_DOMAIN)?;
    parsed.validate(minimum_sequence, now, permit_expired_for_rollback)?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign;

    fn sample_price(version: &str, request_microusd: u64) -> Price {
        Price {
            version: version.into(),
            currency: "USD".into(),
            input_microusd_per_million: 0,
            cached_input_microusd_per_million: 0,
            output_microusd_per_million: 0,
            image_microusd_per_megapixel_step: 0,
            request_microusd,
            video_microusd_per_second: 0,
        }
    }

    fn media_doc(
        sequence: u64,
        issued_at: u64,
        expires_at: Option<u64>,
    ) -> DirectClientConfigDocument {
        DirectClientConfigDocument {
            schema: DIRECT_CONFIG_DOMAIN.into(),
            sequence,
            issued_at,
            expires_at,
            origin: "https://media.ai.astrea.systems:8443".into(),
            connect_ip: None,
            model_manifest: "98".repeat(32),
            minimum_policy_sequence: 24,
            account_origin: "https://api.ai.astrea.systems".into(),
            account_issuer_key: "17".repeat(32),
            chat_price: None,
            image_price: sample_price("astreaai-image-20261203-v1", 8000),
            video_price: Some(sample_price("astreaai-video-20261203-v1", 25000)),
            maximum_charge_microusd: 100_000,
            chat: false,
            vision: false,
            tools: false,
            image_generation: true,
            video_generation: true,
            video_multi_aspect: false,
            video_presets: Vec::new(),
            reference_webp: false,
            binary_exchange: false,
            image_quality_modes: false,
            image_ultra_enabled: false,
        }
    }

    #[test]
    fn signed_media_config_v3_flags_are_optional_and_validated() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(signing.verifying_key().as_bytes());
        let now = 1_800_000_000;
        let base = media_doc(2, now - 10, Some(now + 3600));
        let json = serde_json::to_value(&base).unwrap();
        assert!(json.get("video_presets").is_none());
        assert!(json.get("reference_webp").is_none());
        assert!(json.get("binary_exchange").is_none());

        let mut v3 = base;
        v3.sequence = 3;
        v3.video_multi_aspect = true;
        v3.video_presets = VideoPreset::ALL_FIVE_SECOND.to_vec();
        v3.reference_webp = true;
        v3.binary_exchange = true;
        let signed_v3 = sign(&v3, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert_eq!(
            verify_direct_client_config(&signed_v3, &pub_hex, 3, now, false).unwrap(),
            v3
        );

        let mut duplicate_presets = v3.clone();
        duplicate_presets
            .video_presets
            .push(VideoPreset::FourThree5s);
        let signed_dup = sign(&duplicate_presets, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_dup, &pub_hex, 3, now, false).is_err());

        let mut legacy_in_list = v3.clone();
        legacy_in_list
            .video_presets
            .push(VideoPreset::H3Ref2va768V1);
        let signed_legacy = sign(&legacy_in_list, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_legacy, &pub_hex, 3, now, false).is_err());

        let mut missing_square = v3.clone();
        missing_square.video_presets = vec![VideoPreset::FourThree5s, VideoPreset::ThreeTwo5s];
        let signed_no_sq = sign(&missing_square, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_no_sq, &pub_hex, 3, now, false).is_err());

        let mut no_multi = v3.clone();
        no_multi.video_multi_aspect = false;
        let signed_no_multi = sign(&no_multi, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_no_multi, &pub_hex, 3, now, false).is_err());

        let mut chat_only = v3;
        chat_only.chat = true;
        chat_only.chat_price = Some(sample_price("astreaai-chat-v1", 0));
        chat_only.image_generation = false;
        chat_only.video_generation = false;
        chat_only.video_multi_aspect = false;
        chat_only.video_presets.clear();
        chat_only.video_price = None;
        let signed_bad = sign(&chat_only, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_bad, &pub_hex, 3, now, false).is_err());
    }

    #[test]
    fn signed_media_config_verifies_and_rejects_tampering_rollback_and_expiry() {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let pub_hex = hex::encode(signing.verifying_key().as_bytes());
        let now = 1_800_000_000;
        let doc = media_doc(2, now - 10, Some(now + 3600));
        let signed = sign(&doc, &signing, DIRECT_CONFIG_DOMAIN).unwrap();

        let verified = verify_direct_client_config(&signed, &pub_hex, 2, now, false).unwrap();
        assert_eq!(verified, doc);
        assert!(verified.is_valid_at(now));

        // Rollback rejected
        assert!(verify_direct_client_config(&signed, &pub_hex, 3, now, false).is_err());
        // Wrong key rejected
        let wrong_hex = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .as_bytes(),
        );
        assert!(verify_direct_client_config(&signed, &wrong_hex, 1, now, false).is_err());
        // Tampered signature rejected
        let mut tampered = signed.clone();
        tampered.signature = "00".repeat(64);
        assert!(verify_direct_client_config(&tampered, &pub_hex, 1, now, false).is_err());
        // Expired rejected normally, accepted only for rollback recovery
        assert!(verify_direct_client_config(&signed, &pub_hex, 1, now + 3600, false).is_err());
        let recovered =
            verify_direct_client_config(&signed, &pub_hex, 1, now + 3600, true).unwrap();
        assert!(!recovered.is_valid_at(now + 3600));

        // Non-fixed video price rejected
        let mut bad_video = doc.clone();
        bad_video
            .video_price
            .as_mut()
            .unwrap()
            .input_microusd_per_million = 100;
        let bad_signed = sign(&bad_video, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&bad_signed, &pub_hex, 1, now, false).is_err());

        // Tools/vision without chat rejected
        let mut bad_caps = doc;
        bad_caps.tools = true;
        let bad_caps_signed = sign(&bad_caps, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&bad_caps_signed, &pub_hex, 1, now, false).is_err());

        // v4 media config with v3 1.0 MP presets, per-second video pricing, and feature-flagged ultra
        let mut v4 = media_doc(4, now - 10, Some(now + 3600));
        v4.video_multi_aspect = true;
        v4.video_presets = VideoPreset::ALL_V3.to_vec();
        v4.reference_webp = true;
        v4.binary_exchange = true;
        v4.image_quality_modes = true;
        v4.image_ultra_enabled = false;
        v4.maximum_charge_microusd = 250_000;
        v4.video_price = Some(Price {
            version: "astreaai-video-20261216-v3".into(),
            currency: "USD".into(),
            input_microusd_per_million: 0,
            cached_input_microusd_per_million: 0,
            output_microusd_per_million: 0,
            image_microusd_per_megapixel_step: 0,
            request_microusd: 0,
            video_microusd_per_second: 10_000,
        });
        let signed_v4 = sign(&v4, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert_eq!(
            verify_direct_client_config(&signed_v4, &pub_hex, 4, now, false).unwrap(),
            v4
        );
        // Ultra without quality modes rejected
        let mut bad_ultra = v4;
        bad_ultra.image_quality_modes = false;
        bad_ultra.image_ultra_enabled = true;
        let signed_bad_ultra = sign(&bad_ultra, &signing, DIRECT_CONFIG_DOMAIN).unwrap();
        assert!(verify_direct_client_config(&signed_bad_ultra, &pub_hex, 4, now, false).is_err());
    }
}
