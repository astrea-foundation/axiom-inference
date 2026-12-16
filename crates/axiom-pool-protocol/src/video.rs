//! Fixed H3 Ref2VA output presets bound to the grant, manifest and receipt.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const WIDTH: u32 = 768;
pub const HEIGHT: u32 = 768;
pub const FRAMES: u32 = 124;
pub const FPS: u32 = 24;
pub const STEPS: u64 = 8;
pub const STEPS_V3: u64 = 11;
pub const MAX_BYTES: usize = 40 * 1024 * 1024;
pub const CHUNK_BYTES: usize = 192 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum VideoPreset {
    #[serde(rename = "h3-ref2va-768-v1")]
    H3Ref2va768V1,
    #[serde(rename = "h3-ref2va-1x1-5s-v2")]
    Square5s,
    #[serde(rename = "h3-ref2va-16x9-5s-v2")]
    Landscape5s,
    #[serde(rename = "h3-ref2va-9x16-5s-v2")]
    Portrait5s,
    #[serde(rename = "h3-ref2va-4x3-5s-v2")]
    FourThree5s,
    #[serde(rename = "h3-ref2va-3x4-5s-v2")]
    ThreeFour5s,
    #[serde(rename = "h3-ref2va-3x2-5s-v2")]
    ThreeTwo5s,
    #[serde(rename = "h3-ref2va-2x3-5s-v2")]
    TwoThree5s,
    #[serde(rename = "h3-ref2va-1x1-3s-v3")]
    Square3sV3,
    #[serde(rename = "h3-ref2va-1x1-5s-v3")]
    Square5sV3,
    #[serde(rename = "h3-ref2va-1x1-8s-v3")]
    Square8sV3,
    #[serde(rename = "h3-ref2va-1x1-10s-v3")]
    Square10sV3,
    #[serde(rename = "h3-ref2va-16x9-3s-v3")]
    Landscape3sV3,
    #[serde(rename = "h3-ref2va-16x9-5s-v3")]
    Landscape5sV3,
    #[serde(rename = "h3-ref2va-16x9-8s-v3")]
    Landscape8sV3,
    #[serde(rename = "h3-ref2va-16x9-10s-v3")]
    Landscape10sV3,
    #[serde(rename = "h3-ref2va-9x16-3s-v3")]
    Portrait3sV3,
    #[serde(rename = "h3-ref2va-9x16-5s-v3")]
    Portrait5sV3,
    #[serde(rename = "h3-ref2va-9x16-8s-v3")]
    Portrait8sV3,
    #[serde(rename = "h3-ref2va-9x16-10s-v3")]
    Portrait10sV3,
    #[serde(rename = "h3-ref2va-4x3-3s-v3")]
    FourThree3sV3,
    #[serde(rename = "h3-ref2va-4x3-5s-v3")]
    FourThree5sV3,
    #[serde(rename = "h3-ref2va-4x3-8s-v3")]
    FourThree8sV3,
    #[serde(rename = "h3-ref2va-4x3-10s-v3")]
    FourThree10sV3,
    #[serde(rename = "h3-ref2va-3x4-3s-v3")]
    ThreeFour3sV3,
    #[serde(rename = "h3-ref2va-3x4-5s-v3")]
    ThreeFour5sV3,
    #[serde(rename = "h3-ref2va-3x4-8s-v3")]
    ThreeFour8sV3,
    #[serde(rename = "h3-ref2va-3x4-10s-v3")]
    ThreeFour10sV3,
    #[serde(rename = "h3-ref2va-3x2-3s-v3")]
    ThreeTwo3sV3,
    #[serde(rename = "h3-ref2va-3x2-5s-v3")]
    ThreeTwo5sV3,
    #[serde(rename = "h3-ref2va-3x2-8s-v3")]
    ThreeTwo8sV3,
    #[serde(rename = "h3-ref2va-3x2-10s-v3")]
    ThreeTwo10sV3,
    #[serde(rename = "h3-ref2va-2x3-3s-v3")]
    TwoThree3sV3,
    #[serde(rename = "h3-ref2va-2x3-5s-v3")]
    TwoThree5sV3,
    #[serde(rename = "h3-ref2va-2x3-8s-v3")]
    TwoThree8sV3,
    #[serde(rename = "h3-ref2va-2x3-10s-v3")]
    TwoThree10sV3,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VideoSpec {
    pub preset: VideoPreset,
    pub width: u32,
    pub height: u32,
    pub frames: u32,
    pub fps: u32,
}

impl VideoPreset {
    /// Five-second presets implied by `video_multi_aspect: true` when no explicit
    /// `video_presets` list is signed (v2 client configs).
    pub const V2_MULTI_ASPECT: &'static [Self] =
        &[Self::Square5s, Self::Landscape5s, Self::Portrait5s];

    /// All qualified five-second v2 Ref2VA presets (0.6 MP).
    pub const ALL_FIVE_SECOND: &'static [Self] = &[
        Self::Square5s,
        Self::Landscape5s,
        Self::Portrait5s,
        Self::FourThree5s,
        Self::ThreeFour5s,
        Self::ThreeTwo5s,
        Self::TwoThree5s,
    ];

    /// All qualified v3 1.0 MP Ref2VA presets across 7 aspect ratios and 3s/5s/8s/10s durations.
    pub const ALL_V3: &'static [Self] = &[
        Self::Square3sV3,
        Self::Square5sV3,
        Self::Square8sV3,
        Self::Square10sV3,
        Self::Landscape3sV3,
        Self::Landscape5sV3,
        Self::Landscape8sV3,
        Self::Landscape10sV3,
        Self::Portrait3sV3,
        Self::Portrait5sV3,
        Self::Portrait8sV3,
        Self::Portrait10sV3,
        Self::FourThree3sV3,
        Self::FourThree5sV3,
        Self::FourThree8sV3,
        Self::FourThree10sV3,
        Self::ThreeFour3sV3,
        Self::ThreeFour5sV3,
        Self::ThreeFour8sV3,
        Self::ThreeFour10sV3,
        Self::ThreeTwo3sV3,
        Self::ThreeTwo5sV3,
        Self::ThreeTwo8sV3,
        Self::ThreeTwo10sV3,
        Self::TwoThree3sV3,
        Self::TwoThree5sV3,
        Self::TwoThree8sV3,
        Self::TwoThree10sV3,
    ];

    pub fn is_v3(self) -> bool {
        !matches!(
            self,
            Self::H3Ref2va768V1
                | Self::Square5s
                | Self::Landscape5s
                | Self::Portrait5s
                | Self::FourThree5s
                | Self::ThreeFour5s
                | Self::ThreeTwo5s
                | Self::TwoThree5s
        )
    }

    pub fn is_exact_duration(self) -> bool {
        self != Self::H3Ref2va768V1
    }

    pub fn is_five_second(self) -> bool {
        self.is_exact_duration() && self.duration_seconds() == 5
    }

    pub fn steps(self) -> u64 {
        if self.is_v3() { STEPS_V3 } else { STEPS }
    }

    pub fn duration_seconds(self) -> u32 {
        match self {
            Self::Square3sV3
            | Self::Landscape3sV3
            | Self::Portrait3sV3
            | Self::FourThree3sV3
            | Self::ThreeFour3sV3
            | Self::ThreeTwo3sV3
            | Self::TwoThree3sV3 => 3,
            Self::H3Ref2va768V1
            | Self::Square5s
            | Self::Landscape5s
            | Self::Portrait5s
            | Self::FourThree5s
            | Self::ThreeFour5s
            | Self::ThreeTwo5s
            | Self::TwoThree5s
            | Self::Square5sV3
            | Self::Landscape5sV3
            | Self::Portrait5sV3
            | Self::FourThree5sV3
            | Self::ThreeFour5sV3
            | Self::ThreeTwo5sV3
            | Self::TwoThree5sV3 => 5,
            Self::Square8sV3
            | Self::Landscape8sV3
            | Self::Portrait8sV3
            | Self::FourThree8sV3
            | Self::ThreeFour8sV3
            | Self::ThreeTwo8sV3
            | Self::TwoThree8sV3 => 8,
            Self::Square10sV3
            | Self::Landscape10sV3
            | Self::Portrait10sV3
            | Self::FourThree10sV3
            | Self::ThreeFour10sV3
            | Self::ThreeTwo10sV3
            | Self::TwoThree10sV3 => 10,
        }
    }

    pub fn aspect_ratio(self) -> &'static str {
        match self {
            Self::H3Ref2va768V1
            | Self::Square5s
            | Self::Square3sV3
            | Self::Square5sV3
            | Self::Square8sV3
            | Self::Square10sV3 => "1:1",
            Self::Landscape5s
            | Self::Landscape3sV3
            | Self::Landscape5sV3
            | Self::Landscape8sV3
            | Self::Landscape10sV3 => "16:9",
            Self::Portrait5s
            | Self::Portrait3sV3
            | Self::Portrait5sV3
            | Self::Portrait8sV3
            | Self::Portrait10sV3 => "9:16",
            Self::FourThree5s
            | Self::FourThree3sV3
            | Self::FourThree5sV3
            | Self::FourThree8sV3
            | Self::FourThree10sV3 => "4:3",
            Self::ThreeFour5s
            | Self::ThreeFour3sV3
            | Self::ThreeFour5sV3
            | Self::ThreeFour8sV3
            | Self::ThreeFour10sV3 => "3:4",
            Self::ThreeTwo5s
            | Self::ThreeTwo3sV3
            | Self::ThreeTwo5sV3
            | Self::ThreeTwo8sV3
            | Self::ThreeTwo10sV3 => "3:2",
            Self::TwoThree5s
            | Self::TwoThree3sV3
            | Self::TwoThree5sV3
            | Self::TwoThree8sV3
            | Self::TwoThree10sV3 => "2:3",
        }
    }

    pub fn spec(self) -> VideoSpec {
        let (width, height, frames) = match self {
            Self::H3Ref2va768V1 => (WIDTH, HEIGHT, FRAMES),
            Self::Square5s => (768, 768, 5 * FPS),
            Self::Landscape5s => (1024, 576, 5 * FPS),
            Self::Portrait5s => (576, 1024, 5 * FPS),
            Self::FourThree5s => (896, 672, 5 * FPS),
            Self::ThreeFour5s => (672, 896, 5 * FPS),
            Self::ThreeTwo5s => (960, 640, 5 * FPS),
            Self::TwoThree5s => (640, 960, 5 * FPS),
            Self::Square3sV3 | Self::Square5sV3 | Self::Square8sV3 | Self::Square10sV3 => {
                (1024, 1024, self.duration_seconds() * FPS)
            }
            Self::Landscape3sV3
            | Self::Landscape5sV3
            | Self::Landscape8sV3
            | Self::Landscape10sV3 => (1376, 768, self.duration_seconds() * FPS),
            Self::Portrait3sV3 | Self::Portrait5sV3 | Self::Portrait8sV3 | Self::Portrait10sV3 => {
                (768, 1376, self.duration_seconds() * FPS)
            }
            Self::FourThree3sV3
            | Self::FourThree5sV3
            | Self::FourThree8sV3
            | Self::FourThree10sV3 => (1184, 896, self.duration_seconds() * FPS),
            Self::ThreeFour3sV3
            | Self::ThreeFour5sV3
            | Self::ThreeFour8sV3
            | Self::ThreeFour10sV3 => (896, 1184, self.duration_seconds() * FPS),
            Self::ThreeTwo3sV3 | Self::ThreeTwo5sV3 | Self::ThreeTwo8sV3 | Self::ThreeTwo10sV3 => {
                (1248, 832, self.duration_seconds() * FPS)
            }
            Self::TwoThree3sV3 | Self::TwoThree5sV3 | Self::TwoThree8sV3 | Self::TwoThree10sV3 => {
                (832, 1248, self.duration_seconds() * FPS)
            }
        };
        VideoSpec {
            preset: self,
            width,
            height,
            frames,
            fps: FPS,
        }
    }

    pub fn validate_configured(
        video_generation: bool,
        video_multi_aspect: bool,
        presets: &[Self],
    ) -> Result<()> {
        ensure!(
            !video_multi_aspect || video_generation,
            "video presets require video generation"
        );
        if presets.is_empty() {
            return Ok(());
        }
        ensure!(
            video_generation && video_multi_aspect,
            "explicit video presets require video generation and multi-aspect support"
        );
        ensure!(
            presets.contains(&Self::Square5s) || presets.contains(&Self::Square5sV3),
            "explicit video presets must include a default 1:1 five-second preset"
        );
        for (index, preset) in presets.iter().enumerate() {
            ensure!(
                preset.is_exact_duration(),
                "explicit video presets must be exact-duration presets"
            );
            ensure!(
                !presets[..index].contains(preset),
                "duplicate video preset in configuration"
            );
        }
        Ok(())
    }

    pub fn effective(
        video_generation: bool,
        video_multi_aspect: bool,
        presets: &[Self],
    ) -> Vec<Self> {
        if !video_generation {
            Vec::new()
        } else if !presets.is_empty() {
            presets.to_vec()
        } else if video_multi_aspect {
            Self::V2_MULTI_ASPECT.to_vec()
        } else {
            vec![Self::H3Ref2va768V1]
        }
    }
}
impl VideoSpec {
    pub fn validate(&self) -> Result<()> {
        ensure!(*self == self.preset.spec(), "unsupported video geometry");
        Ok(())
    }
}
