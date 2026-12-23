#![cfg(feature = "test-fixture")]
use axiom_pool_protocol::{
    test_support::Fixture,
    types::{Input, Message, Operation, Usage},
    vision,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::io::Cursor;

#[test]
fn five_references_and_larger_outputs_require_valid_signed_budgets() {
    let f = Fixture::new();
    let mut grant = f.grant("owner", 1000);
    grant.binding.operation = Operation::Image;
    grant.binding.limits.image_pixels = 1536 * 1536;
    grant.binding.limits.input_image_pixels = 5 * 16 * 16;
    let mut input = Input::Image {
        prompt: "use all five".into(),
        references: vec![f.image(); 5],
        uncensored: true,
        width: 1536,
        height: 1536,
        steps: 8,
        seed: 42,
    };
    grant.binding.limits.validate(1000).unwrap();
    input.validate(&grant.binding).unwrap();
    let usage = Usage {
        image_pixels: 1536 * 1536,
        image_steps: 8,
        input_image_pixels: 5 * 16 * 16,
        ..Usage::default()
    };
    usage.validate(&grant.binding).unwrap();
    grant.binding.limits.input_image_pixels -= 1;
    assert!(input.validate(&grant.binding).is_err());
    assert!(usage.validate(&grant.binding).is_err());
    grant.binding.limits.input_image_pixels += 1;
    if let Input::Image { references, .. } = &mut input {
        references.push(f.image());
    }
    assert!(input.validate(&grant.binding).is_err());
    if let Input::Image { references, .. } = &mut input {
        references.pop();
        references[0].width += 1;
    }
    assert!(input.validate(&grant.binding).is_err());
    grant.binding.limits.image_pixels = vision::MAX_GENERATED_PIXELS + 1;
    assert!(grant.binding.limits.validate(1000).is_err());
}

#[test]
fn legacy_image_wire_omits_empty_references() {
    let input: Input =
        serde_json::from_value(serde_json::json!({"operation":"image", "prompt":"legacy",
        "width":512,"height":512,"steps":8,"seed":42}))
        .unwrap();
    let value = serde_json::to_value(input).unwrap();
    assert!(value.get("references").is_none());
    assert!(value.get("uncensored").is_none());
}

#[test]
fn reference_jpegs_become_png_and_generated_outputs_keep_their_full_size() {
    let raster = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
        1536,
        1536,
        image::Rgb([31, 63, 255]),
    ));
    let mut out = Cursor::new(Vec::new());
    raster.write_to(&mut out, image::ImageFormat::Png).unwrap();
    vision::validate_generated_png(out.get_ref(), 1536, 1536).unwrap();
    assert!(vision::validate_generated_png(out.get_ref(), 1024, 1024).is_err());
    assert!(vision::validate_generated_png(&out.get_ref()[..30], 1536, 1536).is_err());
    let mut jpeg = Cursor::new(Vec::new());
    raster
        .thumbnail(320, 320)
        .write_to(&mut jpeg, image::ImageFormat::Jpeg)
        .unwrap();
    let reference = vision::InlineImage::from_reference_upload(
        "image/jpeg",
        &STANDARD.encode(jpeg.into_inner()),
    )
    .unwrap();
    assert_eq!(reference.mime_type, "image/png");
    assert_eq!(reference.validate().unwrap(), 320 * 320);

    let f = Fixture::new();
    let webp_ref = vision::InlineImage::from_reference_upload_with(
        "image/png",
        &reference.data,
        vision::MAX_REFERENCE_PIXELS,
        vision::ReferenceFormat::Webp,
    )
    .unwrap();
    assert_eq!(webp_ref.mime_type, "image/webp");
    let mut img_grant = f.grant("owner", 1000);
    img_grant.binding.operation = Operation::Image;
    img_grant.binding.limits.image_pixels = 512 * 512;
    img_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    Input::Image {
        prompt: "webp edit".into(),
        references: vec![webp_ref.clone()],
        uncensored: false,
        width: 512,
        height: 512,
        steps: 8,
        seed: 7,
    }
    .validate(&img_grant.binding)
    .unwrap();

    let mut vid_grant = f.grant("owner", 1000);
    vid_grant.binding.operation = Operation::Video;
    vid_grant.binding.limits.video = Some(axiom_pool_protocol::video::VideoPreset::Square5s.spec());
    vid_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    Input::Video {
        prompt: "webp video".into(),
        references: vec![webp_ref.clone()],
        opening_reference_index: Some(0),
        preset: axiom_pool_protocol::video::VideoPreset::Square5s,
        seed: 9,
    }
    .validate(&vid_grant.binding)
    .unwrap();

    let mut chat_grant = f.grant("owner", 1000);
    chat_grant.binding.limits.input_image_pixels = webp_ref.pixels();
    assert!(
        Input::Chat {
            messages: vec![Message {
                role: "user".into(),
                content: "chat must reject webp".into(),
                images: vec![webp_ref],
                tool_calls: vec![],
                tool_call_id: None,
            }],
            max_tokens: 16,
            reasoning_effort: "none".into(),
            tools: vec![],
        }
        .validate(&chat_grant.binding)
        .is_err()
    );
}

#[test]
fn large_chat_image_histories_use_signed_pixel_budgets_not_image_counts() {
    let f = Fixture::new();
    let mut out = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
        1024,
        1024,
        image::Rgb([31, 63, 255]),
    ))
    .write_to(&mut out, image::ImageFormat::Png)
    .unwrap();
    let image =
        vision::InlineImage::from_upload("image/png", &STANDARD.encode(out.into_inner())).unwrap();
    let mut grant = f.grant("owner", 1000);
    grant.binding.limits.context_tokens = 131_072;
    grant.binding.limits.input_image_pixels = 100 * image.pixels();
    let input = Input::Chat {
        messages: (0..10)
            .map(|index| Message {
                role: "user".into(),
                content: format!("batch {index}"),
                images: vec![image.clone(); 10],
                tool_calls: vec![],
                tool_call_id: None,
            })
            .collect(),
        max_tokens: 128,
        reasoning_effort: "medium".into(),
        tools: vec![],
    };
    grant.binding.limits.validate(1000).unwrap();
    input.validate(&grant.binding).unwrap();
    let usage = Usage {
        input_tokens: 102_400,
        input_image_pixels: grant.binding.limits.input_image_pixels,
        ..Usage::default()
    };
    usage.validate(&grant.binding).unwrap();
    grant.binding.limits.input_image_pixels -= 1;
    assert!(input.validate(&grant.binding).is_err());
    assert!(usage.validate(&grant.binding).is_err());
}

#[test]
fn image_and_video_prompts_share_the_rule_of_the_render_engine() {
    let f = Fixture::new();
    let mut image_grant = f.grant("owner", 1000);
    image_grant.binding.operation = Operation::Image;
    let mut video_grant = f.grant("owner", 1000);
    video_grant.binding.operation = Operation::Video;
    let preset = axiom_pool_protocol::video::VideoPreset::Square5s;
    video_grant.binding.limits.video = Some(preset.spec());
    video_grant.binding.limits.input_image_pixels = 16 * 16;
    let image = |prompt: &str| Input::Image {
        prompt: prompt.into(),
        references: vec![],
        uncensored: false,
        width: 256,
        height: 256,
        steps: 8,
        seed: 1,
    };
    let video = |prompt: &str| Input::Video {
        prompt: prompt.into(),
        references: vec![f.image()],
        opening_reference_index: None,
        preset,
        seed: 1,
    };
    // The limit counts bytes, not characters.
    let longest = "é".repeat(4096);
    let accepted = ["a", " a ", "\u{200b}", longest.as_str()];
    // Python treats U+001C to U+001F as blank, and the engine is Python.
    let too_long = format!("{longest}a");
    let refused = [
        "",
        " ",
        "\n\t\u{a0}\u{2003}",
        "\u{1c}\u{1d}\u{1e}\u{1f}",
        too_long.as_str(),
    ];
    for prompt in accepted {
        image(prompt).validate(&image_grant.binding).unwrap();
        video(prompt).validate(&video_grant.binding).unwrap();
    }
    for prompt in refused {
        assert!(
            image(prompt).validate(&image_grant.binding).is_err(),
            "{prompt:?}"
        );
        assert!(
            video(prompt).validate(&video_grant.binding).is_err(),
            "{prompt:?}"
        );
    }
}
