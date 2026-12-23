use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use axiom_pool_protocol::{
    strict,
    types::{Binding, Input, Usage},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct ContextBudgetExceeded;
impl std::fmt::Display for ContextBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("context budget exceeded")
    }
}
impl std::error::Error for ContextBudgetExceeded {}

#[derive(Debug)]
pub struct EngineRequestError(pub &'static str);
impl std::fmt::Display for EngineRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for EngineRequestError {}

#[derive(Debug)]
pub struct ChatCancelled;
impl std::fmt::Display for ChatCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("chat request cancelled")
    }
}
impl std::error::Error for ChatCancelled {}

#[derive(Clone)]
pub struct Job {
    pub engine_id: String,
    pub binding: Binding,
    pub cache_salt: String,
}
pub enum Event {
    Text(String),
    Reasoning(String),
    ImageProgress(u64),
    VideoProgress(u64),
    Video(Vec<u8>),
    Image(Vec<u8>, u32, u32),
    ToolCall(axiom_pool_protocol::tools::ToolCall),
}
#[derive(Debug)]
pub struct Completed {
    pub usage: Usage,
    pub finish_reason: String,
}

fn chat_messages(messages: &[axiom_pool_protocol::types::Message]) -> Vec<Value> {
    messages
        .iter()
        .map(|message| {
            let mut value =
                if message.images.is_empty() {
                    json!({"role":message.role,"content":message.content})
                } else {
                    let mut content = vec![json!({"type":"text","text":message.content})];
                    content.extend(message.images.iter().map(
                        |image| json!({"type":"image_url","image_url":{"url":image.data_url()}}),
                    ));
                    json!({"role":message.role,"content":content})
                };
            if !message.tool_calls.is_empty() {
                value["tool_calls"] = json!(message.tool_calls);
            }
            if let Some(id) = &message.tool_call_id {
                value["tool_call_id"] = json!(id);
            }
            value
        })
        .collect()
}
fn chat_template(effort: &str) -> Result<Value> {
    ensure!(
        axiom_pool_protocol::types::REASONING_EFFORTS.contains(&effort),
        "unsupported reasoning template"
    );
    if effort == "none" {
        Ok(json!({"reasoning_effort":"medium","enable_thinking":false}))
    } else {
        Ok(json!({"reasoning_effort":"medium"}))
    }
}

#[cfg(all(test, feature = "test-fixture"))]
mod vision_contract_tests {
    use super::*;
    #[test]
    fn tool_history_and_thinking_modes_keep_the_exact_template_inputs() {
        let mut assistant = axiom_pool_protocol::types::Message::text("assistant", "");
        assistant.tool_calls = vec![axiom_pool_protocol::tools::ToolCall {
            id: "call_one".into(),
            kind: "function".into(),
            function: axiom_pool_protocol::tools::FunctionCall {
                name: "generate".into(),
                arguments: "{}".into(),
            },
        }];
        let mut result = axiom_pool_protocol::types::Message::text("tool", "created");
        result.tool_call_id = Some("call_one".into());
        let values = chat_messages(&[assistant, result]);
        assert_eq!(values[0]["tool_calls"][0]["id"], "call_one");
        assert_eq!(values[1]["tool_call_id"], "call_one");
        assert!(
            chat_template("medium")
                .unwrap()
                .get("enable_thinking")
                .is_none()
        );
        assert_eq!(chat_template("none").unwrap()["enable_thinking"], false);
        assert!(chat_template("low").is_err());
    }
    #[test]
    fn inline_images_use_multimodal_content_without_an_external_url() {
        let image = axiom_pool_protocol::test_support::Fixture::new().image();
        let messages = vec![axiom_pool_protocol::types::Message {
            tool_calls: vec![],
            tool_call_id: None,
            role: "user".into(),
            content: "private question".into(),
            images: vec![image.clone()],
        }];
        let converted = chat_messages(&messages);
        assert_eq!(
            converted[0]["content"][0],
            json!({"type":"text","text":"private question"})
        );
        assert_eq!(
            converted[0]["content"][1],
            json!({"type":"image_url","image_url":{"url":image.data_url()}})
        );
        assert!(converted[0].get("images").is_none());
        let legacy = chat_messages(&[axiom_pool_protocol::types::Message::text("user", "hello")]);
        assert_eq!(legacy, vec![json!({"role":"user","content":"hello"})]);
    }
}
#[async_trait]
pub trait Engine: Send + Sync {
    fn isolated_media(&self) -> bool {
        false
    }
    /// Verify that a backing chat server is still responsive after a per-request error or cancel.
    async fn verify_chat_healthy(&self) -> Result<bool> {
        Ok(true)
    }
    /// Validation may tokenize, but must never enqueue generation or GPU work.
    async fn preflight(
        &self,
        _input: &Input,
        limits: &axiom_pool_protocol::types::Limits,
    ) -> Result<u32> {
        Ok(u32::try_from(limits.context_tokens)?)
    }
    async fn run(&self, job: &Job, input: Input, events: mpsc::Sender<Event>) -> Result<Completed>;
    async fn run_with_cancel(
        &self,
        job: &Job,
        input: Input,
        events: mpsc::Sender<Event>,
        _cancel: CancellationToken,
    ) -> Result<Completed> {
        self.run(job, input, events).await
    }
}
// Each image future owns its ID through drain. Reopening an engine starts a
// fresh 192-bit namespace, and no completion or cancellation recycles a suffix.
struct ImageIds {
    namespace: [u8; 24],
    sequence: AtomicU64,
}
impl ImageIds {
    fn new() -> Self {
        Self {
            namespace: rand::random(),
            sequence: AtomicU64::new(0),
        }
    }
    fn next(&self) -> Result<String> {
        let n = self
            .sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| anyhow::anyhow!("image job sequence exhausted"))?;
        Ok(format!("{}{:016x}", hex::encode(self.namespace), n))
    }
}

#[cfg(test)]
mod image_id_tests {
    use super::*;

    #[test]
    fn concurrent_image_ids_have_constant_storage_and_never_wrap() {
        let ids = ImageIds::new();
        let all = std::thread::scope(|scope| {
            let tasks: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| (0..8200).map(|_| ids.next().unwrap()).collect::<Vec<_>>()))
                .collect();
            tasks
                .into_iter()
                .flat_map(|task| task.join().unwrap())
                .collect::<std::collections::HashSet<_>>()
        });
        assert_eq!(all.len(), 65600);
        assert!(
            all.iter()
                .all(|id| axiom_pool_protocol::hex_bytes(id, 32).is_ok())
        );
        assert_eq!(std::mem::size_of_val(&ids), 32);
        assert!(!all.contains(&ImageIds::new().next().unwrap()));
        ids.sequence.store(u64::MAX, Ordering::Relaxed);
        assert!(ids.next().is_err());
        assert!(ids.next().is_err());
    }

    #[tokio::test]
    async fn cancellation_does_not_recycle_an_image_id() {
        let ids = std::sync::Arc::new(ImageIds::new());
        let task_ids = ids.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let id = task_ids.next().unwrap();
            sender.send(id.clone()).unwrap();
            std::future::pending::<()>().await;
            id
        });
        let first = receiver.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_ne!(ids.next().unwrap(), first);
    }
}

pub struct PrivateEngines {
    http: reqwest::Client,
    llm_origin: Option<String>,
    video_origin: Option<String>,
    image_origin: Option<String>,
    quality_images: bool,
    model: Option<String>,
    image_ids: ImageIds,
}
pub async fn bounded_json(mut response: reqwest::Response, limit: usize) -> Result<Value> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "engine response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    strict::decode(&bytes)
}
/// The image payload is one validated operation, distinct from execution ownership.
struct ImageRequest {
    prompt: String,
    references: Vec<axiom_pool_protocol::vision::InlineImage>,
    uncensored: bool,
    width: u32,
    height: u32,
    steps: u32,
    seed: u32,
}

impl PrivateEngines {
    pub fn new(
        llm_origin: Option<String>,
        image_origin: Option<String>,
        model: Option<String>,
        video_origin: Option<String>,
    ) -> Result<Self> {
        for origin in llm_origin.iter().chain(&image_origin).chain(&video_origin) {
            let url = url::Url::parse(origin)?;
            ensure!(
                url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
                    && url.origin().ascii_serialization() == *origin,
                "engine must use isolated loopback"
            );
        }
        ensure!(
            llm_origin.is_some() == model.is_some()
                && model
                    .as_ref()
                    .is_none_or(|m| !m.is_empty() && m.len() <= 128),
            "invalid engine model"
        );
        Ok(Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(600))
                .build()?,
            llm_origin,
            video_origin,
            image_origin,
            quality_images: false,
            model,
            image_ids: ImageIds::new(),
        })
    }

    /// Match the image recipe selected by the measured engine configuration.
    pub fn with_image_profile(mut self, profile: &str) -> Result<Self> {
        self.quality_images = match profile {
            "legacy" => false,
            "media-v3" => true,
            _ => anyhow::bail!("unknown Comfy image profile"),
        };
        Ok(self)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn chat(
        &self,
        job: &Job,
        messages: Vec<axiom_pool_protocol::types::Message>,
        max_tokens: u64,
        effort: String,
        tools: Vec<Value>,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<Completed> {
        axiom_pool_protocol::tools::definitions(&tools)
            .map_err(|_| EngineRequestError("invalid tool definitions"))?;
        let template = chat_template(&effort)
            .map_err(|_| EngineRequestError("unsupported reasoning template"))?;
        let input_image_pixels: u64 = messages
            .iter()
            .flat_map(|m| &m.images)
            .map(|i| i.pixels())
            .sum();
        let messages = chat_messages(&messages);
        let llm_origin = self
            .llm_origin
            .as_deref()
            .ok_or(EngineRequestError("chat engine unavailable"))?;
        let token_response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ChatCancelled.into()),
            res = self
                .http
                .post(format!("{llm_origin}/tokenize"))
                .json(&json!({
                    "model": self.model,
                    "messages": messages,
                    "add_generation_prompt": true,
                    "chat_template_kwargs": template,
                    "tools": tools
                }))
                .send() => res,
        }
        .map_err(|_| EngineRequestError("chat tokenize request failed"))?
        .error_for_status()
        .map_err(|_| EngineRequestError("chat tokenize status failed"))?;
        let tokenized = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ChatCancelled.into()),
            res = bounded_json(token_response, 4 * 1024 * 1024) => res,
        }
        .map_err(|_| EngineRequestError("chat tokenize response failed"))?;
        let count = tokenized["count"]
            .as_u64()
            .ok_or(EngineRequestError("token count missing"))?;
        if !count
            .checked_add(max_tokens)
            .is_some_and(|v| v <= job.binding.limits.context_tokens)
        {
            return Err(ContextBudgetExceeded.into());
        }
        let mut body = json!({"model":self.model,"messages":messages,"max_tokens":max_tokens,"reasoning_effort":"medium","chat_template_kwargs":template,"parallel_tool_calls":false,"stream":true,"stream_options":{"include_usage":true},"cache_salt":job.cache_salt});
        if !tools.is_empty() {
            body["tools"] = json!(tools);
            body["tool_choice"] = json!("auto");
        }
        let response = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ChatCancelled.into()),
            res = self
                .http
                .post(format!("{llm_origin}/v1/chat/completions"))
                .header("X-Request-Id", &job.engine_id)
                .json(&body)
                .send() => res,
        }
        .map_err(|_| EngineRequestError("chat completion request failed"))?
        .error_for_status()
        .map_err(|_| EngineRequestError("chat completion error status"))?;
        ensure!(
            response
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
                == Some(job.engine_id.as_str()),
            "engine request identity missing"
        );
        let mut stream = response.bytes_stream();
        let mut pending = Zeroizing::new(Vec::new());
        let mut total = 0usize;
        let mut done = false;
        let mut finish = None;
        let mut usage = None;
        let mut identity = None;
        let mut tool_stream = crate::tool_stream::ToolStream::default();
        loop {
            let chunk = tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ChatCancelled.into()),
                next = stream.next() => match next {
                    Some(chunk) => chunk,
                    None => break,
                },
            }
            .map_err(|_| EngineRequestError("chat stream read failed"))?;
            total += chunk.len();
            if !(total <= job.binding.limits.output_bytes as usize
                && pending.len() + chunk.len() <= 2 * 1024 * 1024)
            {
                return Err(EngineRequestError("engine stream limit").into());
            }
            pending.extend_from_slice(&chunk);
            while let Some(end) = pending.iter().position(|b| *b == b'\n') {
                let line = Zeroizing::new(pending.drain(..=end).collect::<Vec<_>>());
                let line = std::str::from_utf8(&line)
                    .map_err(|_| EngineRequestError("invalid UTF-8 in SSE"))?
                    .trim();
                if line.is_empty() || line.starts_with(':') {
                    continue;
                }
                let data = line
                    .strip_prefix("data:")
                    .ok_or(EngineRequestError("invalid SSE"))?
                    .trim();
                ensure!(!done, "engine suffix after completion");
                if data == "[DONE]" {
                    if !(finish.is_some() && usage.is_some()) {
                        return Err(EngineRequestError("engine terminal missing").into());
                    }
                    done = true;
                    continue;
                }
                let value: Value = strict::decode(data.as_bytes())
                    .map_err(|_| EngineRequestError("invalid SSE JSON"))?;
                let id = value["id"]
                    .as_str()
                    .context("engine response identity missing")?;
                ensure!(
                    id == format!("chatcmpl-{}", job.engine_id),
                    "wrong engine response identity"
                );
                if let Some(previous) = &identity {
                    ensure!(previous == id, "engine identity changed");
                } else {
                    identity = Some(id.to_owned());
                }
                ensure!(
                    value["model"].as_str() == self.model.as_deref(),
                    "engine model changed"
                );
                if let Some(u) = value.get("usage").filter(|v| !v.is_null()) {
                    let input = u["prompt_tokens"].as_u64().context("invalid usage")?;
                    let output = u["completion_tokens"].as_u64().context("invalid usage")?;
                    ensure!(
                        input == count
                            && output <= max_tokens
                            && input
                                .checked_add(output)
                                .is_some_and(|v| v <= job.binding.limits.context_tokens),
                        "engine usage mismatch"
                    );
                    usage = Some(Usage {
                        input_tokens: input,
                        output_tokens: output,
                        input_image_pixels,
                        cached_input_tokens: optional_count(
                            &u["prompt_tokens_details"],
                            "cached_tokens",
                        )?,
                        reasoning_tokens: optional_count(
                            &u["completion_tokens_details"],
                            "reasoning_tokens",
                        )?,
                        ..Usage::default()
                    });
                }
                let choices = value["choices"]
                    .as_array()
                    .ok_or(EngineRequestError("invalid choices"))?;
                if choices.len() > 1 {
                    return Err(EngineRequestError("multiple choices").into());
                }
                for choice in choices {
                    if !(choice["index"] == 0 && finish.is_none()) {
                        return Err(EngineRequestError("invalid engine choice/order").into());
                    }
                    let delta = &choice["delta"];
                    if let Some(parts) = delta.get("tool_calls").filter(|v| !v.is_null()) {
                        if !(!tools.is_empty() || parts.as_array().is_some_and(Vec::is_empty)) {
                            return Err(EngineRequestError("unrequested tools").into());
                        }
                        tool_stream
                            .push(parts)
                            .map_err(|_| EngineRequestError("malformed tool call delta"))?;
                    }
                    for (field, reasoning) in [("reasoning_content", true), ("content", false)] {
                        if let Some(text) = delta.get(field).filter(|v| !v.is_null()) {
                            let text = text.as_str().ok_or(EngineRequestError("invalid delta"))?;
                            if !text.is_empty() {
                                let event = if reasoning {
                                    Event::Reasoning(text.into())
                                } else {
                                    Event::Text(text.into())
                                };
                                tokio::select! {
                                    biased;
                                    () = cancel.cancelled() => return Err(ChatCancelled.into()),
                                    sent = events.send(event) => {
                                        sent.map_err(|_| EngineRequestError("subscriber closed"))?;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(reason) = choice.get("finish_reason").filter(|v| !v.is_null()) {
                        let reason = reason
                            .as_str()
                            .ok_or(EngineRequestError("invalid finish"))?;
                        if !["stop", "length", "tool_calls"].contains(&reason) {
                            return Err(EngineRequestError("unsupported finish").into());
                        }
                        finish = Some(reason.to_owned());
                    }
                }
            }
        }
        if !(done && pending.iter().all(u8::is_ascii_whitespace)) {
            return Err(EngineRequestError("truncated engine response").into());
        }
        if finish.as_deref() == Some("tool_calls") {
            let calls = tool_stream
                .finish()
                .map_err(|_| EngineRequestError("malformed tool call"))?;
            for call in calls {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ChatCancelled.into()),
                    sent = events.send(Event::ToolCall(call)) => {
                        sent.map_err(|_| EngineRequestError("subscriber closed"))?;
                    }
                }
            }
        }
        Ok(Completed {
            usage: usage.ok_or(EngineRequestError("missing usage"))?,
            finish_reason: finish.ok_or(EngineRequestError("missing finish"))?,
        })
    }

    // Use the same limits before claiming a job and before dispatching it.
    fn validate_image_limits(&self, width: u32, height: u32, steps: u32) -> Result<()> {
        ensure!(
            steps == 8 || (steps == 25 && self.quality_images),
            "unsupported Comfy image step count"
        );
        ensure!(
            u64::from(width) * u64::from(height)
                <= axiom_pool_protocol::vision::MAX_GENERATED_PIXELS,
            "Comfy image limits exceeded"
        );
        Ok(())
    }

    /// Submit one render. Only an answer that names this exact job as refused
    /// proves that nothing was started for it. Any other failure says nothing
    /// about the engine.
    async fn submit_media(
        &self,
        origin: &str,
        token: &str,
        request: &Value,
        id: &str,
        digest: &str,
    ) -> Result<reqwest::Response> {
        let mut response = self
            .http
            .post(format!("{origin}/axiom/v1/generate"))
            .bearer_auth(token)
            .json(request)
            .send()
            .await?;
        if response.status() != reqwest::StatusCode::BAD_REQUEST {
            return Ok(response.error_for_status()?);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            body.extend_from_slice(&chunk);
            ensure!(body.len() <= 1024, "engine refusal limit");
        }
        ensure!(
            strict::decode::<Value>(&body)?
                == json!({"kind": "refused", "job_id": id, "request_sha256": digest}),
            "unconfirmed engine refusal"
        );
        Err(EngineRefused.into())
    }

    async fn image(
        &self,
        request: ImageRequest,
        cancel: CancellationToken,
        events: mpsc::Sender<Event>,
    ) -> Result<Completed> {
        let ImageRequest {
            prompt,
            references,
            uncensored,
            width,
            height,
            steps,
            seed,
        } = request;
        let origin = self
            .image_origin
            .as_ref()
            .context("image engine unavailable")?;
        use sha2::{Digest, Sha256};
        self.validate_image_limits(width, height, steps)?;
        let id = self.image_ids.next()?;
        let input_image_pixels: u64 = references.iter().map(|image| image.pixels()).sum();
        let references: Vec<_> = references.into_iter().map(|image| image.data).collect();
        let mut request = json!({"prompt":prompt,"uncensored":uncensored,
            "width":width,"height":height,"steps":steps,"seed":seed,"references":references});
        // Bind the engine result to all parameters and ordered reference bytes.
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(&request)?));
        request["job_id"] = json!(id);
        request["request_sha256"] = json!(digest);
        let token =
            std::env::var("AXIOM_IMAGE_ENGINE_TOKEN").context("private image token unavailable")?;
        let response = self
            .submit_media(origin, &token, &request, &id, &digest)
            .await?;
        let signal = self
            .http
            .post(format!("{origin}/axiom/v1/cancel"))
            .bearer_auth(token)
            .json(&json!({"job_id": id, "request_sha256": digest}))
            .timeout(Duration::from_secs(2));
        let image = drain_media(
            cancel,
            signal,
            read_media_response(
                response,
                &id,
                &digest,
                ResultFormat::Png(width, height),
                u64::from(steps),
                &events,
            ),
        )
        .await?;
        events
            .send(Event::Image(image, width, height))
            .await
            .map_err(|_| anyhow::anyhow!("subscriber closed"))?;
        Ok(Completed {
            usage: Usage {
                image_pixels: u64::from(width) * u64::from(height),
                image_steps: u64::from(steps),
                input_image_pixels,
                ..Usage::default()
            },
            finish_reason: "stop".into(),
        })
    }
    async fn video(
        &self,
        input: Input,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<Completed> {
        let Input::Video {
            prompt,
            references,
            opening_reference_index,
            preset,
            seed,
        } = input
        else {
            anyhow::bail!("expected video input");
        };
        let origin = self
            .video_origin
            .as_ref()
            .context("video engine unavailable")?;
        let input_image_pixels = references.iter().map(|r| r.pixels()).sum();
        let references: Vec<_> = references.into_iter().map(|r| r.data).collect();
        let mut request = json!({"opening_reference_index":opening_reference_index,"preset":preset,
            "prompt":prompt,"references":references,"seed":seed});
        let id = axiom_pool_protocol::random_challenge();
        let digest = axiom_pool_protocol::sha256(serde_json::to_vec(&request)?);
        request["job_id"] = json!(id);
        request["request_sha256"] = json!(digest);
        let token =
            std::env::var("AXIOM_VIDEO_ENGINE_TOKEN").context("private video token unavailable")?;
        let response = self
            .submit_media(origin, &token, &request, &id, &digest)
            .await?;
        let signal = self
            .http
            .post(format!("{origin}/axiom/v1/cancel"))
            .bearer_auth(token)
            .json(&json!({"job_id": id, "request_sha256": digest}))
            .timeout(Duration::from_secs(2));
        let bytes = drain_media(
            cancel,
            signal,
            read_media_response(
                response,
                &id,
                &digest,
                ResultFormat::Mp4(preset.spec()),
                preset.steps(),
                &events,
            ),
        )
        .await?;
        events
            .send(Event::Video(bytes))
            .await
            .map_err(|_| anyhow::anyhow!("subscriber closed"))?;
        Ok(Completed {
            usage: Usage {
                video: Some(preset.spec()),
                input_image_pixels,
                ..Default::default()
            },
            finish_reason: "stop".into(),
        })
    }
}

/// The engine refused the job before it started anything.
#[derive(Debug)]
pub struct EngineRefused;
impl std::fmt::Display for EngineRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("media engine refused the job")
    }
}
impl std::error::Error for EngineRefused {}

/// The render ended early and the engine cleaned up after it.
#[derive(Debug)]
pub struct DrainedRenderError;
impl std::fmt::Display for DrainedRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("media render failed after cleanup")
    }
}
impl std::error::Error for DrainedRenderError {}

#[derive(Clone, Copy)]
enum ResultFormat {
    Png(u32, u32),
    Mp4(axiom_pool_protocol::video::VideoSpec),
}

/// Only a controller-confirmed cancellation or the job's deadline reaches this
/// token. The engine installs its owner before sending headers. A signal (even
/// a 202 response) never releases capacity. Always drain the original,
/// identity-bound stream.
async fn drain_media(
    cancel: CancellationToken,
    signal: reqwest::RequestBuilder,
    read: impl std::future::Future<Output = Result<Vec<u8>>>,
) -> Result<Vec<u8>> {
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => return result,
        () = cancel.cancelled() => {}
    }
    tokio::select! {
        result = &mut read => return result,
        _ = signal.send() => {}
    }
    read.await
}

async fn read_media_response(
    mut response: reqwest::Response,
    id: &str,
    digest: &str,
    format: ResultFormat,
    expected_steps: u64,
    events: &mpsc::Sender<Event>,
) -> Result<Vec<u8>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut pending = Zeroizing::new(Vec::new());
    let (name, limit) = match format {
        ResultFormat::Png(..) => ("image", 28 * 1024 * 1024),
        ResultFormat::Mp4(_) => ("video", 64 * 1024 * 1024),
    };
    let mut received = 0usize;
    let mut image = None;
    let mut drained_error = false;
    let mut completed_steps = 0;
    while let Some(chunk) = response.chunk().await? {
        received += chunk.len();
        ensure!(received <= limit, "image response limit");
        for fragment in chunk.split_inclusive(|byte| *byte == b'\n') {
            pending.extend_from_slice(fragment);
            if fragment.last() != Some(&b'\n') {
                continue;
            }
            if pending.len() == 1 {
                pending.clear();
                continue;
            }
            let value: Value = strict::decode(&pending[..pending.len() - 1])?;
            pending.clear();
            ensure!(
                !drained_error
                    && image.is_none()
                    && value["job_id"] == id
                    && value["request_sha256"] == digest,
                "image job owner differs"
            );
            match value["kind"].as_str() {
                Some("progress") => {
                    let current = value["value"].as_u64().context("invalid image progress")?;
                    ensure!(
                        value["max"] == expected_steps
                            && current <= expected_steps
                            && current >= completed_steps,
                        "invalid image progress"
                    );
                    completed_steps = current;
                    events
                        .send(match format {
                            ResultFormat::Png(..) => Event::ImageProgress(current),
                            ResultFormat::Mp4(_) => Event::VideoProgress(current),
                        })
                        .await
                        .map_err(|_| anyhow::anyhow!("subscriber closed"))?;
                }
                Some("drained_error") => drained_error = true,
                Some("result") => {
                    let raw = STANDARD.decode(
                        value[format!("{name}_base64")]
                            .as_str()
                            .context("missing image bytes")?,
                    )?;
                    ensure!(
                        value[format!("{name}_sha256")] == axiom_pool_protocol::sha256(&raw),
                        "media digest mismatch"
                    );
                    match format {
                        ResultFormat::Png(width, height) => {
                            axiom_pool_protocol::vision::validate_generated_png(
                                &raw, width, height,
                            )?
                        }
                        ResultFormat::Mp4(spec) => crate::video::validate_mp4(&raw, spec).await?,
                    }
                    image = Some(raw);
                }
                _ => anyhow::bail!("Comfy image execution failed"),
            }
        }
    }
    ensure!(pending.is_empty(), "incomplete image stream");
    if drained_error {
        return Err(DrainedRenderError.into());
    }
    image.context("missing media result")
}

#[cfg(all(test, feature = "test-fixture"))]
mod image_stream_tests {
    use super::*;
    use axum::{Router, body::Body, routing::get};
    use std::{convert::Infallible, sync::Arc};
    use tokio::sync::Mutex;

    #[test]
    fn image_profiles_preserve_legacy_and_pixel_limits() {
        let engines =
            PrivateEngines::new(None, Some("http://127.0.0.1:8080".into()), None, None).unwrap();
        assert!(engines.validate_image_limits(1280, 1280, 8).is_ok());
        assert!(engines.validate_image_limits(1280, 1280, 25).is_err());
        let media = engines.with_image_profile("media-v3").unwrap();
        assert!(media.validate_image_limits(1280, 1280, 25).is_ok());
        assert!(media.validate_image_limits(2048, 2080, 25).is_err());
        assert!(media.with_image_profile("unknown").is_err());
    }

    async fn response() -> (
        mpsc::Sender<Result<Vec<u8>, Infallible>>,
        reqwest::Response,
        tokio::task::JoinHandle<()>,
    ) {
        let (sender, receiver) = mpsc::channel(8);
        let body = Arc::new(Mutex::new(Some(Body::from_stream(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        ))));
        let app = Router::new().route(
            "/",
            get(move || {
                let body = body.clone();
                async move { body.lock().await.take().unwrap() }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();
        (sender, response, server)
    }

    fn line(kind: &str, extra: Value) -> Vec<u8> {
        let mut value = json!({"job_id":"owned", "request_sha256":"bound", "kind":kind});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut raw = serde_json::to_vec(&value).unwrap();
        raw.push(b'\n');
        raw
    }

    #[tokio::test]
    async fn media_cancel_acknowledgement_never_releases_an_undrained_render() {
        let (ack, acknowledged) = tokio::sync::oneshot::channel();
        let tx = Arc::new(Mutex::new(Some(ack)));
        let app = Router::new().route(
            "/cancel",
            axum::routing::post(move || {
                let tx = tx.clone();
                async move {
                    tx.lock().await.take().unwrap().send(()).unwrap();
                    axum::http::StatusCode::ACCEPTED
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/cancel", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let signal = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(url);
        let cancel = CancellationToken::new();
        let (release, drained) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(drain_media(cancel.clone(), signal, async move {
            drained.await.unwrap();
            Err(DrainedRenderError.into())
        }));
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(3), acknowledged)
            .await
            .unwrap()
            .unwrap();
        assert!(!task.is_finished());
        release.send(()).unwrap();
        assert!(task.await.unwrap().unwrap_err().is::<DrainedRenderError>());
        server.abort();
    }

    #[tokio::test]
    async fn progress_crosses_http_chunks_before_the_image_result() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let (body, response, server) = response().await;
        let (events, mut updates) = mpsc::channel(8);
        let read = tokio::spawn(async move {
            read_media_response(
                response,
                "owned",
                "bound",
                ResultFormat::Png(256, 256),
                8,
                &events,
            )
            .await
        });
        let progress = line("progress", json!({"value":2,"max":8}));
        let split = progress.len() / 2;
        body.send(Ok(progress[..split].to_vec())).await.unwrap();
        assert!(updates.try_recv().is_err());
        body.send(Ok(progress[split..].to_vec())).await.unwrap();
        let update = tokio::time::timeout(Duration::from_secs(2), updates.recv())
            .await
            .unwrap();
        assert!(matches!(update, Some(Event::ImageProgress(2))));
        assert!(
            !read.is_finished(),
            "progress must not wait for the image or EOF"
        );
        let raw = include_bytes!("../tests/fixtures/blue-256.png");
        let result = line(
            "result",
            json!({"image_base64":STANDARD.encode(raw),"image_sha256":axiom_pool_protocol::sha256(raw)}),
        );
        body.send(Ok(result)).await.unwrap();
        drop(body);
        assert_eq!(read.await.unwrap().unwrap(), raw);
        server.abort();
    }

    #[tokio::test]
    async fn swapped_reversed_out_of_range_and_truncated_progress_fail() {
        for invalid in [
            line("progress", json!({"value":9,"max":8})),
            line("progress", json!({"value":1,"max":7})),
            line("progress", json!({"value":-1,"max":8})),
            line("progress", json!({"value":2,"max":8,"job_id":"foreign"})),
            line(
                "progress",
                json!({"value":2,"max":8,"request_sha256":"foreign"}),
            ),
            [
                line("progress", json!({"value":4,"max":8})),
                line("progress", json!({"value":2,"max":8})),
            ]
            .concat(),
            b"{\"kind\":\"progress\"}".to_vec(),
        ] {
            let (body, response, server) = response().await;
            let (events, _updates) = mpsc::channel(8);
            body.send(Ok(invalid)).await.unwrap();
            drop(body);
            assert!(
                read_media_response(
                    response,
                    "owned",
                    "bound",
                    ResultFormat::Png(256, 256),
                    8,
                    &events
                )
                .await
                .is_err()
            );
            server.abort();
        }
    }
}

fn optional_count(value: &Value, name: &str) -> Result<u64> {
    ensure!(
        value.is_null() || value.is_object(),
        "invalid engine token details"
    );
    match value.get(name) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value.as_u64().context("invalid engine token detail"),
    }
}
#[async_trait]
impl Engine for PrivateEngines {
    fn isolated_media(&self) -> bool {
        self.video_origin.is_some() && self.llm_origin.is_none()
    }
    async fn verify_chat_healthy(&self) -> Result<bool> {
        let Some(origin) = self.llm_origin.as_deref() else {
            return Ok(true);
        };
        let Ok(response) = self
            .http
            .get(format!("{origin}/health"))
            .timeout(Duration::from_secs(5))
            .send()
            .await
        else {
            return Ok(false);
        };
        Ok(response.status().is_success())
    }
    async fn preflight(
        &self,
        input: &Input,
        limits: &axiom_pool_protocol::types::Limits,
    ) -> Result<u32> {
        match input {
            Input::Chat {
                messages,
                max_tokens,
                reasoning_effort,
                tools,
            } => {
                let template = chat_template(reasoning_effort)?;
                let messages = chat_messages(messages);
                let response=self.http.post(format!("{}/tokenize",self.llm_origin.as_deref().context("chat engine unavailable")?)).timeout(Duration::from_secs(30)).json(&json!({"model":self.model,"messages":messages,"add_generation_prompt":true,"tools":tools,"chat_template_kwargs":template})).send().await?.error_for_status()?;
                let count = bounded_json(response, 4 * 1024 * 1024).await?["count"]
                    .as_u64()
                    .context("token count missing")?;
                if !count
                    .checked_add(*max_tokens)
                    .is_some_and(|v| v <= limits.context_tokens)
                {
                    return Err(ContextBudgetExceeded.into());
                }
                Ok(u32::try_from(count + *max_tokens)?)
            }
            Input::Video { .. } => {
                ensure!(self.video_origin.is_some(), "video engine unavailable");
                Ok(1)
            }
            Input::Image {
                steps,
                width,
                height,
                ..
            } => {
                ensure!(self.image_origin.is_some(), "image engine unavailable");
                self.validate_image_limits(*width, *height, *steps)?;
                if self.video_origin.is_some() {
                    Ok(1)
                } else {
                    Ok(u32::try_from(limits.context_tokens)?)
                }
            }
        }
    }
    async fn run(&self, job: &Job, input: Input, events: mpsc::Sender<Event>) -> Result<Completed> {
        self.run_with_cancel(job, input, events, CancellationToken::new())
            .await
    }
    async fn run_with_cancel(
        &self,
        job: &Job,
        input: Input,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<Completed> {
        match input {
            Input::Chat {
                messages,
                max_tokens,
                reasoning_effort,
                tools,
            } => {
                self.chat(
                    job,
                    messages,
                    max_tokens,
                    reasoning_effort,
                    tools,
                    events,
                    cancel,
                )
                .await
            }
            video @ Input::Video { .. } => self.video(video, events, cancel).await,
            Input::Image {
                prompt,
                references,
                uncensored,
                width,
                height,
                steps,
                seed,
            } => {
                self.image(
                    ImageRequest {
                        prompt,
                        references,
                        uncensored,
                        width,
                        height,
                        steps,
                        seed,
                    },
                    cancel,
                    events,
                )
                .await
            }
        }
    }
}

#[cfg(all(test, feature = "test-fixture"))]
mod chat_contract_tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::HeaderValue,
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize},
    };

    async fn mock_llm(
        healthy: Arc<AtomicBool>,
        mode: &'static str,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let count = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route(
                "/health",
                get({
                    let healthy = healthy.clone();
                    move || {
                        let healthy = healthy.clone();
                        async move {
                            if healthy.load(Ordering::SeqCst) {
                                axum::http::StatusCode::OK
                            } else {
                                axum::http::StatusCode::SERVICE_UNAVAILABLE
                            }
                        }
                    }
                }),
            )
            .route(
                "/tokenize",
                post(move || async move { axum::Json(json!({"count": 100})) }),
            )
            .route(
                "/v1/chat/completions",
                post({
                    let count = count.clone();
                    move |headers: axum::http::HeaderMap| {
                        let count = count.clone();
                        async move {
                            count.fetch_add(1, Ordering::SeqCst);
                            let req_id = headers
                                .get("x-request-id")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("missing")
                                .to_owned();
                            let body = match mode {
                                "malformed_tool" => {
                                    let c1 = format!("data: {}\n\n", json!({
                                        "id": format!("chatcmpl-{req_id}"),
                                        "model": "example",
                                        "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "id": "call_1", "type": "function", "function": {"name": "gen", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}],
                                    }));
                                    let c2 = format!("data: {}\n\ndata: [DONE]\n\n", json!({
                                        "id": format!("chatcmpl-{req_id}"),
                                        "model": "example",
                                        "choices": [],
                                        "usage": {"prompt_tokens": 100, "completion_tokens": 5}
                                    }));
                                    Body::from(format!("{c1}{c2}"))
                                }
                                "success" => Body::from(format!("data: {}\n\ndata: [DONE]\n\n", json!({
                                    "id": format!("chatcmpl-{req_id}"),
                                    "model":"example",
                                    "choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":"stop"}],
                                    "usage":{"prompt_tokens":100,"completion_tokens":1}
                                }))),
                                "wrong_id" => {
                                    let c1 = format!("data: {}\n\ndata: [DONE]\n\n", json!({
                                        "id": "chatcmpl-tampered",
                                        "model": "example",
                                        "choices": [{"index": 0, "delta": {"content": "hi"}, "finish_reason": "stop"}],
                                        "usage": {"prompt_tokens": 100, "completion_tokens": 1}
                                    }));
                                    Body::from(c1)
                                }
                                "slow_stream" => {
                                    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, std::io::Error>>(4);
                                    let first = format!("data: {}\n\n", json!({
                                        "id": format!("chatcmpl-{req_id}"),
                                        "model": "example",
                                        "choices": [{"index": 0, "delta": {"content": "partial"}}]
                                    }));
                                    tokio::spawn(async move {
                                        let _ = tx.send(Ok(first.into_bytes())).await;
                                        tokio::time::sleep(Duration::from_secs(30)).await;
                                    });
                                    Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
                                }
                                _ => Body::empty(),
                            };
                            let mut response = Response::new(body);
                            response.headers_mut().insert(
                                "x-request-id",
                                HeaderValue::from_str(&req_id).unwrap(),
                            );
                            response.into_response()
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), server)
    }

    #[tokio::test]
    async fn reasoning_capabilities_match_validation_and_engine_completion() {
        let (origin, server) = mock_llm(Arc::new(AtomicBool::new(true)), "success").await;
        let engine = PrivateEngines::new(Some(origin), None, Some("example".into()), None).unwrap();
        let grant = axiom_pool_protocol::test_support::Fixture::new().grant("chat", crate::now());
        for effort in axiom_pool_protocol::types::REASONING_EFFORTS
            .iter()
            .copied()
            .chain(["high", "low", "other"])
        {
            let input = Input::Chat {
                messages: vec![axiom_pool_protocol::types::Message::text("user", "hi")],
                max_tokens: 10,
                reasoning_effort: effort.into(),
                tools: vec![],
            };
            if matches!(effort, "high" | "low" | "other") {
                assert!(input.validate_reasoning().is_err());
                assert!(input.validate(&grant.binding).is_err());
                assert!(chat_template(effort).is_err());
                continue;
            }
            input.validate(&grant.binding).unwrap();
            let job = Job {
                engine_id: axiom_pool_protocol::random_id(),
                binding: grant.binding.clone(),
                cache_salt: "salt".into(),
            };
            let (tx, _rx) = mpsc::channel(8);
            let result = engine.run(&job, input, tx).await.unwrap();
            assert_eq!(result.finish_reason, "stop");
        }
        server.abort();
    }

    #[tokio::test]
    async fn malformed_tool_call_and_preflight_overflow_preserve_health_while_wrong_id_stays_fatal()
    {
        let healthy = Arc::new(AtomicBool::new(true));
        let (origin, server) = mock_llm(healthy.clone(), "malformed_tool").await;
        let engine = PrivateEngines::new(Some(origin), None, Some("example".into()), None).unwrap();
        let f = axiom_pool_protocol::test_support::Fixture::new();
        let mut grant = f.grant("chat", crate::now());
        grant.binding.limits.context_tokens = 120;
        let overflow_err = engine
            .preflight(
                &Input::Chat {
                    messages: vec![axiom_pool_protocol::types::Message::text("user", "hi")],
                    max_tokens: 30,
                    reasoning_effort: "medium".into(),
                    tools: vec![],
                },
                &grant.binding.limits,
            )
            .await
            .unwrap_err();
        assert!(overflow_err.is::<ContextBudgetExceeded>());

        let job = Job {
            engine_id: axiom_pool_protocol::random_id(),
            binding: grant.binding.clone(),
            cache_salt: "salt".into(),
        };
        let (tx, _rx) = mpsc::channel(8);
        let err = engine
            .run_with_cancel(
                &job,
                Input::Chat {
                    messages: vec![axiom_pool_protocol::types::Message::text("user", "hi")],
                    max_tokens: 10,
                    reasoning_effort: "medium".into(),
                    tools: vec![json!({"type":"function","function":{"name":"gen","parameters":{"type":"object"}}})],
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(err.is::<EngineRequestError>());
        assert!(engine.verify_chat_healthy().await.unwrap());
        healthy.store(false, Ordering::SeqCst);
        assert!(!engine.verify_chat_healthy().await.unwrap());
        server.abort();

        let (origin, server) = mock_llm(Arc::new(AtomicBool::new(true)), "wrong_id").await;
        let engine = PrivateEngines::new(Some(origin), None, Some("example".into()), None).unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let err = engine
            .run_with_cancel(
                &job,
                Input::Chat {
                    messages: vec![axiom_pool_protocol::types::Message::text("user", "hi")],
                    max_tokens: 10,
                    reasoning_effort: "medium".into(),
                    tools: vec![],
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(!err.is::<EngineRequestError>() && !err.is::<ChatCancelled>());
        server.abort();

        let (origin, server) = mock_llm(Arc::new(AtomicBool::new(true)), "slow_stream").await;
        let engine = PrivateEngines::new(Some(origin), None, Some("example".into()), None).unwrap();
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(8);
        let cancel_clone = cancel.clone();
        let handle = tokio::spawn(async move {
            engine
                .run_with_cancel(
                    &job,
                    Input::Chat {
                        messages: vec![axiom_pool_protocol::types::Message::text("user", "hi")],
                        max_tokens: 10,
                        reasoning_effort: "medium".into(),
                        tools: vec![],
                    },
                    tx,
                    cancel_clone,
                )
                .await
        });
        assert!(matches!(rx.recv().await, Some(Event::Text(_))));
        cancel.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(err.is::<ChatCancelled>());
        server.abort();
    }
}
