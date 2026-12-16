use anyhow::{Result, ensure};
use axiom_pool_protocol::tools::{FunctionCall, MAX_ARGUMENTS, MAX_TOOLS, ToolCall};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct ToolStream(BTreeMap<u64, ToolCall>);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    index: u64,
    id: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    function: Option<FunctionDelta>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FunctionDelta {
    name: Option<String>,
    arguments: Option<String>,
}
impl ToolStream {
    pub(crate) fn push(&mut self, value: &Value) -> Result<()> {
        let parts = value
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("invalid tool deltas"))?;
        ensure!(parts.len() <= MAX_TOOLS, "tool delta limit");
        for part in parts {
            let delta: Delta = axiom_pool_protocol::strict::decode(&serde_json::to_vec(part)?)?;
            ensure!(delta.index < MAX_TOOLS as u64, "tool index limit");
            let call = self.0.entry(delta.index).or_insert_with(|| ToolCall {
                id: String::new(),
                kind: "function".into(),
                function: FunctionCall {
                    name: String::new(),
                    arguments: String::new(),
                },
            });
            if let Some(id) = delta.id {
                ensure!(call.id.is_empty() || call.id == id, "tool identity changed");
                call.id = id;
            }
            if let Some(kind) = delta.kind {
                ensure!(kind == "function", "unsupported tool type");
            }
            if let Some(function) = delta.function {
                if let Some(name) = function.name {
                    call.function.name.push_str(&name);
                }
                if let Some(arguments) = function.arguments {
                    call.function.arguments.push_str(&arguments);
                }
            }
            ensure!(
                call.id.len() <= 256
                    && call.function.name.len() <= 64
                    && call.function.arguments.len() <= MAX_ARGUMENTS,
                "tool stream exceeds bounds"
            );
        }
        Ok(())
    }
    pub(crate) fn finish(self) -> Result<Vec<ToolCall>> {
        let mut calls = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        for (index, call) in self.0 {
            ensure!(index == calls.len() as u64, "tool index gap");
            call.validate()?;
            ensure!(ids.insert(call.id.clone()), "duplicate tool identity");
            calls.push(call);
        }
        ensure!(!calls.is_empty(), "tool completion missing calls");
        Ok(calls)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn split_calls_keep_identity_and_arguments() {
        let mut stream = ToolStream::default();
        stream.push(&json!([{"index":0,"id":"call_one","type":"function","function":{"name":"generate","arguments":"{\"prompt\":"}}])).unwrap();
        stream
            .push(&json!([{"index":0,"function":{"arguments":"\"a bird\"}"}}]))
            .unwrap();
        let calls = stream.finish().unwrap();
        assert_eq!(calls[0].function.arguments, "{\"prompt\":\"a bird\"}");
    }
    #[test]
    fn rotation_and_index_gaps_are_rejected() {
        let mut stream = ToolStream::default();
        stream.push(&json!([{"index":0,"id":"first"}])).unwrap();
        assert!(stream.push(&json!([{"index":0,"id":"second"}])).is_err());
        let mut stream = ToolStream::default();
        stream.push(&json!([{"index":1,"id":"call_one","function":{"name":"generate","arguments":"{}"}}])).unwrap();
        assert!(stream.finish().is_err());
    }
}
