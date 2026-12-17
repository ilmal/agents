//! Bounding what comes back from Attio before it becomes a tool result.
//!
//! The agent's whole conversation rides on a small token budget, so every
//! response is trimmed by structure (which fields survive), by shape (arrays,
//! objects, strings and depth are capped) and by size. Nothing is trimmed by
//! meaning: the agent sees exactly the cut text, and `truncated` says so.

use serde_json::{Value, map::Map};

/// Longest single string that survives trimming.
const MAX_STRING: usize = 300;
/// Longest array that survives trimming.
const MAX_ARRAY: usize = 20;
/// Longest object (by key count) that survives trimming.
const MAX_KEYS: usize = 24;
/// Deepest nesting that survives trimming.
const MAX_DEPTH: usize = 6;

/// At most `n` characters of `s`, on a char boundary.
pub fn clip_str(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Recursively bound a JSON value: deep or oversized parts are cut, never
/// dropped silently at the top level. Key order follows the original.
#[must_use]
pub fn clip(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(s) => {
            if s.chars().count() > MAX_STRING {
                Value::String(format!("{}…", clip_str(s, MAX_STRING)))
            } else {
                value.clone()
            }
        }
        Value::Array(items) if depth >= MAX_DEPTH => {
            Value::String(format!("[…array cut at depth {depth}, {} items]", items.len()))
        }
        Value::Array(items) => {
            let kept: Vec<Value> = items.iter().take(MAX_ARRAY).map(|v| clip(v, depth + 1)).collect();
            if items.len() > MAX_ARRAY {
                let mut kept = kept;
                kept.push(Value::String(format!("…{} more items cut", items.len() - MAX_ARRAY)));
                Value::Array(kept)
            } else {
                Value::Array(kept)
            }
        }
        Value::Object(map) if depth >= MAX_DEPTH => {
            Value::String(format!("{{…object cut at depth {depth}, {} keys}}", map.len()))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (i, (k, v)) in map.iter().enumerate() {
                if i >= MAX_KEYS {
                    out.insert(format!("…{k}"), Value::String("…more keys cut".into()));
                    break;
                }
                out.insert(k.clone(), clip(v, depth + 1));
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

/// Keep only the listed keys of a JSON object, clipping each surviving value.
#[must_use]
pub fn pick(value: &Value, keys: &[&str], max_string: usize) -> Value {
    let Some(map) = value.as_object() else {
        return value.clone();
    };
    let mut out = Map::new();
    for key in keys {
        if let Some(v) = map.get(*key) {
            if let Some(s) = v.as_str() {
                let mut clipped = clip_str(s, max_string);
                if s.chars().count() > max_string {
                    clipped.push('…');
                }
                out.insert((*key).to_owned(), Value::String(clipped));
            } else {
                out.insert((*key).to_owned(), clip(v, 1));
            }
        }
    }
    Value::Object(out)
}
