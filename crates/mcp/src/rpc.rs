//! Just enough JSON-RPC 2.0 for MCP: classify one incoming message and build answers.

use serde_json::{json, Map, Value};

/// The body is not JSON.
pub const PARSE_ERROR: i64 = -32700;
/// The body is JSON but not a usable request.
pub const INVALID_REQUEST: i64 = -32600;
/// No such method.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// The method exists but its parameters are wrong.
pub const INVALID_PARAMS: i64 = -32602;

/// One incoming message.
#[derive(Debug, PartialEq)]
pub enum Incoming {
    /// Has an id: wants an answer.
    Request {
        /// Echoed back verbatim.
        id: Value,
        /// Method name.
        method: String,
        /// Parameters, `null` when absent.
        params: Value,
    },
    /// A method with no id: acknowledged, never answered.
    Notification,
    /// An answer to something this server never asked.
    Response,
    /// Not a usable message.
    Invalid(&'static str),
}

/// Classify a parsed body. Batches are not supported (MCP dropped them in
/// 2025-06-18), so an array is invalid.
pub fn classify(doc: &Value) -> Incoming {
    let Some(obj) = doc.as_object() else {
        return Incoming::Invalid("expected one JSON-RPC message, batches are not supported");
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Incoming::Invalid("jsonrpc must be \"2.0\"");
    }
    let Some(method) = obj.get("method") else {
        let answers = obj.contains_key("result") || obj.contains_key("error");
        return if answers && obj.contains_key("id") { Incoming::Response } else { Incoming::Invalid("missing method") };
    };
    let Some(method) = method.as_str() else {
        return Incoming::Invalid("method must be a string");
    };
    match obj.get("id") {
        None => Incoming::Notification,
        Some(id @ (Value::String(_) | Value::Number(_))) => Incoming::Request {
            id: id.clone(),
            method: method.to_owned(),
            params: obj.get("params").cloned().unwrap_or(Value::Null),
        },
        Some(_) => Incoming::Invalid("id must be a string or a number"),
    }
}

/// A success answer.
pub fn success(id: &Value, result: Value) -> Value {
    Value::Object(Map::from_iter([
        ("jsonrpc".to_owned(), Value::from("2.0")),
        ("id".to_owned(), id.clone()),
        ("result".to_owned(), result),
    ]))
}

/// An error answer.
pub fn failure(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_notifications_and_answers_are_told_apart() {
        let req = classify(&json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" }));
        assert_eq!(req, Incoming::Request { id: json!(7), method: "ping".into(), params: Value::Null });
        let req = classify(&json!({ "jsonrpc": "2.0", "id": "x", "method": "tools/call", "params": { "name": "a" } }));
        assert!(matches!(req, Incoming::Request { ref id, .. } if id == "x"));
        assert_eq!(classify(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), Incoming::Notification);
        assert_eq!(classify(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} })), Incoming::Response);
        assert_eq!(classify(&json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": 1, "message": "m" } })), Incoming::Response);
    }

    #[test]
    fn anything_else_is_invalid() {
        for bad in [
            json!([]),
            json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]),
            json!("ping"),
            json!(null),
            json!({}),
            json!({ "id": 1, "method": "ping" }),
            json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": 5 }),
            json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": { "a": 1 }, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "id": true, "method": "ping" }),
            json!({ "jsonrpc": "2.0", "result": {} }),
        ] {
            assert!(matches!(classify(&bad), Incoming::Invalid(_)), "{bad}");
        }
    }
}
