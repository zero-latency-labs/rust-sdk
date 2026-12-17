//! Test helpers for the JSON contract of the public API: a JSON number is a double to every
//! JavaScript client, so it carries an integer exactly only up to 2^53, and every 64-bit
//! identifier therefore crosses JSON as a decimal string (see [`crate::id::decimal_string_id`]).

use std::fmt::Debug;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The largest integer a JavaScript number represents exactly.
pub const MAX_SAFE_JSON_INTEGER: u64 = (1 << 53) - 1;

/// Asserts that `of(raw)` is a 64-bit identifier on JSON: a decimal string that round-trips
/// exactly at zero, just past the JavaScript-safe range and at `u64::MAX`, and that a JSON
/// number is refused on input.
pub fn assert_decimal_string_id<T>(of: impl Fn(u64) -> T)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    for raw in [0, MAX_SAFE_JSON_INTEGER + 1, u64::MAX] {
        let id = of(raw);
        let json = serde_json::to_string(&id).expect("id serializes");
        assert_eq!(
            json,
            format!("\"{raw}\""),
            "a 64-bit id is a decimal string on JSON"
        );
        assert_eq!(
            serde_json::from_str::<T>(&json).expect("the string reads back"),
            id,
            "the id round-trips exactly"
        );
        assert!(
            serde_json::from_str::<T>(&raw.to_string()).is_err(),
            "a JSON number is not an id (got one for {raw})"
        );
    }
}

/// Asserts that no integer in `value`, a serialized wire payload, lies outside the range a
/// JavaScript number represents exactly. Pair it with fixtures that carry large 64-bit ids
/// (`u64::MAX`, a current aggregated-trade id): a 64-bit id that reaches the wire as a number
/// then fails here, whatever type produced it.
pub fn assert_js_safe_numbers(value: &Value) {
    fn walk(value: &Value, path: &mut Vec<String>) {
        match value {
            Value::Number(n) => {
                let unsafe_magnitude = match (n.as_u64(), n.as_i64()) {
                    (Some(u), _) => u > MAX_SAFE_JSON_INTEGER,
                    (None, Some(i)) => i.unsigned_abs() > MAX_SAFE_JSON_INTEGER,
                    (None, None) => false,
                };
                assert!(
                    !unsafe_magnitude,
                    "JSON number {n} at `{}` exceeds 2^53 and is not exact in JavaScript; a \
                     64-bit identifier must be a decimal string",
                    path.join(".")
                );
            }
            Value::Object(map) => {
                for (key, child) in map {
                    path.push(key.clone());
                    walk(child, path);
                    path.pop();
                }
            }
            Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    path.push(i.to_string());
                    walk(child, path);
                    path.pop();
                }
            }
            _ => {}
        }
    }
    walk(value, &mut Vec::new());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn flags_integers_past_the_javascript_range_by_path() {
        assert_js_safe_numbers(&json!({"time": 1_700_000_000_000u64, "rows": [{"n": -5}]}));
        let hostile = json!({"rows": [{"account_id": u64::MAX}]});
        let err = std::panic::catch_unwind(|| assert_js_safe_numbers(&hostile)).unwrap_err();
        let msg = err.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(msg.contains("rows.0.account_id"), "{msg}");
    }
}
