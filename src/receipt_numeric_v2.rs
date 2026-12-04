//! A versioned structured JSON payload carrier for exact receipt numbers.

use serde_json::{json, Map, Number, Value};

use crate::action_receipt::MAX_ACTION_RECEIPT_PAYLOAD_BYTES;
use crate::budget::{ensure_json_depth, serialize_bounded_json};
use crate::error::{AdapterErrorKind, DactylError};

const VERSION: u64 = 2;
// Every valid source number has at least one JSON byte. The largest growth per
// input byte comes from very short fractional tokens and their bit words.
const MAX_WIRE_BYTES: u64 = (8 * MAX_ACTION_RECEIPT_PAYLOAD_BYTES) as u64;
pub(crate) const MAX_EXACT_NUMERIC_RECEIPT_WIRE_BYTES: usize = 192 * 1024;
const MAX_TRANSPORT_DEPTH: usize = 32;
const MAX_TRANSPORT_CONTAINER_ENTRIES: usize = 4096;

/// Encode a receipt payload as structured JSON paired with exact number words.
/// Numbers become zero placeholders. The word sequence follows array order and
/// UTF-8 byte ordering of object keys. Words carry unsigned decimal, negative
/// decimal, or sixteen lowercase hex digits with the finite IEEE binary64 bits.
/// Use this codec only for a negotiated numeric-payload version. Receipt digest
/// selection, raw request admission and remote support belong to the caller.
pub fn encode_receipt_numeric_payload_v2(payload: &Value) -> Result<Value, DactylError> {
    check_payload(payload)?;
    let mut words = Vec::new();
    let shape = map_numbers(payload, &mut |number| {
        words.push(encode_number(number)?);
        Ok(Number::from(0))
    })?;
    let wire = json!({"version": VERSION, "json": shape, "numbers": words});
    check_wire_size(&wire)?;
    Ok(wire)
}

/// Recover the exact typed JSON numbers from an admitted structured carrier.
/// This function takes a structured value. The receiver owns raw JSON syntax,
/// duplicate-member rejection, request scope and the surrounding protocol pin.
pub fn decode_receipt_numeric_payload_v2(wire: &Value) -> Result<Value, DactylError> {
    let object = wire
        .as_object()
        .filter(|value| value.len() == 3)
        .ok_or_else(invalid_shape)?;
    if object.get("version").and_then(Value::as_u64) != Some(VERSION) {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "receipt_numeric_version_unsupported",
            "unsupported receipt numeric payload version",
        ));
    }
    let shape = object.get("json").ok_or_else(invalid_shape)?;
    let words = object
        .get("numbers")
        .and_then(Value::as_array)
        .ok_or_else(invalid_shape)?;
    if words.len() > MAX_ACTION_RECEIPT_PAYLOAD_BYTES {
        return Err(payload_limit());
    }
    if !words
        .iter()
        .all(|word| word.as_str().is_some_and(|text| text.len() <= 21))
    {
        return Err(invalid_shape());
    }
    let mut words = words.iter();
    ensure_json_depth(shape).map_err(|_| payload_limit())?;
    check_wire_size(wire)?;
    let payload = map_numbers(shape, &mut |placeholder| {
        if placeholder.as_u64() != Some(0) {
            return Err(invalid_shape());
        }
        let word = words
            .next()
            .and_then(Value::as_str)
            .ok_or_else(invalid_shape)?;
        decode_number(word)
    })?;
    if words.next().is_some() {
        return Err(invalid_shape());
    }
    check_payload(&payload)?;
    Ok(payload)
}

pub(crate) fn validate_receipt_numeric_profile_v2(wire: &Value) -> Result<(), DactylError> {
    decode_receipt_numeric_payload_v2(wire)?;
    let shape = wire.get("json").ok_or_else(invalid_shape)?;
    verify_transport_shape(shape, 0)?;
    let words = wire
        .get("numbers")
        .and_then(Value::as_array)
        .ok_or_else(invalid_shape)?;
    if words.len() > MAX_TRANSPORT_CONTAINER_ENTRIES {
        return Err(payload_limit());
    }
    let mut numeric_expansion = 0;
    for word in words {
        let word = word.as_str().ok_or_else(invalid_shape)?;
        // A decoded binary64 value is budgeted at 32 bytes in canonical JSON.
        numeric_expansion += if word.starts_with('f') {
            31
        } else {
            word.len() - 2
        };
    }
    let shape_budget = MAX_ACTION_RECEIPT_PAYLOAD_BYTES
        .checked_sub(numeric_expansion)
        .ok_or_else(payload_limit)?;
    serialize_bounded_json(shape, shape_budget as u64).map_err(|_| payload_limit())?;
    Ok(())
}

fn verify_transport_shape(value: &Value, depth: usize) -> Result<(), DactylError> {
    match value {
        Value::Array(entries) => {
            check_container(depth, entries.len())?;
            for entry in entries {
                verify_transport_shape(entry, depth + 1)?;
            }
        }
        Value::Object(fields) => {
            check_container(depth, fields.len())?;
            for (key, entry) in fields {
                check_transport_text(key)?;
                verify_transport_shape(entry, depth + 1)?;
            }
        }
        Value::String(text) => check_transport_text(text)?,
        _ => {}
    }
    Ok(())
}

fn check_container(depth: usize, entries: usize) -> Result<(), DactylError> {
    if depth >= MAX_TRANSPORT_DEPTH || entries > MAX_TRANSPORT_CONTAINER_ENTRIES {
        return Err(payload_limit());
    }
    Ok(())
}

fn check_transport_text(text: &str) -> Result<(), DactylError> {
    if text.contains('\0') {
        return Err(DactylError::adapter_with_code(
            AdapterErrorKind::Protocol,
            "receipt_payload_text_unsupported",
            "exact numeric receipt profiles reject U+0000",
        ));
    }
    Ok(())
}

fn check_payload(payload: &Value) -> Result<(), DactylError> {
    ensure_json_depth(payload).map_err(|_| payload_limit())?;
    serialize_bounded_json(payload, MAX_ACTION_RECEIPT_PAYLOAD_BYTES as u64)
        .map(|_| ())
        .map_err(|_| payload_limit())
}

fn check_wire_size(wire: &Value) -> Result<(), DactylError> {
    serialize_bounded_json(wire, MAX_WIRE_BYTES)
        .map(|_| ())
        .map_err(|_| payload_limit())
}

fn map_numbers(
    value: &Value,
    replace: &mut impl FnMut(&Number) -> Result<Number, DactylError>,
) -> Result<Value, DactylError> {
    match value {
        Value::Number(number) => replace(number).map(Value::Number),
        Value::Array(values) => values
            .iter()
            .map(|entry| map_numbers(entry, replace))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(fields) => {
            let mut ordered: Vec<_> = fields.iter().collect();
            ordered.sort_unstable_by_key(|(name, _)| *name);
            let mut result = Map::new();
            for (name, field) in ordered {
                result.insert(name.clone(), map_numbers(field, replace)?);
            }
            Ok(Value::Object(result))
        }
        scalar => Ok(scalar.clone()),
    }
}

fn encode_number(number: &Number) -> Result<String, DactylError> {
    if let Some(unsigned) = number.as_u64() {
        return Ok(format!("u{unsigned}"));
    }
    if let Some(signed) = number.as_i64() {
        return Ok(format!("i{signed}"));
    }
    let floating = number.as_f64().ok_or_else(invalid_number)?;
    if Number::from_f64(floating).as_ref() != Some(number) {
        return Err(invalid_number());
    }
    Ok(format!("f{:016x}", floating.to_bits()))
}

fn decode_number(token: &str) -> Result<Number, DactylError> {
    if let Some(digits) = token.strip_prefix('u') {
        let value: u64 = digits.parse().map_err(|_| invalid_number())?;
        return (value.to_string() == digits)
            .then(|| value.into())
            .ok_or_else(invalid_number);
    }
    if let Some(digits) = token.strip_prefix('i') {
        let value: i64 = digits.parse().map_err(|_| invalid_number())?;
        return (value < 0 && value.to_string() == digits)
            .then(|| value.into())
            .ok_or_else(invalid_number);
    }
    if let Some(digits) = token.strip_prefix('f') {
        if digits.len() != 16
            || !digits
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid_number());
        }
        let bits = u64::from_str_radix(digits, 16).map_err(|_| invalid_number())?;
        return Number::from_f64(f64::from_bits(bits)).ok_or_else(invalid_number);
    }
    Err(invalid_number())
}

fn payload_limit() -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Quota,
        "receipt_payload_too_large",
        "receipt numeric payload exceeds its byte or nesting bounds",
    )
}

fn invalid_shape() -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Protocol,
        "receipt_numeric_payload_invalid",
        "receipt numeric payload has an invalid shape or word count",
    )
}

fn invalid_number() -> DactylError {
    DactylError::adapter_with_code(
        AdapterErrorKind::Protocol,
        "receipt_numeric_word_invalid",
        "receipt number has an invalid or unsupported exact representation",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_v2_round_trips_values_through_generic_json() {
        let payload = json!({
            "Ω": "numeric words in a string remain text",
            "z": [f64::MAX, f64::from_bits(1), -0.0f64],
            "a": [0, 1.0f64, u64::MAX, i64::MIN, 9007199254740993u64, null, true]
        });
        let wire = encode_receipt_numeric_payload_v2(&payload).unwrap();
        assert_eq!(wire["version"], 2);
        assert_eq!(wire["json"]["a"], json!([0, 0, 0, 0, 0, null, true]));
        assert_eq!(
            wire["numbers"],
            json!([
                "u0",
                "f3ff0000000000000",
                "u18446744073709551615",
                "i-9223372036854775808",
                "u9007199254740993",
                "f7fefffffffffffff",
                "f0000000000000001",
                "f8000000000000000"
            ])
        );
        let generic: Value = serde_json::from_slice(&serde_json::to_vec(&wire).unwrap()).unwrap();
        let decoded = decode_receipt_numeric_payload_v2(&generic).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(
            decoded["z"][2].as_f64().unwrap().to_bits(),
            (-0.0f64).to_bits()
        );
        let numbers = [0.5f64, 1.0, -0.0, 1e-18, 1e30, 999_999.125];
        for value in numbers {
            let original = json!(value);
            let round = decode_receipt_numeric_payload_v2(
                &encode_receipt_numeric_payload_v2(&original).unwrap(),
            )
            .unwrap();
            assert_eq!(round.as_f64().unwrap().to_bits(), value.to_bits());
        }
    }

    #[test]
    fn numeric_v2_refuses_malformed_and_unbound_words() {
        let cases = [
            (
                json!({"version":1,"json":[0],"numbers":["u0"]}),
                "receipt_numeric_version_unsupported",
            ),
            (
                json!({"version":2,"json":[0],"numbers":[]}),
                "receipt_numeric_payload_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["u3","u4"]}),
                "receipt_numeric_payload_invalid",
            ),
            (
                json!({"version":2,"json":[1],"numbers":["u1"]}),
                "receipt_numeric_payload_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":[["u1"]]}),
                "receipt_numeric_payload_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["u01"]}),
                "receipt_numeric_word_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["i0"]}),
                "receipt_numeric_word_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["u18446744073709551616"]}),
                "receipt_numeric_word_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["f7ff0000000000000"]}),
                "receipt_numeric_word_invalid",
            ),
            (
                json!({"version":2,"json":[0],"numbers":["f7FEFFFFFFFFFFFFF"]}),
                "receipt_numeric_word_invalid",
            ),
        ];
        for (wire, code) in cases {
            assert_eq!(
                decode_receipt_numeric_payload_v2(&wire)
                    .unwrap_err()
                    .adapter_code(),
                Some(code)
            );
        }
    }

    #[test]
    fn numeric_v2_keeps_receipt_payload_bounds() {
        let oversized = Value::String("a".repeat(MAX_ACTION_RECEIPT_PAYLOAD_BYTES));
        assert_eq!(
            encode_receipt_numeric_payload_v2(&oversized)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_payload_too_large")
        );
        let excessively_nested = (0..128).fold(Value::Null, |value, _| json!([value]));
        let malformed = json!({"version":2,"json":excessively_nested,"numbers":[]});
        assert_eq!(
            decode_receipt_numeric_payload_v2(&malformed)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_payload_too_large")
        );
        let many_numbers = Value::Array(vec![json!(0.0f64); 15_000]);
        let wire = encode_receipt_numeric_payload_v2(&many_numbers).unwrap();
        assert_eq!(
            decode_receipt_numeric_payload_v2(&wire).unwrap(),
            many_numbers
        );
    }

    #[test]
    fn numeric_profile_binds_transport_budget_and_text_domain() {
        let admissible = json!(vec![1.0f64; 1_900]);
        let wire = encode_receipt_numeric_payload_v2(&admissible).unwrap();
        validate_receipt_numeric_profile_v2(&wire).unwrap();

        let over_budget = json!(vec![1.0f64; 2_000]);
        let wire = encode_receipt_numeric_payload_v2(&over_budget).unwrap();
        assert_eq!(
            validate_receipt_numeric_profile_v2(&wire)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_payload_too_large")
        );

        let deeply_nested = (0..33).fold(Value::Null, |entry, _| json!([entry]));
        let wire = encode_receipt_numeric_payload_v2(&deeply_nested).unwrap();
        assert_eq!(
            validate_receipt_numeric_profile_v2(&wire)
                .unwrap_err()
                .adapter_code(),
            Some("receipt_payload_too_large")
        );

        for payload in [json!({"a": "x\0y"}), json!({"x\0y": "a"})] {
            let wire = encode_receipt_numeric_payload_v2(&payload).unwrap();
            assert_eq!(
                validate_receipt_numeric_profile_v2(&wire)
                    .unwrap_err()
                    .adapter_code(),
                Some("receipt_payload_text_unsupported")
            );
        }
    }
}
