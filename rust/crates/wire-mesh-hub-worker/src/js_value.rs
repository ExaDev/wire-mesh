//! CBOR values as the JavaScript values the TypeScript codec decodes them to, which is the form a socket's attachment is kept in: byte strings are `Uint8Array`s, maps keyed by text are plain objects, other maps are `Map`s, and an integer a JavaScript number cannot hold exactly is a `BigInt`.

use wire_mesh_kernel::wire::value::{CanonicalMap, CborValue, MAX_NESTING};
use worker::js_sys::{Array, Map, Number, Object, Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};

/// An assignment to this key of a plain object changes the object's prototype instead of adding an entry.
const PROTOTYPE_KEY: &str = "__proto__";

/// The JavaScript form of `value`.
///
/// # Errors
///
/// Whatever the runtime throws, which assigning to a new plain object does not make it do.
pub fn to_js(value: &CborValue) -> Result<JsValue, JsValue> {
    Ok(match value {
        CborValue::Null => JsValue::NULL,
        CborValue::Bool(value) => JsValue::from(*value),
        CborValue::Int(value) => {
            if value.unsigned_abs() <= Number::MAX_SAFE_INTEGER as u64 {
                JsValue::from(*value as f64)
            } else {
                JsValue::from(*value)
            }
        }
        CborValue::UInt(value) => {
            if *value <= Number::MAX_SAFE_INTEGER as u64 {
                JsValue::from(*value as f64)
            } else {
                JsValue::from(*value)
            }
        }
        CborValue::Bytes(bytes) => Uint8Array::from(bytes.as_slice()).into(),
        CborValue::Text(text) => JsValue::from(text),
        CborValue::Array(items) => {
            let array = Array::new();
            for item in items {
                array.push(&to_js(item)?);
            }
            array.into()
        }
        CborValue::Map(entries) => {
            let plain = entries
                .iter()
                .all(|(key, _)| matches!(key, CborValue::Text(key) if key != PROTOTYPE_KEY));
            if plain {
                let object = Object::new();
                for (key, value) in entries.iter() {
                    Reflect::set(&object, &to_js(key)?, &to_js(value)?)?;
                }
                object.into()
            } else {
                let map = Map::new();
                for (key, value) in entries.iter() {
                    map.set(&to_js(key)?, &to_js(value)?);
                }
                map.into()
            }
        }
    })
}

/// The value whose JavaScript form is `value`, or `None` when no value has that form.
#[must_use]
pub fn from_js(value: &JsValue) -> Option<CborValue> {
    nested_from_js(value, MAX_NESTING)
}

/// Reads one value that may open `levels` more arrays or maps, as many as a frame may.
fn nested_from_js(value: &JsValue, levels: usize) -> Option<CborValue> {
    if value.is_null() {
        return Some(CborValue::Null);
    }
    if let Some(value) = value.as_bool() {
        return Some(CborValue::Bool(value));
    }
    if let Some(value) = value.as_f64() {
        if !Number::is_safe_integer(&JsValue::from(value)) {
            return None;
        }
        // A safe integer is exact in both types.
        return Some(if value < 0.0 {
            CborValue::Int(value as i64)
        } else {
            CborValue::UInt(value as u64)
        });
    }
    if let Some(value) = value.as_string() {
        return Some(CborValue::Text(value));
    }
    if value.is_bigint() {
        return u64::try_from(value.clone())
            .map(CborValue::UInt)
            .or_else(|_| i64::try_from(value.clone()).map(CborValue::Int))
            .ok();
    }
    if let Some(bytes) = value.dyn_ref::<Uint8Array>() {
        return Some(CborValue::Bytes(bytes.to_vec()));
    }
    let levels = levels.checked_sub(1)?;
    if let Some(items) = value.dyn_ref::<Array>() {
        return items
            .iter()
            .map(|item| nested_from_js(&item, levels))
            .collect::<Option<_>>()
            .map(CborValue::Array);
    }
    let entries = if let Some(map) = value.dyn_ref::<Map>() {
        Array::from(map)
    } else if value.is_object() {
        Object::entries(value.unchecked_ref())
    } else {
        return None;
    };
    let mut map = CanonicalMap::new();
    for entry in entries.iter() {
        let entry = entry.dyn_into::<Array>().ok()?;
        map.insert(
            nested_from_js(&entry.get(0), levels)?,
            nested_from_js(&entry.get(1), levels)?,
        )
        .ok()?;
    }
    Some(CborValue::Map(map))
}
