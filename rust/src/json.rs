//! All signed protocol objects must have a single interpretation. In particular,
//! serde_json's default last-value-wins handling of duplicate names is unsuitable.
use crate::Error;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

pub(crate) fn object(bytes: &[u8]) -> Result<Value, Error> {
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = Strict(0)
        .deserialize(&mut parser)
        .map_err(|_| Error::InvalidResponse)?;
    parser.end().map_err(|_| Error::InvalidResponse)?;
    if !value.is_object() {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}

struct Strict(u8);
impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.0 > 24 {
            return Err(de::Error::custom("nesting limit"));
        }
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a protocol value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(v) = a.next_element_seed(Strict(self.0 + 1))? {
            values.push(v);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Value, M::Error> {
        let mut values = Map::new();
        while let Some(k) = m.next_key::<String>()? {
            if values.contains_key(&k) {
                return Err(de::Error::custom("duplicate name"));
            }
            values.insert(k, m.next_value_seed(Strict(self.0 + 1))?);
        }
        Ok(Value::Object(values))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn single_unambiguous_document() {
        assert!(object(br#"{"a":[{"k":3,"\u006b":1}]}"#).is_err());
        assert!(object(br#"{}{}"#).is_err());
        assert!(
            object(format!("{{\"a\":{}0{}}}", "[".repeat(26), "]".repeat(26)).as_bytes()).is_err()
        );
    }
}
