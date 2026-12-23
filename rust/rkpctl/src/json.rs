//! Strict JSON reader and ASCII-only string writer.

use std::collections::BTreeMap;

const MAX_DEPTH: usize = 32;

#[derive(Debug, PartialEq)]
pub enum Value {
    Object(BTreeMap<Vec<u16>, Value>),
    Array(Vec<Value>),
    String(Vec<u16>),
    Bool(bool),
    Other,
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(map) => map.get(&key.encode_utf16().collect::<Vec<u16>>()),
            _ => None,
        }
    }

    pub fn is_str(&self, text: &str) -> bool {
        matches!(self, Value::String(s) if s.iter().copied().eq(text.encode_utf16()))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    DuplicateKey,
    Syntax(&'static str),
}

/// Strings stay UTF-16 so that lone surrogates survive.
pub fn parse(text: &str) -> Result<Value, Error> {
    let mut p = Parser { src: text.as_bytes(), text, pos: 0, depth: 0 };
    p.skip_space();
    let value = p.value()?;
    p.skip_space();
    if p.pos != p.src.len() {
        return Err(Error::Syntax("unexpected trailing content in JSON"));
    }
    Ok(value)
}

struct Parser<'a> {
    src: &'a [u8],
    text: &'a str,
    pos: usize,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        self.pos += hit as usize;
        hit
    }

    fn enter(&mut self) -> Result<(), Error> {
        self.pos += 1;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Error::Syntax("JSON depth exceeds 32"));
        }
        self.skip_space();
        Ok(())
    }

    fn value(&mut self) -> Result<Value, Error> {
        match self.peek() {
            None => Err(Error::Syntax("unexpected end of JSON")),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Other),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(Error::Syntax("unexpected character in JSON")),
        }
    }

    fn object(&mut self) -> Result<Value, Error> {
        self.enter()?;
        let mut map = BTreeMap::new();
        if !self.eat(b'}') {
            loop {
                self.skip_space();
                if self.peek() != Some(b'"') {
                    return Err(Error::Syntax("expected string key in JSON object"));
                }
                let key = self.string()?;
                if map.contains_key(&key) {
                    return Err(Error::DuplicateKey);
                }
                self.skip_space();
                if !self.eat(b':') {
                    return Err(Error::Syntax("expected ':' in JSON object"));
                }
                self.skip_space();
                map.insert(key, self.value()?);
                self.skip_space();
                if self.eat(b'}') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(Error::Syntax("expected ',' or '}' in JSON object"));
                }
            }
        }
        self.depth -= 1;
        Ok(Value::Object(map))
    }

    fn array(&mut self) -> Result<Value, Error> {
        self.enter()?;
        let mut items = Vec::new();
        if !self.eat(b']') {
            loop {
                self.skip_space();
                items.push(self.value()?);
                self.skip_space();
                if self.eat(b']') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(Error::Syntax("expected ',' or ']' in JSON array"));
                }
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn string(&mut self) -> Result<Vec<u16>, Error> {
        self.pos += 1;
        let mut out = Vec::new();
        while let Some(c) = self.text[self.pos..].chars().next() {
            self.pos += c.len_utf8();
            match c {
                '"' => return Ok(out),
                '\0'..='\x1F' => return Err(Error::Syntax("unescaped control character in JSON string")),
                '\\' => {
                    let esc = self.peek().ok_or(Error::Syntax("unterminated escape in JSON string"))?;
                    self.pos += 1;
                    out.push(match esc {
                        b'"' | b'\\' | b'/' => esc as u16,
                        b'b' => 8,
                        b'f' => 12,
                        b'n' => 10,
                        b'r' => 13,
                        b't' => 9,
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or(Error::Syntax("truncated unicode escape in JSON string"))?;
                            self.pos += 4;
                            hex.iter().try_fold(0u16, |acc, &b| Some(acc << 4 | (b as char).to_digit(16)? as u16))
                                .ok_or(Error::Syntax("invalid unicode escape in JSON string"))?
                        }
                        _ => return Err(Error::Syntax("invalid escape in JSON string")),
                    });
                }
                _ => out.extend_from_slice(c.encode_utf16(&mut [0; 2])),
            }
        }
        Err(Error::Syntax("unterminated JSON string"))
    }

    fn literal(&mut self, word: &str, value: Value) -> Result<Value, Error> {
        if !self.src[self.pos..].starts_with(word.as_bytes()) {
            return Err(Error::Syntax("invalid JSON literal"));
        }
        self.pos += word.len();
        Ok(value)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, Error> {
        const INVALID: Error = Error::Syntax("invalid JSON number");
        self.eat(b'-');
        if !self.eat(b'0') && self.digits() == 0 {
            return Err(INVALID);
        }
        if self.eat(b'.') && self.digits() == 0 {
            return Err(INVALID);
        }
        if self.eat(b'e') || self.eat(b'E') {
            let _ = self.eat(b'+') || self.eat(b'-');
            if self.digits() == 0 {
                return Err(INVALID);
            }
        }
        Ok(Value::Other)
    }
}

/// Appends a quoted string with everything outside printable ASCII escaped.
pub fn push_units(out: &mut String, units: impl IntoIterator<Item = u16>) {
    out.push('"');
    for unit in units {
        match unit {
            0x22 => out.push_str("\\\""),
            0x5C => out.push_str("\\\\"),
            0x20..=0x7E => out.push(unit as u8 as char),
            _ => out.push_str(&format!("\\u{unit:04x}")),
        }
    }
    out.push('"');
}

pub fn push_str(out: &mut String, text: &str) {
    push_units(out, text.encode_utf16());
}
