//! `[device].manufacturer` in OMK's config.toml, edited in place so comments,
//! spacing and line endings survive.

use alloc::vec::Vec;

use crate::text::{lines, strip_blanks, strip_bom, trim_end, without_cr};

/// A construct in `[device]` that line-based editing cannot handle safely, or
/// a file without `[device]`.
#[derive(Debug, PartialEq, Eq)]
pub struct Unsupported;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Manufacturer {
    pub first: Option<Vec<u8>>,
    pub count: usize,
}

/// Tracks TOML strings while stepping through one line.
#[derive(Default)]
struct Quotes {
    open: Option<u8>,
    escaped: bool,
}

impl Quotes {
    /// Returns true when `b` is part of a string.
    fn step(&mut self, b: u8) -> bool {
        match self.open {
            None => {
                if b == b'"' || b == b'\'' {
                    self.open = Some(b);
                    return true;
                }
                false
            }
            Some(quote) => {
                if self.escaped {
                    self.escaped = false;
                } else if quote == b'"' && b == b'\\' {
                    self.escaped = true;
                } else if b == quote {
                    self.open = None;
                }
                true
            }
        }
    }
}

fn opens_multiline_array(line: &[u8]) -> bool {
    let line = strip_blanks(line);
    if matches!(line.first(), None | Some(b'#' | b'[')) {
        return false;
    }
    let mut quotes = Quotes::default();
    let mut eq = None;
    for (i, &b) in line.iter().enumerate() {
        if quotes.step(b) {
            continue;
        }
        match b {
            b'#' => return false,
            b'=' => {
                eq = Some(i);
                break;
            }
            _ => {}
        }
    }
    let Some(eq) = eq else {
        return false;
    };
    let value = strip_blanks(&line[eq + 1..]);
    if value.first() != Some(&b'[') {
        return false;
    }
    let mut quotes = Quotes::default();
    let mut depth = 0i64;
    for &b in value {
        if quotes.step(b) {
            continue;
        }
        match b {
            b'#' => break,
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
    }
    depth > 0
}

fn is_device_header(line: &[u8]) -> bool {
    let inner = strip_blanks(line)
        .strip_prefix(b"[")
        .map(strip_blanks)
        .and_then(|s| s.strip_prefix(b"device"))
        .map(strip_blanks)
        .and_then(|s| s.strip_prefix(b"]"))
        .map(strip_blanks);
    matches!(inner, Some([] | [b'#', ..]))
}

fn is_header(line: &[u8]) -> bool {
    strip_blanks(line).first() == Some(&b'[')
}

/// Offset of the value in a `manufacturer = ...` line.
fn value_offset(line: &[u8]) -> Option<usize> {
    let key = strip_blanks(line);
    let rest = [&b"manufacturer"[..], b"\"manufacturer\"", b"'manufacturer'"]
        .iter()
        .find_map(|name| key.strip_prefix(*name))?;
    let value = strip_blanks(strip_blanks(rest).strip_prefix(b"=")?);
    Some(line.len() - value.len())
}

fn read_value(value: &[u8]) -> Vec<u8> {
    match value {
        [quote @ (b'"' | b'\''), rest @ ..] => {
            rest.split(|b| b == quote).next().unwrap_or_default().to_vec()
        }
        _ => trim_end(value.split(|&b| b == b'#').next().unwrap_or_default()).to_vec(),
    }
}

/// Length of the value token that an edit replaces.
fn value_len(value: &[u8]) -> usize {
    let bare_end = value.iter().position(|&b| b == b'#' || b == b'\r').unwrap_or(value.len());
    let bare = trim_end(&value[..bare_end]).len();
    let quoted = match value.first() {
        Some(b'"' | b'\'') => {
            let mut quotes = Quotes::default();
            value.iter().enumerate().find_map(|(i, &b)| {
                quotes.step(b);
                quotes.open.is_none().then_some(i + 1)
            })
        }
        _ => None,
    };
    bare.max(quoted.unwrap_or(0))
}

pub fn read(config: &[u8]) -> Result<Manufacturer, Unsupported> {
    let mut found = Manufacturer::default();
    let mut in_device = false;
    for line in lines(strip_bom(config)) {
        let line = without_cr(line);
        if is_device_header(&line) {
            in_device = true;
            continue;
        }
        if is_header(&line) {
            in_device = false;
        }
        if !in_device || line.trim_ascii_start().starts_with(b"#") {
            continue;
        }
        let multiline_string = line.windows(3).any(|w| w == b"\"\"\"" || w == b"'''");
        if multiline_string || opens_multiline_array(&line) {
            return Err(Unsupported);
        }
        if let Some(at) = value_offset(&line) {
            found.count += 1;
            if found.first.is_none() {
                found.first = Some(read_value(&line[at..]));
            }
        }
    }
    Ok(found)
}

/// Replaces or inserts the manufacturer, or removes every occurrence when
/// `target` is `None`.
pub fn edit(config: &[u8], target: Option<&[u8]>) -> Result<Vec<u8>, Unsupported> {
    read(config)?;
    let bom = config.len() - strip_bom(config).len();
    let quoted = target.map(|t| [b"\"", t, b"\""].concat());
    let inserted = |cr: &[u8]| {
        quoted.as_ref().map(|q| [b"manufacturer = ", q.as_slice(), cr].concat())
    };

    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut in_device = false;
    let mut device_cr: &[u8] = b"";
    let mut updated = false;
    let mut dropped_last = false;
    for (n, raw) in lines(config).enumerate() {
        dropped_last = false;
        let line = without_cr(if n == 0 { raw.get(bom..).unwrap_or_default() } else { raw });
        if is_device_header(&line) {
            in_device = true;
            device_cr = if raw.last() == Some(&b'\r') { b"\r" } else { b"" };
        } else if is_header(&line) {
            if in_device && !updated {
                if let Some(new) = inserted(device_cr) {
                    out.push(new);
                    updated = true;
                }
            }
            in_device = false;
        } else if in_device && value_offset(&line).is_some() {
            let Some(quoted) = &quoted else {
                dropped_last = true;
                continue;
            };
            if !updated {
                let at = value_offset(raw).ok_or(Unsupported)?;
                let (prefix, value) = raw.split_at(at);
                out.push([prefix, quoted, &value[value_len(value)..]].concat());
                updated = true;
                continue;
            }
        }
        out.push(raw.to_vec());
    }

    let final_newline = config.last() == Some(&b'\n');
    if target.is_some() && !updated {
        if !in_device {
            return Err(Unsupported);
        }
        if final_newline {
            out.extend(inserted(device_cr));
        } else {
            if let Some(last) = out.last_mut() {
                last.extend_from_slice(device_cr);
            }
            out.extend(inserted(b""));
        }
    }
    if dropped_last && !final_newline && !device_cr.is_empty() {
        if let Some(last) = out.last_mut() {
            if last.last() == Some(&b'\r') {
                last.pop();
            }
        }
    }
    let mut text = out.join(&b'\n');
    if final_newline {
        text.push(b'\n');
    }
    Ok(text)
}
