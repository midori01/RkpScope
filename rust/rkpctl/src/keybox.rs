//! Keybox XML: inspection, revocation matching and StrongBox checks.

use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;

use crate::json::{self, push_str, push_units, Value};
use crate::x509::{self, Certificate};

const MAX_XML: u64 = 512 * 1024;
const MAX_STATUS: u64 = 4 * 1024 * 1024;
const LOCAL_DEVICE: &str = "strongbox-local";

struct Block<'a> {
    attrs: &'a str,
    body: &'a str,
}

struct Key {
    algorithm: String,
    certs: Vec<Certificate>,
}

struct Keybox {
    device_id: Option<String>,
    keys: Vec<Key>,
}

fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Whitespace as Java's `\s` sees it.
fn is_java_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// Removes closed comments; an unclosed one stays.
fn strip_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        let Some(len) = rest[start + 4..].find("-->") else {
            break;
        };
        out.push_str(&rest[..start]);
        rest = &rest[start + 4 + len + 3..];
    }
    out + rest
}

/// Next `<name` followed by a space, `>` or `/`.
fn find_open(xml: &str, open: &str) -> Option<usize> {
    xml.match_indices(open).map(|(i, _)| i).find(|i| match xml.as_bytes().get(i + open.len()) {
        None => true,
        Some(&b) => is_xml_space(b) || b == b'>' || b == b'/',
    })
}

/// Start and end of the next `</name>`, which may contain spaces.
fn find_close(xml: &str, close: &str) -> Option<(usize, usize)> {
    xml.match_indices(close).find_map(|(i, _)| {
        let rest = xml[i + close.len()..].trim_start_matches([' ', '\t', '\n', '\r']);
        rest.starts_with('>').then(|| (i, xml.len() - rest.len() + 1))
    })
}

/// Elements called `name`, skipping self-closing ones. Same-name nesting and
/// missing end tags are errors.
fn blocks<'a>(xml: &'a str, name: &str) -> Result<Vec<Block<'a>>, String> {
    let malformed = || format!("malformed XML (unclosed {name})");
    let (open, close) = (format!("<{name}"), format!("</{name}"));
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = find_open(rest, &open) {
        let tag = &rest[start + open.len()..];
        let mut quote = None;
        let end = tag
            .bytes()
            .position(|b| match quote {
                Some(q) => {
                    if b == q {
                        quote = None;
                    }
                    false
                }
                None => {
                    if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    }
                    b == b'<' || b == b'>'
                }
            })
            .filter(|&i| tag.as_bytes()[i] == b'>')
            .ok_or_else(malformed)?;
        let (attrs, after) = (&tag[..end], &tag[end + 1..]);
        if attrs.ends_with('/') {
            rest = after;
            continue;
        }
        let (body_end, next) = find_close(after, &close).ok_or_else(malformed)?;
        let body = &after[..body_end];
        if find_open(body, &open).is_some() {
            return Err(malformed());
        }
        found.push(Block { attrs, body });
        rest = &after[next..];
    }
    Ok(found)
}

/// Value of an attribute; stops at the first malformed one.
fn attribute<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attrs;
    loop {
        rest = rest.trim_start_matches(is_java_space);
        let len = rest
            .bytes()
            .enumerate()
            .take_while(|&(i, b)| {
                b.is_ascii_alphabetic()
                    || matches!(b, b'_' | b':')
                    || (i > 0 && (b.is_ascii_digit() || matches!(b, b'.' | b'-')))
            })
            .count();
        let (key, tail) = rest.split_at(len);
        if key.is_empty() {
            return None;
        }
        let value = tail.trim_start_matches(is_java_space).strip_prefix('=')?;
        let value = value.trim_start_matches(is_java_space);
        let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, tail) = value[1..].split_once(quote)?;
        if key == name {
            return Some(value);
        }
        rest = tail;
    }
}

fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
    let body = text.trim_end_matches('=');
    let padding = text.len() - body.len();
    let complete = match body.len() % 4 {
        0 => padding == 0,
        2 => matches!(padding, 0 | 2),
        3 => matches!(padding, 0 | 1),
        _ => false,
    };
    if !complete || !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/') {
        return Err("invalid base64 in certificate PEM".into());
    }
    Ok(rkp_core::cert::decode_base64_prefix(body.as_bytes()))
}

fn read_bounded(path: &OsStr, max: u64, too_big: &str) -> Result<Vec<u8>, String> {
    if path.is_empty() {
        return Err("empty path".into());
    }
    let explain = |e: std::io::Error| {
        let text = e.to_string();
        let reason = text.split(" (os error").next().unwrap_or(&text);
        format!("{} ({reason})", Path::new(path).display())
    };
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut data))
        .map_err(explain)?;
    if data.len() as u64 > max {
        return Err(too_big.into());
    }
    Ok(data)
}

fn read_xml(path: &OsStr) -> Result<String, String> {
    let raw = read_bounded(path, MAX_XML, "file exceeds 512 KB")?;
    Ok(strip_comments(&String::from_utf8_lossy(&raw)))
}

fn parse_file(path: &OsStr) -> Result<Vec<Keybox>, String> {
    let xml = read_xml(path)?;
    let mut keyboxes = Vec::new();
    for block in blocks(&xml, "Keybox")? {
        let mut keys = Vec::new();
        for key in blocks(block.body, "Key")? {
            let Some(algorithm @ ("ecdsa" | "rsa")) = attribute(key.attrs, "algorithm") else {
                continue;
            };
            let mut certs = Vec::new();
            let mut rest = key.body;
            while let Some((_, tail)) = rest.split_once("-----BEGIN CERTIFICATE-----") {
                let Some((pem, tail)) = tail.split_once("-----END CERTIFICATE-----") else {
                    break;
                };
                rest = tail;
                let pem: String = pem.chars().filter(|&c| !is_java_space(c)).collect();
                if pem.is_empty() {
                    return Err("empty certificate PEM".into());
                }
                certs.push(x509::parse(&decode_base64(&pem)?)?);
            }
            if certs.is_empty() {
                return Err(format!("no certificates in {algorithm} key"));
            }
            keys.push(Key { algorithm: algorithm.into(), certs });
        }
        if !keys.is_empty() {
            keyboxes.push(Keybox { device_id: attribute(block.attrs, "DeviceID").map(Into::into), keys });
        }
    }
    if keyboxes.is_empty() {
        return Err("no keys found".into());
    }
    Ok(keyboxes)
}

fn push_joined<T>(out: &mut String, items: impl IntoIterator<Item = T>, mut push: impl FnMut(&mut String, T)) {
    out.push('[');
    for (i, item) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push(out, item);
    }
    out.push(']');
}

fn push_path(out: &mut String, path: &OsStr) {
    push_str(out, &path.to_string_lossy());
}

fn push_keys(out: &mut String, keys: &[Key]) {
    push_joined(out, keys, |out, key| {
        out.push_str("{\"alg\":");
        push_str(out, &key.algorithm);
        out.push_str(",\"certs\":");
        push_joined(out, &key.certs, |out, cert| {
            for (label, value) in [
                ("{\"subject\":", &cert.subject),
                (",\"issuer\":", &cert.issuer),
                (",\"serial\":", &cert.serial),
            ] {
                out.push_str(label);
                push_str(out, value);
            }
            out.push_str(&format!(",\"not_before\":{},\"not_after\":{}", cert.not_before, cert.not_after));
            if let Some(info) = cert.provisioning.as_deref().and_then(crate::cbor::map_to_json) {
                out.push_str(",\"provisioning\":");
                out.push_str(&info);
            }
            out.push('}');
        });
        let not_after = key.certs.iter().map(|c| c.not_after).min().unwrap_or(0);
        let not_before = key.certs.iter().map(|c| c.not_before).max().unwrap_or(0);
        out.push_str(&format!(",\"chain_not_after\":{not_after},\"chain_not_before\":{not_before}}}"));
    });
}

fn push_device(out: &mut String, device_id: &Option<String>) {
    match device_id {
        Some(id) => push_str(out, id),
        None => out.push_str("null"),
    }
}

/// `{"files":[...]}` for the Keybox tab. Unreadable files report their error.
pub fn inspect(paths: &[impl AsRef<OsStr>]) -> String {
    let mut out = String::from("{\"files\":");
    push_joined(&mut out, paths, |out, path| {
        out.push_str("{\"path\":");
        push_path(out, path.as_ref());
        match parse_file(path.as_ref()) {
            Ok(keyboxes) => {
                out.push_str(",\"ok\":true,\"error\":null,\"device_id\":");
                push_device(out, &keyboxes[0].device_id);
                out.push_str(",\"keys\":");
                push_keys(out, &keyboxes[0].keys);
                out.push_str(",\"keyboxes\":");
                push_joined(out, &keyboxes, |out, kb| {
                    out.push_str("{\"device_id\":");
                    push_device(out, &kb.device_id);
                    out.push_str(",\"keys\":");
                    push_keys(out, &kb.keys);
                    out.push('}');
                });
            }
            Err(message) => {
                out.push_str(",\"ok\":false,\"error\":");
                push_str(out, &message);
                out.push_str(",\"device_id\":null,\"keys\":[],\"keyboxes\":[]");
            }
        }
        out.push('}');
    });
    out.push('}');
    out
}

/// True when inspect output describes exactly `path` with at least one key.
pub fn inspect_accepts(output: &str, path: &str) -> bool {
    let Ok(root) = json::parse(output) else {
        return false;
    };
    let Some(Value::Array(files)) = root.get("files") else {
        return false;
    };
    let [file] = files.as_slice() else {
        return false;
    };
    file.get("path").is_some_and(|p| p.is_str(path))
        && file.get("ok") == Some(&Value::Bool(true))
        && matches!(file.get("keys"), Some(Value::Array(keys)) if !keys.is_empty())
}

/// How far a revocation check has come.
pub enum Status<'a> {
    /// Nothing downloaded yet.
    Unknown,
    /// File holding Google's status list, and when it was fetched.
    List(&'a OsStr, u64),
    /// The download failed.
    Failed(String),
}

pub enum Revocation {
    /// The status list has to be downloaded first.
    NeedsList,
    Done(String),
    Failed(String),
}

pub fn revocation(paths: &[impl AsRef<OsStr>], status: Status) -> Revocation {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        match parse_file(path.as_ref()) {
            Ok(keyboxes) => files.push((path.as_ref(), keyboxes)),
            Err(message) => errors.push((path.as_ref(), message)),
        }
    }
    let push_errors = |out: &mut String| {
        out.push_str(",\"errors\":");
        push_joined(out, &errors, |out, (path, message)| {
            out.push_str("{\"path\":");
            push_path(out, path);
            out.push_str(",\"error\":");
            push_str(out, message);
            out.push('}');
        });
        out.push('}');
    };
    let fail = |message: &str| {
        let mut out = String::from("{\"ok\":false,\"error\":");
        push_str(&mut out, message);
        push_errors(&mut out);
        Revocation::Failed(out)
    };

    if files.is_empty() {
        return fail(match errors.as_slice() {
            [(_, only)] => only,
            _ => "no valid keybox files",
        });
    }
    let (mut serials, mut skipped_local, mut unsupported) = (Vec::new(), 0, 0);
    for (path, keyboxes) in &files {
        for kb in keyboxes {
            for cert in kb.keys.iter().flat_map(|key| &key.certs) {
                if kb.device_id.as_deref() == Some(LOCAL_DEVICE) {
                    skipped_local += 1;
                } else if cert.serial == "0" || cert.serial.starts_with('-') {
                    unsupported += 1;
                } else {
                    serials.push((*path, cert.serial.as_str()));
                }
            }
        }
    }
    if serials.is_empty() && skipped_local == 0 {
        return fail("no supported certificates to check");
    }

    let mut fetched = 0;
    let mut list = Vec::new();
    if !serials.is_empty() {
        let entries = match status {
            Status::Unknown => return Revocation::NeedsList,
            Status::Failed(message) => Err(message),
            Status::List(file, at) => {
                fetched = at;
                read_bounded(file, MAX_STATUS, "status response exceeds 4 MB")
                    .and_then(|body| revoked_serials(&String::from_utf8_lossy(&body)))
            }
        };
        list = match entries {
            Ok(entries) => entries,
            Err(message) => return fail(&message),
        };
    }
    let matches = serials
        .iter()
        .filter_map(|(path, serial)| Some((*path, list.iter().find(|e| e.serial == *serial)?)));

    let mut out = format!(
        "{{\"ok\":true,\"fetched\":{fetched},\"checked\":{},\"skipped_local\":{skipped_local},\"unsupported\":{unsupported},\"matches\":",
        serials.len()
    );
    push_joined(&mut out, matches, |out, (path, entry)| {
        out.push_str("{\"path\":");
        push_path(out, path);
        out.push_str(",\"serial\":");
        push_str(out, &entry.serial);
        out.push_str(",\"status\":");
        push_units(out, entry.status.iter().copied());
        out.push_str(",\"reason\":");
        push_units(out, entry.reason.iter().copied());
        out.push('}');
    });
    push_errors(&mut out);
    Revocation::Done(out)
}

struct Entry {
    serial: String,
    status: Vec<u16>,
    reason: Vec<u16>,
}

/// Google's list, with serials in the form [`Certificate::serial`] uses.
fn revoked_serials(body: &str) -> Result<Vec<Entry>, String> {
    let unexpected = || "unexpected revocation list format".to_string();
    let root = json::parse(body).map_err(|e| match e {
        json::Error::DuplicateKey => unexpected(),
        json::Error::Syntax(message) => message.into(),
    })?;
    let Some(Value::Object(entries)) = root.get("entries") else {
        return Err(unexpected());
    };
    let mut seen = std::collections::HashSet::new();
    let mut list = Vec::with_capacity(entries.len());
    for (key, entry) in entries {
        let field = |name| match entry.get(name) {
            None => Ok(Vec::new()),
            Some(Value::String(text)) => Ok(text.clone()),
            Some(_) => Err(unexpected()),
        };
        if !matches!(entry, Value::Object(_)) {
            return Err(unexpected());
        }
        let (status, reason) = (field("status")?, field("reason")?);
        let key = String::from_utf16_lossy(key).to_lowercase();
        let serial = match key.trim_start_matches('0') {
            "" if key.is_empty() => continue,
            "" => "0",
            digits => digits,
        };
        if !seen.insert(serial.to_string()) {
            return Err(unexpected());
        }
        list.push(Entry { serial: serial.into(), status, reason });
    }
    Ok(list)
}

/// True when every keybox with keys is one generated by this module.
pub fn is_strongbox_local(path: &OsStr) -> bool {
    let check = || -> Result<bool, String> {
        let xml = read_xml(path)?;
        let mut any = false;
        for kb in blocks(&xml, "Keybox")? {
            if blocks(kb.body, "Key")?.is_empty() {
                continue;
            }
            if attribute(kb.attrs, "DeviceID") != Some(LOCAL_DEVICE) {
                return Ok(false);
            }
            any = true;
        }
        Ok(any)
    };
    check().unwrap_or(false)
}

/// Structure check before a file replaces the active StrongBox keybox.
pub fn is_wellformed_keybox(path: &OsStr) -> bool {
    let check = || -> Result<bool, String> {
        let xml = read_xml(path)?;
        let closed = |name: &str| {
            let close = format!("</{name}");
            let mut count = 0;
            let mut rest = xml.as_str();
            while let Some((_, end)) = find_close(rest, &close) {
                count += 1;
                rest = &rest[end..];
            }
            count
        };
        let mut roots = 0;
        let mut rest = xml.as_str();
        while let Some(i) = find_open(rest, "<AndroidAttestation") {
            roots += 1;
            rest = &rest[i + 1..];
        }
        let keyboxes = blocks(&xml, "Keybox")?;
        let keys = blocks(&xml, "Key")?;
        Ok(!keyboxes.is_empty()
            && keyboxes.len() == closed("Keybox")
            && keys.len() == closed("Key")
            && keys.iter().any(|key| attribute(key.attrs, "algorithm").is_some_and(|a| !a.is_empty()))
            && (roots == 0 || roots == closed("AndroidAttestation"))
            && has_complete_pem(&xml))
    };
    check().unwrap_or(false)
}

/// Every PEM block is closed and holds base64; at least one certificate and
/// one private key are present.
fn has_complete_pem(xml: &str) -> bool {
    const KINDS: [&str; 4] = ["CERTIFICATE", "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"];
    /// Next PEM marker: text before it, whether it begins a block, its kind,
    /// and the text after it.
    fn marker(text: &str) -> Option<(&str, bool, &'static str, &str)> {
        text.match_indices("-----").find_map(|(i, _)| {
            let tail = &text[i + 5..];
            let (begins, tail) = match tail.strip_prefix("BEGIN ") {
                Some(tail) => (true, tail),
                None => (false, tail.strip_prefix("END ")?),
            };
            KINDS.into_iter().find_map(|kind| {
                let after = tail.strip_prefix(kind)?.strip_prefix("-----")?;
                Some((&text[..i], begins, kind, after))
            })
        })
    }
    let (mut certs, mut keys) = (0, 0);
    let mut open = None;
    let mut rest = xml;
    while let Some((before, begins, kind, after)) = marker(rest) {
        rest = after;
        if begins {
            if open.replace(kind).is_some() {
                return false;
            }
            continue;
        }
        let mut body = before.chars().filter(|c| !is_java_space(*c)).peekable();
        if open.take() != Some(kind)
            || body.peek().is_none()
            || !body.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        {
            return false;
        }
        if kind == "CERTIFICATE" {
            certs += 1;
        } else {
            keys += 1;
        }
    }
    open.is_none() && certs > 0 && keys > 0
}
