//! The certificate fields shown in the Keybox tab. Names are formatted like
//! Java's `X500Principal.getName("RFC2253", ...)`.

use rkp_core::cert::PROVISIONING_INFO;
use rkp_core::der::{self, Element};

const BIT_STRING: u8 = 0x03;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SET: u8 = 0x31;
const UTF8_STRING: u8 = 12;
const PRINTABLE_STRING: u8 = 19;
const T61_STRING: u8 = 20;
const IA5_STRING: u8 = 22;
const GENERAL_STRING: u8 = 27;
const BMP_STRING: u8 = 30;

pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    /// Lowercase hex without leading zeros, `-` for negative numbers.
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Raw CBOR of the ProvisioningInfo extension.
    pub provisioning: Option<Vec<u8>>,
}

type Error = &'static str;

/// Consumes DER elements in order.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next(&mut self) -> Option<Element<'a>> {
        let (el, rest) = der::split(self.0)?;
        self.0 = rest;
        Some(el)
    }

    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (body, rest) = der::expect(self.0, tag)?;
        self.0 = rest;
        Some(body)
    }
}

pub fn parse(der_bytes: &[u8]) -> Result<Certificate, Error> {
    const MALFORMED: Error = "malformed X.509 certificate";
    let (body, _) = der::expect(der_bytes, der::SEQUENCE).ok_or(MALFORMED)?;
    let mut cert = Fields(body);
    let mut tbs = Fields(cert.take(der::SEQUENCE).ok_or(MALFORMED)?);
    cert.take(der::SEQUENCE).ok_or(MALFORMED)?;
    cert.take(BIT_STRING).ok_or(MALFORMED)?;
    if !cert.0.is_empty() {
        return Err(MALFORMED);
    }

    tbs.take(0xA0);
    let serial = serial(tbs.take(der::INTEGER).ok_or(MALFORMED)?).ok_or(MALFORMED)?;
    tbs.take(der::SEQUENCE).ok_or(MALFORMED)?;
    let issuer = name(tbs.take(der::SEQUENCE).ok_or(MALFORMED)?).ok_or("malformed issuer name")?;
    if issuer.is_empty() {
        return Err("empty issuer name");
    }
    let mut validity = Fields(tbs.take(der::SEQUENCE).ok_or(MALFORMED)?);
    let mut time = || validity.next().and_then(time).ok_or("malformed validity");
    let (not_before, not_after) = (time()?, time()?);
    let subject = name(tbs.take(der::SEQUENCE).ok_or(MALFORMED)?).ok_or("malformed subject name")?;
    tbs.take(der::SEQUENCE).ok_or(MALFORMED)?;

    let mut provisioning = None;
    while !tbs.0.is_empty() {
        let field = tbs.next().ok_or(MALFORMED)?;
        if field.tag == 0xA3 {
            provisioning = provisioning_info(field.body).ok_or("malformed extensions")?;
        }
    }
    Ok(Certificate { subject, issuer, serial, not_before, not_after, provisioning })
}

fn provisioning_info(extensions: &[u8]) -> Option<Option<Vec<u8>>> {
    let mut list = Fields(der::expect(extensions, der::SEQUENCE)?.0);
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut found = None;
    while !list.0.is_empty() {
        let mut ext = Fields(list.take(der::SEQUENCE)?);
        let oid = ext.take(der::OID)?;
        if seen.contains(&oid) {
            return None;
        }
        seen.push(oid);
        ext.take(der::BOOLEAN);
        let value = ext.take(der::OCTET_STRING)?;
        if !ext.0.is_empty() {
            return None;
        }
        if oid == PROVISIONING_INFO {
            found = Some(value.to_vec());
        }
    }
    Some(found)
}

fn serial(body: &[u8]) -> Option<String> {
    let negative = body.first()? & 0x80 != 0;
    let mut bytes = body.to_vec();
    if negative {
        let mut carry = true;
        for b in bytes.iter_mut().rev() {
            let (v, c) = (!*b).overflowing_add(carry as u8);
            (*b, carry) = (v, c);
        }
    }
    let hex = hex(&bytes);
    let digits = hex.trim_start_matches('0');
    Some(match (negative, digits) {
        (_, "") => "0".into(),
        (true, d) => format!("-{d}"),
        (false, d) => d.into(),
    })
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn time(el: Element) -> Option<i64> {
    let text = std::str::from_utf8(el.body).ok()?;
    let digits = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let (mut num, mut rest) = text.split_at(digits);
    let mut field = |len: usize| -> Option<i64> {
        let (head, tail) = num.split_at_checked(len)?;
        num = tail;
        head.parse().ok()
    };
    let year = match el.tag {
        UTC_TIME => match field(2)? {
            yy @ 50.. => 1900 + yy,
            yy => 2000 + yy,
        },
        GENERALIZED_TIME => field(4)?,
        _ => return None,
    };
    let (month, day, hour, minute) = (field(2)?, field(2)?, field(2)?, field(2)?);
    let second = field(2).unwrap_or(0);
    if !num.is_empty() {
        return None;
    }
    if let Some(fraction) = rest.strip_prefix(['.', ',']) {
        rest = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        if el.tag != GENERALIZED_TIME || rest.len() == fraction.len() {
            return None;
        }
    }
    let offset = match rest.as_bytes() {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), hhmm @ ..] if hhmm.len() == 4 && hhmm.iter().all(u8::is_ascii_digit) => {
            let (h, m): (i64, i64) = (rest[1..3].parse().ok()?, rest[3..5].parse().ok()?);
            if h > 23 || m > 59 {
                return None;
            }
            (h * 3600 + m * 60) * if *sign == b'+' { 1 } else { -1 }
        }
        _ => return None,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        4 | 6 | 9 | 11 => 30,
        2 => 28 + leap as i64,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=month_days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    // Days since 1970-01-01, counting years from March.
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

fn name(rdns: &[u8]) -> Option<String> {
    let mut rest = Fields(rdns);
    let mut parts = Vec::new();
    while !rest.0.is_empty() {
        let mut set = Fields(rest.take(SET)?);
        let mut attributes = Vec::new();
        while !set.0.is_empty() {
            attributes.push(attribute(set.take(der::SEQUENCE)?)?);
        }
        parts.push(attributes.join("+"));
    }
    parts.reverse();
    Some(parts.join(","))
}

fn attribute(body: &[u8]) -> Option<String> {
    let mut fields = Fields(body);
    let oid = dotted(fields.take(der::OID)?)?;
    let value = fields.next()?;
    if !fields.0.is_empty() {
        return None;
    }
    let keyword = match oid.as_str() {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "SERIALNUMBER",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "TITLE",
        "2.5.4.42" => "GIVENNAME",
        "2.5.4.43" => "INITIALS",
        "2.5.4.44" => "GENERATION",
        "2.5.4.46" => "DNQ",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "E",
        _ => return Some(format!("{oid}=#{}", hex(&encode(value)))),
    };
    Some(match text(value) {
        Some(text) => format!("{keyword}={}", escape(&text)),
        None => format!("{keyword}=#{}", hex(&encode(value))),
    })
}

/// Decodes the string types; `None` for anything else.
fn text(value: Element) -> Option<String> {
    let bytes = value.body;
    Some(match value.tag {
        UTF8_STRING => String::from_utf8_lossy(bytes).into_owned(),
        PRINTABLE_STRING | T61_STRING | IA5_STRING | GENERAL_STRING => {
            bytes.iter().map(|&b| b as char).collect()
        }
        BMP_STRING => {
            let units = bytes.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]]));
            let mut text: String =
                char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect();
            if bytes.len() % 2 == 1 {
                text.push(char::REPLACEMENT_CHARACTER);
            }
            text
        }
        _ => return None,
    })
}

fn encode(el: Element) -> Vec<u8> {
    let len = el.body.len();
    let mut out = vec![el.tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let bytes = &bytes[len.leading_zeros() as usize / 8..];
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(el.body);
    out
}

fn escape(text: &str) -> String {
    let mut chars = Vec::new();
    for c in text.chars() {
        if ",=+<>#;\"\\".contains(c) {
            chars.push('\\');
        }
        if c == '\0' {
            chars.extend(['\\', '0', '0']);
        } else {
            chars.push(c);
        }
    }
    let is_edge = |c: &char| *c == ' ' || *c == '\r';
    let lead = chars.iter().take_while(|c| is_edge(c)).count();
    let trail = chars.len() - chars.iter().rev().take_while(|c| is_edge(c)).count();
    let mut out = String::new();
    for (i, c) in chars.into_iter().enumerate() {
        if i < lead || i >= trail {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn dotted(oid: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut acc = 0u128;
    for &b in oid {
        acc = acc.checked_mul(128)? | (b & 0x7F) as u128;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let root = (acc / 40).min(2);
                arcs.push(root);
                arcs.push(acc - root * 40);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    if arcs.is_empty() || oid.last()? & 0x80 != 0 {
        return None;
    }
    Some(arcs.iter().map(u128::to_string).collect::<Vec<_>>().join("."))
}
