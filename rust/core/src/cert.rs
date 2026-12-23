//! RKP ProvisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30) in keybox certificates.

use alloc::vec::Vec;

use crate::cbor::Cbor;
use crate::der::{self, Element};
use crate::text::find;

/// 1.3.6.1.4.1.11129.2.1.30
pub const PROVISIONING_INFO: &[u8] = &[0x2B, 6, 1, 4, 1, 0xD6, 0x79, 2, 1, 0x1E];

const PEM_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const PEM_END: &[u8] = b"-----END CERTIFICATE-----";

/// Decodes until the first invalid character, like `base64 -d` does.
pub fn decode_base64_prefix(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    for &b in text {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => break,
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn pem_certificates(xml: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    let mut rest = xml;
    core::iter::from_fn(move || {
        let start = find(rest, PEM_BEGIN)? + PEM_BEGIN.len();
        let body = &rest[start..];
        let end = find(body, PEM_END)?;
        rest = &body[end + PEM_END.len()..];
        Some(decode_base64_prefix(&body[..end]))
    })
}

/// RKP state of a keybox file.
#[derive(Debug, PartialEq, Eq)]
pub enum Rkp {
    /// No certificate carries ProvisioningInfo.
    Absent,
    /// ProvisioningInfo without a manufacturer.
    NoManufacturer,
    Manufacturer(Vec<u8>),
}

pub fn keybox_rkp(xml: &[u8]) -> Rkp {
    let mut state = Rkp::Absent;
    for der in pem_certificates(xml) {
        match certificate_rkp(&der) {
            Rkp::Absent => {}
            Rkp::NoManufacturer => state = Rkp::NoManufacturer,
            found => return found,
        }
    }
    state
}

fn certificate_rkp(cert: &[u8]) -> Rkp {
    let Some((root, _)) = der::expect(cert, der::SEQUENCE) else {
        return Rkp::Absent;
    };
    let Some((first, _)) = der::split(root) else {
        return Rkp::Absent;
    };
    match first.tag {
        // A bare Extension or TBSCertificate is accepted as well.
        der::OID => extension_rkp(root).unwrap_or(Rkp::Absent),
        der::SEQUENCE => tbs_rkp(first.body),
        0xA0 | der::INTEGER => tbs_rkp(root),
        _ => Rkp::Absent,
    }
}

fn tbs_rkp(tbs: &[u8]) -> Rkp {
    der::elements(tbs)
        .find(|el| el.tag == 0xA3)
        .and_then(|el| der::expect(el.body, der::SEQUENCE))
        .and_then(|(extensions, _)| {
            der::elements(extensions)
                .filter(|el| el.tag == der::SEQUENCE)
                .find_map(|el| extension_rkp(el.body))
        })
        .unwrap_or(Rkp::Absent)
}

/// `None` when the extension is not ProvisioningInfo.
fn extension_rkp(extension: &[u8]) -> Option<Rkp> {
    let (oid, rest) = der::expect(extension, der::OID)?;
    if oid != PROVISIONING_INFO {
        return None;
    }
    let mut fields = der::elements(rest);
    let mut value = fields.next();
    if value.is_some_and(|el| el.tag == der::BOOLEAN) {
        value = fields.next();
    }
    let Some(Element { tag: der::OCTET_STRING, body: mut cbor }) = value else {
        return Some(Rkp::NoManufacturer);
    };
    if let Some((inner, [])) = der::expect(cbor, der::OCTET_STRING) {
        cbor = inner;
    }
    Some(match manufacturer(cbor) {
        Some(name) if !name.is_empty() => Rkp::Manufacturer(name.to_vec()),
        _ => Rkp::NoManufacturer,
    })
}

/// Text at key 3 of the CBOR map.
fn manufacturer(cbor: &[u8]) -> Option<&[u8]> {
    let mut r = Cbor::new(cbor);
    let (5, pairs) = r.head()? else {
        return None;
    };
    for _ in 0..pairs {
        let mut key = r.clone();
        if key.head()? == (0, 3) {
            let (3, len) = key.head()? else {
                return None;
            };
            return key.take(len);
        }
        r.skip()?;
        r.skip()?;
    }
    None
}
