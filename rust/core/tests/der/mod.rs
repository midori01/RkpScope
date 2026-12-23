//! Builds sample certificates.

pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    let head: &[u8] = if body.len() < 0x80 { &len[3..] } else { &[0x84, len[0], len[1], len[2], len[3]] };
    [&[tag], head, body].concat()
}

pub fn pem(der: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in der.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            text.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n")
}

fn name(attributes: &[(u8, &[u8])]) -> Vec<u8> {
    let set = |&(kind, text): &(u8, &[u8])| {
        tlv(0x31, &tlv(0x30, &[tlv(6, &[0x55, 4, kind]), tlv(12, text)].concat()))
    };
    tlv(0x30, &attributes.iter().flat_map(set).collect::<Vec<u8>>())
}

/// Certificate for CN=Test, valid through 2026, with an optional extra extension.
pub fn cert(serial: &[u8], extension: Option<&[u8]>) -> Vec<u8> {
    let validity = [tlv(0x17, b"260101000000Z"), tlv(0x17, b"270101000000Z")].concat();
    let mut tbs = [
        tlv(0xA0, b"\x02\x01\x02"),
        tlv(2, serial),
        tlv(0x30, b""),
        name(&[(5, b"49a2"), (12, b"TEE")]),
        tlv(0x30, &validity),
        name(&[(3, b"Test")]),
        tlv(0x30, b""),
    ]
    .concat();
    if let Some(ext) = extension {
        let other = tlv(0x30, &[tlv(6, b"\x55\x1d\x0f"), tlv(4, b"\x03\x02\x07\x80")].concat());
        tbs.extend(tlv(0xA3, &tlv(0x30, &[other, tlv(0x30, ext)].concat())));
    }
    tlv(0x30, &[tlv(0x30, &tbs), tlv(0x30, b""), tlv(3, b"\0")].concat())
}
