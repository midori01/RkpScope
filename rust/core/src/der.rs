//! Definite-length DER elements.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    pub tag: u8,
    pub body: &'a [u8],
}

pub const BOOLEAN: u8 = 0x01;
pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;

/// Splits the first element off `data`. High tag numbers and indefinite
/// lengths do not occur in certificates and are rejected.
pub fn split(data: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&tag, rest) = data.split_first()?;
    if tag & 0x1F == 0x1F {
        return None;
    }
    let (&first, mut rest) = rest.split_first()?;
    let mut len = first as usize;
    if first >= 0x80 {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = rest.get(..n)?;
        rest = rest.get(n..)?;
        len = bytes.iter().try_fold(0usize, |acc, &b| acc.checked_mul(256)?.checked_add(b as usize))?;
    }
    let body = rest.get(..len)?;
    Some((Element { tag, body }, rest.get(len..)?))
}

/// Like [`split`], but only accepts `tag`.
pub fn expect(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (el, rest) = split(data)?;
    (el.tag == tag).then_some((el.body, rest))
}

/// Elements up to the end or the first malformed one.
pub fn elements(data: &[u8]) -> impl Iterator<Item = Element<'_>> {
    let mut rest = data;
    core::iter::from_fn(move || {
        let (el, tail) = split(rest)?;
        rest = tail;
        Some(el)
    })
}
