//! ProvisioningInfo CBOR as JSON.

use rkp_core::cbor::Cbor;

use crate::json::push_str;
use crate::x509::hex;

const MAX_DEPTH: usize = 8;

/// `None` unless `data` is exactly one map of supported types.
pub fn map_to_json(data: &[u8]) -> Option<String> {
    if data.first()? >> 5 != 5 {
        return None;
    }
    let mut r = Cbor::new(data);
    let mut out = String::new();
    value(&mut r, &mut out, 0)?;
    r.is_empty().then_some(out)
}

fn text(r: &mut Cbor, len: u64) -> Option<String> {
    Some(String::from_utf8_lossy(r.take(len)?).into_owned())
}

/// Integers are limited to what fits a signed 64-bit value.
fn integer(negative: bool, arg: u64) -> Option<i64> {
    let n = i64::try_from(arg).ok()?;
    if !negative {
        return Some(n);
    }
    (n != i64::MAX).then(|| -1 - n)
}

fn value(r: &mut Cbor, out: &mut String, depth: usize) -> Option<()> {
    let before = r.len();
    let (major, arg) = r.head()?;
    match major {
        0 | 1 => out.push_str(&integer(major == 1, arg)?.to_string()),
        2 => {
            out.push('"');
            out.push_str(&hex(r.take(arg)?));
            out.push('"');
        }
        3 => push_str(out, &text(r, arg)?),
        4 | 5 => {
            let is_map = major == 5;
            if depth + 1 > MAX_DEPTH || arg > r.len() as u64 / if is_map { 2 } else { 1 } {
                return None;
            }
            out.push(if is_map { '{' } else { '[' });
            for i in 0..arg {
                if i > 0 {
                    out.push(',');
                }
                if is_map {
                    let key = match r.head()? {
                        (major @ (0 | 1), arg) => integer(major == 1, arg)?.to_string(),
                        (3, len) => text(r, len)?,
                        _ => return None,
                    };
                    push_str(out, &key);
                    out.push(':');
                }
                value(r, out, depth + 1)?;
            }
            out.push(if is_map { '}' } else { ']' });
        }
        // false, true and null are always a single byte
        7 if before - r.len() == 1 => out.push_str(match arg {
            20 => "false",
            21 => "true",
            22 => "null",
            _ => return None,
        }),
        _ => return None,
    }
    Some(())
}
