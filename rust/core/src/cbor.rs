//! Definite-length CBOR items.

#[derive(Clone)]
pub struct Cbor<'a> {
    rest: &'a [u8],
}

const MAX_DEPTH: usize = 32;

impl<'a> Cbor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cbor { rest: data }
    }

    pub fn len(&self) -> usize {
        self.rest.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn take(&mut self, n: u64) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(usize::try_from(n).ok()?)?;
        self.rest = tail;
        Some(head)
    }

    /// Major type and argument.
    pub fn head(&mut self) -> Option<(u8, u64)> {
        let first = self.take(1)?[0];
        let arg = match first & 0x1F {
            ai @ 0..=23 => ai as u64,
            ai @ 24..=27 => self.take(1 << (ai - 24))?.iter().fold(0, |v, &b| v << 8 | b as u64),
            _ => return None,
        };
        Some((first >> 5, arg))
    }

    /// Steps over one item with everything inside it.
    pub fn skip(&mut self) -> Option<()> {
        self.skip_nested(0)
    }

    fn skip_nested(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        let (major, arg) = self.head()?;
        let items = match major {
            2 | 3 => {
                self.take(arg)?;
                0
            }
            4 => arg,
            5 => arg.checked_mul(2)?,
            6 => 1,
            _ => 0,
        };
        for _ in 0..items {
            self.skip_nested(depth + 1)?;
        }
        Some(())
    }
}
