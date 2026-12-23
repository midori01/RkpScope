//! Which processes a Keystore provider serves.

use alloc::vec::Vec;

use crate::text::{is_blank, lines, strip_bom, trim, trim_end};

enum Value {
    Scalar(Vec<u8>),
    Array(Vec<Vec<u8>>),
    Table,
}

/// Lenient reader for the TOML subset OMK uses in config.toml and injector.toml.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_blanks(&mut self) {
        while self.peek().is_some_and(|b| is_blank(b) || b == b'\r') {
            self.pos += 1;
        }
    }

    fn skip_line(&mut self) {
        while self.next().is_some_and(|b| b != b'\n') {}
    }

    /// Reads up to the closing quote; a string never spans lines.
    fn quoted(&mut self, quote: u8) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'\n' || b == b'\r' {
                break;
            }
            self.pos += 1;
            if b == quote {
                break;
            }
            if b == b'\\' && quote == b'"' {
                match self.next() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(esc) => out.push(esc),
                    None => break,
                }
            } else {
                out.push(b);
            }
        }
        out
    }

    fn bare(&mut self, stop: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'#') || stop.contains(&b) {
                break;
            }
            out.push(b);
            self.pos += 1;
        }
        out
    }

    fn section(&mut self) -> Vec<u8> {
        let mut name = Vec::new();
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            self.pos += 1;
            match b {
                b']' | b'\r' => {
                    self.skip_line();
                    break;
                }
                b'[' | b'"' | b'\'' => {}
                _ => name.push(b),
            }
        }
        trim(&name).to_vec()
    }

    /// Strings directly inside an array; nested arrays are skipped.
    fn array(&mut self) -> Vec<Vec<u8>> {
        let mut items = Vec::new();
        let mut depth = 1;
        while depth > 0 {
            match self.next() {
                None => break,
                Some(b'#') => self.skip_line(),
                Some(quote @ (b'"' | b'\'')) => {
                    let item = self.quoted(quote);
                    if depth == 1 {
                        items.push(item);
                    }
                }
                Some(b'[') => depth += 1,
                Some(b']') => depth -= 1,
                Some(_) => {}
            }
        }
        items
    }

    fn skip_table(&mut self) {
        let mut depth = 1;
        while depth > 0 {
            match self.next() {
                None => break,
                Some(b'#') => self.skip_line(),
                Some(quote @ (b'"' | b'\'')) => {
                    self.quoted(quote);
                }
                Some(b'{') => depth += 1,
                Some(b'}') => depth -= 1,
                Some(_) => {}
            }
        }
    }

    fn value(&mut self) -> Option<Value> {
        self.skip_blanks();
        Some(match self.peek()? {
            b'\n' => return None,
            b'[' => {
                self.pos += 1;
                Value::Array(self.array())
            }
            b'{' => {
                self.pos += 1;
                self.skip_table();
                Value::Table
            }
            quote @ (b'"' | b'\'') => {
                self.pos += 1;
                Value::Scalar(self.quoted(quote))
            }
            _ => Value::Scalar(self.bare(b",")),
        })
    }
}

/// Calls `visit(section, key, value)` for every assignment.
fn walk(toml: &[u8], mut visit: impl FnMut(&[u8], &[u8], Value)) {
    let mut r = Reader { buf: strip_bom(toml), pos: 0 };
    let mut section = Vec::new();
    while let Some(b) = r.peek() {
        let key = match b {
            b' ' | b'\t' | b'\r' | b'\n' => {
                r.pos += 1;
                continue;
            }
            b'#' => {
                r.skip_line();
                continue;
            }
            b'[' => {
                r.pos += 1;
                section = r.section();
                continue;
            }
            b'"' | b'\'' => {
                r.pos += 1;
                r.quoted(b)
            }
            _ => r.bare(b"="),
        };
        r.skip_blanks();
        if key.is_empty() || r.peek() != Some(b'=') {
            r.skip_line();
            continue;
        }
        r.pos += 1;
        if let Some(value) = r.value() {
            visit(&section, &key, value);
        }
    }
}

/// True for `key` in `[section]` and for the dotted `section.key` at the root.
fn is_key(section: &[u8], key: &[u8], want_section: &[u8], want_key: &[u8]) -> bool {
    if section == want_section {
        return key == want_key;
    }
    section.is_empty()
        && key.strip_prefix(want_section).and_then(|k| k.strip_prefix(b".")) == Some(want_key)
}

/// `backend = "replace"`: OMK serves every process.
pub fn is_replace_mode(config: &[u8]) -> bool {
    let mut replace = false;
    walk(config, |section, key, value| {
        if let Value::Scalar(v) = value {
            if is_key(section, key, b"main", b"backend") {
                replace = v == b"replace";
            }
        }
    });
    replace
}

#[derive(Debug, PartialEq, Eq)]
pub enum Scope {
    None,
    All,
    AllExcept { deny: Vec<Vec<u8>> },
    List { allow: Vec<Vec<u8>>, deny: Vec<Vec<u8>> },
}

impl Scope {
    /// OMK routing; a missing file is `None`.
    pub fn omk(config: Option<&[u8]>, injector: Option<&[u8]>) -> Scope {
        if config.is_some_and(is_replace_mode) {
            return Scope::All;
        }
        let Some(injector) = injector else {
            return Scope::None;
        };
        let (mut enabled, mut filter) = (true, true);
        let (mut scoop, mut deny) = (Vec::new(), Vec::new());
        walk(injector, |section, key, value| match value {
            Value::Array(items) => {
                if section.is_empty() && key == b"scoop" {
                    scoop.extend(items);
                } else if is_key(section, key, b"filter", b"deny_packages") {
                    deny.extend(items);
                }
            }
            Value::Scalar(v) => {
                let flag = match v.as_slice() {
                    b"true" => true,
                    b"false" => false,
                    _ => return,
                };
                if is_key(section, key, b"main", b"enabled") {
                    enabled = flag;
                } else if is_key(section, key, b"filter", b"enabled") {
                    filter = flag;
                }
            }
            Value::Table => {}
        });
        if !enabled {
            return Scope::None;
        }
        if !filter {
            return Scope::AllExcept { deny: unique(deny) };
        }
        Scope::List { allow: unique(scoop), deny: unique(deny) }
    }

    /// TrickyStore / TEESimulator target.txt.
    pub fn target_list(text: &[u8]) -> Scope {
        let mut pkgs = Vec::new();
        for line in lines(text) {
            let line = line.split(|&b| b == b'#').next().unwrap_or_default();
            let mut pkg = trim(line);
            if pkg.first() == Some(&b'[') {
                continue;
            }
            while let [rest @ .., b'!' | b'?'] = pkg {
                pkg = rest;
            }
            pkgs.push(trim_end(pkg).to_vec());
        }
        Scope::List { allow: unique(pkgs), deny: Vec::new() }
    }

    pub fn contains(&self, process: &[u8]) -> bool {
        let hit = |pkgs: &[Vec<u8>]| pkgs.iter().any(|pkg| matches_package(process, pkg));
        match self {
            _ if process.is_empty() => false,
            Scope::None => false,
            Scope::All => true,
            Scope::AllExcept { deny } => !hit(deny),
            Scope::List { allow, deny } => hit(allow) && !hit(deny),
        }
    }
}

fn unique(items: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    for item in items {
        if !item.is_empty() && !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// True for the package's main process and its `package:name` subprocesses.
pub fn matches_package(process: &[u8], package: &[u8]) -> bool {
    !package.is_empty()
        && process
            .strip_prefix(package)
            .is_some_and(|rest| rest.is_empty() || rest[0] == b':')
}
