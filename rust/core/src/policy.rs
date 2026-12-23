//! What the companion tells each starting app process.

use alloc::vec::Vec;

use crate::scope::{matches_package, Scope};
use crate::text::{find, lines, trim};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    UserFull,
    UserStealth,
    UserKeep,
    Detectors,
    ScopeRules,
    OmkConfig,
    OmkInjector,
    TrickyStoreTarget,
    TeeSimTarget,
}

/// Reads a file on demand; `None` when it does not exist or is unreadable.
pub trait Files {
    fn read(&self, source: Source) -> Option<Vec<u8>>;
}

/// runtime.state as written by post-fs-data.sh.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub active: bool,
    pub provider: Vec<u8>,
    pub rkp_mfr: Vec<u8>,
    pub stock_mfr: Vec<u8>,
    pub stock_attest_mfr: Vec<u8>,
    pub spoof_vendor: bool,
    pub debug: bool,
}

impl Snapshot {
    pub fn parse(text: &[u8]) -> Snapshot {
        let mut snap = Snapshot::default();
        for line in lines(text) {
            let line = trim(line);
            let Some(eq) = line.iter().position(|&b| b == b'=') else {
                continue;
            };
            let (key, value) = (trim(&line[..eq]), trim(&line[eq + 1..]));
            match key {
                b"active" => snap.active = value == b"1",
                b"provider" => snap.provider = value.to_vec(),
                b"rkp_mfr" => snap.rkp_mfr = value.to_vec(),
                b"stock_mfr" => snap.stock_mfr = value.to_vec(),
                b"stock_attest_mfr" => snap.stock_attest_mfr = value.to_vec(),
                b"spoof_vendor" => snap.spoof_vendor = value == b"1",
                b"debug" => snap.debug = value == b"1",
                _ => {}
            }
        }
        snap
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    BuildFieldsOnly,
    RuntimeAndBuild,
}

/// Stock values to restore in a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restore<'a> {
    pub mode: Mode,
    pub manufacturer: &'a [u8],
    /// `None` keeps the RKP value.
    pub attestation: Option<&'a [u8]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    GmsPhenotype,
    PixelApp,
}

/// DroidGuard / Play Integrity workers are never touched.
const LOCKED: [&[u8]; 3] = [
    b"com.google.android.gms.unstable",
    b"com.google.android.gms:snet",
    b"com.google.android.gms:droidguard",
];

struct Policy<'a, F> {
    process: &'a [u8],
    snap: &'a Snapshot,
    files: &'a F,
}

/// `None` leaves the process unchanged.
pub fn evaluate<'a>(process: &'a [u8], snap: &'a Snapshot, files: &'a impl Files) -> Option<Restore<'a>> {
    if process.is_empty() || !snap.active || snap.rkp_mfr.is_empty() || snap.stock_mfr.is_empty() {
        return None;
    }
    if LOCKED.contains(&process) {
        return None;
    }
    let policy = Policy { process, snap, files };
    let (mode, restore_attestation) = policy.decide()?;

    let stock_attest = if snap.stock_attest_mfr.is_empty() { &snap.stock_mfr } else { &snap.stock_attest_mfr };
    let attestation = (restore_attestation && *stock_attest != snap.rkp_mfr).then_some(stock_attest.as_slice());
    if snap.stock_mfr == snap.rkp_mfr && (attestation.is_none() || stock_attest == b"unknown") {
        return None;
    }
    Some(Restore { mode, manufacturer: &snap.stock_mfr, attestation })
}

impl<F: Files> Policy<'_, F> {
    /// Mode, and whether the attestation manufacturer goes back to stock too.
    fn decide(&self) -> Option<(Mode, bool)> {
        // Per-app overrides. Under OMK, routed apps keep the RKP attestation
        // value so ID attestation matches the keybox.
        if self.listed(Source::UserFull) {
            return Some((Mode::RuntimeAndBuild, !self.omk_attests()));
        }
        if self.listed(Source::UserStealth) {
            return Some((Mode::BuildFieldsOnly, !self.omk_attests()));
        }
        if self.listed(Source::UserKeep) {
            return None;
        }
        match self.rule() {
            // Attestation follows OMK routing, or stays on RKP for other providers.
            Some(Rule::GmsPhenotype) => {
                return Some((Mode::RuntimeAndBuild, self.snap.provider == b"omk" && !self.omk_attests()));
            }
            // Attestation follows whichever KeyMint backend serves the app.
            Some(Rule::PixelApp) => return Some((Mode::RuntimeAndBuild, !self.provider_scope().contains(self.process))),
            None => {}
        }
        // Detectors, sandboxed renderers, GMS subprocesses and a scoped Play
        // Store pass through.
        if self.listed(Source::Detectors)
            || find(self.process, b":sandboxed_process").is_some()
            || self.process.starts_with(b"com.google.android.gms:")
            || (matches_package(self.process, b"com.android.vending")
                && self.provider_scope().contains(self.process))
        {
            return None;
        }
        // Ordinary apps get Java Build fields without hooks.
        Some((Mode::BuildFieldsOnly, !self.omk_attests()))
    }

    fn listed(&self, source: Source) -> bool {
        self.files.read(source).is_some_and(|text| {
            lines(&text).map(trim).any(|entry| entry.first() != Some(&b'#') && matches_package(self.process, entry))
        })
    }

    /// First matching `<exact|pkg>|<gms|pixel>|<pattern>` line.
    fn rule(&self) -> Option<Rule> {
        let text = self.files.read(Source::ScopeRules)?;
        let rule = lines(&text).map(trim).find_map(|line| {
            let mut fields = line.splitn(3, |&b| b == b'|');
            let (kind, group, pattern) = (fields.next()?, fields.next()?, fields.next()?);
            let hit = match kind {
                b"exact" => !pattern.is_empty() && self.process == pattern,
                b"pkg" => matches_package(self.process, pattern),
                _ => false,
            };
            match group {
                b"gms" if hit => Some(Rule::GmsPhenotype),
                b"pixel" if hit => Some(Rule::PixelApp),
                _ => None,
            }
        });
        rule
    }

    fn omk_scope(&self) -> Scope {
        Scope::omk(
            self.files.read(Source::OmkConfig).as_deref(),
            self.files.read(Source::OmkInjector).as_deref(),
        )
    }

    fn omk_attests(&self) -> bool {
        self.snap.provider == b"omk" && self.omk_scope().contains(self.process)
    }

    fn provider_scope(&self) -> Scope {
        let target = |source| self.files.read(source).map(|text| Scope::target_list(&text));
        match self.snap.provider.as_slice() {
            b"omk" => self.omk_scope(),
            b"tricky_store" => target(Source::TrickyStoreTarget).unwrap_or(Scope::None),
            b"teesim" => target(Source::TeeSimTarget).unwrap_or(Scope::None),
            _ if self.files.read(Source::OmkInjector).is_some() => self.omk_scope(),
            _ => target(Source::TrickyStoreTarget)
                .or_else(|| target(Source::TeeSimTarget))
                .unwrap_or(Scope::None),
        }
    }
}
