//! C interface to the policy for the Zygisk companion. The declarations live
//! in src/native/include/policy_engine.hpp.
//!
//! The library is linked into the module that Zygote loads, so it stays
//! `no_std` and takes only malloc, stdio and abort from libc.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_char, c_int, c_void, CStr};

use rkp_core::policy::{self, Files, Mode, Snapshot, Source};
use rkp_core::scope::Scope;

const PROP_VALUE_MAX: usize = 92;

extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
    fn abort() -> !;
    fn fopen(path: *const c_char, mode: *const c_char) -> *mut c_void;
    fn fread(buf: *mut c_void, size: usize, count: usize, file: *mut c_void) -> usize;
    fn ferror(file: *mut c_void) -> c_int;
    fn fclose(file: *mut c_void) -> c_int;
}

struct Malloc;

// SAFETY: malloc aligns to 16 bytes and nothing here needs more.
unsafe impl GlobalAlloc for Malloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > 16 {
            return core::ptr::null_mut();
        }
        malloc(layout.size()).cast()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _: Layout) {
        free(ptr.cast());
    }

    unsafe fn realloc(&self, ptr: *mut u8, _: Layout, size: usize) -> *mut u8 {
        realloc(ptr.cast(), size).cast()
    }
}

#[global_allocator]
static ALLOCATOR: Malloc = Malloc;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

/// Mirrors `rkp_scope::StatePaths`.
#[repr(C)]
pub struct StatePaths {
    runtime_state: *const c_char,
    scope_rules: *const c_char,
    user_full: *const c_char,
    user_stealth: *const c_char,
    user_keep: *const c_char,
    detectors: *const c_char,
    debug_log: *const c_char,
    omk_config: *const c_char,
    omk_injector: *const c_char,
    ts_target: *const c_char,
    tee_target: *const c_char,
}

/// Mirrors `rkp_scope::RuntimeSnapshot`.
#[repr(C)]
pub struct RuntimeSnapshot {
    active: bool,
    provider: [u8; 32],
    rkp_mfr: [u8; PROP_VALUE_MAX],
    stock_mfr: [u8; PROP_VALUE_MAX],
    stock_attest_mfr: [u8; PROP_VALUE_MAX],
    spoof_vendor: bool,
    debug: bool,
}

/// Mirrors `rkp_scope::PolicyDecision`; the caller fills in `magic`.
#[repr(C)]
pub struct PolicyDecision {
    magic: u32,
    mode: u8,
    flags: u8,
    prop_mfr: [u8; PROP_VALUE_MAX],
    attest_mfr: [u8; PROP_VALUE_MAX],
}

const FLAG_OVERRIDE_VENDOR: u8 = 1;

impl Files for StatePaths {
    fn read(&self, source: Source) -> Option<Vec<u8>> {
        let path = match source {
            Source::UserFull => self.user_full,
            Source::UserStealth => self.user_stealth,
            Source::UserKeep => self.user_keep,
            Source::Detectors => self.detectors,
            Source::ScopeRules => self.scope_rules,
            Source::OmkConfig => self.omk_config,
            Source::OmkInjector => self.omk_injector,
            Source::TrickyStoreTarget => self.ts_target,
            Source::TeeSimTarget => self.tee_target,
        };
        // SAFETY: the C++ side only stores null or NUL-terminated paths.
        unsafe { read_file(path) }
    }
}

/// # Safety
/// `path` is null or NUL-terminated.
unsafe fn read_file(path: *const c_char) -> Option<Vec<u8>> {
    if path.is_null() {
        return None;
    }
    let file = fopen(path, c"re".as_ptr());
    if file.is_null() {
        return None;
    }
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = fread(chunk.as_mut_ptr().cast(), 1, chunk.len(), file);
        data.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if n < chunk.len() {
            break;
        }
    }
    let complete = ferror(file) == 0;
    fclose(file);
    complete.then_some(data)
}

/// # Safety
/// `s` is null or NUL-terminated and outlives the result.
unsafe fn bytes<'a>(s: *const c_char) -> &'a [u8] {
    if s.is_null() {
        b""
    } else {
        CStr::from_ptr(s).to_bytes()
    }
}

/// Stores `src` NUL-terminated, truncating it like a system property.
fn store<const N: usize>(dst: &mut [u8; N], src: &[u8]) {
    *dst = [0; N];
    for (d, s) in dst.iter_mut().take(N - 1).zip(src) {
        *d = *s;
    }
}

fn load(src: &[u8]) -> Vec<u8> {
    src.iter().copied().take_while(|&b| b != 0).collect()
}

/// # Safety
/// `path` is null or NUL-terminated; `out` points to a writable snapshot.
#[no_mangle]
pub unsafe extern "C" fn rkp_load_snapshot(path: *const c_char, out: *mut RuntimeSnapshot) -> bool {
    let Some(text) = read_file(path) else {
        return false;
    };
    let snap = Snapshot::parse(&text);
    let out = &mut *out;
    out.active = snap.active;
    store(&mut out.provider, &snap.provider);
    store(&mut out.rkp_mfr, &snap.rkp_mfr);
    store(&mut out.stock_mfr, &snap.stock_mfr);
    store(&mut out.stock_attest_mfr, &snap.stock_attest_mfr);
    out.spoof_vendor = snap.spoof_vendor;
    out.debug = snap.debug;
    true
}

/// # Safety
/// `process` is null or NUL-terminated; the other pointers are valid.
#[no_mangle]
pub unsafe extern "C" fn rkp_evaluate(
    process: *const c_char,
    paths: *const StatePaths,
    snap: *const RuntimeSnapshot,
    out: *mut PolicyDecision,
) {
    let (snap, out) = (&*snap, &mut *out);
    let state = Snapshot {
        active: snap.active,
        provider: load(&snap.provider),
        rkp_mfr: load(&snap.rkp_mfr),
        stock_mfr: load(&snap.stock_mfr),
        stock_attest_mfr: load(&snap.stock_attest_mfr),
        spoof_vendor: snap.spoof_vendor,
        debug: snap.debug,
    };
    let Some(restore) = policy::evaluate(bytes(process), &state, &*paths) else {
        return;
    };
    out.mode = match restore.mode {
        Mode::BuildFieldsOnly => 1,
        Mode::RuntimeAndBuild => 2,
    };
    out.flags = if state.spoof_vendor { FLAG_OVERRIDE_VENDOR } else { 0 };
    store(&mut out.prop_mfr, restore.manufacturer);
    store(&mut out.attest_mfr, restore.attestation.unwrap_or_default());
}

/// # Safety
/// Every pointer is null or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn rkp_omk_routes(
    config: *const c_char,
    injector: *const c_char,
    process: *const c_char,
) -> bool {
    Scope::omk(read_file(config).as_deref(), read_file(injector).as_deref()).contains(bytes(process))
}

/// # Safety
/// Every pointer is null or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn rkp_target_list_contains(path: *const c_char, process: *const c_char) -> bool {
    read_file(path).is_some_and(|text| Scope::target_list(&text).contains(bytes(process)))
}
