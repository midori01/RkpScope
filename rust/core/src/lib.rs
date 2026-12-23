//! Parsers shared by the `rkpctl` command and the Zygisk companion.
//!
//! Everything works on bytes and never panics on malformed input, since the
//! companion serves every app launch from one process.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cbor;
pub mod cert;
pub mod der;
pub mod lists;
pub mod omk_config;
pub mod policy;
pub mod scope;
pub mod text;
