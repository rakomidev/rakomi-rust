//! Rakomi SDK for Rust.
//!
//! This crate re-exports everything from the [`rakomi`] crate: [`Client`] signs users in, refreshes and revokes
//! tokens and verifies access tokens; [`discover`] reads an issuer's metadata and key set.
//! Depending on either crate gives you the same API.

#![forbid(unsafe_code)]

pub use rakomi::*;
