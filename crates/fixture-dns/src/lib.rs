// SPDX-License-Identifier: AGPL-3.0-or-later
//! The fixture upstream of the RuDDI conformance harness.
//!
//! Every target in a conformance run forwards to this server instead of the
//! internet, so answers are deterministic and the harness knows the truth for
//! every query. It also keeps a log of the queries it receives (to check, for
//! example, that a dotless name was *not* forwarded) and can serve blocklist
//! files over HTTP so list subscriptions work offline.

pub mod config;
pub mod control;
pub mod http;
pub mod log;
pub mod server;
pub mod zones;

// Linked only for its `std` implementation; see the workspace Cargo.toml.
use critical_section as _;

pub use server::{Fixture, Proto};
