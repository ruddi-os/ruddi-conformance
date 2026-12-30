// SPDX-License-Identifier: AGPL-3.0-or-later
//! Differential DNS conformance harness for RuDDI.
//!
//! The same query sets are sent to RuDDI's `dnsd` (the *subject*) and to
//! general-purpose DNS servers run as black boxes (unbound and dnsmasq).
//! Every target forwards to the fixture upstream, whose answer is the
//! truth each response is classified against. The subject is checked against
//! the expectations written in the query sets (RuDDI's spec), and each
//! reference is compared with the subject field by field.
//!
//! Clean-room rule: reference servers are configured from their documentation
//! and observed over DNS only. Never read their source code for this project.

pub mod client;
pub mod evaluate;
pub mod observe;
pub mod report;
pub mod runner;
pub mod upstream;

// Linked only for its `std` implementation; see the workspace Cargo.toml.
use critical_section as _;
