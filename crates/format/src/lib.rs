// SPDX-License-Identifier: AGPL-3.0-or-later
//! File formats of the RuDDI conformance harness.
//!
//! Two kinds of files are defined here, both TOML:
//!
//! * **Query sets** (`querysets/*.toml`): the DNS queries to send and what RuDDI's
//!   `dnsd` is expected to answer. See [`QuerySet`] and `docs/query-set-format.md`.
//! * **Target files** (`targets/*.toml`): the DNS servers under test, the reference
//!   servers they are compared with, and the fixture upstream that acts as the
//!   source of truth. See [`TargetsFile`].
//!
//! This crate only parses and validates. It does no I/O apart from reading files,
//! so it can be reused by tools such as editors or linters.

mod capability;
mod error;
mod names;
mod queryset;
mod record_spec;
mod targets;

pub use capability::Capability;
pub use error::{Issue, LoadError};
pub use names::{Field, Rcode, Transport, Verdict};
pub use queryset::{
    Case, Expect, FlagExpect, KnownDifference, NONCE_PLACEHOLDER, OneOrMany, Query, QuerySet,
    UpstreamExpect, load_dir,
};
pub use record_spec::RecordSpec;
pub use targets::{Oracle, Role, Target, TargetsFile};

/// The only format version this crate reads. Every file starts with `format = 1`.
pub const FORMAT_VERSION: u32 = 1;

// Linked only for its `std` implementation; see the workspace Cargo.toml.
use critical_section as _;
