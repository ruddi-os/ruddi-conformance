// SPDX-License-Identifier: AGPL-3.0-or-later
//! In-memory log of every query the fixture upstream receives. The harness reads
//! it over the control port to see which targets forwarded which names.

use serde::Serialize;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Oldest entries are dropped beyond this many.
const CAPACITY: usize = 200_000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub unix_ms: u128,
    pub src: IpAddr,
    pub transport: &'static str,
    /// Lower case, absolute.
    pub qname: String,
    pub qtype: String,
    pub rd: bool,
    pub cd: bool,
    pub edns: bool,
    pub dnssec_ok: bool,
    /// EDNS option codes present in the query.
    pub edns_options: Vec<u16>,
    /// EDNS Client Subnet as `address/source-prefix`, if present.
    pub ecs: Option<String>,
}

#[derive(Debug, Default)]
pub struct QueryLog {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
}

impl QueryLog {
    pub fn record(&self, mut e: LogEntry) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.next_seq += 1;
        e.seq = g.next_seq;
        e.unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default();
        if g.entries.len() >= CAPACITY {
            g.entries.pop_front();
        }
        g.entries.push_back(e);
    }

    /// Sequence number of the newest entry (0 when empty).
    pub fn mark(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .next_seq
    }

    /// Entries newer than `after`.
    pub fn since(&self, after: u64) -> Vec<LogEntry> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.entries
            .iter()
            .filter(|e| e.seq > after)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.entries.clear();
    }
}
