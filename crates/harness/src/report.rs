// SPDX-License-Identifier: AGPL-3.0-or-later
//! The run report: JSON for machines, a text table for the terminal and
//! Markdown for CI artifacts and issues.

use ruddi_conformance_format::{Capability, Field};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::SystemTime;

use crate::evaluate::{ExpectOutcome, Observed};
use crate::runner::{results_by_target, target_order};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetStatus {
    Ok,
    Unreachable,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetInfo {
    pub name: String,
    pub role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    pub address: String,
    pub capabilities: Vec<Capability>,
    pub status: TargetStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CompareStatus {
    /// Same on every compared field.
    Same,
    /// Differs on at least one field not covered by a `known` entry.
    Differs,
    /// Differs, but every difference is a documented `known` difference.
    Known,
    /// The subject gave no observation to compare with.
    Incomparable,
}

#[derive(Debug, Clone, Serialize)]
pub struct FieldDiff {
    pub field: Field,
    pub subject: String,
    pub reference: String,
    pub known: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Comparison {
    pub status: CompareStatus,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetResult {
    pub target: String,
    /// False when the target lacks a capability the case requires.
    pub applicable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<Capability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<Observed>,
    /// Result of the case's `expect` for this target (RuDDI's spec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expect: Option<ExpectOutcome>,
    /// Comparison with the subject (references only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CaseReport {
    pub id: String,
    pub full_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Query name as sent (nonce filled in).
    pub qname: String,
    pub qtype: String,
    pub transport: String,
    pub compare: Vec<Field>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// The fixture upstream's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oracle: Option<Observed>,
    pub results: Vec<TargetResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetReport {
    pub id: String,
    pub title: String,
    pub path: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub spec: Vec<String>,
    pub cases: Vec<CaseReport>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TargetSummary {
    /// Cases where the target met the case's `expect`.
    pub spec_pass: usize,
    pub spec_fail: usize,
    pub not_applicable: usize,
    pub no_response: usize,
    /// Comparison with the subject (references only, empty in survey mode).
    pub same: usize,
    pub differs: usize,
    pub known: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub cases: usize,
    pub skipped: usize,
    pub targets: BTreeMap<String, TargetSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// Version of this report's JSON layout.
    pub format: u32,
    pub tool_version: &'static str,
    pub run_id: String,
    pub started: String,
    pub duration_ms: u64,
    /// `None` in survey mode (no subject reachable or `--subject none`).
    pub subject: Option<String>,
    pub oracle: String,
    pub upstream_log: bool,
    pub targets: Vec<TargetInfo>,
    pub sets: Vec<SetReport>,
    pub summary: Summary,
}

impl Report {
    pub fn summarise(&mut self) {
        let mut s = Summary::default();
        for t in &self.targets {
            if t.status == TargetStatus::Ok {
                s.targets.insert(t.name.clone(), TargetSummary::default());
            }
        }
        for set in &self.sets {
            for c in &set.cases {
                s.cases += 1;
                if c.skipped.is_some() {
                    s.skipped += 1;
                    continue;
                }
                for r in &c.results {
                    let ts = s.targets.entry(r.target.clone()).or_default();
                    if !r.applicable {
                        ts.not_applicable += 1;
                        continue;
                    }
                    if r.observed.as_ref().is_some_and(|o| !o.obs.answered()) {
                        ts.no_response += 1;
                    }
                    match &r.expect {
                        Some(e) if e.passed() => ts.spec_pass += 1,
                        Some(_) => ts.spec_fail += 1,
                        None => {}
                    }
                    match r.comparison.as_ref().map(|c| c.status) {
                        Some(CompareStatus::Same) => ts.same += 1,
                        Some(CompareStatus::Differs) => ts.differs += 1,
                        Some(CompareStatus::Known) => ts.known += 1,
                        _ => {}
                    }
                }
            }
        }
        self.summary = s;
    }

    /// Cases where the subject failed its expectations.
    pub fn subject_failures(&self) -> usize {
        self.subject
            .as_ref()
            .and_then(|s| self.summary.targets.get(s))
            .map(|t| t.spec_fail)
            .unwrap_or(0)
    }

    /// Differences between the subject and a reference that no `known` entry covers.
    pub fn unexpected_differences(&self) -> usize {
        self.summary.targets.values().map(|t| t.differs).sum()
    }

    /// Text for the terminal. `verbose` adds every reference's spec failures.
    pub fn render_text(&self, verbose: bool) -> String {
        let mut out = String::new();
        let order = target_order(self);
        let _ = writeln!(
            out,
            "RuDDI conformance run {} ({}), {} ms",
            self.run_id, self.started, self.duration_ms
        );
        match &self.subject {
            Some(s) => {
                let _ = writeln!(out, "subject: {s}; references are compared with it");
            }
            None => {
                let _ = writeln!(
                    out,
                    "survey mode: no subject; every target is checked against the spec"
                );
            }
        }
        for t in &self.targets {
            let product = t.product.as_deref().unwrap_or("");
            let status = match t.status {
                TargetStatus::Ok => String::new(),
                TargetStatus::Unreachable => {
                    format!("  UNREACHABLE ({})", t.note.as_deref().unwrap_or(""))
                }
            };
            let _ = writeln!(
                out,
                "  {:<12} {:<9} {:<22} {}{}",
                t.name, t.role, t.address, product, status
            );
        }
        if !self.upstream_log {
            let _ = writeln!(
                out,
                "  (no upstream query log: `upstream` checks are not made)"
            );
        }
        let width = 16;
        for set in &self.sets {
            let _ = writeln!(out, "\n{}  {}", set.id, set.title);
            let _ = write!(out, "  {:<34}", "case");
            for t in &order {
                let _ = write!(out, "{:<width$}", t);
            }
            out.push('\n');
            for c in &set.cases {
                let _ = write!(out, "  {:<34}", truncate(&c.id, 33));
                if let Some(why) = &c.skipped {
                    let _ = writeln!(out, "skipped: {why}");
                    continue;
                }
                let by = results_by_target(c);
                for t in &order {
                    let cell = by.get(t.as_str()).map(|r| self.cell(r)).unwrap_or_default();
                    let _ = write!(out, "{:<width$}", truncate(&cell, width - 1));
                }
                out.push('\n');
            }
        }

        // Details: what needs attention.
        let mut details = String::new();
        for set in &self.sets {
            for c in &set.cases {
                for r in &c.results {
                    let is_subject = Some(&r.target) == self.subject.as_ref();
                    if let Some(e) = &r.expect
                        && !e.passed()
                        && (is_subject || self.subject.is_none() || verbose)
                    {
                        let _ = writeln!(
                            details,
                            "  {} [{}] {}",
                            c.full_id,
                            r.target,
                            e.failures.join("; ")
                        );
                    }
                    if let Some(cmp) = &r.comparison
                        && (cmp.status == CompareStatus::Differs
                            || (verbose && cmp.status == CompareStatus::Known))
                    {
                        for d in &cmp.fields {
                            let tag = if d.known { "known" } else { "DIFF" };
                            let _ = writeln!(
                                details,
                                "  {} [{}] {tag} {}: subject {} / {} {}",
                                c.full_id, r.target, d.field, d.subject, r.target, d.reference
                            );
                        }
                    }
                }
            }
        }
        if !details.is_empty() {
            let _ = writeln!(out, "\ndetails");
            out.push_str(&details);
        }

        let _ = writeln!(
            out,
            "\nsummary: {} cases, {} skipped",
            self.summary.cases, self.summary.skipped
        );
        for t in &order {
            if let Some(s) = self.summary.targets.get(t) {
                let _ = write!(
                    out,
                    "  {:<12} spec {} pass / {} fail, {} n/a",
                    t, s.spec_pass, s.spec_fail, s.not_applicable
                );
                if self.subject.is_some() && Some(t) != self.subject.as_ref() {
                    let _ = write!(
                        out,
                        "; vs subject {} same / {} differ / {} known",
                        s.same, s.differs, s.known
                    );
                }
                out.push('\n');
            }
        }
        out
    }

    fn cell(&self, r: &TargetResult) -> String {
        if !r.applicable {
            return "-".into();
        }
        let verdict = r
            .observed
            .as_ref()
            .map(|o| o.verdict.to_string())
            .unwrap_or_default();
        let is_subject = Some(&r.target) == self.subject.as_ref();
        let spec_mark = match &r.expect {
            Some(e) if e.passed() => "ok",
            Some(_) => "FAIL",
            None => "..",
        };
        if is_subject || self.subject.is_none() {
            return format!("{spec_mark} {verdict}");
        }
        match r.comparison.as_ref().map(|c| c.status) {
            Some(CompareStatus::Same) => format!("= {verdict}"),
            Some(CompareStatus::Known) => format!("~ {verdict}"),
            Some(CompareStatus::Differs) => format!("≠ {verdict}"),
            _ => format!("{spec_mark} {verdict}"),
        }
    }

    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        let order = target_order(self);
        let _ = writeln!(out, "# RuDDI conformance report\n");
        let _ = writeln!(
            out,
            "Run `{}`, started {}, took {} ms. {}\n",
            self.run_id,
            self.started,
            self.duration_ms,
            match &self.subject {
                Some(s) => format!("Subject: **{s}**; references are compared with it."),
                None =>
                    "Survey mode: no subject, every target is checked against RuDDI's spec.".into(),
            }
        );
        let _ = writeln!(
            out,
            "| Target | Role | Product | Status |\n|---|---|---|---|"
        );
        for t in &self.targets {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                t.name,
                t.role,
                t.product.as_deref().unwrap_or(""),
                match t.status {
                    TargetStatus::Ok => "ok",
                    TargetStatus::Unreachable => "unreachable",
                }
            );
        }
        let _ = writeln!(
            out,
            "\nCells show the verdict. `ok` / `FAIL`: the target met / missed RuDDI's expectation for the case. \
             `=` same as the subject, `≠` differs, `~` a known difference, `-` not applicable (capability missing).\n"
        );
        for set in &self.sets {
            let _ = writeln!(out, "## {} — {}\n", set.id, md(&set.title));
            if !set.spec.is_empty() {
                let _ = writeln!(out, "Spec: {}\n", md(&set.spec.join("; ")));
            }
            let _ = write!(out, "| Case |");
            for t in &order {
                let _ = write!(out, " {t} |");
            }
            let _ = write!(out, "\n|---|");
            for _ in &order {
                let _ = write!(out, "---|");
            }
            out.push('\n');
            for c in &set.cases {
                let _ = write!(out, "| `{}` |", c.id);
                if let Some(why) = &c.skipped {
                    let _ = write!(out, " skipped: {} |", md(why));
                    for _ in 1..order.len() {
                        out.push_str(" |");
                    }
                    out.push('\n');
                    continue;
                }
                let by = results_by_target(c);
                for t in &order {
                    let cell = by.get(t.as_str()).map(|r| self.cell(r)).unwrap_or_default();
                    let _ = write!(out, " {} |", md(&cell));
                }
                out.push('\n');
            }
            // Notes per case: failures and differences.
            let mut notes = String::new();
            for c in &set.cases {
                for r in &c.results {
                    if let Some(e) = &r.expect
                        && !e.passed()
                    {
                        let _ = writeln!(
                            notes,
                            "- `{}` **{}**: {}",
                            c.id,
                            r.target,
                            md(&e.failures.join("; "))
                        );
                    }
                    if let Some(cmp) = &r.comparison
                        && matches!(cmp.status, CompareStatus::Differs | CompareStatus::Known)
                    {
                        let parts: Vec<String> = cmp
                            .fields
                            .iter()
                            .map(|d| format!("{} {} vs {}", d.field, d.subject, d.reference))
                            .collect();
                        let why = cmp
                            .known_reason
                            .as_deref()
                            .map(|r| format!(" (known: {r})"))
                            .unwrap_or_default();
                        let _ = writeln!(
                            notes,
                            "- `{}` **{}** differs from the subject: {}{}",
                            c.id,
                            r.target,
                            md(&parts.join("; ")),
                            md(&why)
                        );
                    }
                }
            }
            if !notes.is_empty() {
                let _ = writeln!(out, "\n{notes}");
            } else {
                out.push('\n');
            }
        }
        let _ = writeln!(
            out,
            "## Summary\n\n{} cases, {} skipped.\n",
            self.summary.cases, self.summary.skipped
        );
        let _ = writeln!(
            out,
            "| Target | Spec pass | Spec fail | n/a | Same | Differs | Known |\n|---|---|---|---|---|---|---|"
        );
        for t in &order {
            if let Some(s) = self.summary.targets.get(t) {
                let _ = writeln!(
                    out,
                    "| {t} | {} | {} | {} | {} | {} | {} |",
                    s.spec_pass, s.spec_fail, s.not_applicable, s.same, s.differs, s.known
                );
            }
        }
        out
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// Escape text for a Markdown table cell.
fn md(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// `YYYY-MM-DDTHH:MM:SSZ` without a date crate (civil-from-days, H. Hinnant).
pub fn rfc3339(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rfc3339_known_dates() {
        assert_eq!(rfc3339(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_225_200);
        assert_eq!(rfc3339(t), "2026-12-25T19:00:00Z");
        let leap = SystemTime::UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(rfc3339(leap), "2000-02-29T00:00:00Z");
    }
}
