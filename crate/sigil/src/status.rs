//! Structured `scry` / `verify` facts for `--json`, read from library data (headers, shard
//! counts, the same recoverability checks Scry and `detect` use) — never from report text.

use crate::doctor::{health_file, Health};
use crate::Result;
use std::path::Path;

/// Overall condition, as scripts should branch on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every piece checked is intact.
    Healthy,
    /// Damaged but repairable (`sigil mend`).
    NeedsRepair,
    /// Too few intact pieces left in this copy.
    NotRecoverable,
}

impl Verdict {
    /// `healthy`, `needs-repair` or `not-recoverable`.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Healthy => "healthy",
            Verdict::NeedsRepair => "needs-repair",
            Verdict::NotRecoverable => "not-recoverable",
        }
    }
}

/// Facts from a single-file mark's header and shards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarkFacts {
    pub version: u8,
    /// Intact shards found.
    pub live: u32,
    /// Shards written.
    pub total: u32,
    /// Shards needed to restore.
    pub need: u32,
    pub shard_len: u32,
    pub merkle_closed: bool,
    /// The header was rebuilt from a backup copy.
    pub header_recovered: bool,
    pub encrypted: bool,
    pub compressed: bool,
    /// v3 private label: name and size are inside the lock.
    pub private_label: bool,
    /// Original size; `None` when the label is private.
    pub orig_len: Option<u64>,
}

/// Facts from a large-file (work) pack head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackFacts {
    pub parts_total: u32,
    pub parts_present: u64,
    pub chunk_size: u32,
    pub overture: u32,
    /// Original size; `None` when hidden inside the lock.
    pub orig_len: Option<u64>,
}

/// Star counts of a constellation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StarCounts {
    pub members: u64,
    /// Members carried inside the card itself.
    pub packed: u64,
    /// Members whose star file was found.
    pub present: u64,
    pub missing: u64,
    pub needs_repair: u64,
    pub beyond_repair: u64,
}

/// What `scry --json` / `verify --json` report as `status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScryStatus {
    /// `mark`, `work-pack`, `folder-pack` or `constellation`.
    pub kind: &'static str,
    pub verdict: Verdict,
    /// Why the copy is not recoverable.
    pub reason: Option<String>,
    /// What is damaged but repairable.
    pub repair: Option<String>,
    pub mark: Option<MarkFacts>,
    pub pack: Option<PackFacts>,
    /// Folder pack: member count; `encrypted` says whether names are sealed.
    pub members: Option<u64>,
    pub encrypted: Option<bool>,
    pub stars: Option<StarCounts>,
}

fn verdict_of(bad: Option<String>, h: Health) -> (Verdict, Option<String>, Option<String>) {
    match (bad, h) {
        (Some(why), _) => (Verdict::NotRecoverable, Some(why), None),
        (None, Health::Ok) => (Verdict::Healthy, None, None),
        // Recoverable per Scry; detect's finding is what needs mending.
        (None, Health::Mendable(m)) | (None, Health::Damaged(m)) => {
            (Verdict::NeedsRepair, None, Some(m))
        }
    }
}

/// Status of one file: a mark, a large-file pack or a folder pack (keyless). Runs the
/// repair probe of [`crate::recovery`] within [`crate::recovery::ProbeBudget::from_env`].
pub fn scry_status_path(input: &Path) -> Result<ScryStatus> {
    let mut budget = crate::recovery::ProbeBudget::from_env()?;
    let condition = if crate::is_dir_pack(input) {
        crate::recovery::assess_tome(input, &mut budget)?.0
    } else {
        crate::recovery::assess_path(input, &mut budget)?
    };
    scry_status_assessed(input, &condition)
}

/// [`scry_status_path`] for a file whose condition was already assessed (so the repair
/// probe is not run twice). `verdict` is `not-recoverable` only for
/// [`Condition::Unrecoverable`](crate::recovery::Condition::Unrecoverable); a copy that
/// will not open as-is but may be repaired stays `needs-repair`.
pub fn scry_status_assessed(
    input: &Path,
    condition: &crate::recovery::Condition,
) -> Result<ScryStatus> {
    let bad = condition.unrecoverable_reason().map(str::to_string);
    let mut st = ScryStatus {
        kind: "mark",
        verdict: Verdict::Healthy,
        reason: None,
        repair: None,
        mark: None,
        pack: None,
        members: None,
        encrypted: None,
        stars: None,
    };
    let bad = if crate::is_dir_pack(input) {
        st.kind = "folder-pack";
        if let Some((n, _, _)) = crate::sealed_dir_body_loc(input)? {
            st.members = Some(u64::from(n));
            // A protected plain Tome (v3) has a body too, but it is not encrypted.
            st.encrypted = Some(matches!(crate::tome_version(input), Some(2) | Some(5)));
        } else {
            // A cut-off Tome cannot be listed: its member count is unknown.
            st.members = crate::list_dir_pack(input).ok().map(|m| m.len() as u64);
            st.encrypted = Some(false);
        }
        bad
    } else if crate::is_work_pack(input) {
        st.kind = "work-pack";
        // Walks every part. The default `scry` view must not call this.
        let (head, locs) = crate::index_pack(input)?;
        st.pack = Some(PackFacts {
            parts_total: head.stars,
            parts_present: locs.len() as u64,
            chunk_size: head.chunk_size,
            overture: head.overture,
            orig_len: if crate::work::total_hidden(&head) {
                None
            } else {
                Some(head.orig_total)
            },
        });
        bad
    } else {
        // A classic seal with intact framing is checked a window at a time.
        let checked = match crate::classic::verify_path(input)? {
            Some(v) => v,
            None => {
                let data = std::fs::read(input).map_err(|e| crate::Error::Msg(e.to_string()))?;
                crate::verify(&data)?
            }
        };
        let (h, merkle_ok, live, k, recovered) = checked;
        st.mark = Some(MarkFacts {
            version: h.version,
            live: live as u32,
            total: u32::from(h.n),
            need: k as u32,
            shard_len: h.shard_len,
            merkle_closed: merkle_ok,
            header_recovered: recovered,
            encrypted: h.encrypted(),
            compressed: h.compressed(),
            private_label: h.private_label(),
            orig_len: if h.private_label() {
                None
            } else {
                Some(h.orig_len)
            },
        });
        bad
    };
    let (v, reason, repair) = verdict_of(bad, health_file(input));
    st.verdict = v;
    st.reason = reason;
    st.repair = repair;
    Ok(st)
}

/// Status of a constellation (folder, card or atlas), trying `pass` / `identities` on a
/// locked card. An atlas bag is unpacked to scratch and its stars checked too. Runs the
/// repair probe within [`crate::recovery::ProbeBudget::from_env`].
pub fn scry_status_constellation(
    input: &Path,
    pass: Option<&str>,
    identities: &[crate::keys::Identity],
) -> Result<ScryStatus> {
    let mut budget = crate::recovery::ProbeBudget::from_env()?;
    let (condition, _) =
        crate::recovery::assess_constellation(input, pass, identities, &mut budget)?;
    scry_status_constellation_assessed(input, pass, identities, &condition)
}

/// [`scry_status_constellation`] for a constellation whose condition was already
/// assessed. A star that fails the quick count is `beyond_repair` only when the
/// constellation as a whole is not recoverable; otherwise it is `needs_repair`.
pub fn scry_status_constellation_assessed(
    input: &Path,
    pass: Option<&str>,
    identities: &[crate::keys::Identity],
    condition: &crate::recovery::Condition,
) -> Result<ScryStatus> {
    let resolved = crate::container::sky_for_read(input);
    if crate::is_atlas_file(resolved.as_path()) {
        // Same counts as for the unpacked constellation: every bag star is checked.
        return crate::constellation::with_extracted_atlas(resolved.as_path(), |tmp| {
            scry_status_constellation_assessed(tmp, pass, identities, condition)
        });
    }
    let bad = condition.unrecoverable_reason().map(str::to_string);
    let input = resolved.as_path();
    let (chart, dir) = crate::constellation::load_chart_keys(input, pass, identities)?;
    let in_atlas = crate::is_atlas_file(input);
    let card = crate::constellation::chart_card(input, &dir);
    let by_digest = crate::constellation::index_stars(&dir, card.as_deref());
    let mut c = StarCounts {
        members: chart.members.len() as u64,
        ..StarCounts::default()
    };
    let mut seen = std::collections::HashSet::new();
    let mut mend: Vec<String> = Vec::new();
    for m in &chart.members {
        if !m.bytes.is_empty() {
            c.packed += 1;
            continue;
        }
        if in_atlas {
            continue;
        }
        match crate::constellation::find_member_star(&dir, m, &by_digest) {
            None => c.missing += 1,
            Some(p) => {
                c.present += 1;
                if !seen.insert(p.clone()) {
                    continue;
                }
                match health_file(&p) {
                    Health::Ok => {}
                    Health::Mendable(w) => {
                        c.needs_repair += 1;
                        mend.push(format!("{}: {w}", m.name));
                    }
                    Health::Damaged(w) if bad.is_none() => {
                        c.needs_repair += 1;
                        mend.push(format!("{}: {w}", m.name));
                    }
                    Health::Damaged(_) => c.beyond_repair += 1,
                }
            }
        }
    }
    let verdict = if bad.is_some() {
        Verdict::NotRecoverable
    } else if c.needs_repair > 0 || !condition.opens_as_is() {
        Verdict::NeedsRepair
    } else {
        Verdict::Healthy
    };
    Ok(ScryStatus {
        kind: "constellation",
        verdict,
        reason: bad,
        repair: if mend.is_empty() {
            None
        } else {
            Some(mend.join("; "))
        },
        mark: None,
        pack: None,
        members: None,
        encrypted: None,
        stars: Some(c),
    })
}

/// Name and original size inside a large-file pack's hidden label, opened with the key.
/// `None` without a key, with a wrong key, or when the pack keeps no hidden label.
pub fn pack_hidden_label(
    input: &Path,
    pass: Option<&str>,
    identities: &[crate::keys::Identity],
) -> Option<(String, u64)> {
    crate::work::payload_label_keys(input, pass, &[], identities)
        .ok()
        .flatten()
}
