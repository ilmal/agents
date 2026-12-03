//! Append-only audit log with a hash chain: each entry carries the hash of
//! the one before it, so an edited, removed or reordered entry breaks
//! verification from that point on.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Hash of the (nonexistent) entry before the first.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One audit record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Position in the chain, from 0.
    pub seq: u64,
    /// RFC 3339 UTC timestamp, set by the writer.
    pub at: String,
    /// Component that decided: `control`, `guard`, `gateway`, `operator`.
    pub source: String,
    /// Agent concerned, if any.
    pub agent: Option<String>,
    /// Event name, e.g. `spawn.allow`, `tool.deny`, `agent.kill`.
    pub event: String,
    /// Structured detail (checks, verdict, reasoning, arguments).
    pub detail: serde_json::Value,
    /// Hash of the previous entry.
    pub prev: String,
    /// Hash of this entry's other fields.
    pub hash: String,
}

/// Fields that go into the hash, in a fixed order.
#[derive(Serialize)]
struct Hashed<'a> {
    seq: u64,
    at: &'a str,
    source: &'a str,
    agent: Option<&'a str>,
    event: &'a str,
    detail: &'a serde_json::Value,
    prev: &'a str,
}

fn digest(h: &Hashed<'_>) -> String {
    // serde_json writes struct fields in declaration order and object keys
    // in sorted order (no `preserve_order` feature), so this is canonical.
    let bytes = serde_json::to_vec(h).unwrap_or_default();
    hex::encode(Sha256::digest(&bytes))
}

/// A new entry to append.
#[derive(Debug, Clone)]
pub struct NewEntry {
    /// Timestamp.
    pub at: String,
    /// Deciding component.
    pub source: String,
    /// Agent concerned.
    pub agent: Option<String>,
    /// Event name.
    pub event: String,
    /// Detail.
    pub detail: serde_json::Value,
}

/// Build the next entry after `last` (or the first, if `None`).
#[must_use]
pub fn next(last: Option<&Entry>, e: NewEntry) -> Entry {
    let (seq, prev) = last.map_or((0, GENESIS.to_owned()), |l| (l.seq.saturating_add(1), l.hash.clone()));
    let hash = digest(&Hashed {
        seq,
        at: &e.at,
        source: &e.source,
        agent: e.agent.as_deref(),
        event: &e.event,
        detail: &e.detail,
        prev: &prev,
    });
    Entry { seq, at: e.at, source: e.source, agent: e.agent, event: e.event, detail: e.detail, prev, hash }
}

/// Where a chain first breaks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// An entry's own hash doesn't match its contents.
    #[error("entry {0}: contents were changed")]
    Tampered(u64),
    /// An entry doesn't point at the one before it.
    #[error("entry {0}: link to the previous entry is broken")]
    BrokenLink(u64),
    /// Sequence numbers skip or repeat.
    #[error("entry {0}: sequence gap")]
    Gap(u64),
}

/// Verify a whole chain from its first entry.
pub fn verify(entries: &[Entry]) -> Result<(), ChainError> {
    let mut prev = GENESIS.to_owned();
    for (i, e) in (0u64..).zip(entries) {
        if e.seq != i {
            return Err(ChainError::Gap(e.seq));
        }
        if e.prev != prev {
            return Err(ChainError::BrokenLink(e.seq));
        }
        let h = digest(&Hashed {
            seq: e.seq,
            at: &e.at,
            source: &e.source,
            agent: e.agent.as_deref(),
            event: &e.event,
            detail: &e.detail,
            prev: &e.prev,
        });
        if h != e.hash {
            return Err(ChainError::Tampered(e.seq));
        }
        prev.clone_from(&e.hash);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(n: u64) -> Vec<Entry> {
        let mut v: Vec<Entry> = Vec::new();
        for i in 0..n {
            let e = next(
                v.last(),
                NewEntry {
                    at: format!("2026-12-03T17:00:{i:02}Z"),
                    source: "control".into(),
                    agent: Some("a-1".into()),
                    event: "spawn.allow".into(),
                    detail: serde_json::json!({"i": i, "b": 1, "a": 2}),
                },
            );
            v.push(e);
        }
        v
    }

    #[test]
    fn a_fresh_chain_verifies() {
        assert_eq!(verify(&chain(5)), Ok(()));
        assert_eq!(verify(&[]), Ok(()));
    }

    #[test]
    fn editing_an_entry_is_detected() {
        let mut c = chain(5);
        if let Some(e) = c.get_mut(2) {
            e.event = "spawn.deny".into();
        }
        assert_eq!(verify(&c), Err(ChainError::Tampered(2)));
    }

    #[test]
    fn rehashing_an_edit_breaks_the_next_link() {
        let mut c = chain(5);
        if let Some(e) = c.get_mut(2) {
            e.event = "spawn.deny".into();
            let fixed = next(None, NewEntry { at: e.at.clone(), source: e.source.clone(), agent: e.agent.clone(), event: e.event.clone(), detail: e.detail.clone() });
            // Forge: recompute this entry's hash over its own prev.
            let forged = digest(&Hashed { seq: e.seq, at: &e.at, source: &e.source, agent: e.agent.as_deref(), event: &e.event, detail: &e.detail, prev: &e.prev });
            assert_ne!(fixed.hash, forged);
            e.hash = forged;
        }
        assert_eq!(verify(&c), Err(ChainError::BrokenLink(3)));
    }

    #[test]
    fn removing_an_entry_is_detected() {
        let mut c = chain(5);
        c.remove(1);
        assert_eq!(verify(&c), Err(ChainError::Gap(2)));
    }

    #[test]
    fn truncating_the_tail_still_verifies() {
        // Known limit of a plain chain: dropping the newest entries is only
        // caught by comparing against an exported head hash.
        let mut c = chain(5);
        c.truncate(3);
        assert_eq!(verify(&c), Ok(()));
    }
}
