//! Reading a skill-usage snapshot safely.
//!
//! The snapshot is plain text the operator exports from the host's usage log
//! into a `ConfigMap`. Names are only read and echoed; a line whose name does not
//! look like a skill identifier is skipped rather than trusted.

/// Whether `name` looks like a skill identifier: letters, digits, `-`, `_`,
/// `.`, `/`, at most 128 chars, no whitespace and no `..`.
#[must_use]
pub fn plausible(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.contains("..")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

#[cfg(test)]
#[allow(clippy::panic, missing_docs)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_names_are_plausible() {
        for n in ["dataviz", "gradr-infra", "read-library", "library/infra/x", "a_b.c"] {
            assert!(plausible(n), "{n}");
        }
    }

    #[test]
    fn anything_odd_is_not() {
        let hostile = ["", "  ", "a b", "../../secrets/x", "a\tb", "x;y", "caf\u{e9}"];
        for n in hostile {
            assert!(!plausible(n), "{n:?}");
        }
    }
}
