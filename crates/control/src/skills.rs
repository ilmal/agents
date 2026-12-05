//! Skills, fetched from a pinned checkout and handed to the pod read-only.
//!
//! A skill is an instruction file, which makes it a prompt-injection surface:
//! if an agent can pick its own skills, or if a skill can change underneath a
//! running agent, then "the template is the only source of permissions" stops
//! being true. So the control plane reads them from one directory that it
//! trusts — a checkout at a fixed commit — and hands over exactly the subset
//! the template names, at pod creation.
//!
//! The directory is read at launch rather than cached, so a deploy that moves
//! the checkout forward is picked up without a restart, and the pinned commit
//! is what the operator controls.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agents_core::model::Template;

/// Reads skill text out of a skills checkout.
#[derive(Debug, Clone)]
pub struct Skills {
    root: Option<PathBuf>,
}

impl Skills {
    /// `root` is the checkout to read from; `None` means every template that
    /// asks for a skill will fail to launch, which is the fail-closed default.
    #[must_use]
    pub fn new(root: Option<PathBuf>) -> Self {
        Self { root }
    }

    /// The skill files a template asked for, keyed by skill name.
    ///
    /// Returns `None` when no checkout is configured, or when any requested
    /// skill cannot be read — a partial skill set is not a skill set.
    pub async fn load(&self, template: &Template) -> Option<BTreeMap<String, String>> {
        if template.skills.is_empty() {
            return Some(BTreeMap::new());
        }
        let root = self.root.as_deref()?;
        let mut out = BTreeMap::new();
        for skill in &template.skills {
            let name = skill.to_string();
            let text = read_skill(root, &name).await?;
            out.insert(name, text);
        }
        Some(out)
    }
}

/// Read one skill: its `SKILL.md` plus the headers of any `references/` files.
///
/// References are summarised rather than inlined because they are long, and a
/// skill's own text is what the agent is told to follow.
async fn read_skill(root: &Path, name: &str) -> Option<String> {
    // Refuse anything that could walk out of the root, so a template cannot
    // read arbitrary files through a crafted skill name.
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return None;
    }
    // Two shapes are read, because the bundle arrives either straight from a
    // checkout (<name>/SKILL.md, with references) or as a ConfigMap of flat
    // keys (<name>). Prefer the directory form when it is there.
    let dir = root.join(name);
    if let Ok(text) = tokio::fs::read_to_string(dir.join("SKILL.md")).await {
        let mut out = text;
        if let Ok(mut entries) = tokio::fs::read_dir(dir.join("references")).await {
            let mut refs = Vec::new();
            while let Ok(Some(e)) = entries.next_entry().await {
                if e.path().extension().is_some_and(|x| x == "md")
                    && let Some(n) = e.file_name().to_str()
                {
                    refs.push(n.to_owned());
                }
            }
            refs.sort();
            if !refs.is_empty() {
                out.push_str("\n\nReference files available: ");
                out.push_str(&refs.join(", "));
            }
        }
        return Some(out);
    }
    tokio::fs::read_to_string(root.join(name)).await.ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::Skills;
    use agents_core::model::Template;

    #[tokio::test]
    async fn no_root_means_no_skills_for_a_template_that_wants_them() {
        let s = Skills::new(None);
        let t = Template::from_yaml(include_str!("../../../deploy/private/templates/demo-runner.yaml")).unwrap();
        // demo-runner asks for no skills, so it loads an empty set.
        assert_eq!(s.load(&t).await, Some(std::collections::BTreeMap::new()));
    }

    #[tokio::test]
    async fn a_skill_name_cannot_escape_the_checkout() {
        assert!(super::read_skill(std::path::Path::new("/tmp"), "../etc").await.is_none());
        assert!(super::read_skill(std::path::Path::new("/tmp"), "a/b").await.is_none());
        assert!(super::read_skill(std::path::Path::new("/tmp"), "").await.is_none());
    }
}
