//! Default-reject pure-Rust source guard (`xtask check-pure-rust`).
//!
//! Every file in the repository (outside `.git` and `target`) must match an entry of [`ALLOWLIST`]. A file that matches none is rejected, so a new language or tool configuration enters the tree only through a deliberate allowlist edit that a reviewer sees. [`FORBIDDEN_EXTS`] additionally names source languages that are never admissible, so the failure message says why.

use std::fs;
use std::path::Path;

/// One admitted class of file. `pattern` is a `/`-separated path relative to the repository root; a segment may contain `*` (any run of characters inside the segment) and a `**` segment matches zero or more whole segments.
pub struct AllowRule {
    pub pattern: &'static str,
    pub reason: &'static str,
}

/// The complete set of admitted files. Matching is case-sensitive.
pub const ALLOWLIST: &[AllowRule] = &[
    AllowRule {
        pattern: "**/*.rs",
        reason: "Rust source",
    },
    AllowRule {
        pattern: "**/Cargo.toml",
        reason: "Cargo manifest",
    },
    AllowRule {
        pattern: "**/Cargo.lock",
        reason: "Cargo lockfile",
    },
    AllowRule {
        pattern: "LICENSE",
        reason: "licence text",
    },
    AllowRule {
        pattern: ".gitignore",
        reason: "git ignore rules",
    },
    AllowRule {
        pattern: "README.md",
        reason: "repository readme",
    },
    AllowRule {
        pattern: "AGENTS.md",
        reason: "link to the repository readme",
    },
    AllowRule {
        pattern: "CLAUDE.md",
        reason: "link to the repository readme",
    },
    AllowRule {
        pattern: "rust/README.md",
        reason: "workspace readme",
    },
    AllowRule {
        pattern: "conformance/README.md",
        reason: "how the golden vectors are used",
    },
    AllowRule {
        pattern: "conformance/spec/**/*.md",
        reason: "the protocol specification, checked by conformance-check",
    },
    AllowRule {
        pattern: "conformance/*.json",
        reason: "golden vectors",
    },
    AllowRule {
        pattern: ".github/workflows/*.yml",
        reason: "GitHub Actions workflows",
    },
    AllowRule {
        pattern: ".github/dependabot.yml",
        reason: "Dependabot configuration",
    },
    AllowRule {
        pattern: "justfile",
        reason: "task recipes",
    },
    AllowRule {
        pattern: "rust/crates/wire-mesh-relay/justfile",
        reason: "task recipes that need network namespaces, apart from the root ones because a change to those redeploys the hosted hub",
    },
    AllowRule {
        pattern: "rust/crates/wire-mesh-crosshost/justfile",
        reason: "the simulated-NAT recipe, apart from the root ones because a change to those redeploys the hosted hub",
    },
    AllowRule {
        pattern: ".tool-versions",
        reason: "tool versions",
    },
    AllowRule {
        pattern: "rust/deny.toml",
        reason: "cargo-deny policy",
    },
    AllowRule {
        pattern: "rust/crates/wire-mesh-hub-worker/wrangler.toml",
        reason: "the hosted hub's deployment, in the format its deploy tool reads",
    },
];

/// Source-language extensions that are never admissible (compared case-insensitively). Default-reject already refuses them; the list exists so the report names the language.
pub const FORBIDDEN_EXTS: &[&str] = &[
    "c", "h", "cc", "cpp", "cxx", "hpp", "m", "mm", "swift", "kt", "kts", "java", "go", "ts",
    "tsx", "js", "mjs", "cjs", "py", "sh", "ps1", "proto", "udl", "cddl", "cue",
];

/// One line per allowlist entry, for the failure report.
pub fn describe_allowlist() -> String {
    ALLOWLIST
        .iter()
        .map(|rule| format!("  {} ({})\n", rule.pattern, rule.reason))
        .collect()
}

/// Directories never walked. `.git` is also skipped as a file because a linked worktree has one.
const SKIPPED: &[&str] = &[".git", "target"];

fn segment_matches(pattern: &str, text: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == text,
        Some((head, tail)) => {
            let Some(rest) = text.strip_prefix(head) else {
                return false;
            };
            (0..=rest.len())
                .filter(|&i| rest.is_char_boundary(i))
                .any(|i| segment_matches(tail, &rest[i..]))
        }
    }
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|i| segments_match(rest, &path[i..])),
        Some((&head, rest)) => match path.split_first() {
            Some((&first, tail)) => segment_matches(head, first) && segments_match(rest, tail),
            None => false,
        },
    }
}

/// Whether the `/`-separated relative path `rel` matches the glob `pattern`.
pub fn path_matches(pattern: &str, rel: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = rel.split('/').collect();
    segments_match(&pattern, &path)
}

/// Why a file is rejected, or `None` when an allowlist entry admits it.
pub fn rejection(rel: &str) -> Option<String> {
    if ALLOWLIST.iter().any(|rule| path_matches(rule.pattern, rel)) {
        return None;
    }
    let ext = Path::new(rel).extension().and_then(|e| e.to_str());
    Some(match ext {
        Some(ext) if FORBIDDEN_EXTS.contains(&ext.to_ascii_lowercase().as_str()) => {
            format!("{rel}: forbidden non-Rust source (.{ext})")
        }
        _ => format!("{rel}: not on the pure-Rust allowlist (add a justified AllowRule in rust/crates/xtask/src/pure_rust.rs)"),
    })
}

fn walk(root: &Path, dir: &Path, violations: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            violations.push(format!("{}: cannot read directory: {e}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                violations.push(format!("{}: cannot read entry: {e}", dir.display()));
                continue;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(e) => {
                violations.push(format!("{}: cannot stat: {e}", path.display()));
                continue;
            }
        };
        let name = entry.file_name();
        if SKIPPED.iter().any(|d| name == *d) {
            continue;
        }
        if file_type.is_dir() {
            walk(root, &path, violations);
        } else {
            let rel = path
                .strip_prefix(root)
                .expect("walked path is under the root")
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            violations.extend(rejection(&rel));
        }
    }
}

/// Walks `root` and returns every file the allowlist does not admit.
pub fn run(root: &Path) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    walk(root, root, &mut violations);
    violations.sort();
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    /// A path this repository does not hold. It is assembled because check-references reads this file too.
    macro_rules! fixture {
        ($top:literal, $rest:literal) => {
            concat!($top, "/", $rest)
        };
    }

    /// A tree shaped like the real repository: every admitted class once.
    fn correct_tree() -> TempTree {
        let t = TempTree::new("pure-rust");
        for rel in [
            "rust/Cargo.toml",
            "rust/Cargo.lock",
            "rust/deny.toml",
            "rust/README.md",
            "LICENSE",
            "README.md",
            "AGENTS.md",
            "CLAUDE.md",
            ".gitignore",
            ".tool-versions",
            "justfile",
            ".github/workflows/ci.yml",
            ".github/dependabot.yml",
            "conformance/README.md",
            "conformance/frames.v1.json",
            "conformance/spec/frame.md",
            "conformance/spec/registry/core-domains.md",
            fixture!("rust/crates", "a/Cargo.toml"),
            fixture!("rust/crates", "a/src/lib.rs"),
            fixture!("rust/crates", "a/src/deep/mod.rs"),
            "rust/crates/wire-mesh-relay/justfile",
            "rust/crates/wire-mesh-hub-worker/wrangler.toml",
        ] {
            t.write(rel, "x");
        }
        t.write(
            fixture!("rust/target", "debug/build.py"),
            "ignored build output",
        );
        t.write(".git/hooks/pre-commit.sh", "ignored git internals");
        t.write("linked/.git", "gitdir: elsewhere");
        t
    }

    #[test]
    fn correct_tree_passes() {
        let t = correct_tree();
        assert_eq!(run(t.root()), Ok(()));
    }

    #[test]
    fn each_forbidden_language_is_rejected_by_name() {
        for ext in FORBIDDEN_EXTS {
            let t = correct_tree();
            t.write(&format!("crates/a/src/seeded.{ext}"), "x");
            let err = run(t.root()).expect_err(ext);
            assert_eq!(
                err,
                vec![format!(
                    "crates/a/src/seeded.{ext}: forbidden non-Rust source (.{ext})"
                )]
            );
        }
    }

    #[test]
    fn objective_c_and_powershell_are_rejected_in_any_case() {
        for rel in [
            "a/View.m",
            "a/View.mm",
            "scripts/install.ps1",
            "scripts/Install.PS1",
            "a/B.Java",
        ] {
            let t = correct_tree();
            t.write(rel, "x");
            let err = run(t.root()).expect_err(rel);
            assert_eq!(err.len(), 1, "{err:?}");
            assert!(err[0].contains("forbidden non-Rust source"), "{err:?}");
        }
    }

    #[test]
    fn unknown_files_are_rejected_by_default() {
        for rel in [
            "Makefile",
            "build.gradle",
            "data.yaml",
            "crates/a/notes.txt",
            ".gitattributes",
            "Dockerfile",
        ] {
            let t = correct_tree();
            t.write(rel, "x");
            let err = run(t.root()).expect_err(rel);
            assert_eq!(err.len(), 1, "{err:?}");
            assert!(
                err[0].starts_with(&format!("{rel}: not on the pure-Rust allowlist")),
                "{err:?}"
            );
        }
    }

    #[test]
    fn admitted_kinds_are_admitted_only_at_their_named_location() {
        // The same extensions that are admitted at one location are rejected elsewhere.
        for rel in [
            "package.json",
            fixture!("rust/crates", "a/justfile"),
            fixture!("rust/crates", "a/wrangler.toml"),
            fixture!("rust/crates", "a/deny.toml"),
            "deny.toml",
            fixture!("rust", ".tool-versions"),
            fixture!("rust/crates", "a/dependabot.yml"),
            fixture!(".github/workflows", "nested/ci.yml"),
            fixture!(".github/workflows", "ci.yaml"),
            fixture!("conformance/spec", "notes.txt"),
            fixture!("rust/crates", "a/README.md"),
            "NOTES.md",
            fixture!("conformance", "nested/x.json"),
            fixture!("rust", "LICENSE"),
        ] {
            let t = correct_tree();
            t.write(rel, "x");
            let err = run(t.root()).expect_err(rel);
            assert_eq!(err.len(), 1, "{rel}: {err:?}");
        }
    }

    #[test]
    fn allowlist_never_admits_a_forbidden_language() {
        for ext in FORBIDDEN_EXTS {
            for dir in [
                "",
                "conformance/",
                "conformance/spec/",
                ".github/workflows/",
                "rust/",
                fixture!("rust/crates", "a/src/"),
                "rust/crates/wire-mesh-relay/",
                "rust/crates/wire-mesh-hub-worker/",
            ] {
                let rel = format!("{dir}sample.{ext}");
                assert!(rejection(&rel).is_some(), "{rel} must never be admitted");
            }
        }
    }

    #[test]
    fn glob_semantics() {
        assert!(path_matches("**/*.rs", "lib.rs"));
        assert!(path_matches("**/*.rs", "a/b/c.rs"));
        assert!(!path_matches("**/*.rs", "a/b/c.rs.bk"));
        assert!(path_matches(
            "conformance/spec/**/*.md",
            fixture!("conformance/spec", "a.md")
        ));
        assert!(path_matches(
            "conformance/spec/**/*.md",
            fixture!("conformance/spec", "x/y/a.md")
        ));
        assert!(!path_matches("conformance/spec/**/*.md", "other/a.md"));
        assert!(path_matches(
            "conformance/*.json",
            fixture!("conformance", "a.json")
        ));
        assert!(!path_matches(
            "conformance/*.json",
            fixture!("conformance", "x/a.json")
        ));
        assert!(path_matches(
            ".github/dependabot.yml",
            ".github/dependabot.yml"
        ));
    }
}
