//! Requires `#![forbid(unsafe_code)]` at the root of every target of every crate. The workspace lint only denies unsafe code, which an `allow` further down can lift; `forbid` cannot be lifted.

use std::fs;
use std::path::{Path, PathBuf};

const ATTRIBUTE: &str = "#![forbid(unsafe_code)]";

/// The crates whose job is a foreign interface: the C ABI, and the Workers runtime whose macros expand to unsafe code.
const EXEMPT: &[&str] = &["wire-mesh-bindings", "wire-mesh-hub-worker"];

/// The targets under `dir`: a Rust file each, or a directory with a `main.rs`. None when there is no such directory.
fn targets_in(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let nested = path.join("main.rs");
        if nested.is_file() {
            files.push(nested);
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// The roots of a crate's targets, where Cargo looks for them.
fn target_roots(krate: &Path) -> Result<Vec<PathBuf>, String> {
    let mut roots: Vec<PathBuf> = ["src/lib.rs", "src/main.rs", "build.rs"]
        .iter()
        .map(|rel| krate.join(rel))
        .filter(|path| path.is_file())
        .collect();
    for dir in ["src/bin", "tests", "examples", "benches"] {
        roots.extend(targets_in(&krate.join(dir))?);
    }
    Ok(roots)
}

/// The target roots under `crates` that do not forbid unsafe code, by path from `crates`.
pub fn run(crates: &Path) -> Result<Vec<String>, String> {
    let mut lacking = Vec::new();
    let mut checked = 0usize;
    for entry in fs::read_dir(crates).map_err(|e| format!("{}: {e}", crates.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", crates.display()))?;
        if EXEMPT.iter().any(|name| entry.file_name() == *name) || !entry.path().is_dir() {
            continue;
        }
        for root in target_roots(&entry.path())? {
            checked += 1;
            let text = fs::read_to_string(&root).map_err(|e| format!("{}: {e}", root.display()))?;
            if !text.lines().any(|line| line == ATTRIBUTE) {
                lacking.push(
                    root.strip_prefix(crates)
                        .expect("a root is under the crates")
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/"),
                );
            }
        }
    }
    if checked == 0 {
        return Err(format!("{} holds no crate to check", crates.display()));
    }
    lacking.sort();
    Ok(lacking)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempTree;

    #[test]
    fn every_target_root_that_lacks_the_attribute_is_reported() {
        let t = TempTree::new("unsafe-code");
        for rel in [
            "a/src/lib.rs",
            "a/src/main.rs",
            "a/src/bin/tool.rs",
            "a/src/bin/big/main.rs",
            "a/build.rs",
            "a/tests/it.rs",
            "a/tests/suite/main.rs",
            "a/examples/e.rs",
            "a/benches/b.rs",
        ] {
            t.write(rel, "// #![forbid(unsafe_code)]\n#![deny(unsafe_code)]\n");
        }
        t.write("a/src/module.rs", "");
        t.write("a/src/bin/big/part.rs", "");
        t.write("a/tests/common/mod.rs", "");
        t.write("b/src/lib.rs", "//! Docs.\n#![forbid(unsafe_code)]\n");
        t.write("wire-mesh-bindings/src/lib.rs", "");
        t.write("wire-mesh-hub-worker/src/lib.rs", "");
        assert_eq!(
            run(t.root()).unwrap(),
            [
                "a/benches/b.rs",
                "a/build.rs",
                "a/examples/e.rs",
                "a/src/bin/big/main.rs",
                "a/src/bin/tool.rs",
                "a/src/lib.rs",
                "a/src/main.rs",
                "a/tests/it.rs",
                "a/tests/suite/main.rs",
            ]
        );
    }

    #[test]
    fn a_directory_without_crates_is_an_error() {
        let t = TempTree::new("unsafe-code-empty");
        assert!(run(t.root()).is_err());
    }

    #[test]
    fn the_workspace_forbids_unsafe_code() {
        let crates = crate::repo_root().join("rust/crates");
        assert_eq!(run(&crates), Ok(Vec::new()));
    }
}
