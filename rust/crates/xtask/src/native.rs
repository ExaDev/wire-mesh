//! Builds the C ABI library with the toolchain whose objects the host's `gcc` and cgo link, and asks Cargo and rustc for the file names and linker flags, which differ between systems.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// What the generated SDKs link against or load.
#[derive(Debug, PartialEq, Eq)]
pub struct Libraries {
    /// The static library.
    pub archive: PathBuf,
    /// The shared library.
    pub shared: PathBuf,
    /// The system libraries the static one needs, as linker flags.
    pub link_flags: Vec<String>,
}

/// The target `gcc` and cgo produce objects for where that is not the one Cargo builds for by default: on Windows both are MinGW, whose archives and C runtime an MSVC build does not match.
const GCC_TARGET: Option<&str> = if cfg!(windows) {
    Some("x86_64-pc-windows-gnu")
} else {
    None
};

/// What rustc writes before the flags it reports for `--print native-static-libs`.
const LINK_FLAGS_PREFIX: &str = "native-static-libs: ";

/// The parts read of the messages `cargo --message-format=json` prints, one to a line.
#[derive(Deserialize)]
struct CargoMessage {
    reason: String,
    target: Option<Target>,
    filenames: Option<Vec<PathBuf>>,
    message: Option<Diagnostic>,
}

#[derive(Deserialize)]
struct Target {
    name: String,
}

#[derive(Deserialize)]
struct Diagnostic {
    message: String,
}

impl Libraries {
    fn from_cargo(output: &str) -> Result<Self, String> {
        let (mut archive, mut shared, mut link_flags) = (None, None, None);
        for line in output.lines() {
            let message: CargoMessage =
                serde_json::from_str(line).map_err(|e| format!("{line}: {e}"))?;
            if message
                .target
                .is_none_or(|target| target.name != "wire_mesh_bindings")
            {
                continue;
            }
            match message.reason.as_str() {
                "compiler-artifact" => {
                    for file in message.filenames.unwrap_or_default() {
                        match file.extension().and_then(|e| e.to_str()) {
                            Some("a" | "lib") if !is_import_library(&file) => archive = Some(file),
                            Some("so" | "dylib" | "dll") => shared = Some(file),
                            _ => {}
                        }
                    }
                }
                "compiler-message" => {
                    if let Some(flags) = message
                        .message
                        .as_ref()
                        .and_then(|m| m.message.strip_prefix(LINK_FLAGS_PREFIX))
                    {
                        link_flags = Some(flags.split_whitespace().map(str::to_owned).collect());
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            archive: archive.ok_or("cargo reported no static library")?,
            shared: shared.ok_or("cargo reported no shared library")?,
            link_flags: link_flags.ok_or("rustc reported no linker flags")?,
        })
    }

    /// The arguments of a `#cgo LDFLAGS` line. cgo splits it at spaces and reads a backslash as an escape, so paths are written with forward slashes, which Windows takes too.
    pub fn cgo_arguments(&self) -> Result<String, String> {
        let archive = self
            .archive
            .to_str()
            .ok_or("the library's path is not text")?
            .replace('\\', "/");
        Ok(format!("\"{archive}\" {}", self.link_flags.join(" ")))
    }
}

/// Whether `file` only names what a DLL exports, as `lib<name>.dll.a` does.
fn is_import_library(file: &Path) -> bool {
    file.file_stem()
        .is_some_and(|stem| Path::new(stem).extension().is_some_and(|e| e == "dll"))
}

/// Builds the bindings crate and returns where its libraries are.
pub fn build(root: &Path) -> Result<Libraries, String> {
    let mut cargo = Command::new(env!("CARGO"));
    cargo.current_dir(root.join("rust")).args([
        "rustc",
        "--locked",
        "--lib",
        "-p",
        "wire-mesh-bindings",
        "--message-format=json",
    ]);
    if let Some(target) = GCC_TARGET {
        cargo.args(["--target", target]);
    }
    let output = cargo
        .args(["--", "--print", "native-static-libs"])
        .output()
        .map_err(|e| format!("cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "building the bindings failed ({}):\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Libraries::from_cargo(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What cargo prints for a crate that is a dependency, then for the bindings.
    fn printed(files: &[&str], flags: &str) -> String {
        let dependency = serde_json::json!({
            "reason": "compiler-artifact",
            "target": { "name": "wire_mesh_kernel" },
            "filenames": ["/t/libwire_mesh_kernel.a"],
        });
        let note = serde_json::json!({
            "reason": "compiler-message",
            "target": { "name": "wire_mesh_bindings" },
            "message": { "message": format!("{LINK_FLAGS_PREFIX}{flags}") },
        });
        let artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "target": { "name": "wire_mesh_bindings" },
            "filenames": files,
        });
        let finished = serde_json::json!({ "reason": "build-finished", "success": true });
        [dependency, note, artifact, finished]
            .map(|line| line.to_string())
            .join("\n")
    }

    #[test]
    fn each_system_names_its_libraries_and_flags() {
        for (files, archive, shared, flags) in [
            (
                &["/t/libw.rlib", "/t/libw.a", "/t/libw.so"][..],
                "/t/libw.a",
                "/t/libw.so",
                &["-lgcc_s", "-lc"][..],
            ),
            (
                &["/t/libw.rlib", "/t/libw.a", "/t/libw.dylib"],
                "/t/libw.a",
                "/t/libw.dylib",
                &["-lSystem"],
            ),
            (
                &["/t/libw.rlib", "/t/libw.a", "/t/w.dll", "/t/libw.dll.a"],
                "/t/libw.a",
                "/t/w.dll",
                &["-lkernel32", "-lws2_32"],
            ),
        ] {
            assert_eq!(
                Libraries::from_cargo(&printed(files, &flags.join(" "))).unwrap(),
                Libraries {
                    archive: archive.into(),
                    shared: shared.into(),
                    link_flags: flags.iter().map(|&f| f.to_owned()).collect(),
                }
            );
        }
    }

    #[test]
    fn a_library_cargo_does_not_report_is_an_error() {
        assert!(Libraries::from_cargo(&printed(&["/t/libw.a"], "-lc")).is_err());
        assert!(Libraries::from_cargo(&printed(&["/t/libw.so"], "-lc")).is_err());
        let printed = printed(&["/t/libw.a", "/t/libw.so"], "-lc");
        let without_flags: Vec<_> = printed
            .lines()
            .filter(|line| !line.contains("compiler-message"))
            .collect();
        assert!(Libraries::from_cargo(&without_flags.join("\n")).is_err());
    }

    #[test]
    fn cgo_reads_a_windows_path() {
        let libraries = Libraries {
            archive: r"C:\t\libw.a".into(),
            shared: r"C:\t\w.dll".into(),
            link_flags: vec!["-lkernel32".to_owned()],
        };
        assert_eq!(
            libraries.cgo_arguments().unwrap(),
            "\"C:/t/libw.a\" -lkernel32"
        );
    }
}
