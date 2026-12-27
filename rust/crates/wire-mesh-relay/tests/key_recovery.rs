//! The relay's key with its first home removed: the recovery copy alone gives a new home the same key, which can still grant. The keys are made here and thrown away.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::{Command, Output};

fn relay(home: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wire-mesh-relay"))
        .arg("--home")
        .arg(home)
        .args(arguments)
        .output()
        .expect("run the relay")
}

fn succeeds(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("text")
}

#[test]
fn a_new_home_restores_the_key_without_it_being_printed() {
    let directory = std::env::temp_dir().join(format!("relay-key-recovery-{}", std::process::id()));
    let (first, second, copy) = (
        directory.join("first"),
        directory.join("second"),
        directory.join("copy"),
    );
    let device = succeeds(&relay(&first, &["device"]));
    let path = copy.to_str().expect("path");
    let printed = succeeds(&relay(&first, &["backup-key", path]));
    assert!(printed.is_empty(), "making the copy printed something");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&copy).expect("copy").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(!relay(&first, &["backup-key", path]).status.success());

    std::fs::remove_dir_all(&first).expect("remove the first home");
    assert_eq!(succeeds(&relay(&second, &["restore-key", path])), device);
    assert_eq!(succeeds(&relay(&second, &["device"])), device);
    succeeds(&relay(&second, &["grant", device.trim(), "--for", "1h"]));
    assert!(!relay(&second, &["restore-key", path]).status.success());

    std::fs::remove_dir_all(&directory).expect("clean up");
}

#[test]
fn a_home_with_no_key_has_nothing_to_back_up() {
    let directory = std::env::temp_dir().join(format!("relay-key-absent-{}", std::process::id()));
    let (home, copy) = (directory.join("home"), directory.join("copy"));
    let output = relay(&home, &["backup-key", copy.to_str().expect("path")]);
    assert!(!output.status.success(), "a key was made to be backed up");
    assert!(!copy.exists());
    assert!(!home.join("identity.key").exists());

    std::fs::remove_dir_all(&directory).expect("clean up");
}
