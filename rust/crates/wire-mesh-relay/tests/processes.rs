//! The program as its users run it: one process for the relay and one for each device, on this machine.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Lines};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::time::Duration;

const BINARY: &str = env!("CARGO_BIN_EXE_wire-mesh-relay");

/// A directory of this test's own, removed when it ends.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        // What is left is under the build's own directory.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Serving {
    child: Child,
    lines: Lines<BufReader<ChildStdout>>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        // Either call fails only when the process has already ended.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Serving {
    /// Reads until a line that starts with `prefix`.
    fn line(&mut self, prefix: &str) -> String {
        self.lines
            .by_ref()
            .map(|line| line.expect("read"))
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("ended without printing {prefix}"))
    }
}

struct Peer {
    home: PathBuf,
    device: String,
}

impl Peer {
    fn new(scratch: &Path, name: &str) -> Self {
        let home = scratch.join(name);
        let mut peer = Peer {
            home,
            device: String::new(),
        };
        peer.device = peer.print(&["device"]);
        peer
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BINARY);
        command.arg("--home").arg(&self.home).args(args);
        command
    }

    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run")
    }

    /// The one line `args` prints.
    fn print(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout)
            .expect("text")
            .trim()
            .to_owned()
    }

    /// What `args` says as it fails.
    fn fail(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).expect("text")
    }

    fn serve(&self, args: &[&str]) -> Serving {
        let mut child = self
            .command(args)
            .stdout(Stdio::piped())
            .spawn()
            .expect("start");
        let lines = BufReader::new(child.stdout.take().expect("piped")).lines();
        Serving { child, lines }
    }

    /// Keeps a token this peer was given, and returns the path of its file.
    fn keep(&self, token: &str) -> String {
        let path = self.home.join("token");
        std::fs::write(&path, token).expect("write");
        path.to_str().expect("text").to_owned()
    }
}

/// Whether `address` answers a STUN Binding request (RFC 8489) over UDP.
fn answers_stun(address: &str) -> bool {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    // The type, no attributes, the magic cookie, and a transaction id.
    let mut request = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
    request.extend([7; 12]);
    socket.send_to(&request, address).expect("send");
    let mut answer = [0; 1500];
    socket
        .recv(&mut answer)
        .is_ok_and(|length| length >= 20 && answer[..2] == [0x01, 0x01] && answer[8..20] == [7; 12])
}

#[test]
fn a_member_and_its_guest_meet_on_a_relay_that_refuses_everyone_else() {
    let scratch = Scratch(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-{}", std::process::id())),
    );
    let [owner, member, guest, stranger] =
        ["owner", "member", "guest", "stranger"].map(|name| Peer::new(&scratch.0, name));
    assert_eq!(
        owner.print(&["device"]),
        owner.device,
        "a peer keeps its key"
    );

    assert!(owner.fail(&["run"]).contains("switched off"));
    owner.print(&["enable", "--listen", "127.0.0.1:0"]);
    let mut relay = owner.serve(&["run"]);
    let ready = relay.line("READY");
    let words: Vec<_> = ready.split(' ').collect();
    let ["READY", device, "on", address, "stun", stun] = words[..] else {
        panic!("{ready}");
    };
    assert_eq!(device, owner.device);
    assert!(answers_stun(stun), "{ready}");

    let grant = member.keep(&owner.print(&["grant", &member.device, "--for", "1d"]));
    let ticket =
        guest.keep(&member.print(&["ticket", &guest.device, "--grant", &grant, "--for", "1h"]));
    let mut waiting = member.serve(&["join", address, "--token", &grant]);
    waiting.line("JOINED");
    assert_eq!(
        guest.print(&["reach", &member.device, address, "--token", &ticket]),
        format!("REACHED {}", member.device)
    );

    // A grant the stranger signs itself names the stranger as the relay, which the relay's key does not prove.
    let own = stranger.keep(&stranger.print(&["grant", &stranger.device, "--for", "1d"]));
    let refused = stranger.fail(&["join", address, "--token", &own]);
    assert!(
        refused.contains("does not match expected device-id"),
        "{refused}"
    );
    let copied = stranger.keep(&std::fs::read_to_string(&grant).expect("read"));
    let refused = stranger.fail(&["join", address, "--token", &copied]);
    assert!(refused.contains("bearer_mismatch"), "{refused}");

    assert!(member
        .fail(&["revoke", &grant])
        .contains("only the peer that gave"));
    // It would be kept where the relay never looks.
    assert!(member
        .fail(&["revoke", &ticket])
        .contains("a ticket ends when it expires"));
    owner.print(&["revoke", &grant]);
    relay.line(&format!("ENDED {} revoked", member.device));
    let refused = guest.fail(&["reach", &member.device, address, "--token", &ticket]);
    assert!(refused.contains("the relay refused: revoked"), "{refused}");

    drop(relay);
    owner.print(&["disable"]);
    assert!(owner.fail(&["run"]).contains("switched off"));
}
