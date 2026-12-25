//! The cross-host check between four processes on this machine. It proves the modules work across processes; only a run on separate machines (see the `cross-host` binary) proves them across hosts.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader};
use std::net::{TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_cross-host");

/// The most ports one role listens on, counted from the one it is given.
const PORTS_PER_ROLE: u16 = 3;

struct Role(Child);

impl Drop for Role {
    fn drop(&mut self) {
        // Either call fails only when the process has already ended.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How many roles listen: the hub and two nodes.
const ROLES: u16 = 3;

/// Ports below the ranges Linux and macOS take the ports of outgoing connections from, so nothing else this test does can land on one.
const CANDIDATES: std::ops::Range<u16> = 20_000..32_000;

/// One address for each role, whose ports are free over TCP, and over UDP for the STUN responder of the hub, and do not run into each other's.
fn free_addresses() -> [String; ROLES as usize] {
    let block = PORTS_PER_ROLE * ROLES;
    let blocks = (CANDIDATES.end - CANDIDATES.start) / block;
    // Started from this process's id so two runs at once do not try the same ports first.
    let first = std::process::id() % u32::from(blocks);
    let base = (0..blocks)
        .map(|step| (first + u32::from(step)) % u32::from(blocks))
        .map(|index| CANDIDATES.start + index as u16 * block)
        .find(|base| {
            (*base..base + block).all(|port| {
                TcpListener::bind(("127.0.0.1", port)).is_ok()
                    && UdpSocket::bind(("127.0.0.1", port)).is_ok()
            })
        })
        .expect("a run of free ports");
    std::array::from_fn(|role| format!("127.0.0.1:{}", base + role as u16 * PORTS_PER_ROLE))
}

fn start(args: &[&str]) -> Role {
    let mut child = Command::new(BINARY)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .expect("start");
    let output = child.stdout.take().expect("piped");
    let role = Role(child);
    let ready = BufReader::new(output)
        .lines()
        .next()
        .expect("the role ended before it was ready")
        .expect("read");
    assert!(ready.starts_with("READY"), "{ready}");
    role
}

#[test]
fn every_module_behaves_as_recorded_between_processes() {
    let [hub, node, second] = free_addresses();
    let _hub = start(&["hub", &hub]);
    let _node = start(&["node", &node, &hub]);
    let _second = start(&["node", &second, &hub]);
    let check = Command::new(BINARY)
        .args(["check", &hub, &node, &second])
        .output()
        .expect("run the check");
    assert!(
        check.status.success(),
        "{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
}
