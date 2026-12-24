//! Two peers behind NATs of their own that share only a hub, in network namespaces with the kernel's NAT between them. It changes the namespaces of the machine it runs on and needs root, so it runs only when asked for: `just -f rust/crates/wire-mesh-crosshost/justfile nat`.
#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_cross-host");

/// The hub's address on the network both routers are connected to.
const HUB: &str = "198.51.100.1";
const HUB_PORT: u16 = 7000;

/// A router that keeps a mapping whatever the destination, as RFC 4787 asks, and lets in only what answers a packet sent out.
const CONE: &str = "masquerade";
/// A router that takes a new port for every destination, so the address a STUN server sees is not the one a peer would.
const SYMMETRIC: &str = "masquerade fully-random";

fn run(program: &str, args: &[&str]) {
    let output = Command::new(program).args(args).output().expect(program);
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A wide network with a hub on it, and two homes behind a router each.
struct Network {
    prefix: String,
}

impl Network {
    fn new(case: &str, source_nat: &str) -> Self {
        let network = Network {
            prefix: format!("wm{}{case}", std::process::id()),
        };
        for name in ["wide", "router1", "router2", "home1", "home2"] {
            run("ip", &["netns", "add", &network.name(name)]);
            network.ip(name, &["link", "set", "lo", "up"]);
        }
        network.ip("wide", &["link", "add", "bridge", "type", "bridge"]);
        network.ip(
            "wide",
            &["address", "add", &format!("{HUB}/24"), "dev", "bridge"],
        );
        network.ip("wide", &["link", "set", "bridge", "up"]);
        for home in ["1", "2"] {
            network.add_home(home, source_nat);
        }
        network
    }

    fn name(&self, name: &str) -> String {
        format!("{}-{name}", self.prefix)
    }

    fn ip(&self, namespace: &str, args: &[&str]) {
        run("ip", &[&["-n", &self.name(namespace)], args].concat());
    }

    fn inside(&self, namespace: &str, args: &[&str]) {
        run(
            "ip",
            &[&["netns", "exec", &self.name(namespace)], args].concat(),
        );
    }

    fn add_home(&self, home: &str, source_nat: &str) {
        let (router, host) = (format!("router{home}"), format!("home{home}"));
        let port = format!("port{home}");
        self.ip(
            &router,
            &[
                "link",
                "add",
                "wan",
                "type",
                "veth",
                "peer",
                "name",
                &port,
                "netns",
                &self.name("wide"),
            ],
        );
        self.ip("wide", &["link", "set", &port, "master", "bridge", "up"]);
        self.ip(
            &router,
            &[
                "link",
                "add",
                "lan",
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                &self.name(&host),
            ],
        );
        let outside = format!("198.51.100.1{home}/24");
        let gateway = format!("10.0.{home}.1");
        for (interface, address) in [("wan", outside), ("lan", format!("{gateway}/24"))] {
            self.ip(&router, &["address", "add", &address, "dev", interface]);
            self.ip(&router, &["link", "set", interface, "up"]);
        }
        self.ip(
            &host,
            &[
                "address",
                "add",
                &format!("10.0.{home}.2/24"),
                "dev",
                "eth0",
            ],
        );
        self.ip(&host, &["link", "set", "eth0", "up"]);
        self.ip(&host, &["route", "add", "default", "via", &gateway]);
        self.inside(&router, &["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"]);
        self.inside(
            &router,
            &["nft", &format!(
                "table ip home {{
                    chain out {{ type nat hook postrouting priority srcnat; oifname wan {source_nat}; }}
                    chain through {{ type filter hook forward priority filter; policy drop; iifname lan accept; ct state established,related accept; }}
                    chain to {{ type filter hook input priority filter; policy accept; iifname wan ct state new,invalid drop; }}
                }}"
            )],
        );
    }

    /// Makes a home's router drop every UDP packet from here on.
    fn block_udp(&self, home: &str) {
        self.inside(
            &format!("router{home}"),
            &["nft", "insert rule ip home through meta l4proto udp drop"],
        );
    }

    fn start(&self, namespace: &str, args: &[&str]) -> Role {
        let mut child = Command::new("ip")
            .args(["netns", "exec", &self.name(namespace), BINARY])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start");
        Role {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().expect("piped")),
            child,
        }
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        for name in ["home1", "home2", "router1", "router2", "wide"] {
            // One is missing only when setting the network up failed, which has been reported.
            let _ = Command::new("ip")
                .args(["netns", "delete", &self.name(name)])
                .status();
        }
    }
}

struct Role {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Role {
    /// The next line that starts with `prefix`, without it.
    fn line(&mut self, prefix: &str) -> String {
        loop {
            let mut line = String::new();
            let read = self.output.read_line(&mut line).expect("read");
            assert!(read > 0, "the role ended without a line {prefix}");
            print!("{line}");
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest.trim().to_owned();
            }
        }
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        // Either call fails only when the process has already ended.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A hub, a peer that waits in the first home, and one in the second that meets it.
struct Meeting {
    meeting: Role,
    _waiting: Role,
    _hub: Role,
}

impl Meeting {
    fn start(network: &Network) -> Self {
        let address = format!("{HUB}:{HUB_PORT}");
        let mut hub = network.start("wide", &["hub", &address]);
        hub.line("READY");
        let mut waiting = network.start("home1", &["meet", &address, &address]);
        let device = waiting.line("DEVICE ");
        let meeting = network.start("home2", &["meet", &address, &address, &device]);
        Meeting {
            meeting,
            _waiting: waiting,
            _hub: hub,
        }
    }

    /// The path of the next exchange, and how many bytes of it the hub carried.
    fn exchanged(&mut self) -> (String, usize) {
        let line = self.meeting.line("EXCHANGED ");
        let field = |name: &str| {
            line.split(' ')
                .find_map(|field| field.strip_prefix(name)?.strip_prefix('='))
                .expect(name)
                .to_owned()
        };
        (field("path"), field("relayed").parse().expect("a number"))
    }

    fn again(&mut self) {
        let input = self.meeting.input.as_mut().expect("piped");
        input.write_all(b"\n").expect("write");
    }

    /// Lets the peer finish, and says whether it called the meeting a success.
    fn finish(mut self) -> bool {
        self.meeting.input.take();
        self.meeting.child.wait().expect("wait").success()
    }
}

#[test]
#[ignore = "needs root and network namespaces"]
fn between_two_cone_nats_everything_goes_directly_until_the_path_is_lost() {
    let network = Network::new("c", CONE);
    let mut meeting = Meeting::start(&network);
    assert_eq!(meeting.exchanged(), ("direct".to_owned(), 0));
    network.block_udp("1");
    meeting.again();
    let (path, relayed) = meeting.exchanged();
    assert_eq!(path, "relay");
    assert!(relayed > 0);
    assert!(meeting.finish());
}

#[test]
#[ignore = "needs root and network namespaces"]
fn between_two_symmetric_nats_the_relay_carries_everything() {
    let network = Network::new("s", SYMMETRIC);
    let mut meeting = Meeting::start(&network);
    let (path, relayed) = meeting.exchanged();
    assert_eq!(path, "relay");
    assert!(relayed > 0);
    assert!(!meeting.finish());
}

#[test]
#[ignore = "needs root and network namespaces"]
fn where_udp_is_blocked_the_relay_carries_everything() {
    let network = Network::new("b", CONE);
    network.block_udp("2");
    let mut meeting = Meeting::start(&network);
    let (path, relayed) = meeting.exchanged();
    assert_eq!(path, "relay");
    assert!(relayed > 0);
    assert!(!meeting.finish());
}
