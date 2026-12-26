//! Runs a relay for the devices its owner chooses, and joins one.
//!
//! ```text
//! wire-mesh-relay --home <dir> device                         prints this peer's device-id
//! wire-mesh-relay --home <dir> backup-key <file>              writes the key's recovery copy, for a second holder
//! wire-mesh-relay --home <dir> restore-key <file>             gives a new home the key in a recovery copy
//! wire-mesh-relay --home <dir> enable --listen <host:port>    switches the relay on, in the settings
//! wire-mesh-relay --home <dir> disable                        switches it off
//! wire-mesh-relay --home <dir> run                            runs it, if it is switched on
//! wire-mesh-relay --home <dir> grant <device> --for 90d       lets a device use this relay
//! wire-mesh-relay --home <dir> ticket <device> --grant <file> --for 12h
//!                                                             lets another device use the relay a grant is for
//! wire-mesh-relay --home <dir> revoke <file>                  withdraws a grant, and every ticket given under it
//! wire-mesh-relay --home <dir> join <host:port> --token <file>
//!                                                             stays on a relay until it is stopped
//! wire-mesh-relay --home <dir> reach <device> <host:port> --token <file>
//!                                                             asks another member for an answer through a relay
//! ```
//!
//! `run` prints `READY <device> on <host:port> stun <host:port>` once members can join: the first address is the relay's, over TCP, and the second answers STUN, over UDP.
//!
//! A grant and a ticket are printed as one line of hexadecimal. Neither is a secret: only the device it names can use it.
#![forbid(unsafe_code)]

mod home;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use wire_mesh_kernel::adapters::SystemClock;
use wire_mesh_kernel::domain::mint::mint_revocation_entry;
use wire_mesh_kernel::domain::path_trace::{build_path_trace_command, path_trace_scope};
use wire_mesh_kernel::domain::{
    bytes_from_hex, bytes_to_hex, device_id_from_hex, device_id_to_hex, RevocationStore,
};
use wire_mesh_kernel::ports::{Clock, Identity};
use wire_mesh_kernel::wire::identity::DeviceId;
use wire_mesh_kernel::wire::management::ManageOutcome;
use wire_mesh_kernel::wire::tokens::CoseSign1;
use wire_mesh_relay::{
    join_relay, mint_relay_grant, mint_relay_ticket, relay_of, EndReason, JoinRelay, Membership,
    RefusedToken, Relay, RelayEvent, RelayOptions, RelaySettings,
};
use wire_mesh_tokio::domain::{HandlerRegistry, SessionEvent};

use crate::home::Home;

type Failure = Box<dyn std::error::Error + Send + Sync>;
type Outcome<T> = Result<T, Failure>;

/// A ticket, and a ticket handed on from it: what inviting a device whose key is not known yet takes.
const GRANT_DELEGATIONS: u64 = 2;

/// How long another member has to answer through the relay.
const REACH_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Parser)]
#[command(
    name = "wire-mesh-relay",
    about = "A relay for the devices its owner chooses"
)]
struct Cli {
    /// The directory this peer keeps its identity, settings and revocations in.
    #[arg(long)]
    home: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print this peer's device-id.
    Device,
    /// Write the recovery copy of this peer's key to a new file, for a second holder. The file holds the key itself: put it away and delete it.
    BackupKey {
        /// The file to make, which must not exist.
        file: PathBuf,
    },
    /// Give a peer that has no key the one in a recovery copy.
    RestoreKey {
        /// The file holding the recovery copy.
        file: PathBuf,
    },
    /// Switch the relay on in the settings. It takes effect when the relay is next run.
    Enable {
        /// The host:port to listen on, which members must be able to reach.
        #[arg(long)]
        listen: String,
    },
    /// Switch the relay off in the settings. It takes effect when the relay is next run.
    Disable,
    /// Run the relay, if the settings switch it on.
    Run,
    /// Print a grant that lets a device use this peer's relay.
    Grant {
        #[arg(value_parser = parse_device)]
        device: DeviceId,
        /// How long the grant lasts, such as 90d, 12h or 30m.
        #[arg(long = "for", value_parser = parse_lifetime)]
        lifetime: Duration,
        /// Do not let the device give tickets to others.
        #[arg(long)]
        no_tickets: bool,
    },
    /// Print a ticket that lets another device use the relay this peer holds a grant for.
    Ticket {
        #[arg(value_parser = parse_device)]
        device: DeviceId,
        /// The file holding this peer's grant.
        #[arg(long)]
        grant: PathBuf,
        /// How long the ticket lasts, such as 12h or 30m, and no longer than the grant.
        #[arg(long = "for", value_parser = parse_lifetime)]
        lifetime: Duration,
    },
    /// Withdraw a grant to use this peer's relay. Tickets given under it stop working too, and a ticket cannot be withdrawn by itself.
    Revoke {
        /// The file holding the grant.
        grant: PathBuf,
    },
    /// Join a relay and stay reachable on it until stopped.
    Join {
        /// The relay's host:port.
        relay: String,
        /// The file holding this peer's grant or ticket.
        #[arg(long)]
        token: PathBuf,
    },
    /// Join a relay and ask another of its members for an answer.
    Reach {
        #[arg(value_parser = parse_device)]
        device: DeviceId,
        /// The relay's host:port.
        relay: String,
        /// The file holding this peer's grant or ticket.
        #[arg(long)]
        token: PathBuf,
    },
}

fn parse_device(text: &str) -> Result<DeviceId, String> {
    device_id_from_hex(text).ok_or_else(|| "a device-id is 64 hexadecimal digits".to_owned())
}

fn parse_lifetime(text: &str) -> Result<Duration, String> {
    let malformed = || "a lifetime is a whole number and s, m, h or d, such as 12h".to_owned();
    let unit = text.chars().last().ok_or_else(malformed)?;
    let seconds: u64 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return Err(malformed()),
    };
    // Every unit accepted above is one byte long.
    let count: u64 = text[..text.len() - 1].parse().map_err(|_| malformed())?;
    count
        .checked_mul(seconds)
        .map(Duration::from_secs)
        .ok_or_else(malformed)
}

fn expiry(lifetime: Duration) -> Outcome<u64> {
    let lifetime = u64::try_from(lifetime.as_millis())?;
    SystemClock
        .now_unix_ms()
        .checked_add(lifetime)
        .ok_or_else(|| "the lifetime is too long".into())
}

fn read_token(path: &PathBuf) -> Outcome<CoseSign1> {
    let text =
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let bytes = bytes_from_hex(text.trim())
        .ok_or_else(|| format!("{} does not hold a grant or a ticket", path.display()))?;
    Ok(CoseSign1::decode_bytes(&bytes)?)
}

fn print_token(token: &CoseSign1) {
    println!("{}", bytes_to_hex(&token.encode_to_vec()));
}

fn report(event: RelayEvent) {
    match event {
        RelayEvent::Admitted { device, expires } => {
            println!("ADMITTED {} until {expires}", device_id_to_hex(&device));
        }
        RelayEvent::Refused { device, refusal } => {
            println!("REFUSED {} {refusal}", device_id_to_hex(&device));
        }
        RelayEvent::Ended { device, reason } => {
            let why = match reason {
                EndReason::Left => "left",
                EndReason::Refused(refusal) => refusal.code(),
                EndReason::Stalled => "stalled",
                EndReason::SwitchedOff => "switched off",
            };
            println!("ENDED {} {why}", device_id_to_hex(&device));
        }
    }
}

async fn run(home: &Home) -> Outcome<()> {
    let identity = home.identity()?;
    let relay = Relay::start(
        &home.settings()?.relay,
        Arc::clone(&identity),
        home.storage(),
        Arc::new(SystemClock),
        RelayOptions::default(),
        Arc::new(report),
    )
    .await?
    .ok_or("the relay is switched off: switch it on with `enable --listen <host:port>`")?;
    println!(
        "READY {} on {} stun {}",
        device_id_to_hex(identity.device_id()),
        relay.address(),
        relay.stun_address()
    );
    Err(relay.stopped().await.into())
}

async fn revoke(home: &Home, grant: &PathBuf) -> Outcome<()> {
    let identity = home.identity()?;
    let claims = read_token(grant)?.decode_claims()?;
    if claims.issuer != *identity.device_id() {
        return Err("only the peer that gave a grant can withdraw it".into());
    }
    // The revocation is kept where this peer's own relay reads it, and a ticket is for another peer's.
    if claims.parent.is_some() {
        return Err("a ticket ends when it expires, or when the relay's owner withdraws the grant it was given under".into());
    }
    let entry =
        mint_revocation_entry(&*identity, claims.token_id, SystemClock.now_unix_ms()).await?;
    RevocationStore::load(home.storage(), &*identity)
        .await?
        .admit_and_persist(&*identity, entry)
        .await?;
    println!("REVOKED {}", device_id_to_hex(&claims.bearer));
    Ok(())
}

async fn join(home: &Home, address: String, token: &PathBuf) -> Outcome<Membership> {
    let identity = home.identity()?;
    let token = read_token(token)?;
    let relay = relay_of(&*identity, &SystemClock, &token).await?;
    Ok(join_relay(JoinRelay {
        address,
        relay,
        identity,
        token: Some(token),
        domains: vec!["core/management".to_owned()],
        registry: HandlerRegistry::new(),
        on_token_refused: Some(Arc::new(|refused: RefusedToken| {
            println!(
                "TICKET REFUSED {} {}",
                device_id_to_hex(&refused.device),
                refused.code
            );
        })),
        direct: None,
    })
    .await?)
}

async fn stay(mut membership: Membership) -> Outcome<()> {
    println!("JOINED");
    while let Some(event) = membership.events.recv().await {
        if let SessionEvent::Disconnected { reason } = event {
            return Err(reason.into());
        }
    }
    Ok(())
}

async fn reach(membership: Membership, device: DeviceId) -> Outcome<()> {
    let outcome = membership
        .session
        .send_manage_request_via(
            device,
            build_path_trace_command(),
            path_trace_scope(),
            None,
            Some(REACH_TIMEOUT),
        )
        .await?;
    match outcome {
        ManageOutcome::Ok(_) => {
            println!("REACHED {}", device_id_to_hex(&device));
            Ok(())
        }
        ManageOutcome::Error(error) => Err(format!("no answer: {}", error.code).into()),
    }
}

async fn execute(cli: Cli) -> Outcome<()> {
    let home = Home::open(cli.home)?;
    match cli.command {
        Command::Device => println!("{}", device_id_to_hex(home.identity()?.device_id())),
        Command::BackupKey { file } => home.backup_key(&file)?,
        Command::RestoreKey { file } => {
            println!("{}", device_id_to_hex(home.restore_key(&file)?.device_id()))
        }
        Command::Enable { listen } => {
            let mut settings = home.settings()?;
            settings.relay = RelaySettings {
                enabled: true,
                listen,
            };
            home.save(&settings)?;
        }
        Command::Disable => {
            let mut settings = home.settings()?;
            settings.relay.enabled = false;
            home.save(&settings)?;
        }
        Command::Run => run(&home).await?,
        Command::Grant {
            device,
            lifetime,
            no_tickets,
        } => print_token(
            &mint_relay_grant(
                &*home.identity()?,
                &SystemClock,
                device,
                expiry(lifetime)?,
                if no_tickets { 0 } else { GRANT_DELEGATIONS },
            )
            .await?,
        ),
        Command::Ticket {
            device,
            grant,
            lifetime,
        } => print_token(
            &mint_relay_ticket(
                &*home.identity()?,
                &SystemClock,
                &read_token(&grant)?,
                device,
                expiry(lifetime)?,
                0,
            )
            .await?,
        ),
        Command::Revoke { grant } => revoke(&home, &grant).await?,
        Command::Join { relay, token } => stay(join(&home, relay, &token).await?).await?,
        Command::Reach {
            device,
            relay,
            token,
        } => reach(join(&home, relay, &token).await?, device).await?,
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match execute(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
