//! `hub-deploy rollout` puts the built hub Worker into service in stages, and `hub-deploy check` uses a running hub as a client does. The decisions of a rollout are in [`rollout`]; this file gives them wrangler and the network.
#![forbid(unsafe_code)]

mod check;
mod rollout;

use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use clap::{Parser, Subcommand};

use check::Mailbox;
use rollout::{Platform, RolloutError, Settings, Share, Target};

/// Longer than the runtime keeps an idle object, so the pairing is used again through a new one.
const EVICTION_IDLE_SECONDS: u64 = 30;
const PROBE_TIMEOUT_SECONDS: u32 = 10;
/// The title of the console's page.
const CONSOLE_TITLE: &str = "wire-mesh console";
/// Between two health requests. With the attempts below, a change of deployment has three minutes to reach the network.
const PAUSE: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(name = "hub-deploy", about = "Rolls out and checks the hosted hub")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Upload the built Worker and move traffic to it in stages, restoring the previous version if anything fails. Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
    Rollout {
        /// The directory of the Worker's wrangler.toml.
        #[arg(long)]
        worker: PathBuf,
        /// The Worker's name.
        #[arg(long)]
        name: String,
        /// The host the Worker serves.
        #[arg(long)]
        host: String,
        /// The wrangler command, split at spaces.
        #[arg(long)]
        wrangler: String,
        /// What Cloudflare records the deployments under.
        #[arg(long)]
        message: String,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u8).range(1..100))]
        canary_percentage: u8,
    },
    /// Relay through the hub at a ws:// or wss:// address, and again after a quiet spell.
    Check {
        url: String,
        /// Seconds to leave the pairing unused.
        #[arg(long, default_value_t = EVICTION_IDLE_SECONDS)]
        idle: u64,
        /// Also store a log and read it back. The log is never removed, so only for a hub whose storage is thrown away.
        #[arg(long)]
        store: bool,
        /// The hub takes a log only from a connection that has proven its device.
        #[arg(long, requires = "store")]
        proof_required: bool,
    },
}

struct Cloudflare {
    worker: PathBuf,
    name: String,
    host: String,
    wrangler: Vec<String>,
    message: String,
}

/// Runs `command` to its end, giving its output, or its error output when it failed.
fn output_of(command: &mut Command) -> Result<String, String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{command:?} did not start: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{command:?} failed ({}): {}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| e.to_string())
}

impl Cloudflare {
    fn wrangler(&self, args: &[&str]) -> Result<Command, String> {
        let (program, first) = self
            .wrangler
            .split_first()
            .ok_or("the wrangler command is empty")?;
        let mut command = Command::new(program);
        command
            .args(first)
            .args(args)
            .args(["--name", &self.name])
            .current_dir(&self.worker);
        Ok(command)
    }
}

impl Platform for Cloudflare {
    fn upload(&mut self) -> Result<String, String> {
        let results =
            std::env::temp_dir().join(format!("hub-deploy-{}.ndjson", std::process::id()));
        output_of(
            self.wrangler(&["versions", "upload", "--message", &self.message])?
                .env("WRANGLER_OUTPUT_FILE_PATH", &results),
        )?;
        let written = std::fs::read_to_string(&results).map_err(|e| e.to_string())?;
        std::fs::remove_file(&results).map_err(|e| e.to_string())?;
        rollout::read_uploaded_version(&written)
    }

    fn deployment(&mut self) -> Result<Vec<Share>, String> {
        output_of(&mut self.wrangler(&["deployments", "status", "--json"])?)
            .and_then(|json| rollout::read_deployment(&json))
    }

    fn deploy(&mut self, split: &[Share], message: &str) -> Result<(), String> {
        let shares: Vec<String> = split.iter().map(Share::to_string).collect();
        let mut args = vec!["versions", "deploy"];
        args.extend(shares.iter().map(String::as_str));
        // Wrangler otherwise lets the object keep running the version it is on for some minutes more, both when the new one is to be checked and when the old one is to be put back.
        args.extend(["--durable-objects-code-update-mode", "immediate"]);
        args.extend(["--message", message, "--yes"]);
        output_of(&mut self.wrangler(&args)?).map(|_| ())
    }

    fn health(&mut self, target: Target<'_>) -> Result<String, String> {
        let path = match target {
            Target::Worker | Target::Version(_) => "/health",
            Target::Hub => "/health/hub",
        };
        let mut curl = Command::new("curl");
        curl.args(["--silent", "--show-error", "--max-time"])
            .arg(PROBE_TIMEOUT_SECONDS.to_string())
            .args(["--write-out", "\n%{http_code}"]);
        if let Target::Version(version) = target {
            curl.arg("--header").arg(format!(
                "Cloudflare-Workers-Version-Overrides: {}=\"{version}\"",
                self.name
            ));
        }
        let answer = output_of(curl.arg(format!("https://{}{path}", self.host)))?;
        let (body, status) = answer.rsplit_once('\n').ok_or("curl gave no status")?;
        rollout::read_health(status.parse().map_err(|_| "curl gave no status")?, body)
    }

    fn exercise(&mut self) -> Result<(), String> {
        let console = output_of(
            Command::new("curl")
                .args(["--silent", "--show-error", "--fail", "--max-time"])
                .arg(PROBE_TIMEOUT_SECONDS.to_string())
                .arg(format!("https://{}/", self.host)),
        )?;
        if !console.contains(CONSOLE_TITLE) {
            return Err("the console is not served".to_owned());
        }
        check_hub(
            &format!("wss://{}/", self.host),
            Duration::from_secs(EVICTION_IDLE_SECONDS),
            Mailbox::ReadOnly,
        )
    }

    fn pause(&mut self) {
        std::thread::sleep(PAUSE);
    }

    fn log(&mut self, line: &str) {
        println!("{line}");
    }
}

fn check_hub(url: &str, idle: Duration, mailbox: Mailbox) -> Result<(), String> {
    tokio::runtime::Runtime::new()
        .map_err(|e| e.to_string())?
        .block_on(check::run(url, idle, mailbox))
}

fn main() -> ExitCode {
    let done = match Cli::parse().command {
        Task::Check {
            url,
            idle,
            store,
            proof_required,
        } => {
            let mailbox = if store {
                Mailbox::Store { proof_required }
            } else {
                Mailbox::ReadOnly
            };
            check_hub(&url, Duration::from_secs(idle), mailbox)
        }
        Task::Rollout {
            worker,
            name,
            host,
            wrangler,
            message,
            canary_percentage,
        } => {
            let mut cloudflare = Cloudflare {
                worker,
                name,
                host,
                wrangler: wrangler.split_whitespace().map(str::to_owned).collect(),
                message: message.clone(),
            };
            let settings = Settings {
                canary_percentage,
                canary_samples: 20,
                settle_samples: 3,
                attempts: 36,
            };
            rollout::run(&mut cloudflare, settings, &message)
                .map(|version| println!("{version} serves all traffic"))
                .map_err(|error| {
                    if matches!(error, RolloutError::RollbackFailed { .. }) {
                        println!("::error::The rollback failed, so the hub may be serving a broken version");
                    }
                    error.to_string()
                })
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
