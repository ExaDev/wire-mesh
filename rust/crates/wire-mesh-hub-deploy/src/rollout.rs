//! The staged rollout of a hub version: put it beside the serving one without traffic, prove it healthy, give it a share of the traffic, then all of it, and use the hub as a client does. The previous version is put back when any step fails.
//!
//! Everything outside (wrangler, the network, the clock) is behind [`Platform`], so the tests run these decisions against a simulated deployment.

use std::fmt;

use serde::Deserialize;

const FULL_TRAFFIC: u8 = 100;
const HTTP_OK: u16 = 200;

/// One version of a deployment and the share of traffic it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    pub version: String,
    pub percentage: u8,
}

impl Share {
    fn new(version: &str, percentage: u8) -> Self {
        Self {
            version: version.to_owned(),
            percentage,
        }
    }
}

/// Wrangler's own notation, which its `versions deploy` takes as arguments.
impl fmt::Display for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}%", self.version, self.percentage)
    }
}

fn describe(split: &[Share]) -> String {
    split
        .iter()
        .map(Share::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a health request is addressed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// The Worker, on whichever version the traffic split picks.
    Worker,
    /// The Worker, on this version, whatever its share.
    Version(&'a str),
    /// The hub's Durable Object, which runs one version at a time and moves to a new one after the Worker does.
    Hub,
}

/// Where the hub runs.
pub trait Platform {
    /// Uploads the built Worker as a version that takes no traffic, and returns its id.
    fn upload(&mut self) -> Result<String, String>;
    /// The live deployment.
    fn deployment(&mut self) -> Result<Vec<Share>, String>;
    /// Makes `split` the live deployment. A version at 0% is reached only by asking for it.
    fn deploy(&mut self, split: &[Share], message: &str) -> Result<(), String>;
    /// The version that answered one health request, or why no healthy answer came.
    fn health(&mut self, target: Target<'_>) -> Result<String, String>;
    /// Uses the serving hub as clients do.
    fn exercise(&mut self) -> Result<(), String>;
    /// Waits before the next health request.
    fn pause(&mut self);
    fn log(&mut self, line: &str);
}

/// How patiently each step is judged.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// The share of traffic the new version takes first, 1 to 99.
    pub canary_percentage: u8,
    /// Requests at that share that must all be healthy.
    pub canary_samples: u32,
    /// Healthy answers in a row from the expected version before a step counts as live.
    pub settle_samples: u32,
    /// Requests allowed while a change of deployment reaches the network.
    pub attempts: u32,
}

/// How a rollout failed.
#[derive(Debug, PartialEq, Eq)]
pub enum RolloutError {
    /// Nothing was deployed.
    NotStarted(String),
    /// The previous version serves again.
    RolledBack { cause: String, serving: String },
    /// The previous version could not be put back, so what is serving is unknown.
    RollbackFailed { cause: String, restoring: String },
}

impl fmt::Display for RolloutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RolloutError::NotStarted(cause) => write!(f, "nothing was deployed: {cause}"),
            RolloutError::RolledBack { cause, serving } => {
                write!(f, "{cause}; {serving} is serving again")
            }
            RolloutError::RollbackFailed { cause, restoring } => {
                write!(
                    f,
                    "{cause}; putting the previous version back also failed: {restoring}"
                )
            }
        }
    }
}

/// The one version that takes all the traffic. A split left by another run is refused, since there is no single version to go back to.
fn sole_version(deployment: &[Share]) -> Result<String, String> {
    let mut serving = deployment.iter().filter(|share| share.percentage > 0);
    match (serving.next(), serving.next()) {
        (Some(only), None) if only.percentage == FULL_TRAFFIC => Ok(only.version.clone()),
        _ => Err(format!(
            "the deployment is not a single version at {FULL_TRAFFIC}%: {}",
            describe(deployment)
        )),
    }
}

/// Rolls out the built Worker, returning the version that now serves.
///
/// # Errors
///
/// A [`RolloutError`] saying what is serving afterwards.
pub fn run(
    platform: &mut dyn Platform,
    settings: Settings,
    message: &str,
) -> Result<String, RolloutError> {
    let previous = platform
        .deployment()
        .and_then(|deployment| sole_version(&deployment))
        .map_err(RolloutError::NotStarted)?;
    let next = platform.upload().map_err(RolloutError::NotStarted)?;
    if next == previous {
        return Err(RolloutError::NotStarted(format!(
            "the uploaded version {next} already serves"
        )));
    }
    platform.log(&format!("previous {previous}, new {next}"));
    // A deploy that fails may still have changed the deployment, so every failure from here on puts the previous version back.
    let Err(cause) = advance(platform, settings, message, &previous, &next) else {
        return Ok(next);
    };
    platform.log(&format!("rollout failed: {cause}"));
    let restored = deploy(
        platform,
        "restore",
        &[Share::new(&previous, FULL_TRAFFIC)],
        message,
    )
    .and_then(|()| expect_version(platform, settings, &previous, Target::Worker));
    Err(match restored {
        Ok(()) => RolloutError::RolledBack {
            cause,
            serving: previous,
        },
        Err(restoring) => RolloutError::RollbackFailed { cause, restoring },
    })
}

fn advance(
    platform: &mut dyn Platform,
    settings: Settings,
    message: &str,
    previous: &str,
    next: &str,
) -> Result<(), String> {
    let split = |share| {
        [
            Share::new(previous, FULL_TRAFFIC - share),
            Share::new(next, share),
        ]
    };
    deploy(platform, "stage", &split(0), message)?;
    expect_version(platform, settings, previous, Target::Worker)?;
    expect_version(platform, settings, next, Target::Version(next))?;

    deploy(
        platform,
        "canary",
        &split(settings.canary_percentage),
        message,
    )?;
    expect_version(platform, settings, next, Target::Version(next))?;
    for _ in 0..settings.canary_samples {
        let answered = platform.health(Target::Worker)?;
        if answered != previous && answered != next {
            return Err(format!(
                "a canary request was answered by {answered}, which is not in the deployment"
            ));
        }
        platform.pause();
    }

    deploy(
        platform,
        "promote",
        &[Share::new(next, FULL_TRAFFIC)],
        message,
    )?;
    expect_version(platform, settings, next, Target::Worker)?;
    // The health answers say nothing about relaying, which only the object does, and only once it runs the new version.
    expect_version(platform, settings, next, Target::Hub)?;
    platform.exercise()
}

fn deploy(
    platform: &mut dyn Platform,
    step: &str,
    split: &[Share],
    message: &str,
) -> Result<(), String> {
    platform.log(&format!("deploy {step}: {}", describe(split)));
    platform.deploy(split, &format!("{message} ({step})"))
}

/// Waits until `target` has answered as `expected` several times in a row. An answer from another version is not yet a failure, since a location may still be on the old deployment, and never a success, since a request for a version that was ignored is answered healthily by another.
fn expect_version(
    platform: &mut dyn Platform,
    settings: Settings,
    expected: &str,
    target: Target<'_>,
) -> Result<(), String> {
    let mut in_a_row = 0;
    let mut last = "no answer".to_owned();
    for _ in 0..settings.attempts {
        match platform.health(target) {
            Ok(version) if version == expected => {
                in_a_row += 1;
                if in_a_row >= settings.settle_samples {
                    return Ok(());
                }
            }
            Ok(version) => {
                in_a_row = 0;
                last = format!("{version} answered");
            }
            Err(error) => {
                in_a_row = 0;
                last = error;
            }
        }
        platform.pause();
    }
    Err(format!(
        "{target:?} did not settle on {expected} within {} requests: {last}",
        settings.attempts
    ))
}

#[derive(Deserialize)]
struct HealthBody {
    ok: bool,
    version: String,
    /// Whether the hub can bound what waits for its clients. The Worker does not say, nor does a version without that bound.
    #[serde(rename = "seesUnsent")]
    sees_unsent: Option<bool>,
}

/// The version a health answer names.
///
/// # Errors
///
/// Why the answer is not a healthy one.
pub fn read_health(status: u16, body: &str) -> Result<String, String> {
    if status != HTTP_OK {
        return Err(format!("HTTP {status}"));
    }
    match serde_json::from_str::<HealthBody>(body) {
        Ok(health) if health.sees_unsent == Some(false) => {
            Err("the hub cannot tell how much waits for a client".to_owned())
        }
        Ok(health) if health.ok && !health.version.is_empty() => Ok(health.version),
        Ok(_) => Err("the answer is not ok, or names no version".to_owned()),
        Err(error) => Err(format!("the answer is not a health answer: {error}")),
    }
}

#[derive(Deserialize)]
struct DeploymentStatus {
    versions: Vec<DeployedVersion>,
}

#[derive(Deserialize)]
struct DeployedVersion {
    version_id: String,
    percentage: f64,
}

/// The live deployment, from `wrangler deployments status --json`.
///
/// # Errors
///
/// When the text is not that output, or a share is not a whole percentage, which this tool never deploys and could not put back.
pub fn read_deployment(json: &str) -> Result<Vec<Share>, String> {
    let status: DeploymentStatus = serde_json::from_str(json).map_err(|e| e.to_string())?;
    status
        .versions
        .into_iter()
        .map(|version| {
            let percentage = (0..=FULL_TRAFFIC)
                .find(|whole| f64::from(*whole) == version.percentage)
                .ok_or_else(|| {
                    format!(
                        "{} has a share of {}%",
                        version.version_id, version.percentage
                    )
                })?;
            Ok(Share {
                version: version.version_id,
                percentage,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct OutputEntry {
    #[serde(rename = "type")]
    kind: String,
    version_id: Option<String>,
}

/// The id of the uploaded version, from the file wrangler writes its results to, one JSON entry a line.
///
/// # Errors
///
/// When no entry reports an upload.
pub fn read_uploaded_version(output: &str) -> Result<String, String> {
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let entry: OutputEntry = serde_json::from_str(line).map_err(|e| e.to_string())?;
        if let ("version-upload", Some(id)) = (entry.kind.as_str(), entry.version_id) {
            return Ok(id);
        }
    }
    Err("wrangler reported no version-upload".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "old-version";
    const NEW: &str = "new-version";
    const SETTINGS: Settings = Settings {
        // Half the traffic, so any few requests in a row reach both versions.
        canary_percentage: 50,
        canary_samples: 20,
        settle_samples: 2,
        attempts: 4,
    };

    /// A deployment that behaves as Cloudflare documents: a version is reached by name only while it is in the deployment, and other requests are shared out by percentage.
    struct Simulated {
        deployment: Vec<Share>,
        deployed: Vec<String>,
        uploads: u32,
        routed: u32,
        upload_fails: bool,
        ignores_named_version: bool,
        hub_stays_on_old: bool,
        /// Whether the new version is healthy, by its share and whether it was asked for by name.
        new_is_healthy: fn(u8, bool) -> bool,
        deploy_works: fn(&[Share]) -> bool,
        exercise_works: bool,
    }

    impl Simulated {
        fn new() -> Self {
            Self {
                deployment: vec![Share::new(OLD, 100)],
                deployed: Vec::new(),
                uploads: 0,
                routed: 0,
                upload_fails: false,
                ignores_named_version: false,
                hub_stays_on_old: false,
                new_is_healthy: |_, _| true,
                deploy_works: |_| true,
                exercise_works: true,
            }
        }

        fn share(&self, version: &str) -> Option<u8> {
            self.deployment
                .iter()
                .find(|share| share.version == version)
                .map(|share| share.percentage)
        }

        fn serving(&self) -> String {
            sole_version(&self.deployment).expect("one version")
        }

        fn run(&mut self) -> Result<String, RolloutError> {
            super::run(self, SETTINGS, "m")
        }

        fn assert_rolled_back(&mut self) {
            assert!(matches!(
                self.run(),
                Err(RolloutError::RolledBack { serving, .. }) if serving == OLD
            ));
            assert_eq!(self.serving(), OLD);
        }
    }

    impl Platform for Simulated {
        fn upload(&mut self) -> Result<String, String> {
            self.uploads += 1;
            if self.upload_fails {
                return Err("upload failed".to_owned());
            }
            Ok(NEW.to_owned())
        }

        fn deployment(&mut self) -> Result<Vec<Share>, String> {
            Ok(self.deployment.clone())
        }

        fn deploy(&mut self, split: &[Share], _message: &str) -> Result<(), String> {
            self.deployed.push(describe(split));
            if !(self.deploy_works)(split) {
                return Err("deploy failed".to_owned());
            }
            self.deployment = split.to_vec();
            Ok(())
        }

        fn health(&mut self, target: Target<'_>) -> Result<String, String> {
            let named = match target {
                Target::Version(version) if !self.ignores_named_version => Some(version),
                _ => None,
            };
            let version = if let Some(version) = named.filter(|v| self.share(v).is_some()) {
                version.to_owned()
            } else if target == Target::Hub && self.hub_stays_on_old {
                OLD.to_owned()
            } else {
                self.routed += 1;
                let turn = (self.routed % 10) as usize;
                let shares = self.deployment.iter().flat_map(|share| {
                    std::iter::repeat_n(&share.version, usize::from(share.percentage / 10))
                });
                // Every share here is a multiple of ten percent.
                shares.clone().nth(turn).expect("shares of 100%").clone()
            };
            let share = self.share(NEW).unwrap_or(0);
            if version == NEW && !(self.new_is_healthy)(share, named.is_some()) {
                return Err("HTTP 500".to_owned());
            }
            Ok(version)
        }

        fn exercise(&mut self) -> Result<(), String> {
            if self.exercise_works {
                Ok(())
            } else {
                Err("no relay".to_owned())
            }
        }

        fn pause(&mut self) {}

        fn log(&mut self, _line: &str) {}
    }

    #[test]
    fn a_healthy_version_is_staged_then_canaried_then_promoted() {
        let mut platform = Simulated::new();
        assert_eq!(platform.run(), Ok(NEW.to_owned()));
        assert_eq!(
            platform.deployed,
            [
                format!("{OLD}@100% {NEW}@0%"),
                format!("{OLD}@50% {NEW}@50%"),
                format!("{NEW}@100%"),
            ]
        );
    }

    #[test]
    fn a_version_that_fails_before_taking_traffic_never_takes_any() {
        let mut platform = Simulated::new();
        platform.new_is_healthy = |_, _| false;
        platform.assert_rolled_back();
        assert_eq!(
            platform.deployed,
            [format!("{OLD}@100% {NEW}@0%"), format!("{OLD}@100%")]
        );
    }

    #[test]
    fn a_version_that_fails_with_traffic_is_never_given_all_of_it() {
        let mut platform = Simulated::new();
        platform.new_is_healthy = |share, named| named || share == 0;
        platform.assert_rolled_back();
        assert!(!platform.deployed.contains(&format!("{NEW}@100%")));
    }

    #[test]
    fn a_version_that_fails_once_promoted_is_rolled_back() {
        let mut platform = Simulated::new();
        platform.new_is_healthy = |share, _| share < 100;
        platform.assert_rolled_back();
    }

    #[test]
    fn a_hub_that_is_healthy_but_does_not_relay_is_rolled_back() {
        let mut platform = Simulated::new();
        platform.exercise_works = false;
        platform.assert_rolled_back();
        assert!(platform.deployed.contains(&format!("{NEW}@100%")));
    }

    #[test]
    fn a_relay_through_the_old_version_does_not_count_for_the_new_one() {
        let mut platform = Simulated::new();
        platform.hub_stays_on_old = true;
        platform.assert_rolled_back();
    }

    #[test]
    fn a_healthy_answer_from_another_version_does_not_count() {
        let mut platform = Simulated::new();
        platform.ignores_named_version = true;
        platform.assert_rolled_back();
        assert!(!platform.deployed.contains(&format!("{NEW}@100%")));
    }

    #[test]
    fn a_deploy_that_fails_part_way_is_rolled_back() {
        let mut platform = Simulated::new();
        platform.deploy_works = |split| split != [Share::new(NEW, 100)];
        platform.assert_rolled_back();
    }

    #[test]
    fn a_rollback_that_fails_is_its_own_error() {
        let mut platform = Simulated::new();
        platform.exercise_works = false;
        platform.deploy_works = |split| split != [Share::new(OLD, 100)];
        assert!(matches!(
            platform.run(),
            Err(RolloutError::RollbackFailed { .. })
        ));
    }

    #[test]
    fn nothing_is_deployed_when_the_upload_fails() {
        let mut platform = Simulated::new();
        platform.upload_fails = true;
        assert!(matches!(platform.run(), Err(RolloutError::NotStarted(_))));
        assert!(platform.deployed.is_empty());
    }

    #[test]
    fn a_split_left_by_another_run_is_refused() {
        let mut platform = Simulated::new();
        platform.deployment = vec![Share::new(OLD, 90), Share::new("other", 10)];
        assert!(matches!(platform.run(), Err(RolloutError::NotStarted(_))));
        assert_eq!(platform.uploads, 0);
    }

    #[test]
    fn a_health_answer_needs_ok_and_a_version() {
        assert_eq!(
            read_health(200, r#"{"ok":true,"node":"n","version":"v1"}"#),
            Ok("v1".to_owned())
        );
        for (status, body) in [
            (200, r#"{"ok":true}"#),
            (200, r#"{"ok":true,"version":""}"#),
            (200, r#"{"ok":false,"version":"v1"}"#),
            (200, r#"{"ok":true,"version":"v1","seesUnsent":false}"#),
            (503, r#"{"ok":true,"version":"v1"}"#),
            (200, "<html>"),
        ] {
            assert!(read_health(status, body).is_err(), "{status} {body}");
        }
    }

    #[test]
    fn wranglers_output_is_read() {
        assert_eq!(
            read_deployment(r#"{"id":"d","versions":[{"version_id":"a","percentage":100}]}"#),
            Ok(vec![Share::new("a", 100)])
        );
        assert!(read_deployment(r#"{"versions":[{"version_id":"a","percentage":99.5}]}"#).is_err());
        assert_eq!(
            read_uploaded_version(
                "{\"type\":\"wrangler-session\",\"version\":1}\n{\"type\":\"version-upload\",\"version_id\":\"v9\"}\n"
            ),
            Ok("v9".to_owned())
        );
        assert!(read_uploaded_version("").is_err());
    }
}
