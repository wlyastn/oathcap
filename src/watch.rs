//! Re-captures pages on a schedule and records how each version differs from
//! the one before

use std::{path::PathBuf, time::Duration};

use anyhow::{Context, Result, bail};
use tracing::warn;

use crate::{
    Limits,
    archive::{self, Archive},
    capture::{self, Target},
    proof::{Capture, Proof, Trust, Verified, VerifiedCapture},
    text::{self, Changes},
};

/// Shortest schedule allowed, so a watch list doesn't hammer anyone's site
pub const MIN_INTERVAL: Duration = Duration::from_mins(5);

/// Waits before the second and third attempt at a failed capture
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(15), Duration::from_secs(60)];

/// How a new capture compares with the previous one in the archive
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    First,
    Unchanged,
    Changed {
        status: Option<(u16, u16)>,
        text: Changes,
    },
    /// the newest archived capture doesn't verify, so there is nothing to compare with
    PreviousInvalid(String),
}

pub struct Recorded {
    pub path: PathBuf,
    pub verified: VerifiedCapture,
    pub outcome: Outcome,
}

/// Verifies a fresh capture, compares it with the newest archived one and
/// stores it
pub fn record(
    archive: &Archive,
    target: &Target,
    capture: &Capture,
    trust: &Trust,
) -> Result<Recorded> {
    let bytes = capture.to_bytes();
    let verified = Capture::from_bytes(&bytes)?
        .verify(trust)
        .context("new capture doesn't verify")?;
    let primary = verified.primary();
    if primary.url != target.to_string() {
        bail!("capture is of {}, expected {target}", primary.url);
    }

    let outcome = match archive.versions(target)?.last() {
        None => Outcome::First,
        Some(previous) => match load(previous, trust) {
            Ok(previous) => compare(previous.primary(), primary),
            Err(e) => Outcome::PreviousInvalid(format!("{}: {e:#}", archive::file_name(previous))),
        },
    };
    let path = archive
        .store(target, primary.time, &bytes)
        .context("can't store capture")?;
    Ok(Recorded {
        path,
        verified,
        outcome,
    })
}

pub fn load(path: &std::path::Path, trust: &Trust) -> Result<VerifiedCapture> {
    let bytes = std::fs::read(path).with_context(|| format!("can't read {}", path.display()))?;
    Ok(Capture::from_bytes(&bytes)?.verify(trust)?)
}

pub fn compare(old: &Verified, new: &Verified) -> Outcome {
    let text = text::changes(&readable(old), &readable(new));
    let status = (old.status != new.status).then_some((old.status, new.status));
    if status.is_none() && text.is_empty() {
        Outcome::Unchanged
    } else {
        Outcome::Changed { status, text }
    }
}

pub fn readable(verified: &Verified) -> String {
    text::readable(&verified.body, verified.content_type.as_deref())
}

/// How the readable text from the other notaries differs from the first
/// one's, none when they all agree
pub fn disagreement(capture: &VerifiedCapture) -> Option<Changes> {
    let first = readable(capture.primary());
    let mut total = Changes::default();
    for other in &capture.proofs[1..] {
        let changes = text::changes(&first, &readable(other));
        total.added += changes.added;
        total.removed += changes.removed;
    }
    (!total.is_empty()).then_some(total)
}

pub struct Settings {
    /// captured through each in turn
    pub notaries: Vec<String>,
    pub trust: Trust,
    pub limits: Limits,
    /// timestamp authority URL, none to skip timestamps
    pub tsa: Option<String>,
    pub every: Option<Duration>,
}

/// Captures every target once, or on a schedule until Ctrl-C. A single
/// round is an error if any capture failed.
pub async fn run(targets: &[Target], archive: &Archive, settings: &Settings) -> Result<()> {
    if let Some(every) = settings.every
        && every < MIN_INTERVAL
    {
        bail!(
            "--every must be at least {} minutes",
            MIN_INTERVAL.as_secs() / 60
        );
    }
    let mut ticks = settings.every.map(|every| {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticks
    });
    loop {
        if let Some(ticks) = ticks.as_mut() {
            tokio::select! {
                _ = ticks.tick() => {}
                _ = tokio::signal::ctrl_c() => return Ok(()),
            }
        }
        let failed = tokio::select! {
            failed = round(targets, archive, settings) => failed,
            _ = tokio::signal::ctrl_c() => return Ok(()),
        };
        if ticks.is_none() {
            if failed > 0 {
                bail!("{failed} of {} captures failed", targets.len());
            }
            return Ok(());
        }
    }
}

/// Prints a line per target and returns how many failed
async fn round(targets: &[Target], archive: &Archive, settings: &Settings) -> usize {
    let mut failed = 0;
    for target in targets {
        let captured = capture::capture_each(&settings.notaries, |notary| {
            capture_with_retries(notary, target, settings)
        })
        .await;
        let (mut capture, missed) = match captured {
            Ok(captured) => captured,
            Err(e) => {
                println!("{target}  FAILED  {e:#}");
                failed += 1;
                continue;
            }
        };
        let mut warnings: Vec<String> = missed
            .iter()
            .map(|m| format!("  NO CAPTURE FROM {} ({:#})", m.notary, m.error))
            .collect();
        if let Some(tsa) = &settings.tsa
            && let Err(e) = capture::stamp_each(&mut capture, tsa, &settings.trust.tsa_roots).await
        {
            warnings.push(format!("  NO TIMESTAMP ({e:#})"));
        }
        match record(archive, target, &capture, &settings.trust) {
            Ok(recorded) => {
                if let Some(changes) = disagreement(&recorded.verified) {
                    warnings.push(format!(
                        "  NOTARIES DISAGREE, +{} -{} lines",
                        changes.added, changes.removed
                    ));
                }
                println!("{}{}", summary(target, &recorded), warnings.concat());
            }
            Err(e) => {
                println!("{target}  FAILED  {e:#}");
                failed += 1;
            }
        }
    }
    failed
}

async fn capture_with_retries(
    notary: String,
    target: &Target,
    settings: &Settings,
) -> Result<Proof> {
    let mut delays = RETRY_DELAYS.iter();
    loop {
        match capture::capture_tcp(&notary, target, settings.limits).await {
            Ok(proof) => return Ok(proof),
            Err(e) => match delays.next() {
                Some(delay) => {
                    warn!("{e:#}, retrying in {}s", delay.as_secs());
                    tokio::time::sleep(*delay).await;
                }
                None => return Err(e),
            },
        }
    }
}

fn summary(target: &Target, recorded: &Recorded) -> String {
    let what = match &recorded.outcome {
        Outcome::First => "first capture".to_owned(),
        Outcome::Unchanged => "unchanged".to_owned(),
        Outcome::Changed { status, text } => describe_change(*status, *text),
        Outcome::PreviousInvalid(reason) => format!("previous capture invalid ({reason})"),
    };
    format!(
        "{target}  {}  {what}  {}",
        recorded.verified.primary().status,
        recorded.path.display()
    )
}

pub fn describe_change(status: Option<(u16, u16)>, text: Changes) -> String {
    let mut parts = vec!["CHANGED".to_owned()];
    if let Some((old, new)) = status {
        parts.push(format!("status {old} to {new}"));
    }
    if !text.is_empty() {
        parts.push(format!("+{} -{} lines", text.added, text.removed));
    }
    parts.join(", ")
}

/// Targets from a URL list: one per line, blank lines and `#` comments skipped
pub fn parse_url_list(text: &str) -> Result<Vec<Target>> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(number, line)| Target::parse(line).with_context(|| format!("line {number}: {line}")))
        .collect()
}

/// Parses `90s`, `30m`, `6h` or `1d`
pub fn parse_interval(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("{text:?} needs a unit: s, m, h or d"))?;
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| format!("{text:?} doesn't start with a number"))?;
    let seconds = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => return Err(format!("unknown unit {unit:?}, use s, m, h or d")),
    };
    Ok(Duration::from_secs(number * seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_intervals() {
        assert_eq!(parse_interval("90s"), Ok(Duration::from_secs(90)));
        assert_eq!(parse_interval("30m"), Ok(Duration::from_mins(30)));
        assert_eq!(parse_interval("6h"), Ok(Duration::from_hours(6)));
        assert_eq!(parse_interval("1d"), Ok(Duration::from_hours(24)));
        for bad in ["", "6", "h", "6x", "1.5h", "-1h", "6 h"] {
            assert!(parse_interval(bad).is_err(), "{bad:?} parsed");
        }
    }

    #[test]
    fn reads_url_lists() {
        let targets =
            parse_url_list("# government\nhttps://www.usa.gov/\n\n  https://www.irs.gov/forms  \n")
                .unwrap();
        let urls: Vec<_> = targets.iter().map(ToString::to_string).collect();
        assert_eq!(urls, ["https://www.usa.gov/", "https://www.irs.gov/forms"]);

        let error = parse_url_list("https://ok.org/\nhttp://bad.org/\n").unwrap_err();
        assert!(format!("{error:#}").contains("line 2"), "{error:#}");
    }

    #[test]
    fn describes_changes() {
        let lines = Changes {
            added: 3,
            removed: 1,
        };
        assert_eq!(describe_change(None, lines), "CHANGED, +3 -1 lines");
        assert_eq!(
            describe_change(Some((200, 404)), lines),
            "CHANGED, status 200 to 404, +3 -1 lines"
        );
        assert_eq!(
            describe_change(Some((200, 301)), Changes::default()),
            "CHANGED, status 200 to 301"
        );
    }
}
