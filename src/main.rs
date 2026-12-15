use std::{path::PathBuf, sync::Arc, time::Duration, time::Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use oathcap::{
    Limits,
    archive::{self, Archive},
    capture::{self, Target},
    key::{PublicKey, SigningKey},
    notary::Notary,
    text,
    watch::{self, Outcome, Settings},
};
use tlsn::webpki::RootCertStore;

/// Capture web pages with a TLSNotary proof and verify them offline
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a notary signing key
    Keygen {
        /// Where to write the secret key, never overwritten
        path: PathBuf,
    },
    /// Run a notary server
    Notary {
        /// Secret key file from `oathcap keygen`
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7047")]
        listen: String,
        /// Largest response the notary agrees to, in KiB
        #[arg(long, default_value_t = 4096)]
        max_recv_kib: usize,
    },
    /// Capture a page through a notary
    Capture {
        url: String,
        /// Notary address, host:port
        #[arg(long, default_value = "127.0.0.1:7047")]
        notary: String,
        /// Output file
        #[arg(short, long)]
        out: PathBuf,
        /// Largest response to allow for, in KiB. Costs nothing unused.
        #[arg(long, default_value_t = 2048)]
        max_recv_kib: usize,
    },
    /// Verify a capture offline
    Verify {
        file: PathBuf,
        /// Notary public key to trust, repeatable
        #[arg(long = "notary-key", required = true)]
        notary_keys: Vec<PublicKey>,
        /// Write the verified response body here
        #[arg(long)]
        body: Option<PathBuf>,
    },
    /// Capture pages into an archive, once or on a schedule
    Watch {
        /// URLs to capture
        urls: Vec<String>,
        /// File with one URL per line, `#` starts a comment
        #[arg(long)]
        urls_file: Option<PathBuf>,
        /// Archive folder
        #[arg(long)]
        archive: PathBuf,
        /// Notary address, host:port
        #[arg(long, default_value = "127.0.0.1:7047")]
        notary: String,
        /// Notary public key to trust, repeatable. Captures it didn't sign are rejected.
        #[arg(long = "notary-key", required = true)]
        notary_keys: Vec<PublicKey>,
        /// Repeat at this interval, like 30m, 6h or 1d. Without it, capture once.
        #[arg(long, value_parser = watch::parse_interval)]
        every: Option<Duration>,
        /// Largest response to allow for, in KiB
        #[arg(long, default_value_t = 2048)]
        max_recv_kib: usize,
    },
    /// List the archived versions of a URL
    History {
        url: String,
        /// Archive folder
        #[arg(long)]
        archive: PathBuf,
        /// Notary public key to trust, repeatable
        #[arg(long = "notary-key", required = true)]
        notary_keys: Vec<PublicKey>,
    },
    /// Show what changed between two captures of the same page
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Notary public key to trust, repeatable
        #[arg(long = "notary-key", required = true)]
        notary_keys: Vec<PublicKey>,
        /// Compare the HTML source instead of the readable text
        #[arg(long)]
        source: bool,
    },
}

const MAX_SENT: usize = 4 << 10;

fn limits(max_recv_kib: usize) -> Limits {
    Limits {
        max_sent: MAX_SENT,
        max_recv: max_recv_kib << 10,
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("oathcap=info")),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Keygen { path } => {
            let key = SigningKey::generate()?;
            key.write_new(&path)?;
            println!("{}", key.public());
        }
        Command::Notary {
            key,
            listen,
            max_recv_kib,
        } => {
            let notary = Notary::new(
                SigningKey::read(&key)?,
                RootCertStore::mozilla(),
                limits(max_recv_kib),
            );
            let listener = TcpListener::bind(&listen)
                .await
                .with_context(|| format!("can't listen on {listen}"))?;
            eprintln!("notary {} listening on {listen}", notary.public());
            Arc::new(notary).serve(listener).await?;
        }
        Command::Capture {
            url,
            notary,
            out,
            max_recv_kib,
        } => {
            if out.exists() {
                bail!("{} already exists", out.display());
            }
            let target = Target::parse(&url)?;
            let started = Instant::now();
            let proof = capture::capture_tcp(&notary, &target, limits(max_recv_kib)).await?;
            let bytes = proof.to_bytes();
            std::fs::write(&out, &bytes)
                .with_context(|| format!("can't write {}", out.display()))?;
            eprintln!(
                "captured {target} in {:.1}s, {} bytes written to {}, notary {}",
                started.elapsed().as_secs_f64(),
                bytes.len(),
                out.display(),
                proof.notary()
            );
        }
        Command::Verify {
            file,
            notary_keys,
            body,
        } => {
            let verified = watch::load(&file, &notary_keys, &RootCertStore::mozilla())?;
            println!("verified   {}", verified.url);
            println!("status     {}", verified.status);
            println!("time       {}", verified.time.to_rfc3339());
            println!("notary     {}", verified.notary);
            println!("body       {} bytes", verified.body.len());
            if let Some(path) = body {
                std::fs::write(&path, &verified.body)
                    .with_context(|| format!("can't write {}", path.display()))?;
            }
        }
        Command::Watch {
            urls,
            urls_file,
            archive,
            notary,
            notary_keys,
            every,
            max_recv_kib,
        } => {
            let targets = targets(&urls, urls_file.as_deref())?;
            let settings = Settings {
                notary,
                trusted: notary_keys,
                limits: limits(max_recv_kib),
                every,
            };
            watch::run(&targets, &Archive::new(archive), &settings).await?;
        }
        Command::History {
            url,
            archive,
            notary_keys,
        } => history(&Target::parse(&url)?, &Archive::new(archive), &notary_keys)?,
        Command::Diff {
            old,
            new,
            notary_keys,
            source,
        } => diff(&old, &new, &notary_keys, source)?,
    }
    Ok(())
}

fn targets(urls: &[String], urls_file: Option<&std::path::Path>) -> Result<Vec<Target>> {
    let mut targets = urls
        .iter()
        .map(|url| Target::parse(url).with_context(|| url.clone()))
        .collect::<Result<Vec<_>>>()?;
    if let Some(path) = urls_file {
        let list = std::fs::read_to_string(path)
            .with_context(|| format!("can't read {}", path.display()))?;
        targets.extend(watch::parse_url_list(&list).with_context(|| path.display().to_string())?);
    }
    if targets.is_empty() {
        bail!("no URLs to watch, pass them as arguments or with --urls-file");
    }
    Ok(targets)
}

fn history(target: &Target, archive: &Archive, trusted: &[PublicKey]) -> Result<()> {
    let versions = archive.versions(target)?;
    if versions.is_empty() {
        bail!(
            "no captures of {target} in {}",
            archive.dir(target).display()
        );
    }
    let roots = RootCertStore::mozilla();
    let mut previous = None;
    for path in &versions {
        let name = archive::file_name(path);
        let current = match watch::load(path, trusted, &roots) {
            Ok(verified) => verified,
            Err(e) => {
                println!("{name}  INVALID  {e:#}");
                continue;
            }
        };
        let change = match previous.as_ref().map(|p| watch::compare(p, &current)) {
            None => "first".to_owned(),
            Some(Outcome::Changed { status, text }) => watch::describe_change(status, text),
            Some(_) => "unchanged".to_owned(),
        };
        println!(
            "{}  {}  {:>8} bytes  {change}  {name}",
            current.time.to_rfc3339(),
            current.status,
            current.body.len(),
        );
        previous = Some(current);
    }
    Ok(())
}

fn diff(
    old: &std::path::Path,
    new: &std::path::Path,
    trusted: &[PublicKey],
    source: bool,
) -> Result<()> {
    let roots = RootCertStore::mozilla();
    let old = watch::load(old, trusted, &roots)?;
    let new = watch::load(new, trusted, &roots)?;
    if old.url != new.url {
        bail!(
            "captures are of different pages: {} and {}",
            old.url,
            new.url
        );
    }
    let content = |v: &oathcap::proof::Verified| {
        if source {
            String::from_utf8_lossy(&v.body).into_owned()
        } else {
            watch::readable(v)
        }
    };
    println!("{}", new.url);
    println!("old  {}  status {}", old.time.to_rfc3339(), old.status);
    println!("new  {}  status {}", new.time.to_rfc3339(), new.status);
    let unified = text::unified(
        &content(&old),
        &content(&new),
        &old.time.to_rfc3339(),
        &new.time.to_rfc3339(),
    );
    if unified.is_empty() {
        println!(
            "no changes in the {}",
            if source { "source" } else { "readable text" }
        );
    } else {
        print!("\n{unified}");
    }
    Ok(())
}
