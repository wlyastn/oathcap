use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use oathcap::{
    Limits,
    archive::{self, Archive},
    capture::{self, Target},
    key::{PublicKey, SigningKey},
    notary::Notary,
    proof::{Trust, Verified},
    text,
    timestamp::{self, TsaRoots},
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
        /// Output file
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        capture: CaptureArgs,
        #[command(flatten)]
        tsa_roots: TsaRootArgs,
    },
    /// Verify a capture offline
    Verify {
        file: PathBuf,
        #[command(flatten)]
        trust: TrustArgs,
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
        /// Repeat at this interval, like 30m, 6h or 1d. Without it, capture once.
        #[arg(long, value_parser = watch::parse_interval)]
        every: Option<Duration>,
        #[command(flatten)]
        capture: CaptureArgs,
        #[command(flatten)]
        trust: TrustArgs,
    },
    /// List the archived versions of a URL
    History {
        url: String,
        /// Archive folder
        #[arg(long)]
        archive: PathBuf,
        #[command(flatten)]
        trust: TrustArgs,
    },
    /// Show what changed between two captures of the same page
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Compare the HTML source instead of the readable text
        #[arg(long)]
        source: bool,
        #[command(flatten)]
        trust: TrustArgs,
    },
}

#[derive(Args)]
struct CaptureArgs {
    /// Notary address, host:port
    #[arg(long, default_value = "127.0.0.1:7047")]
    notary: String,
    /// Largest response to allow for, in KiB. Costs nothing unused.
    #[arg(long, default_value_t = 2048)]
    max_recv_kib: usize,
    /// RFC 3161 timestamp authority, http only
    #[arg(long, default_value = timestamp::DEFAULT_TSA)]
    tsa: String,
    /// Skip the independent timestamp
    #[arg(long, conflicts_with = "tsa")]
    no_timestamp: bool,
}

impl CaptureArgs {
    fn limits(&self) -> Limits {
        Limits {
            max_sent: MAX_SENT,
            max_recv: self.max_recv_kib << 10,
        }
    }

    fn tsa(&self) -> Option<&str> {
        (!self.no_timestamp).then_some(self.tsa.as_str())
    }
}

#[derive(Args)]
struct TrustArgs {
    /// Notary public key to trust, repeatable
    #[arg(long = "notary-key", required = true)]
    notary_keys: Vec<PublicKey>,
    #[command(flatten)]
    tsa_roots: TsaRootArgs,
}

impl TrustArgs {
    fn trust(&self) -> Result<Trust> {
        Ok(Trust {
            tsa_roots: self.tsa_roots.roots()?,
            ..Trust::new(self.notary_keys.clone())
        })
    }
}

#[derive(Args)]
struct TsaRootArgs {
    /// Extra timestamp authority root certificate, DER or PEM, repeatable.
    /// DigiCert's root is always included.
    #[arg(long = "tsa-root")]
    paths: Vec<PathBuf>,
}

impl TsaRootArgs {
    fn roots(&self) -> Result<TsaRoots> {
        let extra = self
            .paths
            .iter()
            .map(|path| read_certificate(path))
            .collect::<Result<Vec<_>>>()?;
        Ok(TsaRoots::with(&extra)?)
    }
}

fn read_certificate(path: &Path) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).with_context(|| format!("can't read {}", path.display()))?;
    if bytes.starts_with(b"-----BEGIN") {
        let (label, der) = der::pem::decode_vec(&bytes)
            .map_err(|e| anyhow::anyhow!("{}: bad PEM: {e}", path.display()))?;
        if label != "CERTIFICATE" {
            bail!("{}: expected a CERTIFICATE, found {label}", path.display());
        }
        Ok(der)
    } else {
        Ok(bytes)
    }
}

const MAX_SENT: usize = 4 << 10;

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
                Limits {
                    max_sent: MAX_SENT,
                    max_recv: max_recv_kib << 10,
                },
            );
            let listener = TcpListener::bind(&listen)
                .await
                .with_context(|| format!("can't listen on {listen}"))?;
            eprintln!("notary {} listening on {listen}", notary.public());
            Arc::new(notary).serve(listener).await?;
        }
        Command::Capture {
            url,
            out,
            capture,
            tsa_roots,
        } => capture_one(&url, &out, &capture, &tsa_roots.roots()?).await?,
        Command::Verify { file, trust, body } => {
            let verified = watch::load(&file, &trust.trust()?)?;
            println!("verified   {}", verified.url);
            println!("status     {}", verified.status);
            println!("time       {}  (notary)", verified.time.to_rfc3339());
            match &verified.stamp {
                Some(stamp) => println!(
                    "timestamp  {}  ({})",
                    stamp.time.to_rfc3339(),
                    stamp.authority
                ),
                None => println!("timestamp  none"),
            }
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
            every,
            capture,
            trust,
        } => {
            let targets = targets(&urls, urls_file.as_deref())?;
            let settings = Settings {
                notary: capture.notary.clone(),
                trust: trust.trust()?,
                limits: capture.limits(),
                tsa: capture.tsa().map(ToOwned::to_owned),
                every,
            };
            watch::run(&targets, &Archive::new(archive), &settings).await?;
        }
        Command::History {
            url,
            archive,
            trust,
        } => history(
            &Target::parse(&url)?,
            &Archive::new(archive),
            &trust.trust()?,
        )?,
        Command::Diff {
            old,
            new,
            source,
            trust,
        } => diff(&old, &new, &trust.trust()?, source)?,
    }
    Ok(())
}

async fn capture_one(url: &str, out: &Path, args: &CaptureArgs, roots: &TsaRoots) -> Result<()> {
    if out.exists() {
        bail!("{} already exists", out.display());
    }
    let target = Target::parse(url)?;
    let started = Instant::now();
    let mut proof = capture::capture_tcp(&args.notary, &target, args.limits()).await?;
    let unstamped = match args.tsa() {
        Some(tsa) => capture::stamp(&mut proof, tsa, roots).await.err(),
        None => None,
    };
    let bytes = proof.to_bytes();
    std::fs::write(out, &bytes).with_context(|| format!("can't write {}", out.display()))?;
    eprintln!(
        "captured {target} in {:.1}s, {} bytes written to {}, notary {}",
        started.elapsed().as_secs_f64(),
        bytes.len(),
        out.display(),
        proof.notary()
    );
    // the capture can't be redone later, so it's kept even without a timestamp
    if let Some(e) = unstamped {
        eprintln!("WARNING: saved without a timestamp: {e:#}");
    }
    Ok(())
}

fn targets(urls: &[String], urls_file: Option<&Path>) -> Result<Vec<Target>> {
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

fn history(target: &Target, archive: &Archive, trust: &Trust) -> Result<()> {
    let versions = archive.versions(target)?;
    if versions.is_empty() {
        bail!(
            "no captures of {target} in {}",
            archive.dir(target).display()
        );
    }
    let mut previous = None;
    for path in &versions {
        let name = archive::file_name(path);
        let current = match watch::load(path, trust) {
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
        let stamped = if current.stamp.is_some() {
            "stamped"
        } else {
            "unstamped"
        };
        println!(
            "{}  {}  {:>8} bytes  {stamped}  {change}  {name}",
            current.time.to_rfc3339(),
            current.status,
            current.body.len(),
        );
        previous = Some(current);
    }
    Ok(())
}

fn diff(old: &Path, new: &Path, trust: &Trust, source: bool) -> Result<()> {
    let old = watch::load(old, trust)?;
    let new = watch::load(new, trust)?;
    if old.url != new.url {
        bail!(
            "captures are of different pages: {} and {}",
            old.url,
            new.url
        );
    }
    let content = |v: &Verified| {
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
