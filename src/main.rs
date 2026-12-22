use std::{
    num::NonZeroUsize,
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
    proof::{Trust, Verified, VerifiedCapture},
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
    /// Capture a page through one or more notaries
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
    /// Notary address, host:port. Repeat it to capture through several
    /// notaries in turn.
    #[arg(long = "notary", default_value = "127.0.0.1:7047")]
    notaries: Vec<String>,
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
    /// How many of those notaries must have signed a capture
    #[arg(long, default_value = "1")]
    require: NonZeroUsize,
    #[command(flatten)]
    tsa_roots: TsaRootArgs,
}

impl TrustArgs {
    fn trust(&self) -> Result<Trust> {
        if self.require.get() > self.notary_keys.len() {
            bail!(
                "--require {} needs at least that many --notary-key",
                self.require
            );
        }
        Ok(Trust {
            require: self.require,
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
            print_verified(&verified);
            if let Some(path) = body {
                std::fs::write(&path, &verified.primary().body)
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
                notaries: capture.notaries.clone(),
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
    let limits = args.limits();
    let (mut capture, missed) = capture::capture_each(&args.notaries, |notary| {
        let target = &target;
        async move { capture::capture_tcp(&notary, target, limits).await }
    })
    .await?;
    let unstamped = match args.tsa() {
        Some(tsa) => capture::stamp_each(&mut capture, tsa, roots).await.err(),
        None => None,
    };
    let bytes = capture.to_bytes();
    std::fs::write(out, &bytes).with_context(|| format!("can't write {}", out.display()))?;
    eprintln!(
        "captured {target} in {:.1}s, {} bytes written to {}",
        started.elapsed().as_secs_f64(),
        bytes.len(),
        out.display(),
    );
    for proof in capture.proofs() {
        eprintln!("notary {}", proof.notary());
    }
    // the capture can't be redone later, so it's kept with whatever it got
    for m in &missed {
        eprintln!(
            "WARNING: no capture from notary {}: {:#}",
            m.notary, m.error
        );
    }
    if let Some(e) = unstamped {
        eprintln!("WARNING: saved without a timestamp: {e:#}");
    }
    Ok(())
}

fn print_verified(capture: &VerifiedCapture) {
    let primary = capture.primary();
    println!("verified   {}", primary.url);
    println!("status     {}", primary.status);
    for proof in &capture.proofs {
        println!("notary     {}", proof.notary);
        println!("  time       {}", proof.time.to_rfc3339());
        match &proof.stamp {
            Some(stamp) => println!(
                "  timestamp  {}  ({})",
                stamp.time.to_rfc3339(),
                stamp.authority
            ),
            None => println!("  timestamp  none"),
        }
    }
    for key in &capture.untrusted {
        println!("untrusted  {key}  (not counted)");
    }
    let agreement = match watch::disagreement(capture) {
        _ if capture.proofs.len() == 1 => String::new(),
        None if capture.same_body() => ", identical from every notary".to_owned(),
        None => ", same readable text from every notary".to_owned(),
        Some(changes) => format!(
            ", readable text differs between notaries by +{} -{} lines",
            changes.added, changes.removed
        ),
    };
    println!("body       {} bytes{agreement}", primary.body.len());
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
        let notaries = current.proofs.len();
        let stamped = if current.proofs.iter().all(|p| p.stamp.is_some()) {
            "stamped"
        } else {
            "unstamped"
        };
        let current = current.proofs.into_iter().next().expect("never empty");
        let change = match previous.as_ref().map(|p| watch::compare(p, &current)) {
            None => "first".to_owned(),
            Some(Outcome::Changed { status, text }) => watch::describe_change(status, text),
            Some(_) => "unchanged".to_owned(),
        };
        println!(
            "{}  {}  {:>8} bytes  {notaries} {}  {stamped}  {change}  {name}",
            current.time.to_rfc3339(),
            current.status,
            current.body.len(),
            if notaries == 1 { "notary" } else { "notaries" },
        );
        previous = Some(current);
    }
    Ok(())
}

fn diff(old: &Path, new: &Path, trust: &Trust, source: bool) -> Result<()> {
    let old = watch::load(old, trust)?.proofs.swap_remove(0);
    let new = watch::load(new, trust)?.proofs.swap_remove(0);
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
