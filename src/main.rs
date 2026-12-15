use std::{path::PathBuf, sync::Arc, time::Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tokio::net::{TcpListener, TcpStream};
use tracing_subscriber::EnvFilter;

use oathcap::{
    Limits,
    capture::{self, Target},
    key::{PublicKey, SigningKey},
    notary::Notary,
    proof::Proof,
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
            notary,
            out,
            max_recv_kib,
        } => {
            if out.exists() {
                bail!("{} already exists", out.display());
            }
            let target = Target::parse(&url)?;
            let started = Instant::now();
            let notary_socket = TcpStream::connect(&notary)
                .await
                .with_context(|| format!("can't reach notary at {notary}"))?;
            notary_socket.set_nodelay(true)?;
            let server_socket = TcpStream::connect((target.host(), target.port()))
                .await
                .with_context(|| format!("can't reach {}", target.host()))?;
            server_socket.set_nodelay(true)?;
            let proof = capture::capture(
                notary_socket,
                server_socket,
                &target,
                RootCertStore::mozilla(),
                Limits {
                    max_sent: MAX_SENT,
                    max_recv: max_recv_kib << 10,
                },
            )
            .await
            .with_context(|| format!("capture of {target} failed"))?;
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
            let bytes =
                std::fs::read(&file).with_context(|| format!("can't read {}", file.display()))?;
            let verified =
                Proof::from_bytes(&bytes)?.verify(&notary_keys, &RootCertStore::mozilla())?;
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
    }
    Ok(())
}
