use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use bench_common::{Mode, Summary};
use clap::{Parser, ValueEnum};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor, TlsConnector};

const ALPN: &[u8] = b"lazy-config-acceptor-bench";

#[derive(Debug, Parser)]
struct Opt {
    #[arg(long, value_enum, default_value_t = Mode::SingleConfig)]
    mode: Mode,

    #[arg(long, default_value_t = 1_000)]
    samples: usize,

    #[arg(long, default_value_t = 100)]
    warmup: usize,

    #[arg(long, default_value_t = 1)]
    concurrency: usize,

    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,

    #[arg(long)]
    csv: bool,

    #[arg(long)]
    trace_phases: bool,

    #[arg(long)]
    phase_csv: bool,

    #[arg(long, value_enum, default_value_t = ProviderChoice::AwsLc)]
    provider: ProviderChoice,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum ProviderChoice {
    AwsLc,
    Ring,
}

impl ProviderChoice {
    fn as_str(self) -> &'static str {
        match self {
            Self::AwsLc => "aws-lc",
            Self::Ring => "ring",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ServerPhase {
    handshake_total: Duration,
    lazy_acceptor: Option<Duration>,
    continue_setup: Option<Duration>,
    continue_handshake: Option<Duration>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let opt = Opt::parse();
    anyhow::ensure!(opt.samples > 0, "--samples must be greater than zero");
    anyhow::ensure!(
        opt.concurrency > 0,
        "--concurrency must be greater than zero"
    );

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let cert = CertificateDer::from(cert.cert);
    let provider = provider(opt.provider);

    let default_server_config = Arc::new(server_config(
        cert.clone(),
        key.clone_key(),
        provider.clone(),
    )?);
    let selected_server_config = Arc::new(server_config(
        cert.clone(),
        key.clone_key(),
        provider.clone(),
    )?);
    let client_config = Arc::new(client_config(cert, provider)?);

    let listener = TcpListener::bind(opt.listen).await?;
    let server_addr = listener.local_addr()?;
    let server_mode = opt.mode;
    let phase_samples = opt.trace_phases || opt.phase_csv;
    let (phase_tx, mut phase_rx) = if phase_samples {
        let (tx, rx) = mpsc::unbounded_channel();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let server_task = tokio::spawn(run_server(
        listener,
        server_mode,
        default_server_config,
        selected_server_config,
        opt.trace_phases,
        phase_tx,
    ));

    if opt.warmup > 0 {
        run_clients(
            client_config.clone(),
            server_addr,
            opt.warmup,
            opt.concurrency,
            false,
        )
        .await?;
        if let Some(phase_rx) = &mut phase_rx {
            drain_phase_samples(phase_rx);
        }
    }

    let timings = run_clients(
        client_config,
        server_addr,
        opt.samples,
        opt.concurrency,
        opt.trace_phases,
    )
    .await?;
    let summary = Summary::from_durations(&timings);
    let label = format!(
        "tcp-rustls023/{}/{}",
        opt.provider.as_str(),
        opt.mode.as_str()
    );
    if opt.csv {
        summary.print_csv(&label);
    } else {
        summary.print_human(&label);
    }

    if opt.phase_csv
        && let Some(phase_rx) = &mut phase_rx
    {
        let phases = collect_phase_samples(phase_rx, opt.samples).await;
        print_phase_csv(&label, opt.mode, &phases);
    }

    if opt.trace_phases {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    server_task.abort();

    Ok(())
}

async fn run_server(
    listener: TcpListener,
    mode: Mode,
    default_server_config: Arc<ServerConfig>,
    selected_server_config: Arc<ServerConfig>,
    trace_phases: bool,
    phase_tx: Option<mpsc::UnboundedSender<ServerPhase>>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            break;
        };
        let default_server_config = default_server_config.clone();
        let selected_server_config = selected_server_config.clone();
        let phase_tx = phase_tx.clone();
        tokio::spawn(async move {
            let _ = accept_one(
                stream,
                mode,
                default_server_config,
                selected_server_config,
                trace_phases,
                phase_tx,
            )
            .await;
        });
    }
}

async fn accept_one(
    stream: TcpStream,
    mode: Mode,
    default_server_config: Arc<ServerConfig>,
    selected_server_config: Arc<ServerConfig>,
    trace_phases: bool,
    phase_tx: Option<mpsc::UnboundedSender<ServerPhase>>,
) -> Result<()> {
    match mode {
        Mode::SingleConfig => {
            let start = Instant::now();
            let acceptor = TlsAcceptor::from(default_server_config);
            let mut stream = acceptor.accept(stream).await?;
            let done = Instant::now();
            let phase = ServerPhase {
                handshake_total: done - start,
                lazy_acceptor: None,
                continue_setup: None,
                continue_handshake: None,
            };
            if trace_phases {
                let total_us = phase.handshake_total.as_micros();
                eprintln!(
                    "server single_config_handshake_us={total_us} server_handshake_total_us={total_us} server_total_us={total_us}"
                );
            }
            if let Some(phase_tx) = phase_tx {
                let _ = phase_tx.send(phase);
            }
            stream.shutdown().await?;
            Ok(())
        }
        Mode::LazySelected => {
            let start = Instant::now();
            let lazy = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
            let start_handshake = lazy.await?;
            let client_hello_done = Instant::now();
            let server_config = select_server_config(
                start_handshake.client_hello(),
                default_server_config,
                selected_server_config,
            );
            let selected = Instant::now();
            let mut stream = start_handshake.into_stream(server_config).await?;
            let done = Instant::now();
            let phase = ServerPhase {
                handshake_total: done - start,
                lazy_acceptor: Some(client_hello_done - start),
                continue_setup: Some(selected - client_hello_done),
                continue_handshake: Some(done - selected),
            };
            if trace_phases {
                let total_us = phase.handshake_total.as_micros();
                eprintln!(
                    "server lazy_acceptor_us={} select_config_us={} continue_handshake_us={} server_handshake_total_us={} server_total_us={}",
                    phase.lazy_acceptor.unwrap().as_micros(),
                    phase.continue_setup.unwrap().as_micros(),
                    phase.continue_handshake.unwrap().as_micros(),
                    total_us,
                    total_us
                );
            }
            if let Some(phase_tx) = phase_tx {
                let _ = phase_tx.send(phase);
            }
            stream.shutdown().await?;
            Ok(())
        }
    }
}

fn select_server_config(
    client_hello: rustls::server::ClientHello<'_>,
    default_server_config: Arc<ServerConfig>,
    selected_server_config: Arc<ServerConfig>,
) -> Arc<ServerConfig> {
    client_hello
        .server_name()
        .is_some_and(|name| name == "localhost")
        .then_some(selected_server_config)
        .unwrap_or(default_server_config)
}

fn drain_phase_samples(phase_rx: &mut mpsc::UnboundedReceiver<ServerPhase>) {
    while phase_rx.try_recv().is_ok() {}
}

async fn collect_phase_samples(
    phase_rx: &mut mpsc::UnboundedReceiver<ServerPhase>,
    samples: usize,
) -> Vec<ServerPhase> {
    let mut phases = Vec::with_capacity(samples);
    while phases.len() < samples {
        match tokio::time::timeout(Duration::from_secs(1), phase_rx.recv()).await {
            Ok(Some(phase)) => phases.push(phase),
            _ => break,
        }
    }
    phases
}

fn print_phase_csv(label: &str, mode: Mode, phases: &[ServerPhase]) {
    if phases.is_empty() {
        eprintln!("no server phase samples were collected");
        return;
    }

    let totals = phases
        .iter()
        .map(|phase| phase.handshake_total)
        .collect::<Vec<_>>();
    Summary::from_durations(&totals).print_csv(&format!("{label}/server-handshake-total"));

    if matches!(mode, Mode::LazySelected) {
        let lazy_acceptor = phases
            .iter()
            .filter_map(|phase| phase.lazy_acceptor)
            .collect::<Vec<_>>();
        Summary::from_durations(&lazy_acceptor).print_csv(&format!("{label}/server-lazy-acceptor"));

        let continue_handshake = phases
            .iter()
            .filter_map(|phase| phase.continue_handshake)
            .collect::<Vec<_>>();
        Summary::from_durations(&continue_handshake)
            .print_csv(&format!("{label}/server-continue-handshake"));
    }

    if matches!(mode, Mode::LazySelected) {
        let continue_setup = phases
            .iter()
            .filter_map(|phase| phase.continue_setup)
            .collect::<Vec<_>>();
        Summary::from_durations(&continue_setup)
            .print_csv(&format!("{label}/server-select-config"));
    }
}

async fn run_clients(
    client_config: Arc<ClientConfig>,
    server_addr: SocketAddr,
    samples: usize,
    concurrency: usize,
    trace_phases: bool,
) -> Result<Vec<Duration>> {
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut tasks = Vec::with_capacity(samples);

    for _ in 0..samples {
        let permit = semaphore.clone().acquire_owned().await?;
        let client_config = client_config.clone();
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let stream = TcpStream::connect(server_addr)
                .await
                .context("tcp connect")?;
            let connector = TlsConnector::from(client_config);
            let server_name = ServerName::try_from("localhost")?.to_owned();
            let start = Instant::now();
            let mut stream = connector
                .connect(server_name, stream)
                .await
                .context("tls connect")?;
            let elapsed = start.elapsed();
            if trace_phases {
                let total_us = elapsed.as_micros();
                eprintln!("client_handshake_total_us={total_us} client_total_us={total_us}");
            }
            stream.shutdown().await.context("tls shutdown")?;
            Ok::<_, anyhow::Error>(elapsed)
        }));
    }

    let mut timings = Vec::with_capacity(samples);
    for task in tasks {
        timings.push(task.await??);
    }
    Ok(timings)
}

fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    provider: Arc<CryptoProvider>,
) -> Result<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    Ok(config)
}

fn client_config(
    cert: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
) -> Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert)?;

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

fn provider(provider: ProviderChoice) -> Arc<CryptoProvider> {
    match provider {
        ProviderChoice::AwsLc => Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        ProviderChoice::Ring => Arc::new(rustls::crypto::ring::default_provider()),
    }
}
