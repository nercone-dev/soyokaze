//! The `soyox` command.

use std::io::BufRead;
use std::process::ExitCode;

use soyox::auth::PasswordHash;
use soyox::generation::Generation;
use soyox::runtime::Runtime;

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    /// Serve the configuration at this path.
    Run(String),
    /// Check the configuration at this path and exit.
    Check(String),
    /// Hash a password read from standard input, with this many iterations.
    HashPassword(u32),
    /// Print usage.
    Help,
    /// Print the version.
    Version,
}

impl Command {
    /// The usage text.
    const USAGE: &'static str = "usage: soyox --config PATH        serve the configuration at PATH
       soyox --check PATH         check the configuration at PATH and exit
       soyox --hash-password [--iterations N]
                                  read a password from standard input and print its hash
       soyox --version | --help

signals: SIGHUP reloads the configuration; SIGTERM and SIGINT shut down gracefully,
         and a second one at once
";

    /// Reads the arguments (without the program name).
    fn parse(arguments: &[String]) -> Result<Self, String> {
        let mut arguments = arguments.iter();
        let first = arguments.next().ok_or("no command given")?;
        let command = match first.as_str() {
            "--config" | "-c" => Self::Run(arguments.next().ok_or("--config needs a path")?.clone()),
            "--check" | "-t" => Self::Check(arguments.next().ok_or("--check needs a path")?.clone()),
            "--hash-password" => {
                let iterations = match (arguments.next().map(String::as_str), arguments.next()) {
                    (None, _) => PasswordHash::ITERATIONS,
                    (Some("--iterations"), Some(count)) => count.parse().map_err(|_| "--iterations needs a number")?,
                    _ => return Err("--hash-password takes only --iterations N".into()),
                };
                if !(PasswordHash::MIN_ITERATIONS..=PasswordHash::MAX_ITERATIONS).contains(&iterations) {
                    return Err(format!("--iterations must be from {} to {}", PasswordHash::MIN_ITERATIONS, PasswordHash::MAX_ITERATIONS));
                }
                Self::HashPassword(iterations)
            }
            "--help" | "-h" => Self::Help,
            "--version" | "-V" => Self::Version,
            other => return Err(format!("unknown argument {other:?}")),
        };
        if arguments.next().is_some() {
            return Err("too many arguments".into());
        }
        Ok(command)
    }

    /// Runs the command.
    fn run(self) -> ExitCode {
        match self {
            Self::Help => {
                print!("{}", Self::USAGE);
                ExitCode::SUCCESS
            }
            Self::Version => {
                println!("soyox {}", env!("CARGO_PKG_VERSION"));
                ExitCode::SUCCESS
            }
            Self::HashPassword(iterations) => {
                let mut line = String::new();
                if std::io::stdin().lock().read_line(&mut line).is_err() {
                    eprintln!("soyox: could not read the password");
                    return ExitCode::FAILURE;
                }
                let password = line.trim_end_matches(['\n', '\r']);
                if password.is_empty() {
                    eprintln!("soyox: the password is empty");
                    return ExitCode::FAILURE;
                }
                match PasswordHash::generate(password, iterations) {
                    Ok(hash) => {
                        println!("{}", hash.encode());
                        ExitCode::SUCCESS
                    }
                    Err(error) => {
                        eprintln!("soyox: {error}");
                        ExitCode::FAILURE
                    }
                }
            }
            Self::Check(path) => match Generation::check(&path) {
                Ok(_) => {
                    println!("soyox: {path}: the configuration is valid");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("soyox: {error}");
                    ExitCode::FAILURE
                }
            },
            Self::Run(path) => Self::serve(&path),
        }
    }

    /// Serves the configuration at `path` until a signal stops it.
    fn serve(path: &str) -> ExitCode {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("soyox: {path}: {error}");
                return ExitCode::FAILURE;
            }
        };
        let workers = match toml::from_str::<soyox::config::ConfigFile>(&text) {
            Ok(config) if config.global.workers > 0 => config.global.workers,
            _ => soyokaze::Cluster::cores(),
        };
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .thread_stack_size(soyokaze::ServerLimits::default().worker_stack_size)
            .thread_name("soyox")
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                eprintln!("soyox: could not start the runtime: {error}");
                return ExitCode::FAILURE;
            }
        };

        runtime.block_on(async {
            // Listened for before anything is served, so that a signal that
            // comes early is acted on rather than taken by its default.
            let mut signals = match Signals::listen() {
                Ok(signals) => signals,
                Err(error) => {
                    eprintln!("soyox: {error}");
                    return ExitCode::FAILURE;
                }
            };
            let running = match Runtime::start_file(path).await {
                Ok(running) => running,
                Err(error) => {
                    eprintln!("soyox: {error}");
                    return ExitCode::FAILURE;
                }
            };
            while signals.next().await == Signal::Reload {
                // A refused reload is logged by the runtime, and the
                // running configuration keeps serving.
                // Loading reads files and builds TLS contexts, which
                // block; the worker is handed over to others meanwhile.
                let _ = tokio::task::block_in_place(|| running.reload());
            }
            let state = std::sync::Arc::clone(&running.state);
            tokio::select! {
                () = running.shutdown(None) => ExitCode::SUCCESS,
                // Asked again while connections finish: they are cut off.
                () = signals.stopped() => {
                    state.current().error_log.warn("stopped before every connection had finished");
                    state.close_logs().await;
                    ExitCode::FAILURE
                }
            }
        })
    }
}

/// What a signal asks of a running soyox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    /// SIGHUP: read the configuration again.
    Reload,
    /// SIGTERM or SIGINT: stop.
    Stop,
}

/// The signals soyox answers.
struct Signals {
    hangup: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    /// Starts listening for them, on the current runtime.
    fn listen() -> Result<Self, String> {
        use tokio::signal::unix::{SignalKind, signal};

        let listen = |kind: SignalKind| signal(kind).map_err(|error| error.to_string());
        Ok(Self { hangup: listen(SignalKind::hangup())?, terminate: listen(SignalKind::terminate())?, interrupt: listen(SignalKind::interrupt())? })
    }

    /// Waits for the next one.
    async fn next(&mut self) -> Signal {
        tokio::select! {
            _ = self.hangup.recv() => Signal::Reload,
            _ = self.terminate.recv() => Signal::Stop,
            _ = self.interrupt.recv() => Signal::Stop,
        }
    }

    /// Waits for one that asks to stop.
    async fn stopped(&mut self) {
        while self.next().await != Signal::Stop {}
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match Command::parse(&arguments) {
        Ok(command) => command.run(),
        Err(error) => {
            eprintln!("soyox: {error}\n{}", Command::USAGE);
            ExitCode::from(2)
        }
    }
}
