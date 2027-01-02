//! Running a whole command line: reading it (and `.curlrc`), then each
//! operation's URLs, one after the other or with `-Z` side by side.

use crate::glob::URLGlob;
use crate::operation::{Global, Invocation, Operation};
use crate::parameters::{ConfigFile, ParameterError, Parameters};
use crate::report::Report;
use crate::trace::Trace;
use crate::transfer::{OutputSpec, Session, Transfer, TransferSpec};

use std::sync::Arc;

/// The program.
pub struct Runner;

impl Runner {
    /// Runs a command line (without the program name) and returns the exit
    /// status.
    pub fn main(words: Vec<String>) -> u8 {
        let mut invocation = Invocation::new();
        // curl skips .curlrc when the first word starts with -q (so -qs too)
        // or is --disable, and a .curlrc that fails to read is warned about
        // but does not stop the run.
        let skip_rc = words.first().is_some_and(|word| word.starts_with("-q") || word == "--disable");
        if !skip_rc
            && let Some(path) = ConfigFile::default_path()
            && let Err(error) = ConfigFile::read(&path.to_string_lossy(), &mut invocation, Parameters::MAX_CONFIG_DEPTH + 1)
        {
            if error.is_request() {
                return Runner::refused(error, None);
            }
            Report::warn(&format!("error reading {}", path.display()));
        }
        if let Err(failure) = Parameters::parse(&words, &mut invocation) {
            return Runner::refused(failure.error, failure.option);
        }
        Report::configure(invocation.global.silent, invocation.global.show_error);
        if !invocation.operations.iter().all(Operation::has_url) {
            Report::error("no URL specified");
            Report::usage_hint();
            return 2;
        }
        let threaded = invocation.global.parallel;
        let runtime = if threaded {
            tokio::runtime::Builder::new_multi_thread().enable_all().build()
        } else {
            tokio::runtime::Builder::new_current_thread().enable_all().build()
        };
        let runtime = match runtime {
            Ok(runtime) => runtime,
            Err(error) => {
                Report::error(&format!("(2) cannot start: {}", error));
                return 2;
            }
        };
        let code = runtime.block_on(Runner::run(invocation));
        // Dropping the runtime would wait for a read of standard input that
        // is still blocked, long after --max-time or an early answer ended
        // the transfer that wanted it.
        runtime.shutdown_background();
        code
    }

    /// Answers a refused command line, or one that asked for help.
    fn refused(error: ParameterError, option: Option<String>) -> u8 {
        let code = error.exit_code();
        match error {
            ParameterError::HelpRequested(subject) => match crate::help::Help::text(subject.as_deref()) {
                Some(text) => print!("{}", text),
                None => {
                    Report::error(&format!("unknown help subject '{}'", subject.unwrap_or_default()));
                    return 2;
                }
            },
            ParameterError::ManualRequested => print!("{}", crate::help::Help::manual()),
            ParameterError::VersionRequested => print!("{}", crate::help::Help::version()),
            ParameterError::EnginesRequested => println!("Build-time engines:\n  <none>"),
            ParameterError::CAEmbedRequested => Report::error("no CA certificates are embedded in this build"),
            error => {
                let failure = crate::parameters::ParameterFailure { error, option };
                Report::error(&failure.message());
                Report::usage_hint();
            }
        }
        code
    }

    /// Every operation's transfers.
    async fn run(invocation: Invocation) -> u8 {
        let global = Arc::new(invocation.global.clone());
        let trace = Arc::new(Trace::new(&global));
        let mut code = 0u8;
        let mut number: u64 = 0;
        // One for the run: curl shares cookies between the operations
        // --next separates.
        let cookies = Arc::new(crate::cookiefile::CookieEngine::default());
        for operation in invocation.operations {
            if !operation.has_url() {
                continue;
            }
            let operation = Arc::new(operation);
            let session = match Session::new(&operation, Arc::clone(&trace), Arc::clone(&cookies)) {
                Ok(session) => Arc::new(session),
                Err(failure) => {
                    Report::error(&format!("({}) {}", failure.code, failure.message));
                    code = failure.code;
                    if global.fail_early {
                        return code;
                    }
                    continue;
                }
            };
            let specs = match TransferPlan::new(&operation, number) {
                Ok(specs) => specs,
                Err((failure_code, message)) => {
                    Report::error(&format!("({}) {}", failure_code, message));
                    return failure_code;
                }
            };
            let (result, next) = if global.parallel {
                Runner::parallel(&session, &operation, &global, specs).await
            } else {
                Runner::serial(&session, &operation, &global, specs).await
            };
            number = next;
            session.save(&operation);
            if result != 0 {
                code = result;
                if global.fail_early {
                    return code;
                }
            } else if !global.parallel {
                code = 0;
            }
        }
        code
    }

    /// Runs transfers one after the other; with `--rate`, no faster than it
    /// allows.
    async fn serial(session: &Arc<Session>, operation: &Arc<Operation>, global: &Arc<Global>, mut specs: TransferPlan) -> (u8, u64) {
        let mut code = 0;
        let mut last_start: Option<std::time::Instant> = None;
        for spec in specs.by_ref() {
            let spec = match spec {
                Ok(spec) => spec,
                Err((failure, message)) => {
                    Report::error(&format!("({}) {}", failure, message));
                    return (failure, specs.next_number());
                }
            };
            if let (Some(rate), Some(last)) = (operation.rate, last_start) {
                let gap = std::time::Duration::from_millis(rate);
                let elapsed = last.elapsed();
                if elapsed < gap {
                    tokio::time::sleep(gap - elapsed).await;
                }
            }
            last_start = Some(std::time::Instant::now());
            if Runner::skip(operation, &spec) {
                continue;
            }
            code = Transfer::new(Arc::clone(session), Arc::clone(operation), Arc::clone(global), spec).run().await;
            if code != 0 && global.fail_early {
                return (code, specs.next_number());
            }
        }
        (code, specs.next_number())
    }

    /// Runs transfers side by side, at most `--parallel-max` at once.
    async fn parallel(session: &Arc<Session>, operation: &Arc<Operation>, global: &Arc<Global>, mut specs: TransferPlan) -> (u8, u64) {
        let limit = Arc::new(tokio::sync::Semaphore::new(global.parallel_max.max(1)));
        // --parallel-max-host: how many may run to each scheme, host and port.
        let mut hosts: std::collections::HashMap<String, Arc<tokio::sync::Semaphore>> = std::collections::HashMap::new();
        let mut tasks = tokio::task::JoinSet::new();
        let mut code = 0;
        for spec in specs.by_ref() {
            let spec = match spec {
                Ok(spec) => spec,
                Err((failure, message)) => {
                    Report::error(&format!("({}) {}", failure, message));
                    code = failure;
                    break;
                }
            };
            while let Some(result) = tasks.try_join_next() {
                code = Runner::outcome(result).unwrap_or(code);
            }
            if Runner::skip(operation, &spec) {
                continue;
            }
            let Ok(permit) = Arc::clone(&limit).acquire_owned().await else { break };
            let host = (global.parallel_host > 0)
                .then(|| crate::address::Address::parse(&spec.url, operation.proto_default.as_deref(), true).ok())
                .flatten()
                .map(|address| {
                    Arc::clone(
                        hosts
                            .entry(format!("{}://{}:{}", address.scheme, address.host, address.port()))
                            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(global.parallel_host))),
                    )
                });
            let transfer = Transfer::new(Arc::clone(session), Arc::clone(operation), Arc::clone(global), spec);
            tasks.spawn(async move {
                let _turn = match host {
                    Some(host) => host.acquire_owned().await.ok(),
                    None => None,
                };
                let code = transfer.run().await;
                drop(permit);
                code
            });
        }
        while let Some(result) = tasks.join_next().await {
            if let Some(failed) = Runner::outcome(result) {
                code = failed;
                if global.fail_early {
                    tasks.abort_all();
                }
            }
        }
        (code, specs.next_number())
    }

    /// The exit status a transfer that ran on a task of its own failed with,
    /// if it did. One that panicked failed too.
    fn outcome(result: Result<u8, tokio::task::JoinError>) -> Option<u8> {
        match result {
            Ok(code) => Some(code).filter(|code| *code != 0),
            Err(error) if error.is_panic() => Some(crate::failure::Failure::FAILED_INIT),
            Err(_) => None,
        }
    }

    /// Whether `--skip-existing` skips a transfer.
    fn skip(operation: &Operation, spec: &TransferSpec) -> bool {
        if !operation.skip_existing {
            return false;
        }
        let Some(path) = Transfer::output_name(operation, spec, None) else { return false };
        let exists = std::path::Path::new(&path).exists();
        if exists {
            Report::note(&format!("skips transfer, \"{}\" exists locally", path));
        }
        exists
    }
}

/// One target of an operation, ready to be expanded.
struct TargetPlan {
    /// The URL as given.
    url: String,
    /// Its glob, when globbing applies and it has a set or range.
    glob: Option<URLGlob>,
    /// The `-o` template.
    output: Option<String>,
    /// `-O` (or `--remote-name-all`).
    remote_name: bool,
    /// `--out-null`.
    null: bool,
    /// The uploads, globbed.
    uploads: Vec<Option<String>>,
}

/// The transfers an operation makes, produced one at a time so a glob of a
/// billion URLs costs no more memory than one of two.
pub struct TransferPlan {
    plans: Vec<TargetPlan>,
    target: usize,
    upload: usize,
    combination: u64,
    number: u64,
}

impl TransferPlan {
    /// The plan for `operation`'s targets, numbered from `first`.
    ///
    /// # Errors
    ///
    /// A malformed glob, as curl reports it (exit status 3 and the
    /// message).
    pub fn new(operation: &Operation, first: u64) -> Result<TransferPlan, (u8, String)> {
        let mut plans = Vec::new();
        for target in &operation.targets {
            let Some(url) = &target.url else {
                if target.output_set || target.upload_set {
                    Report::warn("Got more output options than URLs");
                }
                continue;
            };
            let glob = if operation.globoff || target.noglob {
                None
            } else {
                let glob = URLGlob::parse(url).map_err(|error| {
                    (
                        crate::failure::Failure::URL_MALFORMAT,
                        format!("bad range in URL position {}:\n{}\n{}^", error.position + 1, url, " ".repeat(error.position)),
                    )
                })?;
                if glob.globbed() { Some(glob) } else { None }
            };
            let uploads: Vec<Option<String>> = match &target.upload {
                Some(upload) if !operation.globoff => match URLGlob::parse(upload) {
                    Ok(glob) if glob.globbed() && glob.count() <= TransferPlan::MAX_UPLOAD_GLOB => {
                        glob.combinations().map(|indices| Some(glob.url(&indices))).collect()
                    }
                    _ => vec![Some(upload.clone())],
                },
                Some(upload) => vec![Some(upload.clone())],
                None => vec![None],
            };
            plans.push(TargetPlan {
                url: url.clone(),
                glob,
                output: target.output.clone(),
                remote_name: target.remote_name || (operation.remote_name_all && !target.output_set),
                null: target.out_null,
                uploads,
            });
        }
        Ok(TransferPlan { plans, target: 0, upload: 0, combination: 0, number: first })
    }

    /// The most files one `-T` glob may name; a larger one is sent as the
    /// name it is.
    pub const MAX_UPLOAD_GLOB: u64 = 100_000;

    /// The next transfer number to hand out.
    pub fn next_number(&self) -> u64 {
        self.number
    }
}

impl Iterator for TransferPlan {
    type Item = Result<TransferSpec, (u8, String)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let plan = self.plans.get(self.target)?;
            if self.upload >= plan.uploads.len() {
                self.target += 1;
                self.upload = 0;
                self.combination = 0;
                continue;
            }
            let (url, indices) = match &plan.glob {
                Some(glob) => match glob.indices_at(self.combination) {
                    Some(indices) => (glob.url(&indices), indices),
                    None => {
                        self.upload += 1;
                        self.combination = 0;
                        continue;
                    }
                },
                None if self.combination == 0 => (plan.url.clone(), Vec::new()),
                None => {
                    self.upload += 1;
                    self.combination = 0;
                    continue;
                }
            };
            self.combination += 1;
            let file = match (&plan.output, &plan.glob) {
                (Some(template), Some(glob)) => match glob.file_name(template, &indices) {
                    Ok(name) => Some(name),
                    Err(error) => return Some(Err((crate::failure::Failure::URL_MALFORMAT, error.message.to_string()))),
                },
                (Some(template), None) => Some(template.clone()),
                (None, _) => None,
            };
            let spec = TransferSpec {
                url,
                output: OutputSpec { file, remote_name: plan.remote_name, null: plan.null },
                upload: plan.uploads[self.upload].clone(),
                number: self.number,
            };
            self.number += 1;
            return Some(Ok(spec));
        }
    }
}
