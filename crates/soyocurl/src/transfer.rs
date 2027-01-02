//! One transfer: one URL, from the request to the output, with what curl
//! does around it (authentication, redirects, cookies, HSTS, Alt-Svc,
//! conditions, resuming, retries and `-w`).

use crate::address::Address;
use crate::caches::{AltSvcCache, HSTSCache};
use crate::cookiefile::CookieEngine;
use crate::dialer::{Connected, Dialer, ProxyChoice};
use crate::failure::{Failure, Stage};
use crate::operation::{FailMode, FollowMode, Global, Operation, RequestKind, TimeCondition};
use crate::output::{Opened, Progress, Sink};
use crate::trace::{Trace, TraceEvent};
use crate::writeout::TransferInfo;
use soyokaze::{AnyConnection, Body, BodyStream, Client, ClientConfig, Connection, Message, Method, Version};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What an operation's transfers share: the client, the cookie engine, the
/// caches and idle connections.
pub struct Session {
    /// The client TLS and connections come from.
    pub client: Client,
    /// The cookie engine, when `-b` or `-c` turned it on.
    pub jar: Option<Arc<CookieEngine>>,
    /// `--hsts`.
    pub hsts: Option<Mutex<HSTSCache>>,
    /// `--alt-svc`.
    pub alt_svc: Option<Mutex<AltSvcCache>>,
    /// The `.netrc`, when one is to be used.
    pub netrc: Option<crate::netrc::Netrc>,
    /// Idle connections, each with what it reaches.
    pub idle: Mutex<Vec<(Route, AnyConnection)>>,
    /// Trace output.
    pub trace: Arc<Trace>,
    /// Set when a server's key did not match `--pinnedpubkey`.
    pub pin_mismatch: Arc<std::sync::atomic::AtomicBool>,
    /// The `-D` files written so far, so the first write truncates and the
    /// rest append, as curl does within one run.
    pub dumped: Mutex<std::collections::HashSet<String>>,
}

/// What a connection reaches, and how requests go over it.
#[derive(Clone, Debug)]
pub struct Route {
    /// The origin, and the Unix socket it is reached through.
    pub key: String,
    /// The proxy at its other end, when requests go to one in absolute form.
    pub forwarding: Option<ProxyChoice>,
}

impl Session {
    /// The most idle connections kept for reuse in a run.
    pub const MAX_IDLE: usize = 32;
    /// The most octets of an unwanted body (a redirect's, a 401's) read away
    /// to keep its connection; past it the connection is closed instead.
    pub const MAX_DRAIN: u64 = 1024 * 1024;
    /// The most interim (1xx) responses accepted before a final one.
    pub const MAX_INTERIM: u32 = 100;
    /// The longest `Retry-After` honored, in seconds.
    pub const MAX_RETRY_AFTER: u64 = 6 * 3600;

    /// The session for `operation`. `cookies` are the run's, used when the
    /// operation turns the cookie engine on.
    ///
    /// # Errors
    ///
    /// A failure reading a file the options named.
    pub fn new(operation: &Operation, trace: Arc<Trace>, cookies: Arc<CookieEngine>) -> Result<Session, Failure> {
        let mut config =
            ClientConfig { cookies: false, hsts: false, alt_svc: false, max_redirects: 0, proxy_from_environment: false, ..ClientConfig::default() };
        // What TLS offers in ALPN follows the version options, so --http1.1
        // and -0 are not talked into HTTP/2 by the server.
        config.versions = crate::dialer::Dialer::versions(operation.http, true, operation.no_alpn);
        if !config.versions.contains(&Version::V3_0) && operation.alt_svc.is_some() && operation.http == crate::operation::HTTPChoice::Default {
            config.versions.push(Version::V3_0);
        }
        config.max_informational_responses = Session::MAX_INTERIM;
        config.request_timeout = 0.0;
        config.limits.message.max_decompressed_body_size = u64::MAX / 2;
        config.limits.message.max_message_body_size = u64::MAX / 2;
        // curl waits for as long as -m, --connect-timeout and -y let it: a
        // server may think, or a stream stay quiet, for as long as it likes.
        config.limits.message.receive_timeout = 0.0;
        config.limits.message.read_timeout = 0.0;
        config.limits.message.write_timeout = 0.0;
        config.limits.message.send_timeout = 0.0;
        config.limits.message.min_body_rate = 0;
        // A short body would otherwise be waited for before its head is handed
        // over: what came of one cut short, or sent slowly, would be neither
        // written nor counted for --speed-limit.
        config.limits.message.inline_body_size = 0;
        // curl asks for content codings, and decodes them, only with
        // --compressed; otherwise a coded body is written as it came.
        config.limits.message.content_codings = operation.compressed && !operation.raw;
        if let Some(milliseconds) = operation.expect100_timeout {
            config.expect_timeout = milliseconds as f64 / 1000.0;
        }
        if let Some(milliseconds) = operation.connect_timeout {
            config.limits.connection_timeout = milliseconds as f64 / 1000.0;
            config.limits.message.handshake_timeout = milliseconds as f64 / 1000.0;
        }
        if let Some(milliseconds) = operation.happy_eyeballs_timeout {
            config.connection_attempt_delay = milliseconds as f64 / 1000.0;
        }
        crate::tls::TLSSetup::configure(operation, &mut config)?;
        let client = Client::new(config);
        let pin_mismatch = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::tls::TLSSetup::install(&client, operation, &pin_mismatch)?;

        let engine = !operation.cookie_files.is_empty() || operation.cookie_jar.is_some();
        let jar = if engine {
            let jar = cookies;
            for file in &operation.cookie_files {
                let read = if file == "-" {
                    let mut octets = Vec::new();
                    std::io::Read::read_to_end(&mut std::io::stdin(), &mut octets).map(|_| octets)
                } else {
                    std::fs::read(file)
                };
                match read {
                    Ok(octets) => jar.load(&octets, operation.junk_session_cookies),
                    // -b FILE -c FILE names a file the first run makes.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => crate::report::Report::warn(&format!("Failed to read cookies from {}: {}", file, error)),
                }
            }
            Some(jar)
        } else {
            None
        };
        let netrc = if operation.netrc || operation.netrc_optional || operation.netrc_file.is_some() {
            let path = operation.netrc_file.clone().map(std::path::PathBuf::from).or_else(crate::netrc::Netrc::default_path);
            match path.map(|path| crate::netrc::Netrc::load(&path)) {
                Some(Ok(netrc)) => Some(netrc),
                Some(Err(_)) | None if operation.netrc && !operation.netrc_optional => {
                    return Err(Failure::new(Failure::READ_ERROR, "Couldn't read netrc file"));
                }
                _ => None,
            }
        } else {
            None
        };
        Ok(Session {
            client,
            jar,
            hsts: operation.hsts.as_deref().map(|path| Mutex::new(HSTSCache::load(path))),
            alt_svc: operation.alt_svc.as_deref().map(|path| Mutex::new(AltSvcCache::load(path))),
            netrc,
            idle: Mutex::new(Vec::new()),
            trace,
            pin_mismatch,
            dumped: Mutex::new(std::collections::HashSet::new()),
        })
    }

    /// Writes what is to be kept: the cookie jar (`-c`) and the caches.
    pub fn save(&self, operation: &Operation) {
        if let (Some(jar), Some(path)) = (&self.jar, &operation.cookie_jar) {
            let text = crate::cookiefile::CookieFile::save(&jar.jar);
            let result =
                if path == "-" { std::io::Write::write_all(&mut std::io::stdout(), text.as_bytes()) } else { crate::caches::CacheFile::write(path, &text) };
            if result.is_err() {
                crate::report::Report::warn(&format!("Failed to save cookies in {}", path));
            }
        }
        if let Some(hsts) = &self.hsts {
            hsts.lock().unwrap_or_else(std::sync::PoisonError::into_inner).save();
        }
        if let Some(alt) = &self.alt_svc {
            alt.lock().unwrap_or_else(std::sync::PoisonError::into_inner).save();
        }
    }

    /// An idle connection for `key` the server has not closed meanwhile, if
    /// one is kept.
    fn take_idle(&self, key: &str) -> Option<(Route, AnyConnection)> {
        let mut idle = self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(index) = idle.iter().position(|(route, _)| route.key == key) {
            let (route, mut connection) = idle.swap_remove(index);
            if connection.quiet() {
                return Some((route, connection));
            }
        }
        None
    }

    /// Keeps a connection whose last exchange is over, for reuse.
    fn keep(&self, route: Route, connection: AnyConnection) {
        if !connection.reusable() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if idle.len() < Session::MAX_IDLE {
            idle.push((route, connection));
        }
    }
}

/// What to do with one transfer's body.
#[derive(Clone, Debug, Default)]
pub struct OutputSpec {
    /// `-o FILE`, already globbed.
    pub file: Option<String>,
    /// `-O`.
    pub remote_name: bool,
    /// `--out-null`.
    pub null: bool,
}

/// One transfer to run.
#[derive(Clone, Debug)]
pub struct TransferSpec {
    /// The URL, already globbed.
    pub url: String,
    /// Where the body goes.
    pub output: OutputSpec,
    /// `-T FILE`.
    pub upload: Option<String>,
    /// Which URL of the command line it is.
    pub number: u64,
}

/// A response `--retry` may ask for again, and what it comes to when it is
/// the last.
struct Retryable {
    /// How long its `Retry-After` asks to wait; zero without one.
    after: Duration,
    /// The failure `--fail` makes of it.
    failure: Option<Failure>,
}

/// `--speed-limit` and `--speed-time`: how much has to move in each window
/// of a transfer, from the request on.
struct SpeedWindow {
    /// The fewest octets a second.
    least: u64,
    /// How long a window is.
    span: Duration,
    /// When this window began.
    started: Instant,
    /// How many octets had moved by then.
    counted: u64,
}

impl SpeedWindow {
    /// The window `operation` asks for, if it does.
    fn of(operation: &Operation) -> Option<SpeedWindow> {
        let window = SpeedWindow { least: operation.speed_limit, span: Duration::from_secs(operation.speed_time), started: Instant::now(), counted: 0 };
        (operation.speed_time > 0).then_some(window)
    }

    /// Judges the window by the `moved` octets in all once it has passed,
    /// and begins the next.
    ///
    /// # Errors
    ///
    /// [`Failure::OPERATION_TIMEDOUT`] when too few came in it.
    fn check(&mut self, moved: u64) -> Result<(), Failure> {
        let elapsed = self.started.elapsed();
        if elapsed < self.span {
            return Ok(());
        }
        if moved.saturating_sub(self.counted) / elapsed.as_secs().max(1) < self.least {
            return Err(Failure::new(
                Failure::OPERATION_TIMEDOUT,
                format!("Operation too slow. Less than {} bytes/sec transferred the last {} seconds", self.least, self.span.as_secs()),
            ));
        }
        self.started = Instant::now();
        self.counted = moved;
        Ok(())
    }

    /// Waits for `work`, judging every `window` that passes meanwhile by what
    /// `moved` says. What moved in a window decides, not that it ended
    /// while waiting.
    ///
    /// # Errors
    ///
    /// As [`SpeedWindow::check`].
    async fn during<T>(window: &mut Option<SpeedWindow>, moved: impl Fn() -> u64, work: impl Future<Output = T>) -> Result<T, Failure> {
        let Some(window) = window else { return Ok(work.await) };
        let mut work = std::pin::pin!(work);
        loop {
            let left = window.span.saturating_sub(window.started.elapsed());
            if let Ok(done) = tokio::time::timeout(left, work.as_mut()).await {
                return Ok(done);
            }
            window.check(moved())?;
        }
    }
}

/// The request about to be sent, before it is a [`Message`].
#[derive(Clone, Debug)]
struct Draft {
    method: String,
    headers: Vec<(String, String)>,
    body: DraftBody,
}

impl Draft {
    /// Whether sending it twice does what sending it once does: its method
    /// is idempotent (RFC 9110 §9.2.2).
    fn repeatable(&self) -> bool {
        matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE")
    }

    /// How many octets its body has, when known.
    fn length(&self) -> u64 {
        match &self.body {
            DraftBody::Data(data) => data.len() as u64,
            DraftBody::File(_, length) => *length,
            _ => 0,
        }
    }

    /// Whether it has a body with something in it.
    fn sends(&self) -> bool {
        match &self.body {
            DraftBody::None => false,
            DraftBody::Data(data) => !data.is_empty(),
            DraftBody::File(_, length) => *length > 0,
            DraftBody::Once(_) | DraftBody::Form(_) => true,
        }
    }

    /// Whether its body came of `-d` or `-F` rather than `-T`: which of them
    /// a redirect takes it from depends on that, whatever `-X` calls it.
    fn posts(&self) -> bool {
        matches!(self.body, DraftBody::Data(_) | DraftBody::Form(_))
    }
}

/// A request body that can be sent again (for a redirect, an
/// authentication round or a retry).
#[derive(Clone, Debug)]
enum DraftBody {
    None,
    Data(Vec<u8>),
    File(String, u64),
    /// What can be read only once and has no length: standard input, or the
    /// FIFO or device of this name.
    Once(Option<String>),
    Form(Box<crate::form::MultipartForm>),
}

/// One transfer.
pub struct Transfer {
    session: Arc<Session>,
    operation: Arc<Operation>,
    global: Arc<Global>,
    spec: TransferSpec,
    info: TransferInfo,
    started: Instant,
    /// The `-F` form, once read, since a part may have come from standard
    /// input, which can be read only once.
    form: Option<crate::form::MultipartForm>,
    /// Whether a [`DraftBody::Once`] has been sent: it cannot be sent again.
    once_sent: bool,
    /// The host first asked for, which a `-H "Host: ..."` is for.
    first_host: String,
    /// The octets of the request body sent, when something counts them.
    sent: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The output file this attempt opened, for `--remove-on-error` and
    /// `--retry`.
    written: Option<Opened>,
    /// The one an attempt before this opened, to be written again rather
    /// than left beside another (`--no-clobber`).
    rewrite: Option<Opened>,
}

impl Transfer {
    /// A transfer of `spec`.
    pub fn new(session: Arc<Session>, operation: Arc<Operation>, global: Arc<Global>, spec: TransferSpec) -> Self {
        let info = TransferInfo { url: spec.url.clone(), url_number: spec.number, transfer_id: spec.number, ..TransferInfo::default() };
        Transfer {
            session,
            operation,
            global,
            spec,
            info,
            started: Instant::now(),
            form: None,
            once_sent: false,
            first_host: String::new(),
            sent: None,
            written: None,
            rewrite: None,
        }
    }

    /// Writes an informational trace line.
    fn note(&self, text: &str) {
        self.session.trace.info(text, self.spec.number, None);
    }

    /// Runs it, retries included, and reports to `-w`. Returns the exit
    /// code.
    pub async fn run(mut self) -> u8 {
        let mut retries_left = self.operation.retry;
        let mut delay = self.operation.retry_delay.map_or(Duration::from_secs(1), Duration::from_millis);
        let first = Instant::now();
        let result = loop {
            self.started = Instant::now();
            self.info.filename_effective = None;
            let attempt = match self.operation.max_time {
                Some(milliseconds) if milliseconds > 0 => match tokio::time::timeout(Duration::from_millis(milliseconds), self.attempt()).await {
                    Ok(result) => result,
                    Err(_) => Err(Failure::new(
                        Failure::OPERATION_TIMEDOUT,
                        format!("Operation timed out after {} milliseconds with {} bytes received", milliseconds, self.info.size_download),
                    )),
                },
                _ => self.attempt().await,
            };
            let failed = match &attempt {
                Ok(retry) => retry.as_ref().is_some_and(|retry| retry.failure.is_some()),
                Err(_) => true,
            };
            let written = self.written.take();
            if let Some(opened) = &written
                && failed
                && self.operation.remove_on_error
                // Never a device, such as /dev/null.
                && std::fs::metadata(&opened.name).is_ok_and(|metadata| metadata.is_file())
            {
                let _ = std::fs::remove_file(&opened.name);
            }
            let retryable = match &attempt {
                Ok(retry) => retry.is_some(),
                Err(failure) => self.operation.retry_all_errors || failure.transient(self.operation.retry_connrefused),
            };
            if retries_left == 0 || !retryable {
                break attempt;
            }
            let wait = match &attempt {
                Ok(Some(retry)) if retry.after > Duration::ZERO => retry.after,
                _ => delay,
            };
            if let Some(maximum) = self.operation.retry_max_time
                && maximum > 0
                && first.elapsed() + wait > Duration::from_millis(maximum)
            {
                break attempt;
            }
            let reason = match &attempt {
                Ok(_) => "HTTP error".to_string(),
                Err(failure) if failure.code == Failure::OPERATION_TIMEDOUT => "timeout".to_string(),
                Err(_) => "connection failure".to_string(),
            };
            crate::report::Report::warn(&format!(
                "Problem : {}. Will retry in {} second{}. {} retr{} left.",
                reason,
                wait.as_secs(),
                if wait.as_secs() == 1 { "" } else { "s" },
                retries_left,
                if retries_left == 1 { "y" } else { "ies" }
            ));
            tokio::time::sleep(wait).await;
            if let Some(opened) = written {
                // With -C - the next attempt goes on from what this one put
                // after the file; any other begins where this one did.
                let goes_on = self.operation.resume_current && opened.length > 0;
                if !goes_on && let Err(failure) = opened.restore() {
                    break Err(failure);
                }
                self.rewrite = Some(opened);
            }
            if self.operation.retry_delay.is_none() {
                delay = (delay * 2).min(Duration::from_secs(600));
            }
            retries_left -= 1;
            self.info.num_retries += 1;
        };
        // No retry is left, so the response is the outcome, whatever --fail
        // makes of it.
        let result = result.and_then(|retry| retry.and_then(|retry| retry.failure).map_or(Ok(()), Err));
        self.info.time_total = self.started.elapsed().as_secs_f64();
        let code = match &result {
            Ok(()) => 0,
            Err(failure) => {
                self.info.exit_code = failure.code;
                self.info.error_message = failure.message.clone();
                if failure.code != Failure::HTTP_RETURNED_ERROR || !crate::report::Report::silent() || self.global.show_error {
                    crate::report::Report::error(&format!("({}) {}", failure.code, failure.message));
                }
                failure.code
            }
        };
        if let Some(format) = &self.operation.write_out {
            crate::writeout::WriteOut::write(format, &self.info, code != 0);
        }
        code
    }

    /// One attempt. `Ok(Some(_))` is a response `--retry` retries.
    async fn attempt(&mut self) -> Result<Option<Retryable>, Failure> {
        let operation = Arc::clone(&self.operation);
        let operation = &*operation;
        let mut address = Address::parse(&self.spec.url, operation.proto_default.as_deref(), operation.path_as_is)?;
        if !crate::protocols::Protocols::supported(&address.scheme) {
            return Err(Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Protocol \"{}\" not supported", address.scheme)));
        }
        let proto = operation.proto.as_deref().map(|list| crate::protocols::Protocols::allowed(list, crate::protocols::Protocols::KNOWN));
        let enabled = |scheme: &String| proto.as_ref().is_none_or(|allowed| allowed.contains(scheme));
        if !enabled(&address.scheme) {
            return Err(Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Protocol \"{}\" disabled", address.scheme)));
        }
        if operation.disallow_username_in_url && address.user.is_some() {
            return Err(Failure::new(Failure::LOGIN_DENIED, "Option --disallow-username-in-url and URL contains a username"));
        }
        if address.scheme == "ipfs" || address.scheme == "ipns" {
            let gateway = address.ipfs(operation.ipfs_gateway.as_deref())?;
            address = Address::parse(&gateway, None, operation.path_as_is)?;
        }
        if address.scheme == "file" {
            return self.file(&address).await.map(|()| None);
        }
        if let Some(query) = &operation.query {
            address.add_query(query);
        }
        if operation.use_get
            && let Some(data) = &operation.post_data
        {
            address.add_query(&String::from_utf8_lossy(data));
        }
        if let Some(upload) = &self.spec.upload
            && address.target.split('?').next().is_some_and(|path| path.ends_with('/'))
            && upload != "-"
        {
            let name = std::path::Path::new(upload).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
            let (path, query) =
                address.target.split_once('?').map_or((address.target.clone(), None), |(path, query)| (path.to_string(), Some(query.to_string())));
            address.target =
                format!("{}{}{}", path, crate::variables::Variables::url_escape(name.as_bytes()), query.map(|query| format!("?{}", query)).unwrap_or_default());
        }
        self.secure(&mut address);

        let mut draft = self.draft(&address)?;
        let mut sink: Option<Sink> = None;
        let mut redirects: u64 = 0;
        let mut authenticated = false;
        // One given with -H goes, as it is, wherever -u would, and nothing
        // takes its place elsewhere. So does a signature.
        let stated = (operation.aws_sigv4.is_some() || self.states_authorization())
            .then(|| draft.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("authorization")).cloned().collect::<Vec<_>>());
        // Digest's first answer is a challenge, so curl sends the body only
        // once it has been met, or was not made.
        let mut probing = operation.auth.digest && !operation.auth.any;
        let mut referer = operation.referer.clone();
        let original_host = address.host.clone();
        self.first_host = address.host.clone();
        let original_port = address.port();
        let original_scheme = address.scheme.clone();
        let mut sent_credentials = true;
        let resume_from = self.resume_offset();
        if operation.resume && (resume_from > 0 && !matches!(draft.body, DraftBody::None) || operation.resume_current && self.spec.upload.is_some()) {
            return Err(Failure::new(Failure::BAD_FUNCTION_ARGUMENT, "HTTP upload cannot be resumed"));
        }
        loop {
            self.info.url_effective = address.url();
            self.info.scheme = address.scheme.clone();
            self.info.method = draft.method.clone();
            if let Some(referer) = &referer
                && !draft.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("referer"))
            {
                draft.headers.push(("Referer".into(), referer.clone()));
            }
            self.info.referer = referer.clone();
            let probed = probing && !authenticated && draft.sends() && self.credentials(&address, sent_credentials).is_some();
            let probe = probed.then(|| Draft { method: draft.method.clone(), headers: draft.headers.clone(), body: DraftBody::Data(Vec::new()) });
            let (response, connection, route) = self.exchange(&address, probe.as_ref().unwrap_or(&draft), resume_from, sent_credentials).await?;
            let status = response.status_code.unwrap_or(0);
            self.info.response_code = status;
            self.info.http_version = Transfer::version_text(response.version);
            self.info.headers = response.headers.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            self.info.content_type = response.headers.get("content-type").map(str::to_string);
            self.learn(&address, &response, connection.version());

            let location = match response.headers.get_all_bytes("location").next() {
                // An empty one leads nowhere: resolved, it is this very URL.
                Some(value) if (300..400).contains(&status) && !value.trim_ascii().is_empty() => Some(address.redirected(value, operation.path_as_is)),
                _ => None,
            };
            self.info.redirect_url = location.as_ref().and_then(|target| target.as_ref().ok()).map(Address::url);

            if status == 401
                && !authenticated
                && self.wants_challenge()
                && let Some(authorization) = self.answer_challenge(&address, &draft, &response, sent_credentials)?
            {
                self.discard(response, connection, route).await?;
                draft.headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
                draft.headers.push(("Authorization".into(), authorization));
                authenticated = true;
                continue;
            }

            if operation.follow != FollowMode::None
                && let Some(next) = location
            {
                if sink.is_none() && operation.show_headers && !operation.remote_header_name {
                    sink = Some(self.open_sink(None, resume_from)?);
                }
                self.write_headers(&response, sink.as_mut()).await?;
                let max = operation.max_redirects;
                if max >= 0 && redirects >= max as u64 {
                    return Err(Failure::new(Failure::TOO_MANY_REDIRECTS, format!("Maximum ({}) redirects followed", max)));
                }
                let mut next = next?;
                let defaults = ["http", "https", "ftp", "ftps"];
                let allowed = match &operation.proto_redir {
                    Some(list) => crate::protocols::Protocols::allowed(list, &defaults),
                    None => defaults.iter().map(|name| name.to_string()).collect(),
                };
                let scheme = next.scheme.clone();
                // curl holds a redirect to both lists.
                if !allowed.contains(&scheme) || !enabled(&scheme) {
                    return Err(Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Protocol \"{}\" disabled (in redirect)", scheme)));
                }
                if !crate::protocols::Protocols::supported(&scheme) {
                    return Err(Failure::new(Failure::UNSUPPORTED_PROTOCOL, format!("Protocol \"{}\" not supported", scheme)));
                }
                if operation.disallow_username_in_url && next.user.is_some() {
                    return Err(Failure::new(Failure::LOGIN_DENIED, "Option --disallow-username-in-url and redirect URL contains a username"));
                }
                self.note(&format!("Issue another request to this URL: '{}'", next.url()));
                self.discard(response, connection, route).await?;
                self.secure(&mut next);
                if operation.auto_referer {
                    referer = Some(address.url());
                }
                draft.headers.retain(|(name, _)| !name.eq_ignore_ascii_case("referer"));
                let rewrite = match status {
                    303 => draft.method != "HEAD" && !(operation.post303 && draft.posts()),
                    301 => draft.posts() && !operation.post301,
                    302 => draft.posts() && !operation.post302,
                    _ => false,
                };
                if rewrite {
                    // -X names the method of every request, but the body goes
                    // all the same.
                    if operation.custom_request.is_none() || operation.follow == FollowMode::ObeyCode {
                        draft.method = "GET".into();
                    }
                    draft.body = DraftBody::None;
                    draft.headers.retain(|(name, _)| !matches!(name.to_ascii_lowercase().as_str(), "content-type" | "content-length" | "expect"));
                }
                let same_host = next.host.eq_ignore_ascii_case(&original_host) && next.port() == original_port && next.scheme == original_scheme;
                sent_credentials = same_host || operation.location_trusted;
                draft.headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
                match &stated {
                    Some(stated) if sent_credentials => draft.headers.extend(stated.iter().cloned()),
                    Some(_) => {}
                    // The new host may have credentials of its own, in the
                    // URL the server named or in .netrc.
                    None => {
                        if let Some(authorization) = self.preemptive_authorization(&next, sent_credentials) {
                            draft.headers.push(("Authorization".into(), authorization));
                        }
                    }
                }
                address = next;
                redirects += 1;
                self.info.num_redirects = redirects;
                self.info.time_redirect = self.started.elapsed().as_secs_f64();
                authenticated = false;
                continue;
            }

            if probed && status < 400 {
                self.discard(response, connection, route).await?;
                probing = false;
                continue;
            }

            return self.deliver(&address, response, connection, route, sink, resume_from).await;
        }
    }

    /// `file://`: copies a local file to the output, or with `-T` the
    /// upload to the file, a piece at a time.
    async fn file(&mut self, address: &Address) -> Result<(), Failure> {
        let operation = Arc::clone(&self.operation);
        let path = soyokaze::codecs::percent::Percent::decode_text(&address.target);
        if let Some(upload) = self.spec.upload.clone() {
            let failed = |error: std::io::Error| Failure::new(Failure::READ_ERROR, format!("Failed to open/read local data from file/application: {}", error));
            let mut source: Box<dyn tokio::io::AsyncRead + Send + Unpin> = match upload.as_str() {
                "-" | "." => Box::new(tokio::io::stdin()),
                name => Box::new(tokio::fs::File::open(name).await.map_err(failed)?),
            };
            Transfer::distinct(&upload, &path)?;
            let mut sink = Sink::file(&path, operation.create_dirs, operation.append, true, operation.create_file_mode);
            self.info.size_upload = Transfer::pour(&mut source, &mut sink, u64::MAX).await?;
            return sink.create();
        }

        let unreadable = |_| Failure::new(Failure::FILE_COULDNT_READ_FILE, format!("Couldn't open file {}", path));
        let mut source = tokio::fs::File::open(&path).await.map_err(unreadable)?;
        let metadata = source.metadata().await.map_err(unreadable)?;
        let mut start = self.resume_offset();
        let mut wanted = u64::MAX;
        if let Some(range) = &operation.range {
            (start, wanted) =
                Transfer::file_range(range, metadata.len()).ok_or_else(|| Failure::new(Failure::RANGE_ERROR, format!("Invalid range {} for a file", range)))?;
        }
        if start > 0 {
            if start > metadata.len() {
                return Err(Failure::new(Failure::BAD_DOWNLOAD_RESUME, "failed to resume file:// transfer"));
            }
            tokio::io::AsyncSeekExt::seek(&mut source, std::io::SeekFrom::Start(start)).await.map_err(unreadable)?;
        }
        let size = metadata.len().saturating_sub(start).min(wanted);
        if let Some(maximum) = operation.max_filesize
            && metadata.is_file()
            && size > maximum
        {
            return Err(Failure::new(Failure::FILESIZE_EXCEEDED, format!("Exceeded the maximum allowed file size ({}) with {} bytes", maximum, size)));
        }
        if let Some(name) = Transfer::output_name(&operation, &self.spec, None) {
            Transfer::distinct(&path, &name)?;
        }
        let mut sink = self.open_sink(None, if operation.resume { start } else { 0 })?;
        if !operation.no_body {
            self.info.size_download = Transfer::pour(&mut source, &mut sink, wanted).await?;
            self.info.size_delivered = self.info.size_download;
        }
        sink.create()?;
        self.written = sink.opened();
        sink.flush();
        Ok(())
    }

    /// Refuses to copy a file onto itself, directly or through a link: opening
    /// it to write would empty it before it was read.
    fn distinct(source: &str, output: &str) -> Result<(), Failure> {
        use std::os::unix::fs::MetadataExt;

        let identity = |path: &str| std::fs::metadata(path).ok().filter(std::fs::Metadata::is_file).map(|metadata| (metadata.dev(), metadata.ino()));
        match (identity(source), identity(output)) {
            (Some(source), Some(output)) if source == output => Err(Failure::new(Failure::WRITE_ERROR, "the output is the file being read")),
            _ => Ok(()),
        }
    }

    /// Copies up to `most` octets from `source` to `sink`, and says how many
    /// there were.
    async fn pour(source: &mut (dyn tokio::io::AsyncRead + Send + Unpin), sink: &mut Sink, most: u64) -> Result<u64, Failure> {
        let mut buffer = vec![0u8; 64 * 1024];
        let mut copied: u64 = 0;
        while copied < most {
            let room = usize::try_from(most - copied).unwrap_or(usize::MAX).min(buffer.len());
            let count =
                tokio::io::AsyncReadExt::read(source, &mut buffer[..room]).await.map_err(|error| Failure::new(Failure::READ_ERROR, error.to_string()))?;
            if count == 0 {
                break;
            }
            sink.write(&buffer[..count])?;
            copied += count as u64;
        }
        Ok(copied)
    }

    /// Where `-r` starts in a file of `length` octets, and how many it asks
    /// for: `A-B`, `A-` or `-N`, one range only, as curl reads files.
    pub fn file_range(range: &str, length: u64) -> Option<(u64, u64)> {
        let (from, to) = range.split_once('-')?;
        match (from, to) {
            ("", last) => {
                let last: u64 = last.parse().ok()?;
                Some((length.saturating_sub(last), last))
            }
            (from, "") => Some((from.parse().ok()?, u64::MAX)),
            (from, to) => {
                let (from, to): (u64, u64) = (from.parse().ok()?, to.parse().ok()?);
                Some((from, to.checked_sub(from)?.saturating_add(1)))
            }
        }
    }

    /// How far to resume, for `-C`.
    fn resume_offset(&self) -> u64 {
        if !self.operation.resume {
            return 0;
        }
        self.operation.resume_from.unwrap_or_else(|| {
            let name = Transfer::output_name(&self.operation, &self.spec, None);
            name.and_then(|name| std::fs::metadata(name).ok()).map_or(0, |metadata| metadata.len())
        })
    }

    /// Where a 206's `Content-Range` says its content starts (RFC 9110
    /// §14.4).
    fn range_start(response: &Message) -> Option<u64> {
        let (unit, range) = response.headers.get("content-range")?.trim().split_once(' ')?;
        unit.eq_ignore_ascii_case("bytes").then(|| range.split('-').next()?.trim().parse().ok())?
    }

    /// Makes an `http` address of a host known to want `https` (`--hsts`,
    /// RFC 6797 §8.3) an `https` one.
    fn secure(&self, address: &mut Address) {
        if let Some(hsts) = &self.session.hsts
            && address.scheme == "http"
            && hsts.lock().unwrap_or_else(std::sync::PoisonError::into_inner).applies(&address.host)
        {
            self.note(&format!("Switched from HTTP to HTTPS due to HSTS => https://{}{}", address.host_literal(), address.target));
            address.scheme = "https".into();
            if address.port == Some(80) {
                address.port = None;
            }
        }
    }

    /// The request the options describe.
    fn draft(&mut self, address: &Address) -> Result<Draft, Failure> {
        let operation = Arc::clone(&self.operation);
        let operation = &*operation;
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut body = DraftBody::None;
        let method = if let Some(custom) = &operation.custom_request {
            custom.clone()
        } else if operation.request == RequestKind::Head {
            "HEAD".into()
        } else if self.spec.upload.is_some() {
            "PUT".into()
        } else if operation.request == RequestKind::MultipartPost || operation.request == RequestKind::Post && !operation.use_get {
            "POST".into()
        } else {
            "GET".into()
        };
        // An empty one (-A "") asks for none to be sent.
        let agent = operation.user_agent.clone().unwrap_or_else(crate::help::Help::user_agent);
        if !agent.is_empty() {
            headers.push(("User-Agent".into(), agent));
        }
        headers.push(("Accept".into(), if operation.json { "application/json".into() } else { "*/*".into() }));
        if operation.compressed {
            headers.push(("Accept-Encoding".into(), soyokaze::Compression::ACCEPTED.into()));
        }
        if operation.transfer_encoding {
            headers.push(("TE".into(), "gzip".into()));
        }
        if let Some(range) = &operation.range {
            headers.push(("Range".into(), format!("bytes={}", range)));
        }
        if let Some(condition) = operation.time_condition {
            match condition {
                TimeCondition::ModifiedSince(seconds) => headers.push(("If-Modified-Since".into(), Transfer::http_date(seconds))),
                TimeCondition::UnmodifiedSince(seconds) => headers.push(("If-Unmodified-Since".into(), Transfer::http_date(seconds))),
                TimeCondition::LastModified(seconds) => headers.push(("Last-Modified".into(), Transfer::http_date(seconds))),
            }
        }
        if let Some(path) = &operation.etag_compare {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    let tag = text.lines().next().unwrap_or("").trim();
                    headers.push(("If-None-Match".into(), if tag.is_empty() { "\"\"".into() } else { tag.to_string() }));
                }
                // No tag is known yet, and this is how curl says so.
                Err(_) => {
                    crate::report::Report::warn(&format!("Failed to open {}", path));
                    headers.push(("If-None-Match".into(), "\"\"".into()));
                }
            }
        }
        if let Some(authorization) = self.preemptive_authorization(address, true) {
            headers.push(("Authorization".into(), authorization));
        }
        if !operation.cookies.is_empty() {
            headers.push(("Cookie".into(), operation.cookies.join("; ")));
        }
        if let Some(upload) = &self.spec.upload {
            if upload == "-" || upload == "." {
                body = DraftBody::Once(None);
            } else {
                let unreadable = || Failure::new(Failure::READ_ERROR, "Failed to open/read local data from file/application".to_string());
                let metadata = std::fs::metadata(upload).map_err(|_| unreadable())?;
                body = match metadata.is_file() {
                    true => DraftBody::File(upload.clone(), metadata.len()),
                    false if metadata.is_dir() => return Err(unreadable()),
                    // A FIFO, or the shell's <(command): its length says
                    // nothing of what it will give.
                    false => DraftBody::Once(Some(upload.clone())),
                };
            }
        } else if !operation.form.is_empty() {
            let form = match self.form.take() {
                Some(form) => form,
                None => crate::form::MultipartForm::parse(&operation.form, operation.form_escape)
                    .map_err(|error| Failure::new(Failure::READ_ERROR, error.reason()))?,
            };
            self.form = Some(form.clone());
            body = DraftBody::Form(Box::new(form));
        } else if let Some(data) = &operation.post_data
            && !operation.use_get
        {
            let content_type = if operation.json { "application/json" } else { "application/x-www-form-urlencoded" };
            headers.push(("Content-Type".into(), content_type.into()));
            body = DraftBody::Data(data.clone());
        }
        for line in &operation.headers {
            Transfer::apply_header(&mut headers, line);
        }
        if let Some(value) = &operation.aws_sigv4 {
            let (access, secret) = match operation.user.as_deref().and_then(|user| user.split_once(':')) {
                Some((access, secret)) => (access.to_string(), secret.to_string()),
                None => return Err(Failure::new(Failure::LOGIN_DENIED, "--aws-sigv4 needs the access key and secret in -u")),
            };
            let signer = crate::aws::AWSSigner::parse(if value.is_empty() { "aws:amz" } else { value }, &address.host)
                .ok_or_else(|| Failure::new(Failure::FAILED_INIT, "cannot tell the region and service for --aws-sigv4"))?;
            let payload = self.payload_hash(&signer, &body)?;
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
            let authority = match address.port {
                Some(port) if port != soyokaze::URL::default_port(&address.scheme) => format!("{}:{}", address.host_literal(), port),
                _ => address.host_literal(),
            };
            let signed: Vec<(String, String)> =
                headers.iter().filter(|(name, _)| !matches!(name.to_ascii_lowercase().as_str(), "user-agent" | "accept")).cloned().collect();
            for (name, value) in signer.sign(&method, &authority, &address.target, &signed, &payload, &access, &secret, std::time::SystemTime::now()) {
                headers.push((name, value));
            }
        }
        Ok(Draft { method, headers, body })
    }

    /// Applies one `-H` line to the headers curl would send: `Name: value`
    /// replaces a built-in field of that name, `Name:` removes it, and
    /// `Name;` sends it empty.
    pub fn apply_header(headers: &mut Vec<(String, String)>, line: &str) {
        let (name, value, empty) = match line.strip_suffix(';').filter(|name| !name.contains(':')) {
            Some(name) => (name.trim(), "", true),
            None => {
                let Some((name, value)) = line.split_once(':') else { return };
                (name.trim(), value.trim(), false)
            }
        };
        let builtin = [
            "user-agent",
            "accept",
            "referer",
            "authorization",
            "cookie",
            "content-type",
            "range",
            "host",
            "accept-encoding",
            "if-modified-since",
            "if-unmodified-since",
            "if-none-match",
            "te",
        ];
        if builtin.contains(&name.to_ascii_lowercase().as_str()) {
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
        }
        if empty || !value.is_empty() {
            headers.push((name.to_string(), value.to_string()));
        }
    }

    /// What `--aws-sigv4` signs for `body`: its SHA-256 in hex, or that it is
    /// not signed, which S3 takes and curl sends for a body it does not hold.
    ///
    /// # Errors
    ///
    /// [`Failure::NOT_BUILT_IN`] for a body that is made as it is sent, to a
    /// service that needs its hash first.
    fn payload_hash(&self, signer: &crate::aws::AWSSigner, body: &DraftBody) -> Result<String, Failure> {
        use soyokaze::helpers::sha256::SHA256;

        let converted = self.operation.crlf || self.operation.use_ascii;
        let digest = match body {
            DraftBody::None => SHA256::digest(b""),
            DraftBody::Data(data) if self.operation.crlf => SHA256::digest(&Transfer::crlf(data)),
            DraftBody::Data(data) => SHA256::digest(data),
            _ if signer.unsigned_allowed() => return Ok(crate::aws::AWSSigner::UNSIGNED.to_string()),
            DraftBody::File(path, _) => {
                let unreadable = |error: std::io::Error| Failure::new(Failure::READ_ERROR, error.to_string());
                if converted {
                    SHA256::digest(&Transfer::crlf(&std::fs::read(path).map_err(unreadable)?))
                } else {
                    let mut file = std::fs::File::open(path).map_err(unreadable)?;
                    let mut hash = SHA256::new();
                    let mut buffer = vec![0u8; 64 * 1024];
                    loop {
                        match std::io::Read::read(&mut file, &mut buffer).map_err(unreadable)? {
                            0 => break hash.finish(),
                            count => hash.update(&buffer[..count]),
                        }
                    }
                }
            }
            DraftBody::Once(_) | DraftBody::Form(_) => {
                return Err(Failure::new(Failure::NOT_BUILT_IN, "--aws-sigv4 can sign a form, or a body read as it is sent, only for s3"));
            }
        };
        Ok(crate::aws::AWSSigner::hex(&digest))
    }

    /// An HTTP date (RFC 9110 §5.6.7).
    pub fn http_date(seconds: i64) -> String {
        crate::writeout::WriteOut::time("%a, %d %b %Y %H:%M:%S GMT", std::time::UNIX_EPOCH + Duration::from_secs(seconds.max(0) as u64))
    }

    /// The response statuses `--retry` retries (curl's `retrycheck`).
    pub const RETRY_STATUSES: [u16; 8] = [408, 429, 500, 502, 503, 504, 522, 524];

    /// How curl writes a version in `%{http_version}`.
    pub fn version_text(version: Version) -> String {
        match version {
            Version::V1_0 => "1.0".into(),
            Version::V1_1 => "1.1".into(),
            Version::V2_0 => "2".into(),
            Version::V3_0 => "3".into(),
        }
    }

    /// The user and password to use: `-u`, then the URL's, then `.netrc`.
    /// `own` says whether the command line's may go there, as they may not
    /// after a redirect to another origin.
    fn credentials(&self, address: &Address, own: bool) -> Option<(String, String)> {
        if let Some(user) = &self.operation.user
            && own
        {
            return Some(match user.split_once(':') {
                Some((name, password)) => (name.to_string(), password.to_string()),
                None => (user.clone(), String::new()),
            });
        }
        let netrc = self.session.netrc.as_ref();
        if let Some(user) = &address.user {
            // A URL that names a user alone leaves the password to .netrc.
            let listed = || netrc.and_then(|netrc| netrc.lookup(&address.host, Some(user))).and_then(|(_, password)| password);
            return Some((user.clone(), address.password.clone().or_else(listed).unwrap_or_default()));
        }
        let (login, password) = netrc?.lookup(&address.host, None)?;
        Some((login, password.unwrap_or_default()))
    }

    /// Whether `-H` says what `Authorization` is, if only that there is none.
    fn states_authorization(&self) -> bool {
        self.operation.headers.iter().any(|line| line.split([':', ';']).next().is_some_and(|name| name.trim().eq_ignore_ascii_case("authorization")))
    }

    /// Whether a 401 is answered (Digest or `--anyauth`).
    fn wants_challenge(&self) -> bool {
        self.operation.auth.digest || self.operation.auth.any
    }

    /// `Authorization` sent with the first request: Basic (unless only
    /// Digest or `--anyauth` was asked for) or Bearer.
    /// `own` is as for [`Transfer::credentials`].
    fn preemptive_authorization(&self, address: &Address, own: bool) -> Option<String> {
        if self.operation.aws_sigv4.is_some() {
            return None;
        }
        if let Some(token) = &self.operation.bearer {
            return own.then(|| format!("Bearer {}", token));
        }
        let auth = self.operation.auth;
        if !auth.basic || auth.any || (auth.digest && !auth.basic) {
            return None;
        }
        if auth.digest {
            return None;
        }
        let (user, password) = self.credentials(address, own)?;
        soyokaze::auth::Credentials::new(user, password).basic().ok()
    }

    /// The `Authorization` answering a 401's challenges, if one can.
    /// `own` is as for [`Transfer::credentials`].
    fn answer_challenge(&self, address: &Address, draft: &Draft, response: &Message, own: bool) -> Result<Option<String>, Failure> {
        let Some((user, password)) = self.credentials(address, own) else { return Ok(None) };
        let challenges: Vec<soyokaze::auth::Challenge> = response.headers.get_all("www-authenticate").flat_map(soyokaze::auth::Challenge::parse_all).collect();
        let credentials = soyokaze::auth::Credentials::new(user, password);
        let digest = challenges.iter().find(|challenge| challenge.scheme.eq_ignore_ascii_case("digest"));
        if let Some(challenge) = digest
            && (self.operation.auth.digest || self.operation.auth.any)
        {
            let digest = soyokaze::auth::Digest::from_challenge(challenge).map_err(|error| Failure::new(Failure::LOGIN_DENIED, error.to_string()))?;
            let cnonce = soyokaze::auth::Digest::cnonce().map_err(|error| Failure::new(Failure::LOGIN_DENIED, error.to_string()))?;
            let value = digest
                .authorization(&credentials, &draft.method, &address.target, 1, &cnonce)
                .map_err(|error| Failure::new(Failure::LOGIN_DENIED, error.to_string()))?;
            return Ok(Some(value));
        }
        let basic = challenges.iter().any(|challenge| challenge.scheme.eq_ignore_ascii_case("basic"));
        if basic && self.operation.auth.any {
            return Ok(credentials.basic().ok());
        }
        Ok(None)
    }

    /// Sends the request over a connection, made or reused, and returns the
    /// response head and the connection.
    async fn exchange(&mut self, address: &Address, draft: &Draft, resume_from: u64, send_cookies: bool) -> Result<(Message, AnyConnection, Route), Failure> {
        let shared = Arc::clone(&self.operation);
        let operation = &*shared;
        let port = address.port();
        let key = format!("{}://{}:{}|{}", address.scheme, address.host, port, operation.unix_socket.clone().unwrap_or_default());
        let alternative = self
            .session
            .alt_svc
            .as_ref()
            .filter(|_| address.scheme == "https" && operation.http == crate::operation::HTTPChoice::Default)
            .and_then(|alt| alt.lock().unwrap_or_else(std::sync::PoisonError::into_inner).h3(&address.host, port).cloned());
        let modified;
        let operation_ref: &Operation = if alternative.is_some() {
            let mut copy = operation.clone();
            copy.http = crate::operation::HTTPChoice::V3;
            modified = copy;
            &modified
        } else {
            operation
        };
        let mut fresh = false;
        let (response, connection, route) = loop {
            let idle = if fresh { None } else { self.session.take_idle(&key) };
            let reused = idle.is_some();
            let (route, mut connection) = match idle {
                Some(kept) => {
                    self.note(&format!("Re-using existing connection with host {}", address.host));
                    kept
                }
                None => {
                    let dialer = Dialer::new(&self.session.client, operation_ref, &self.session.trace, self.spec.number);
                    let dial = dialer.open(&address.scheme, &address.host, port, alternative.as_ref(), self.started);
                    let connected: Result<Connected, Failure> = match operation.connect_timeout {
                        Some(milliseconds) if milliseconds > 0 => tokio::time::timeout(Duration::from_millis(milliseconds), dial)
                            .await
                            .map_err(|_| Failure::new(Failure::OPERATION_TIMEDOUT, format!("Connection timed out after {} milliseconds", milliseconds)))?,
                        _ => dial.await,
                    };
                    let connected = connected.map_err(|failure| {
                        if matches!(failure.code, Failure::SSL_CONNECT_ERROR | Failure::PEER_FAILED_VERIFICATION)
                            && self.session.pin_mismatch.swap(false, std::sync::atomic::Ordering::Relaxed)
                        {
                            Failure::new(Failure::SSL_PINNEDPUBKEYNOTMATCH, "SSL: public key does not match pinned public key")
                        } else {
                            failure
                        }
                    })?;
                    self.info.num_connects += 1;
                    self.info.time_namelookup = connected.namelookup;
                    self.info.time_connect = connected.connect;
                    self.info.time_appconnect = connected.appconnect;
                    self.info.proxy_used = connected.proxy_used;
                    self.info.connect_code = connected.connect_code;
                    if let Some(remote) = connected.remote {
                        self.info.remote_ip = remote.ip().to_string();
                        self.info.remote_port = remote.port();
                    }
                    if let Some(local) = connected.local {
                        self.info.local_ip = local.ip().to_string();
                        self.info.local_port = local.port();
                    }
                    (Route { key: key.clone(), forwarding: connected.forwarding }, connected.connection)
                }
            };
            let version = connection.version();
            let message = self.message(address, draft, version, route.forwarding.as_ref(), resume_from, send_cookies)?;
            let head = Transfer::head_text(&message, version, address);
            self.info.size_request += head.len() as u64 + draft.length();
            if self.session.trace.active() {
                self.session.trace.event(TraceEvent::HeaderOut, head.as_bytes(), self.spec.number, None);
            }
            self.info.time_pretransfer = self.started.elapsed().as_secs_f64();
            self.info.size_upload = draft.length();
            let sent = self.sent.clone();
            let moved = || sent.as_ref().map_or(0, |sent| sent.load(std::sync::atomic::Ordering::Relaxed));
            match SpeedWindow::during(&mut SpeedWindow::of(operation), moved, connection.request(message, Session::MAX_INTERIM)).await? {
                Ok(response) => break (response, connection, route),
                // A server may close an idle connection just as it is reused,
                // and the request then goes again on a new one. It may also
                // have acted on the request and closed before the whole
                // response had come, which looks the same from here, so only
                // one that may be repeated is (RFC 9110 §9.2.2).
                Err(soyokaze::Error::Closed | soyokaze::Error::IO(_)) if reused && draft.repeatable() => {
                    self.note("Connection died, retrying a fresh connect");
                    fresh = true;
                }
                Err(error) => {
                    let stage = if matches!(error, soyokaze::Error::Closed) { Stage::Head } else { Stage::Receive };
                    return Err(Failure::from_error(&error, stage));
                }
            }
        };
        self.info.time_starttransfer = self.started.elapsed().as_secs_f64();
        for interim in &response.informational {
            if self.session.trace.active() {
                self.session.trace.event(TraceEvent::HeaderIn, Transfer::response_head(interim).as_bytes(), self.spec.number, None);
            }
        }
        if self.session.trace.active() {
            self.session.trace.event(TraceEvent::HeaderIn, Transfer::response_head(&response).as_bytes(), self.spec.number, None);
        }
        self.info.size_header += Transfer::response_head(&response).len() as u64;
        Ok((response, connection, route))
    }

    /// The [`Message`] for a draft.
    fn message(
        &mut self,
        address: &Address,
        draft: &Draft,
        version: Version,
        forwarding: Option<&ProxyChoice>,
        resume_from: u64,
        send_cookies: bool,
    ) -> Result<Message, Failure> {
        let method: Method = draft
            .method
            .parse()
            .map_err(|()| Failure::new(Failure::NOT_BUILT_IN, format!("the request method {} is not supported by this build", draft.method)))?;
        let target = if let Some(target) = &self.operation.request_target {
            target.clone()
        } else if forwarding.is_some() {
            address.url()
        } else {
            address.target.clone()
        };
        let mut message = Message::request(method, target.as_str(), version);
        // HTTP/2 and HTTP/3 send it as ":scheme" (RFC 9113 §8.3.1, RFC 9114
        // §4.3.1); `Client::exchange` sets it, but a connection does not.
        message.security.secure = matches!(address.scheme.as_str(), "https" | "wss");
        let authority = match address.port {
            Some(port) if port != soyokaze::URL::default_port(&address.scheme) => format!("{}:{}", address.host_literal(), port),
            _ => address.host_literal(),
        };
        // One given with -H is for the host first asked for, and would name
        // the wrong site to any other a redirect leads to.
        let named = address.host.eq_ignore_ascii_case(&self.first_host) && draft.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("host"));
        if !named {
            message.headers.append("Host", authority.as_str());
        }
        let mut cookie_parts: Vec<String> = Vec::new();
        for (name, value) in &draft.headers {
            if name.eq_ignore_ascii_case("cookie") {
                if send_cookies || self.operation.location_trusted {
                    cookie_parts.push(value.clone());
                }
                continue;
            }
            if name.eq_ignore_ascii_case("host") && !named {
                continue;
            }
            message.headers.append(name.as_str(), value.as_str());
        }
        if let Some(jar) = &self.session.jar
            && let Ok(url) = soyokaze::URL::parse(&address.url())
            && let Some(cookie) = jar.jar.cookie(&url, Instant::now())
        {
            cookie_parts.push(cookie);
        }
        if !cookie_parts.is_empty() {
            message.headers.append("Cookie", cookie_parts.join("; ").as_str());
        }
        if let Some(proxy) = forwarding {
            if let Some(authorization) = proxy.authorization() {
                message.headers.append("Proxy-Authorization", authorization.as_str());
            }
            for line in &self.operation.proxy_headers {
                if let Some((name, value)) = line.split_once(':')
                    && !value.trim().is_empty()
                {
                    message.headers.append(name.trim(), value.trim());
                }
            }
        }
        if resume_from > 0 && self.operation.range.is_none() {
            message.headers.append("Range", format!("bytes={}-", resume_from).as_str());
        }
        match &draft.body {
            DraftBody::None => {}
            DraftBody::Data(data) => {
                let data = if self.operation.crlf { Transfer::crlf(data) } else { data.clone() };
                message.body = Some(Body::Data(data.into()));
            }
            DraftBody::File(path, _) => {
                if self.operation.crlf || self.operation.use_ascii {
                    let octets = std::fs::read(path).map_err(|error| Failure::new(Failure::READ_ERROR, error.to_string()))?;
                    message.body = Some(Body::Data(Transfer::crlf(&octets).into()));
                } else {
                    message.body = Some(Body::File(path.clone()));
                }
            }
            DraftBody::Once(name) => {
                if std::mem::replace(&mut self.once_sent, true) {
                    return Err(Failure::new(Failure::SEND_FAIL_REWIND, "necessary data rewind was not possible"));
                }
                message.body = Some(Body::Stream(match name {
                    None => BodyStream::new(tokio::io::stdin(), None),
                    Some(name) => Transfer::piped(name.clone()),
                }));
            }
            DraftBody::Form(form) => {
                let (body, _, content_type) = form.body().map_err(|error| Failure::new(Failure::READ_ERROR, error.to_string()))?;
                if !message.headers.contains("content-type") {
                    message.headers.append("Content-Type", content_type.as_str());
                }
                message.body = Some(body);
            }
        }
        self.sent = None;
        if (self.operation.limit_rate.is_some_and(|rate| rate > 0) || self.operation.speed_time > 0)
            && let Some(body) = message.body.take()
        {
            message.body = Some(Body::Stream(self.metered(body)?));
        }
        Ok(message)
    }

    /// What the FIFO or device called `name` gives, read as it is sent. It is
    /// opened off the runtime's thread, since opening a FIFO waits for who
    /// writes to it.
    fn piped(name: String) -> BodyStream {
        let (sender, stream) = BodyStream::channel(4, None);
        tokio::spawn(async move {
            let mut file = match tokio::fs::File::open(&name).await {
                Ok(file) => file,
                Err(error) => return sender.abort(format!("cannot read {}: {}", name, error)),
            };
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                match tokio::io::AsyncReadExt::read(&mut file, &mut buffer).await {
                    Ok(0) => return,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).await.is_err() {
                            return;
                        }
                    }
                    Err(error) => return sender.abort(error.to_string()),
                }
            }
        });
        stream
    }

    /// `body` as a stream whose octets are counted in `sent`, for
    /// `--speed-limit`, and that gives them no faster than `--limit-rate`.
    fn metered(&mut self, body: Body) -> Result<BodyStream, Failure> {
        let unreadable = |error: std::io::Error| Failure::new(Failure::READ_ERROR, error.to_string());
        let mut stream = match body {
            Body::Stream(stream) => stream,
            Body::Data(data) => {
                let length = data.len() as u64;
                BodyStream::new(std::io::Cursor::new(data), Some(length))
            }
            Body::Text(text) => {
                let length = text.len() as u64;
                BodyStream::new(std::io::Cursor::new(text.into_bytes()), Some(length))
            }
            Body::File(path) => {
                let file = std::fs::File::open(&path).map_err(unreadable)?;
                let length = file.metadata().map_err(unreadable)?.len();
                BodyStream::new(tokio::fs::File::from_std(file), Some(length))
            }
        };
        if let Some(rate) = self.operation.limit_rate.filter(|rate| *rate > 0) {
            // Four pieces a second, so that a low rate is not one burst
            // after another.
            let size = usize::try_from(rate / 4).unwrap_or(usize::MAX).clamp(1, soyokaze::types::BodyReader::CHUNK_SIZE);
            let length = stream.length();
            let mut reader = soyokaze::types::BodyReader::new(stream, size).map_err(|error| Failure::from_error(&error, Stage::Send))?;
            let (sender, paced) = BodyStream::channel(1, length);
            tokio::spawn(async move {
                let started = tokio::time::Instant::now();
                let mut given: u64 = 0;
                loop {
                    match reader.next(true).await {
                        Ok(soyokaze::types::Piece::Data(data)) => {
                            given += data.len() as u64;
                            if sender.send(data).await.is_err() {
                                return;
                            }
                            tokio::time::sleep_until(started + Duration::from_secs_f64(given as f64 / rate as f64)).await;
                        }
                        Ok(soyokaze::types::Piece::Pending) => {}
                        Ok(soyokaze::types::Piece::End) => return,
                        Err(error) => return sender.abort(error.to_string()),
                    }
                }
            });
            stream = paced;
        }
        self.sent = Some(stream.tally());
        Ok(stream)
    }

    /// LF to CRLF (`--crlf`).
    fn crlf(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + data.len() / 16);
        let mut previous = 0u8;
        for &byte in data {
            if byte == b'\n' && previous != b'\r' {
                out.push(b'\r');
            }
            out.push(byte);
            previous = byte;
        }
        out
    }

    /// The request head as `-v` shows it.
    fn head_text(message: &Message, version: Version, address: &Address) -> String {
        let method = message.method.as_ref().map_or("GET", |method| method.as_str());
        let target = message.target.as_deref().unwrap_or("/");
        let version = match version {
            Version::V1_0 => "HTTP/1.0",
            Version::V1_1 => "HTTP/1.1",
            Version::V2_0 => "HTTP/2",
            Version::V3_0 => "HTTP/3",
        };
        let mut text = format!("{} {} {}\r\n", method, target, version);
        let _ = address;
        for (name, value) in message.headers.iter() {
            text.push_str(&format!("{}: {}\r\n", name, value));
        }
        text.push_str("\r\n");
        text
    }

    /// A response head as curl prints it for `-i`, `-D` and `-v`.
    pub fn response_head(response: &Message) -> String {
        let status = response.status_code.unwrap_or(0);
        let line = match response.version {
            Version::V1_0 => format!("HTTP/1.0 {} {}", status, soyokaze::Status::reason(status)),
            Version::V1_1 => format!("HTTP/1.1 {} {}", status, soyokaze::Status::reason(status)),
            Version::V2_0 => format!("HTTP/2 {} ", status),
            Version::V3_0 => format!("HTTP/3 {} ", status),
        };
        let mut text =
            format!("{}\r\n", line.trim_end_matches(' ').to_string() + if matches!(response.version, Version::V2_0 | Version::V3_0) { " " } else { "" });
        for (name, value) in response.headers.iter() {
            text.push_str(&format!("{}: {}\r\n", name, value));
        }
        text.push_str("\r\n");
        text
    }

    /// Learns cookies, HSTS and Alt-Svc from a response.
    fn learn(&self, address: &Address, response: &Message, version: Version) {
        if let Some(jar) = &self.session.jar
            && let Ok(url) = soyokaze::URL::parse(&address.url())
        {
            let values: Vec<&str> = response.headers.get_all("set-cookie").collect();
            if !values.is_empty() {
                jar.learn(&url, &values, Instant::now());
            }
        }
        if address.scheme == "https" {
            if let Some(hsts) = &self.session.hsts
                && let Some(value) = response.headers.get("strict-transport-security")
            {
                hsts.lock().unwrap_or_else(std::sync::PoisonError::into_inner).learn(&address.host, value);
            }
            if let Some(alt) = &self.session.alt_svc
                && let Some(value) = response.headers.get("alt-svc")
            {
                let alpn = match version {
                    Version::V2_0 => "h2",
                    Version::V3_0 => "h3",
                    _ => "h1",
                };
                alt.lock().unwrap_or_else(std::sync::PoisonError::into_inner).learn(alpn, &address.host, address.port(), value);
            }
        }
    }

    /// Reads a response's body away and keeps the connection if it can be
    /// reused.
    ///
    /// # Errors
    ///
    /// As [`SpeedWindow::check`], and [`Transfer::broken`] for a body that did
    /// not come whole. One that does not decode is no failure, since nobody
    /// wanted it.
    async fn discard(&mut self, mut response: Message, connection: AnyConnection, route: Route) -> Result<(), Failure> {
        let total = Transfer::announced(&response);
        let mut trailers = None;
        let mut count: u64 = 0;
        let mut window = SpeedWindow::of(&self.operation);
        loop {
            match SpeedWindow::during(&mut window, || count, Body::next_piece(&mut response.body, &mut trailers)).await? {
                Ok(Some(piece)) => count += piece.len() as u64,
                Ok(None) => break,
                Err(error) => {
                    let failure = Transfer::broken(error, count, total);
                    return if failure.code == Failure::BAD_CONTENT_ENCODING { Ok(()) } else { Err(failure) };
                }
            }
            if count > Session::MAX_DRAIN {
                return Ok(());
            }
        }
        self.conclude(&response, connection, route).await
    }

    /// Ends an exchange whose response has been read: waits for what is left
    /// of the request body to go out, held to the speed limit as the rest of
    /// the transfer is, and keeps the connection if it can be reused.
    ///
    /// # Errors
    ///
    /// A failure to send the rest: the server answered, but not to all of the
    /// request. As curl, nothing more is sent once a response outside 2xx has
    /// said that the request came to nothing, which is no failure of its own;
    /// nor is it one when the server closes, having said that it would.
    async fn conclude(&mut self, response: &Message, mut connection: AnyConnection, route: Route) -> Result<(), Failure> {
        let status = response.status_code.unwrap_or(0);
        if status >= 300 && connection.uploading() {
            connection.close().await;
            return Ok(());
        }

        let sent = self.sent.clone();
        let moved = || sent.as_ref().map_or(0, |sent| sent.load(std::sync::atomic::Ordering::Relaxed));
        let mut window = SpeedWindow::of(&self.operation);
        if let Some(window) = &mut window {
            window.counted = moved();
        }
        let settled = SpeedWindow::during(&mut window, moved, connection.settle()).await?;
        if status < 300 && soyokaze::versions::h1::Persistence::keep_alive(Some(&response.headers), response.version) {
            settled.map_err(|error| Failure::from_error(&error, Stage::Send))?;
        }

        self.session.keep(route, connection);
        Ok(())
    }

    /// The `Content-Length` of a response.
    fn announced(response: &Message) -> Option<u64> {
        response.headers.get("content-length").and_then(|value| value.trim().parse::<u64>().ok())
    }

    /// The failure a body ends in when reading it fails with `error` after
    /// `received` octets of `total`. The head had come, so the body is what
    /// was cut short, whatever framed it.
    fn broken(error: soyokaze::Error, received: u64, total: Option<u64>) -> Failure {
        match (error, total) {
            (soyokaze::Error::Closed, Some(total)) if received < total => {
                Failure::new(Failure::PARTIAL_FILE, format!("transfer closed with {} bytes remaining to read", total - received))
            }
            (soyokaze::Error::Closed, _) => Failure::new(Failure::PARTIAL_FILE, "transfer closed with outstanding read data remaining"),
            (other, _) => Failure::from_error(&other, Stage::Receive),
        }
    }

    /// The first coding of a response's content that this build does not
    /// know, and so has left as it came.
    fn unknown_coding(response: &Message) -> Option<String> {
        let codings = response.headers.get_all("content-encoding").flat_map(|value| value.split(',')).map(str::trim);
        let known = |coding: &str| {
            coding.is_empty() || ["identity", "none"].iter().any(|plain| coding.eq_ignore_ascii_case(plain)) || soyokaze::Compression::parse(coding).is_some()
        };
        codings.filter(|coding| !known(coding)).map(str::to_string).next()
    }

    /// Writes a response head to `-D` and, with `-i`, to the output.
    async fn write_headers(&mut self, response: &Message, sink: Option<&mut Sink>) -> Result<(), Failure> {
        let mut text = String::new();
        for interim in &response.informational {
            text.push_str(&Transfer::response_head(interim));
        }
        text.push_str(&Transfer::response_head(response));
        if let Some(path) = &self.operation.dump_header {
            let result = match path.as_str() {
                "-" => std::io::Write::write_all(&mut std::io::stdout(), text.as_bytes()),
                "%" => {
                    crate::report::Report::write(text.as_bytes());
                    Ok(())
                }
                path => {
                    let first = self.session.dumped.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(path.to_string());
                    std::fs::OpenOptions::new()
                        .create(true)
                        .write(true)
                        .append(!first)
                        .truncate(first)
                        .open(path)
                        .and_then(|mut file| std::io::Write::write_all(&mut file, text.as_bytes()))
                }
            };
            result.map_err(|error| Failure::new(Failure::WRITE_ERROR, error.to_string()))?;
        }
        if self.operation.show_headers {
            match sink {
                Some(sink) => {
                    let wrote = sink.write(text.as_bytes());
                    self.written = sink.opened();
                    wrote?;
                }
                None => {
                    std::io::Write::write_all(&mut std::io::stdout(), text.as_bytes()).map_err(|error| Failure::new(Failure::WRITE_ERROR, error.to_string()))?
                }
            }
        }
        Ok(())
    }

    /// The file the body of `spec` goes to, or `None` when it goes to
    /// standard output or nowhere. `disposition` is the response's
    /// `Content-Disposition`, for `-J`.
    pub fn output_name(operation: &Operation, spec: &TransferSpec, disposition: Option<&str>) -> Option<String> {
        let output = &spec.output;
        if output.null {
            return None;
        }
        let name = if let Some(file) = &output.file {
            if file == "-" {
                return None;
            }
            file.clone()
        } else if output.remote_name {
            match disposition.and_then(Sink::disposition_name).filter(|_| operation.remote_header_name) {
                Some(name) => name,
                None => Sink::remote_name(&Address::parse(&spec.url, operation.proto_default.as_deref(), true).ok()?.target),
            }
        } else {
            return None;
        };
        Some(match &operation.output_dir {
            Some(directory) => format!("{}/{}", directory.trim_end_matches('/'), name),
            None => name,
        })
    }

    /// Where the body goes; a file is opened when something is written.
    fn open_sink(&mut self, disposition: Option<&str>, resume_from: u64) -> Result<Sink, Failure> {
        let name = Transfer::output_name(&self.operation, &self.spec, disposition);
        self.info.filename_effective = name.clone();
        let Some(mut name) = name else {
            return Ok(if self.spec.output.null { Sink::Null } else { Sink::Stdout(std::io::stdout()) });
        };
        let mut clobber = match self.operation.clobber {
            Some(clobber) => clobber,
            None => !self.operation.remote_header_name,
        };
        if let Some(opened) = self.rewrite.as_ref().filter(|opened| opened.asked == name) {
            name.clone_from(&opened.name);
            self.info.filename_effective = Some(name.clone());
            clobber = true;
        }
        if self.operation.remote_header_name && !clobber && std::path::Path::new(&name).exists() {
            return Err(Failure::new(Failure::WRITE_ERROR, format!("Refusing to overwrite {}: File exists", name)));
        }
        Ok(Sink::file(&name, self.operation.create_dirs, resume_from > 0, clobber, self.operation.create_file_mode))
    }

    /// Writes a response's head and body out, and finishes the transfer.
    async fn deliver(
        &mut self,
        address: &Address,
        mut response: Message,
        connection: AnyConnection,
        route: Route,
        sink: Option<Sink>,
        resume_from: u64,
    ) -> Result<Option<Retryable>, Failure> {
        let shared = Arc::clone(&self.operation);
        let operation = &*shared;
        let status = response.status_code.unwrap_or(0);
        let after = Transfer::retry_after(&response);
        let outcome = |failure: Option<Failure>| match (Transfer::RETRY_STATUSES.contains(&status), failure) {
            (true, failure) => Ok(Some(Retryable { after, failure })),
            (false, Some(failure)) => Err(failure),
            (false, None) => Ok(None),
        };
        let refused = (operation.fail != FailMode::None && status >= 400)
            .then(|| Failure::new(Failure::HTTP_RETURNED_ERROR, format!("The requested URL returned error: {}", status)));
        let total = Transfer::announced(&response);

        // A file that is whole already leaves nothing to ask for: a 416, or
        // the whole document, as long as what is there.
        let resuming = resume_from > 0 && !operation.no_body;
        // curl holds the 416 against the server under --fail-with-body alone.
        if resuming && (status == 416 && operation.fail != FailMode::WithBody || status == 200 && total == Some(resume_from)) {
            self.note("The file is already completely downloaded");
            self.discard(response, connection, route).await?;
            return Ok(None);
        }

        // An error's page is no part of a file, whichever --fail it is.
        if refused.is_some() && (operation.fail == FailMode::WithoutBody || resuming) {
            let mut out = match sink {
                None if operation.show_headers => Some(self.open_sink(None, resume_from)?),
                sink => sink,
            };
            self.write_headers(&response, out.as_mut()).await?;
            // The status is the failure, however the rest arrives.
            let _ = self.discard(response, connection, route).await;
            return outcome(refused);
        }

        // Only what starts where the file ends may be put after it.
        if resuming && (status != 206 || Transfer::range_start(&response) != Some(resume_from)) {
            return Err(Failure::new(Failure::RANGE_ERROR, "HTTP server does not seem to support byte ranges. Cannot resume."));
        }

        if let Some(path) = &operation.etag_save
            && let Some(tag) = response.headers.get("etag")
            && std::fs::write(path, format!("{}\n", tag)).is_err()
        {
            crate::report::Report::warn(&format!("Failed to write etag to {}", path));
        }

        let disposition = response.headers.get("content-disposition").map(str::to_string);
        let mut out = match sink {
            Some(sink) => sink,
            None => self.open_sink(disposition.as_deref(), resume_from)?,
        };
        self.write_headers(&response, Some(&mut out)).await?;

        if let (Some(maximum), Some(length)) = (operation.max_filesize, total)
            && length > maximum
        {
            return Err(Failure::new(Failure::FILESIZE_EXCEEDED, format!("Exceeded the maximum allowed file size ({}) with {} bytes", maximum, length)));
        }

        let to_stdout = matches!(out, Sink::Stdout(_));
        let mut progress = Progress::new(self.global.progress_bar, self.global.silent, self.global.no_progress_meter, to_stdout);
        let mut trailers = None;
        let mut received: u64 = 0;
        let mut checked_binary = !to_stdout || self.global.trace.is_some();
        let mut window = SpeedWindow::of(operation);
        let began = Instant::now();
        let body_wanted = !operation.no_body;
        let undecodable = Transfer::unknown_coding(&response).filter(|_| operation.compressed && !operation.raw);
        let mut failed: Option<Failure> = None;
        loop {
            let piece = match SpeedWindow::during(&mut window, || received, Body::next_piece(&mut response.body, &mut trailers)).await {
                Ok(Ok(Some(piece))) => piece,
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    failed = Some(Transfer::broken(error, received, total));
                    break;
                }
                Err(slow) => {
                    failed = Some(slow);
                    break;
                }
            };
            received += piece.len() as u64;
            self.info.size_download = received;
            if let Some(coding) = &undecodable {
                failed = Some(Failure::new(Failure::BAD_CONTENT_ENCODING, format!("Unrecognized content encoding type: {}", coding)));
                break;
            }
            if self.session.trace.active() {
                self.session.trace.event(TraceEvent::DataIn, &piece, self.spec.number, None);
            }
            if let Some(maximum) = operation.max_filesize
                && received > maximum
            {
                failed =
                    Some(Failure::new(Failure::FILESIZE_EXCEEDED, format!("Exceeded the maximum allowed file size ({}) with {} bytes", maximum, received)));
                break;
            }
            if !checked_binary {
                checked_binary = true;
                if std::io::IsTerminal::is_terminal(&std::io::stdout()) && piece.contains(&0) {
                    crate::report::Report::warn(
                        "Binary output can mess up your terminal. Use \"--output -\" to tell curl to output it to your terminal anyway, or consider \"--output <FILE>\" to save to a file.",
                    );
                    failed = Some(Failure::new(Failure::WRITE_ERROR, "Failure writing output to destination"));
                    break;
                }
            }
            if body_wanted {
                let wrote = out.write(&piece);
                // Noted at once: --max-time may end this at any wait.
                if self.written.is_none() {
                    self.written = out.opened();
                    self.info.filename_effective = out.name().map(str::to_string);
                }
                if let Err(failure) = wrote {
                    failed = Some(failure);
                    break;
                }
                if !operation.buffer {
                    out.flush();
                }
            }
            self.info.size_delivered += piece.len() as u64;
            progress.update(received, total, self.info.size_upload, false);
            if let Some(rate) = operation.limit_rate
                && rate > 0
            {
                let expected = Duration::from_secs_f64(received as f64 / rate as f64);
                let elapsed = began.elapsed();
                if expected > elapsed {
                    tokio::time::sleep(expected - elapsed).await;
                }
            }
            if let Some(window) = &mut window
                && let Err(slow) = window.check(received)
            {
                failed = Some(slow);
                break;
            }
        }
        progress.update(received, total, self.info.size_upload, true);
        out.flush();

        if failed.is_none()
            && let Some(total) = total
            && received < total
            && !operation.ignore_content_length
            && !operation.no_body
            && response.compression.is_none()
        {
            failed = Some(Failure::new(Failure::PARTIAL_FILE, format!("end of response with {} bytes missing", total - received)));
        }

        if let Some(failure) = failed {
            return Err(failure);
        }

        // An empty document makes an empty file; a 304 says the one there
        // is still good.
        if out.opened().is_none() && status != 304 {
            out.create()?;
            self.written = out.opened();
            self.info.filename_effective = out.name().map(str::to_string);
        }

        if operation.remote_time
            && let (Some(opened), Some(modified)) = (out.opened(), response.headers.get("last-modified").and_then(crate::dates::Dates::parse))
            && let Ok(file) = std::fs::OpenOptions::new().write(true).open(&opened.name)
        {
            let _ = file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(modified.max(0) as u64));
        }
        if operation.xattr
            && let Some(Opened { name, .. }) = out.opened()
        {
            crate::xattr::XAttr::write(&name, "user.xdg.origin.url", &address.url());
            if let Some(content_type) = &self.info.content_type {
                crate::xattr::XAttr::write(&name, "user.mime_type", content_type);
            }
        }
        self.info.time_posttransfer = self.started.elapsed().as_secs_f64();
        self.conclude(&response, connection, route).await?;
        outcome(refused)
    }

    /// `Retry-After` in a response, as a delay (RFC 9110 §10.2.3).
    fn retry_after(response: &Message) -> Duration {
        let Some(value) = response.headers.get("retry-after") else { return Duration::ZERO };
        if let Ok(seconds) = value.trim().parse::<u64>() {
            return Duration::from_secs(seconds.min(Session::MAX_RETRY_AFTER));
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_secs() as i64).unwrap_or(0);
        crate::dates::Dates::parse(value).map_or(Duration::ZERO, |at| Duration::from_secs((at - now).clamp(0, Session::MAX_RETRY_AFTER as i64) as u64))
    }
}
