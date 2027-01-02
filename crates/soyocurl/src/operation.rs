//! What a command line asks for: the settings that apply to the whole run
//! ([`Global`]) and those of each operation, the URLs between two `--next`
//! ([`Operation`]).
//!
//! [`Invocation`] is the [`ParameterSink`] the parser feeds: it applies each
//! option the way curl's `opt_bool`, `opt_none`, `opt_string`, `opt_file`,
//! `opt_secs` and `opt_unum` do, and refuses what curl refuses.

use crate::numbers::Numbers;
use crate::options::{OptionID, OptionSpec};
use crate::parameters::{ConfigFile, ParameterError, ParameterSink};
use crate::report::Report;
use crate::variables::Variables;

/// How `--trace` and `--trace-ascii` dump the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceKind {
    /// `--trace`: hex and text.
    Binary,
    /// `--trace-ascii`: text only.
    ASCII,
}

/// The settings that apply to every operation.
#[derive(Clone, Debug, Default)]
pub struct Global {
    /// `-v`, `--verbose`.
    pub verbose: bool,
    /// `--trace` or `--trace-ascii`: where, and how.
    pub trace: Option<(String, TraceKind)>,
    /// `--trace-time`.
    pub trace_time: bool,
    /// `--trace-ids`.
    pub trace_ids: bool,
    /// `--trace-config`.
    pub trace_config: Vec<String>,
    /// `-s`, `--silent`.
    pub silent: bool,
    /// `-S`, `--show-error`.
    pub show_error: bool,
    /// `-#`, `--progress-bar`.
    pub progress_bar: bool,
    /// `--no-progress-meter`.
    pub no_progress_meter: bool,
    /// `--styled-output` (on unless turned off).
    pub unstyled: bool,
    /// `--stderr`.
    pub stderr: Option<String>,
    /// `-Z`, `--parallel`.
    pub parallel: bool,
    /// `--parallel-max`; 50 by default, at most 300.
    pub parallel_max: usize,
    /// `--parallel-max-host`; 0 for no limit.
    pub parallel_host: usize,
    /// `--parallel-immediate`.
    pub parallel_immediate: bool,
    /// `--fail-early`.
    pub fail_early: bool,
}

/// Which request method the options have settled on (curl's `HttpReq`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RequestKind {
    /// Nothing chose one.
    #[default]
    Unspecified,
    /// `-G`.
    Get,
    /// `-I`.
    Head,
    /// `-F`.
    MultipartPost,
    /// `-d` and its relatives.
    Post,
    /// `-T`.
    Put,
}

impl RequestKind {
    /// The option that chose it, as curl names it in its warning.
    pub fn description(self) -> &'static str {
        match self {
            RequestKind::Unspecified => "",
            RequestKind::Get => "GET (-G, --get)",
            RequestKind::Head => "HEAD (-I, --head)",
            RequestKind::MultipartPost => "multipart formpost (-F, --form)",
            RequestKind::Post => "POST (-d, --data)",
            RequestKind::Put => "PUT (-T, --upload-file)",
        }
    }
}

/// One URL and what goes with it: its output, its upload (curl's
/// `struct getout`). `-o`, `-O` and `-T` each fill the first entry they
/// have not filled yet, so they pair with the URLs in order.
#[derive(Clone, Debug, Default)]
pub struct Target {
    /// The URL.
    pub url: Option<String>,
    /// From `--url @file`: not globbed.
    pub noglob: bool,
    /// `-o FILE`.
    pub output: Option<String>,
    /// `-O`: the name is taken from the URL.
    pub remote_name: bool,
    /// `--out-null`.
    pub out_null: bool,
    /// Whether `-o`, `-O` or `--out-null` was given for it.
    pub output_set: bool,
    /// `-T FILE`.
    pub upload: Option<String>,
    /// Whether `-T` was given for it.
    pub upload_set: bool,
}

/// `--fail` and `--fail-with-body`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FailMode {
    /// A 4xx or 5xx is a success.
    #[default]
    None,
    /// `--fail`: exit 22 and drop the body.
    WithoutBody,
    /// `--fail-with-body`: exit 22 and keep the body.
    WithBody,
}

/// `--location` and `--follow`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FollowMode {
    /// Redirects are returned as they are.
    #[default]
    None,
    /// `-L`: follow, rewriting the method as curl does.
    All,
    /// `--follow`: follow, keeping the method as the status code says.
    ObeyCode,
}

/// The time condition `-z` sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeCondition {
    /// `If-Modified-Since`.
    ModifiedSince(i64),
    /// `If-Unmodified-Since` (`-z -DATE`).
    UnmodifiedSince(i64),
    /// Exactly that `Last-Modified` (`-z =DATE`): curl sends nothing and
    /// discards a differing response.
    LastModified(i64),
}

/// The HTTP version options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HTTPChoice {
    /// What the URL's scheme gets by default: HTTP/2 or 1.1 over TLS by
    /// ALPN, HTTP/1.1 in the clear.
    #[default]
    Default,
    /// `-0`.
    V1_0,
    /// `--http1.1`.
    V1_1,
    /// `--http2`.
    V2,
    /// `--http2-prior-knowledge`.
    V2PriorKnowledge,
    /// `--http3`: try HTTP/3, fall back.
    V3,
    /// `--http3-only`.
    V3Only,
}

/// The kind of proxy the options named.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyKind {
    /// `-x`: the scheme in the proxy URL decides, HTTP by default.
    #[default]
    HTTP,
    /// `--proxy1.0`.
    HTTP1_0,
    /// `--socks4`.
    SOCKS4,
    /// `--socks4a`.
    SOCKS4A,
    /// `--socks5`.
    SOCKS5,
    /// `--socks5-hostname`.
    SOCKS5Hostname,
}

/// The authentication methods `--basic`, `--digest` and friends allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthMethods {
    /// Basic (RFC 7617).
    pub basic: bool,
    /// Digest (RFC 7616).
    pub digest: bool,
    /// `--anyauth`: whatever the server offers that is supported.
    pub any: bool,
    /// Bearer (`--oauth2-bearer`).
    pub bearer: bool,
    /// AWS Signature Version 4 (`--aws-sigv4`).
    pub aws_sigv4: bool,
}

impl Default for AuthMethods {
    fn default() -> Self {
        AuthMethods { basic: true, digest: false, any: false, bearer: false, aws_sigv4: false }
    }
}

/// One `-F` or `--form-string` argument, read when the request is built.
#[derive(Clone, Debug)]
pub struct FormArgument {
    /// The argument.
    pub text: String,
    /// `--form-string`: no `@`, `<` or `;type=` processing.
    pub literal: bool,
}

/// The settings of one operation.
#[derive(Clone, Debug)]
pub struct Operation {
    /// The URLs, outputs and uploads, paired.
    pub targets: Vec<Target>,
    /// `-X`.
    pub custom_request: Option<String>,
    /// What the options chose.
    pub request: RequestKind,
    /// The first two options that chose different methods, settled once all
    /// have been read ([`Operation::settle`]).
    pub conflict: Option<(RequestKind, RequestKind)>,
    /// `-G`: the data goes in the query.
    pub use_get: bool,
    /// `-I` sets this with `request`: no body is read.
    pub no_body: bool,
    /// `-H`.
    pub headers: Vec<String>,
    /// `--proxy-header`.
    pub proxy_headers: Vec<String>,
    /// The `-d` family, joined with `&` as curl joins them.
    pub post_data: Option<Vec<u8>>,
    /// `--json` was used.
    pub json: bool,
    /// `-F` and `--form-string`.
    pub form: Vec<FormArgument>,
    /// `--form-escape`.
    pub form_escape: bool,
    /// `--url-query`.
    pub query: Option<String>,
    /// `-i`, `--show-headers`.
    pub show_headers: bool,
    /// `-u`.
    pub user: Option<String>,
    /// The authentication methods allowed.
    pub auth: AuthMethods,
    /// `--oauth2-bearer`.
    pub bearer: Option<String>,
    /// `--aws-sigv4`.
    pub aws_sigv4: Option<String>,
    /// `-A`.
    pub user_agent: Option<String>,
    /// `-e`, without `;auto`.
    pub referer: Option<String>,
    /// `-e ...;auto`.
    pub auto_referer: bool,
    /// `-b` strings with `=`.
    pub cookies: Vec<String>,
    /// `-b` file names.
    pub cookie_files: Vec<String>,
    /// `-c`.
    pub cookie_jar: Option<String>,
    /// `-j`.
    pub junk_session_cookies: bool,
    /// `-L` or `--follow`.
    pub follow: FollowMode,
    /// `--location-trusted`.
    pub location_trusted: bool,
    /// `--max-redirs`; -1 for no limit.
    pub max_redirects: i64,
    /// `--post301`, `--post302`, `--post303`.
    pub post301: bool,
    /// See `post301`.
    pub post302: bool,
    /// See `post301`.
    pub post303: bool,
    /// `-f`, `--fail-with-body`.
    pub fail: FailMode,
    /// `--remote-name-all`.
    pub remote_name_all: bool,
    /// `--output-dir`.
    pub output_dir: Option<String>,
    /// `--create-dirs`.
    pub create_dirs: bool,
    /// `--create-file-mode`.
    pub create_file_mode: u32,
    /// `--clobber` (`Some(true)`) or `--no-clobber` (`Some(false)`); `None`
    /// overwrites, except a name taken from `Content-Disposition` (`-J`).
    pub clobber: Option<bool>,
    /// `--skip-existing`.
    pub skip_existing: bool,
    /// `--remove-on-error`.
    pub remove_on_error: bool,
    /// `-J`.
    pub remote_header_name: bool,
    /// `-R`.
    pub remote_time: bool,
    /// `--xattr`.
    pub xattr: bool,
    /// `-D`.
    pub dump_header: Option<String>,
    /// `-w`.
    pub write_out: Option<String>,
    /// `--connect-timeout`, in milliseconds.
    pub connect_timeout: Option<u64>,
    /// `-m`, in milliseconds.
    pub max_time: Option<u64>,
    /// `--expect100-timeout`, in milliseconds.
    pub expect100_timeout: Option<u64>,
    /// `--retry`.
    pub retry: u64,
    /// `--retry-delay`, in milliseconds.
    pub retry_delay: Option<u64>,
    /// `--retry-max-time`, in milliseconds.
    pub retry_max_time: Option<u64>,
    /// `--retry-all-errors`.
    pub retry_all_errors: bool,
    /// `--retry-connrefused`.
    pub retry_connrefused: bool,
    /// `-k`.
    pub insecure: bool,
    /// `--cacert`.
    pub cacert: Option<String>,
    /// `--capath`.
    pub capath: Option<String>,
    /// `--ca-native`.
    pub ca_native: bool,
    /// `-E` certificate.
    pub cert: Option<String>,
    /// `--cert-type`.
    pub cert_type: Option<String>,
    /// `--key`.
    pub key: Option<String>,
    /// `--key-type`.
    pub key_type: Option<String>,
    /// `--pass`, or the password after `:` in `-E`.
    pub key_password: Option<String>,
    /// `--ciphers`.
    pub ciphers: Option<String>,
    /// `--tls13-ciphers`.
    pub tls13_ciphers: Option<String>,
    /// `--curves`.
    pub curves: Option<String>,
    /// `--sigalgs`.
    pub signature_algorithms: Option<String>,
    /// The lowest TLS version: 1 for 1.0 up to 4 for 1.3; 0 for the default.
    pub tls_min: u8,
    /// `--tls-max`, the same numbering; 0 for no maximum.
    pub tls_max: u8,
    /// `--pinnedpubkey`.
    pub pinned_public_key: Option<String>,
    /// `--cert-status`.
    pub cert_status: bool,
    /// `--crlfile`.
    pub crlfile: Option<String>,
    /// `--ech`.
    pub ech: Option<String>,
    /// `--no-alpn`.
    pub no_alpn: bool,
    /// `--no-sessionid`.
    pub no_session_id: bool,
    /// `--tls-earlydata`.
    pub tls_early_data: bool,
    /// The HTTP version options.
    pub http: HTTPChoice,
    /// `--http0.9`.
    pub http09: bool,
    /// `--compressed`.
    pub compressed: bool,
    /// `--tr-encoding`.
    pub transfer_encoding: bool,
    /// `--raw`.
    pub raw: bool,
    /// `--ignore-content-length`.
    pub ignore_content_length: bool,
    /// `-r`.
    pub range: Option<String>,
    /// `-C OFFSET`; `None` with `resume_current` for `-C -`.
    pub resume_from: Option<u64>,
    /// `-C -`.
    pub resume_current: bool,
    /// Whether `-C` was given.
    pub resume: bool,
    /// `-z`.
    pub time_condition: Option<TimeCondition>,
    /// `--limit-rate`, octets per second.
    pub limit_rate: Option<u64>,
    /// `--max-filesize`.
    pub max_filesize: Option<u64>,
    /// `-Y`.
    pub speed_limit: u64,
    /// `-y`, seconds.
    pub speed_time: u64,
    /// `-x` and the SOCKS options.
    pub proxy: Option<String>,
    /// What kind of proxy.
    pub proxy_kind: ProxyKind,
    /// `--noproxy`.
    pub noproxy: Option<String>,
    /// `-p`.
    pub proxy_tunnel: bool,
    /// `-U`.
    pub proxy_user: Option<String>,
    /// `--proxy-basic` (on unless turned off).
    pub proxy_basic: bool,
    /// `--proxy-insecure`.
    pub proxy_insecure: bool,
    /// `--proxy-cacert`.
    pub proxy_cacert: Option<String>,
    /// `--proxy-capath`.
    pub proxy_capath: Option<String>,
    /// `--proxy-ca-native`.
    pub proxy_ca_native: bool,
    /// `--proxy-cert`.
    pub proxy_cert: Option<String>,
    /// `--proxy-key`.
    pub proxy_key: Option<String>,
    /// `--proxy-pass`.
    pub proxy_key_password: Option<String>,
    /// `--proxy-cert-type`.
    pub proxy_cert_type: Option<String>,
    /// `--proxy-key-type`.
    pub proxy_key_type: Option<String>,
    /// `--proxy-ciphers`.
    pub proxy_ciphers: Option<String>,
    /// `--proxy-tls13-ciphers`.
    pub proxy_tls13_ciphers: Option<String>,
    /// `--proxy-pinnedpubkey`.
    pub proxy_pinned_public_key: Option<String>,
    /// `--proxy-crlfile`.
    pub proxy_crlfile: Option<String>,
    /// `--proxy-tlsv1`.
    pub proxy_tls_min: u8,
    /// `--proxy-http2`.
    pub proxy_http2: bool,
    /// `--suppress-connect-headers`.
    pub suppress_connect_headers: bool,
    /// `--resolve`.
    pub resolve: Vec<String>,
    /// `--connect-to`.
    pub connect_to: Vec<String>,
    /// `-4` or `-6`.
    pub ip_version: Option<u8>,
    /// `--interface`.
    pub interface: Option<String>,
    /// `--local-port`.
    pub local_port: Option<(u16, u16)>,
    /// `--unix-socket`.
    pub unix_socket: Option<String>,
    /// `--abstract-unix-socket`.
    pub abstract_unix_socket: bool,
    /// `--no-keepalive` turns it off.
    pub keepalive: bool,
    /// `--keepalive-time`, seconds.
    pub keepalive_time: Option<u64>,
    /// `--keepalive-cnt`.
    pub keepalive_count: Option<u64>,
    /// `--tcp-nodelay` (on by default, as in curl).
    pub tcp_nodelay: bool,
    /// `--tcp-fastopen`.
    pub tcp_fastopen: bool,
    /// `--mptcp`.
    pub mptcp: bool,
    /// `--ip-tos`.
    pub ip_tos: Option<u8>,
    /// `--vlan-priority`.
    pub vlan_priority: Option<u8>,
    /// `--happy-eyeballs-timeout-ms`.
    pub happy_eyeballs_timeout: Option<u64>,
    /// `--doh-url`.
    pub doh_url: Option<String>,
    /// `--doh-insecure`.
    pub doh_insecure: bool,
    /// `-n`.
    pub netrc: bool,
    /// `--netrc-optional`.
    pub netrc_optional: bool,
    /// `--netrc-file`.
    pub netrc_file: Option<String>,
    /// `--proto`.
    pub proto: Option<String>,
    /// `--proto-redir`.
    pub proto_redir: Option<String>,
    /// `--proto-default`.
    pub proto_default: Option<String>,
    /// `--path-as-is`.
    pub path_as_is: bool,
    /// `--request-target`.
    pub request_target: Option<String>,
    /// `--disallow-username-in-url`.
    pub disallow_username_in_url: bool,
    /// `-g`.
    pub globoff: bool,
    /// `--hsts`.
    pub hsts: Option<String>,
    /// `--alt-svc`.
    pub alt_svc: Option<String>,
    /// `--etag-compare`.
    pub etag_compare: Option<String>,
    /// `--etag-save`.
    pub etag_save: Option<String>,
    /// `--haproxy-protocol`.
    pub haproxy_protocol: bool,
    /// `--haproxy-clientip`.
    pub haproxy_client_ip: Option<String>,
    /// `--ipfs-gateway`.
    pub ipfs_gateway: Option<String>,
    /// `--no-buffer` turns it off.
    pub buffer: bool,
    /// `--rate`, as the least time between transfers, in milliseconds.
    pub rate: Option<u64>,
    /// `-B`.
    pub use_ascii: bool,
    /// `--crlf`.
    pub crlf: bool,
    /// `-a`.
    pub append: bool,
    /// `-l`.
    pub list_only: bool,
    /// `--upload-flags`.
    pub upload_flags: Option<String>,
    /// Options that only matter for protocols other than HTTP (FTP, mail,
    /// SSH, TELNET, TFTP, SASL); kept so the command line is accepted, and
    /// without effect on an HTTP transfer, as in curl.
    pub other_protocols: Vec<(OptionID, Option<String>)>,
}

impl Default for Operation {
    fn default() -> Self {
        Operation {
            targets: Vec::new(),
            custom_request: None,
            request: RequestKind::Unspecified,
            conflict: None,
            use_get: false,
            no_body: false,
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            post_data: None,
            json: false,
            form: Vec::new(),
            form_escape: false,
            query: None,
            show_headers: false,
            user: None,
            auth: AuthMethods::default(),
            bearer: None,
            aws_sigv4: None,
            user_agent: None,
            referer: None,
            auto_referer: false,
            cookies: Vec::new(),
            cookie_files: Vec::new(),
            cookie_jar: None,
            junk_session_cookies: false,
            follow: FollowMode::None,
            location_trusted: false,
            max_redirects: Operation::MAX_REDIRECTS,
            post301: false,
            post302: false,
            post303: false,
            fail: FailMode::None,
            remote_name_all: false,
            output_dir: None,
            create_dirs: false,
            create_file_mode: 0o644,
            clobber: None,
            skip_existing: false,
            remove_on_error: false,
            remote_header_name: false,
            remote_time: false,
            xattr: false,
            dump_header: None,
            write_out: None,
            connect_timeout: None,
            max_time: None,
            expect100_timeout: None,
            retry: 0,
            retry_delay: None,
            retry_max_time: None,
            retry_all_errors: false,
            retry_connrefused: false,
            insecure: false,
            cacert: None,
            capath: None,
            ca_native: false,
            cert: None,
            cert_type: None,
            key: None,
            key_type: None,
            key_password: None,
            ciphers: None,
            tls13_ciphers: None,
            curves: None,
            signature_algorithms: None,
            tls_min: 0,
            tls_max: 0,
            pinned_public_key: None,
            cert_status: false,
            crlfile: None,
            ech: None,
            no_alpn: false,
            no_session_id: false,
            tls_early_data: false,
            http: HTTPChoice::Default,
            http09: false,
            compressed: false,
            transfer_encoding: false,
            raw: false,
            ignore_content_length: false,
            range: None,
            resume_from: None,
            resume_current: false,
            resume: false,
            time_condition: None,
            limit_rate: None,
            max_filesize: None,
            speed_limit: 0,
            speed_time: 0,
            proxy: None,
            proxy_kind: ProxyKind::HTTP,
            noproxy: None,
            proxy_tunnel: false,
            proxy_user: None,
            proxy_basic: true,
            proxy_insecure: false,
            proxy_cacert: None,
            proxy_capath: None,
            proxy_ca_native: false,
            proxy_cert: None,
            proxy_key: None,
            proxy_key_password: None,
            proxy_cert_type: None,
            proxy_key_type: None,
            proxy_ciphers: None,
            proxy_tls13_ciphers: None,
            proxy_pinned_public_key: None,
            proxy_crlfile: None,
            proxy_tls_min: 0,
            proxy_http2: false,
            suppress_connect_headers: false,
            resolve: Vec::new(),
            connect_to: Vec::new(),
            ip_version: None,
            interface: None,
            local_port: None,
            unix_socket: None,
            abstract_unix_socket: false,
            keepalive: true,
            keepalive_time: None,
            keepalive_count: None,
            tcp_nodelay: true,
            tcp_fastopen: false,
            mptcp: false,
            ip_tos: None,
            vlan_priority: None,
            happy_eyeballs_timeout: None,
            doh_url: None,
            doh_insecure: false,
            netrc: false,
            netrc_optional: false,
            netrc_file: None,
            proto: None,
            proto_redir: None,
            proto_default: None,
            path_as_is: false,
            request_target: None,
            disallow_username_in_url: false,
            globoff: false,
            hsts: None,
            alt_svc: None,
            etag_compare: None,
            etag_save: None,
            haproxy_protocol: false,
            haproxy_client_ip: None,
            ipfs_gateway: None,
            buffer: true,
            rate: None,
            use_ascii: false,
            crlf: false,
            append: false,
            list_only: false,
            upload_flags: None,
            other_protocols: Vec::new(),
        }
    }
}

impl Operation {
    /// curl's default `--max-redirs`.
    pub const MAX_REDIRECTS: i64 = 50;

    /// Records the method an option chose. A second, different one is noted
    /// for [`Operation::settle`].
    pub fn choose(&mut self, kind: RequestKind) {
        if self.request == RequestKind::Unspecified || self.request == kind {
            self.request = kind;
        } else if self.conflict.is_none() {
            self.conflict = Some((kind, self.request));
        }
    }

    /// Refuses two different methods (curl's `SetHTTPrequest`), once every
    /// option has been read: with `-G`, wherever it is given, `-d` chooses
    /// none, since its data goes into the URL of whatever `-I` asks for.
    /// `-T` is a method too, and goes with none of them.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadUse`] when two methods were chosen.
    pub fn settle(&mut self) -> Result<(), ParameterError> {
        let uploads = self.targets.iter().any(|target| target.url.is_some() && target.upload.is_some());
        if uploads && !matches!(self.request, RequestKind::Unspecified | RequestKind::Get) {
            Report::warn(&format!(
                "You can only select one HTTP request method! You asked for both PUT (-T, --upload-file) and {}.",
                self.request.description()
            ));
            return Err(ParameterError::BadUse);
        }
        let Some((later, earlier)) = self.conflict.take() else { return Ok(()) };
        if self.use_get && matches!((later, earlier), (RequestKind::Head, RequestKind::Post) | (RequestKind::Post, RequestKind::Head)) {
            self.request = RequestKind::Head;
            return Ok(());
        }
        Report::warn(&format!("You can only select one HTTP request method! You asked for both {} and {}.", later.description(), earlier.description()));
        Err(ParameterError::BadUse)
    }

    /// Whether any target has a URL.
    pub fn has_url(&self) -> bool {
        self.targets.iter().any(|target| target.url.is_some())
    }

    /// The first target `filled` says is free, created if there is none.
    pub fn free_target(&mut self, filled: impl Fn(&Target) -> bool) -> &mut Target {
        match self.targets.iter().position(|target| !filled(target)) {
            Some(index) => &mut self.targets[index],
            None => {
                self.targets.push(Target::default());
                let last = self.targets.len() - 1;
                &mut self.targets[last]
            }
        }
    }

    /// Adds a URL (curl's `add_url`).
    pub fn add_url(&mut self, url: &str, noglob: bool) {
        let remote_name_all = self.remote_name_all;
        let target = self.free_target(|target| target.url.is_some());
        target.url = Some(url.to_string());
        target.noglob = noglob;
        if remote_name_all && !target.output_set {
            target.remote_name = true;
        }
    }

    /// Adds `-o FILE`, or `--out-null` when `file` is `None`.
    pub fn add_output(&mut self, file: Option<&str>) {
        let target = self.free_target(|target| target.output_set);
        target.output = file.map(str::to_string);
        target.remote_name = false;
        target.output_set = true;
        target.out_null = file.is_none();
    }

    /// Adds `-O` (or `--no-remote-name`).
    pub fn add_remote_name(&mut self, enabled: bool) {
        if !enabled && !self.remote_name_all {
            return;
        }
        let target = self.free_target(|target| target.output_set);
        target.output = None;
        target.remote_name = enabled;
        target.output_set = true;
        target.out_null = false;
    }

    /// Adds `-T FILE`; an empty name uploads nothing.
    pub fn add_upload(&mut self, file: &str) {
        let target = self.free_target(|target| target.upload_set);
        target.upload_set = true;
        target.upload = if file.is_empty() { None } else { Some(file.to_string()) };
    }

    /// Appends one `-d`-family argument to the request body, joined to the
    /// earlier ones with `&` (not for `--json`), as curl's `set_data` does.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`] for a file that cannot be read.
    pub fn add_data(&mut self, id: OptionID, argument: &str) -> Result<(), ParameterError> {
        let content: Vec<u8> = if id == OptionID::DataURLEncode {
            Operation::urlencode_data(argument)?
        } else if let Some(path) = argument.strip_prefix('@').filter(|_| id != OptionID::DataRaw) {
            let octets = Operation::read_source(path)?;
            if id == OptionID::DataBinary || id == OptionID::Json { octets } else { octets.into_iter().filter(|b| *b != b'\r' && *b != b'\n').collect() }
        } else {
            argument.as_bytes().to_vec()
        };
        if id == OptionID::Json {
            self.json = true;
        }
        let data = self.post_data.get_or_insert_with(Vec::new);
        if !data.is_empty() && id != OptionID::Json {
            data.push(b'&');
        }
        data.extend_from_slice(&content);
        Ok(())
    }

    /// Reads a file named after `@`, or standard input for `-`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`], reported, if it cannot be read.
    pub fn read_source(path: &str) -> Result<Vec<u8>, ParameterError> {
        let result = if path == "-" {
            let mut octets = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut octets).map(|_| octets)
        } else {
            std::fs::read(path)
        };
        result.map_err(|_| {
            Report::error(&format!("Failed to open {}", path));
            ParameterError::ReadError
        })
    }

    /// One `--data-urlencode` argument (curl's `data_urlencode`):
    /// `content`, `=content`, `name=content`, `@file` or `name@file`, with
    /// the content percent-encoded and spaces written as `+`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`] for a file that cannot be read.
    pub fn urlencode_data(argument: &str) -> Result<Vec<u8>, ParameterError> {
        let separator = argument.find('=').or_else(|| argument.find('@'));
        let (name, kind, rest) = match separator {
            Some(index) => (&argument[..index], argument.as_bytes()[index], &argument[index + 1..]),
            None => ("", 0u8, argument),
        };
        let content = if kind == b'@' { Operation::read_source(rest)? } else { rest.as_bytes().to_vec() };
        let encoded = Variables::url_escape(&content).replace("%20", "+");
        let mut out = Vec::with_capacity(name.len() + 1 + encoded.len());
        if !name.is_empty() {
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
        }
        out.extend_from_slice(encoded.as_bytes());
        Ok(out)
    }

    /// Reads `-H @file` (one header per line, comments skipped) or one
    /// header.
    ///
    /// # Errors
    ///
    /// [`ParameterError::ReadError`] for a file that cannot be read.
    pub fn header_lines(argument: &str, proxy: bool) -> Result<Vec<String>, ParameterError> {
        if let Some(path) = argument.strip_prefix('@') {
            let octets = Operation::read_source(path)?;
            let text = String::from_utf8(octets).map_err(|_| {
                Report::error(&format!("the headers in {} are not UTF-8", path));
                ParameterError::ReadError
            })?;
            return Ok(text
                .split('\n')
                .map(|line| line.strip_suffix('\r').unwrap_or(line))
                .filter(|line| {
                    let trimmed = line.trim_start_matches([' ', '\t']);
                    !trimmed.is_empty() && !trimmed.starts_with('#')
                })
                .map(str::to_string)
                .collect());
        }
        if !argument.contains(':') && !argument.contains(';') {
            Report::warn(&format!("The provided {} header '{}' does not look like a header?", if proxy { "proxy" } else { "HTTP" }, argument));
        }
        Ok(vec![argument.to_string()])
    }

    /// Splits `-E file:password`, where `\:` is a colon in the file name
    /// (curl's `parse_cert_parameter`). A name starting with `pkcs11:` is
    /// kept whole.
    pub fn split_certificate(argument: &str) -> (String, Option<String>) {
        if argument.starts_with("pkcs11:") {
            return (argument.to_string(), None);
        }
        let mut name = String::with_capacity(argument.len());
        let mut characters = argument.chars().peekable();
        while let Some(c) = characters.next() {
            match c {
                '\\' if matches!(characters.peek(), Some(':') | Some('\\')) => {
                    if let Some(next) = characters.next() {
                        name.push(next);
                    }
                }
                ':' => return (name, Some(characters.collect())),
                other => name.push(other),
            }
        }
        (name, None)
    }

    /// The TLS version number curl's options use (1 = 1.0 … 4 = 1.3) for a
    /// `--tls-max` argument; 0 for `default`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadUse`] for anything else.
    pub fn tls_max(text: &str) -> Result<u8, ParameterError> {
        match text {
            "default" => Ok(0),
            "1.0" => Ok(1),
            "1.1" => Ok(2),
            "1.2" => Ok(3),
            "1.3" => Ok(4),
            _ => Err(ParameterError::BadUse),
        }
    }

    /// Reads a `--local-port` argument: `PORT` or `FROM-TO`.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadUse`] for a malformed or out-of-range port.
    pub fn local_ports(text: &str) -> Result<(u16, u16), ParameterError> {
        let (low, high) = match text.split_once('-') {
            Some((low, high)) => (low, high),
            None => (text, text),
        };
        let low: u16 = low.trim().parse().map_err(|_| ParameterError::BadUse)?;
        let high: u16 = high.trim().parse().map_err(|_| ParameterError::BadUse)?;
        if high < low {
            return Err(ParameterError::BadUse);
        }
        Ok((low, high))
    }

    /// Reads an `--ip-tos` argument: a name from curl's table or a number
    /// up to 255.
    ///
    /// # Errors
    ///
    /// As [`Numbers::bounded`].
    pub fn ip_tos(text: &str) -> Result<u8, ParameterError> {
        const NAMES: &[(&str, u8)] = &[
            ("AF11", 0x28),
            ("AF12", 0x30),
            ("AF13", 0x38),
            ("AF21", 0x48),
            ("AF22", 0x50),
            ("AF23", 0x58),
            ("AF31", 0x68),
            ("AF32", 0x70),
            ("AF33", 0x78),
            ("AF41", 0x88),
            ("AF42", 0x90),
            ("AF43", 0x98),
            ("CE", 0x03),
            ("CS0", 0x00),
            ("CS1", 0x20),
            ("CS2", 0x40),
            ("CS3", 0x60),
            ("CS4", 0x80),
            ("CS5", 0xa0),
            ("CS6", 0xc0),
            ("CS7", 0xe0),
            ("ECT0", 0x02),
            ("ECT1", 0x01),
            ("EF", 0xb8),
            ("LE", 0x04),
            ("LOWCOST", 0x02),
            ("LOWDELAY", 0x10),
            ("MINCOST", 0x02),
            ("RELIABILITY", 0x04),
            ("THROUGHPUT", 0x08),
        ];
        match NAMES.iter().find(|(name, _)| *name == text) {
            Some((_, value)) => Ok(*value),
            None => Numbers::bounded(text, 0xff),
        }
    }

    /// Reads a `--rate` argument, `N/UNIT` with an optional count before the
    /// unit (`5/s`, `30/2m`), as the least time between two transfers.
    ///
    /// # Errors
    ///
    /// [`ParameterError::BadUse`] for a malformed rate,
    /// [`ParameterError::NumberTooLarge`] for one faster than one per
    /// millisecond.
    pub fn rate(text: &str) -> Result<u64, ParameterError> {
        let (count, unit) = match text.split_once('/') {
            Some((count, unit)) => (count, unit),
            None => (text, "h"),
        };
        let count = Numbers::unsigned(count).map_err(|_| ParameterError::BadUse)?;
        if count == 0 {
            return Err(ParameterError::BadUse);
        }
        let digits = unit.bytes().take_while(u8::is_ascii_digit).count();
        let units: u64 = if digits == 0 { 1 } else { unit[..digits].parse().map_err(|_| ParameterError::BadUse)? };
        let per: u64 = match &unit[digits..] {
            "ms" => 1,
            "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(ParameterError::BadUse),
        };
        let total = units.checked_mul(per).ok_or(ParameterError::NumberTooLarge)?;
        if count > total {
            return Err(ParameterError::NumberTooLarge);
        }
        Ok(total / count)
    }
}

/// The whole command line: global settings, operations and variables.
#[derive(Clone, Debug, Default)]
pub struct Invocation {
    /// The settings for every operation.
    pub global: Global,
    /// The operations, one per `--next`.
    pub operations: Vec<Operation>,
    /// `--variable`.
    pub variables: Variables,
    /// How many `-K` files are being read right now.
    pub config_depth: usize,
}

impl Invocation {
    /// The most parallel transfers (curl's `MAX_PARALLEL`).
    pub const MAX_PARALLEL: usize = 300;
    /// The default number of parallel transfers.
    pub const PARALLEL_DEFAULT: usize = 50;
    /// The most parallel transfers per host (curl's `MAX_PARALLEL_HOST`).
    pub const MAX_PARALLEL_HOST: usize = 65535;

    /// An invocation with one empty operation.
    pub fn new() -> Self {
        Invocation {
            global: Global { parallel_max: Invocation::PARALLEL_DEFAULT, ..Global::default() },
            operations: vec![Operation::default()],
            variables: Variables::new(),
            config_depth: 0,
        }
    }

    /// The operation options apply to now.
    pub fn current(&mut self) -> &mut Operation {
        if self.operations.is_empty() {
            self.operations.push(Operation::default());
        }
        let last = self.operations.len() - 1;
        &mut self.operations[last]
    }

    /// Requires an argument that is not empty (curl's `DENY_BLANK`).
    fn content(argument: Option<String>) -> Result<String, ParameterError> {
        match argument {
            Some(text) if !text.is_empty() => Ok(text),
            _ => Err(ParameterError::BlankString),
        }
    }

    /// Applies an option without an argument.
    fn flag(&mut self, spec: &'static OptionSpec, on: bool) -> Result<(), ParameterError> {
        let id = spec.id;
        let global = &mut self.global;
        match id {
            OptionID::Verbose => {
                global.verbose = on;
                if on && global.trace.is_some() {
                    Report::warn("-v, --verbose overrides an earlier trace option");
                    global.trace = None;
                }
                return Ok(());
            }
            OptionID::TraceTime => {
                global.trace_time = on;
                return Ok(());
            }
            OptionID::TraceIDS => {
                global.trace_ids = on;
                return Ok(());
            }
            OptionID::Silent => {
                global.silent = on;
                Report::configure(global.silent, global.show_error);
                return Ok(());
            }
            OptionID::ShowError => {
                global.show_error = on;
                Report::configure(global.silent, global.show_error);
                return Ok(());
            }
            OptionID::ProgressBar => {
                global.progress_bar = on;
                return Ok(());
            }
            OptionID::ProgressMeter => {
                global.no_progress_meter = !on;
                return Ok(());
            }
            OptionID::StyledOutput => {
                global.unstyled = !on;
                return Ok(());
            }
            OptionID::Parallel => {
                global.parallel = on;
                return Ok(());
            }
            OptionID::ParallelImmediate => {
                global.parallel_immediate = on;
                return Ok(());
            }
            OptionID::FailEarly => {
                global.fail_early = on;
                return Ok(());
            }
            OptionID::Version => return if on { Err(ParameterError::VersionRequested) } else { Ok(()) },
            OptionID::Manual => return if on { Err(ParameterError::ManualRequested) } else { Ok(()) },
            OptionID::DumpCAEmbed => return Err(ParameterError::CAEmbedRequested),
            OptionID::Disable => return Ok(()),
            OptionID::Next => {
                if !self.current().has_url() && self.config_depth > 0 {
                    return Ok(());
                }
                if !self.current().has_url() {
                    Report::error("missing URL before --next");
                    return Err(ParameterError::BadUse);
                }
                self.current().settle()?;
                self.operations.push(Operation::default());
                return Ok(());
            }
            _ => {}
        }
        let operation = self.current();
        match id {
            OptionID::ALPN => operation.no_alpn = !on,
            OptionID::Anyauth => {
                operation.auth = AuthMethods { basic: true, digest: true, any: true, bearer: operation.auth.bearer, aws_sigv4: operation.auth.aws_sigv4 }
            }
            OptionID::Append => operation.append = on,
            OptionID::Basic => operation.auth.basic = on,
            OptionID::Digest => operation.auth.digest = on,
            OptionID::Buffer => operation.buffer = on,
            OptionID::CANative => operation.ca_native = on,
            OptionID::CertStatus => operation.cert_status = on,
            OptionID::Clobber => {
                if operation.resume && !on {
                    Report::error("--continue-at is mutually exclusive with --no-clobber");
                    return Err(ParameterError::BadUse);
                }
                operation.clobber = Some(on);
            }
            OptionID::Compressed => operation.compressed = on,
            OptionID::CreateDirs => operation.create_dirs = on,
            OptionID::Crlf => operation.crlf = on,
            OptionID::DisallowUsernameInURL => operation.disallow_username_in_url = on,
            OptionID::DOHInsecure => operation.doh_insecure = on,
            OptionID::Fail => {
                if on && operation.fail == FailMode::WithBody {
                    Report::warn("--fail deselects --fail-with-body here");
                }
                operation.fail = if on { FailMode::WithoutBody } else { FailMode::None };
            }
            OptionID::FailWithBody => {
                if on && operation.fail == FailMode::WithoutBody {
                    Report::warn("--fail-with-body deselects --fail here");
                }
                operation.fail = if on { FailMode::WithBody } else { FailMode::None };
            }
            OptionID::Location | OptionID::LocationTrusted => {
                if id == OptionID::LocationTrusted {
                    operation.location_trusted = on;
                }
                if operation.follow == FollowMode::ObeyCode {
                    Report::warn("--location overrides --follow");
                }
                operation.follow = if on { FollowMode::All } else { FollowMode::None };
            }
            OptionID::Follow => {
                if operation.follow == FollowMode::All {
                    Report::warn("--follow overrides --location");
                }
                operation.follow = if on { FollowMode::ObeyCode } else { FollowMode::None };
            }
            OptionID::FormEscape => operation.form_escape = on,
            OptionID::Get => operation.use_get = on,
            OptionID::Globoff => operation.globoff = on,
            OptionID::HAProxyProtocol => operation.haproxy_protocol = on,
            OptionID::Head => {
                operation.no_body = on;
                operation.show_headers = on;
                operation.choose(if on { RequestKind::Head } else { RequestKind::Get });
            }
            OptionID::HTTP0_9 => operation.http09 = on,
            OptionID::HTTP1_0 => operation.http = HTTPChoice::V1_0,
            OptionID::HTTP1_1 => operation.http = HTTPChoice::V1_1,
            OptionID::HTTP2 => operation.http = HTTPChoice::V2,
            OptionID::HTTP2PriorKnowledge => operation.http = HTTPChoice::V2PriorKnowledge,
            OptionID::HTTP3 => operation.http = HTTPChoice::V3,
            OptionID::HTTP3Only => operation.http = HTTPChoice::V3Only,
            OptionID::IgnoreContentLength => operation.ignore_content_length = on,
            OptionID::Include | OptionID::ShowHeaders => operation.show_headers = on,
            OptionID::Insecure => operation.insecure = on,
            OptionID::IPv4 => operation.ip_version = Some(4),
            OptionID::IPv6 => operation.ip_version = Some(6),
            OptionID::JunkSessionCookies => operation.junk_session_cookies = on,
            OptionID::Keepalive => operation.keepalive = on,
            OptionID::ListOnly => operation.list_only = on,
            OptionID::MPTCP => operation.mptcp = on,
            OptionID::Negotiate | OptionID::NTLM | OptionID::ProxyNegotiate | OptionID::ProxyNTLM | OptionID::SOCKS5GSSAPI => {
                if on {
                    return Err(ParameterError::Unsupported);
                }
            }
            OptionID::Netrc => operation.netrc = on,
            OptionID::NetrcOptional => operation.netrc_optional = on,
            OptionID::OutNull => operation.add_output(None),
            OptionID::PathAsIs => operation.path_as_is = on,
            OptionID::Post301 => operation.post301 = on,
            OptionID::Post302 => operation.post302 = on,
            OptionID::Post303 => operation.post303 = on,
            // A proxy is only ever answered with Basic; asked for Digest,
            // sending the password in the clear instead will not do.
            OptionID::ProxyAnyauth | OptionID::ProxyDigest | OptionID::DOHCertStatus if on => return Err(ParameterError::Unsupported),
            OptionID::ProxyAnyauth | OptionID::ProxyDigest | OptionID::DOHCertStatus => {}
            OptionID::ProxyBasic => operation.proxy_basic = on,
            OptionID::ProxyCANative => operation.proxy_ca_native = on,
            OptionID::ProxyHTTP2 => operation.proxy_http2 = on,
            OptionID::ProxyHTTP3 => {
                if on {
                    return Err(ParameterError::Unsupported);
                }
            }
            OptionID::ProxyInsecure => operation.proxy_insecure = on,
            OptionID::ProxyTLSv1 => operation.proxy_tls_min = 1,
            OptionID::Proxytunnel => operation.proxy_tunnel = on,
            OptionID::Raw => operation.raw = on,
            OptionID::RemoteHeaderName => {
                operation.remote_header_name = on;
                operation.suppress_connect_headers = on;
            }
            OptionID::RemoteName => operation.add_remote_name(on),
            OptionID::RemoteNameAll => operation.remote_name_all = on,
            OptionID::RemoteTime => operation.remote_time = on,
            OptionID::RemoveOnError => {
                if operation.resume && on {
                    Report::error("--continue-at is mutually exclusive with --remove-on-error");
                    return Err(ParameterError::BadUse);
                }
                operation.remove_on_error = on;
            }
            OptionID::RetryAllErrors => operation.retry_all_errors = on,
            OptionID::RetryConnrefused => operation.retry_connrefused = on,
            OptionID::Sessionid => operation.no_session_id = !on,
            OptionID::SkipExisting => operation.skip_existing = on,
            OptionID::SuppressConnectHeaders => operation.suppress_connect_headers = on,
            OptionID::TCPFastOpen => operation.tcp_fastopen = on,
            OptionID::TCPNoDelay => operation.tcp_nodelay = on,
            OptionID::TLSEarlydata => operation.tls_early_data = on,
            OptionID::TLSv1 | OptionID::TLSv1_0 => operation.tls_min = 1,
            OptionID::TLSv1_1 => operation.tls_min = 2,
            OptionID::TLSv1_2 => operation.tls_min = 3,
            OptionID::TLSv1_3 => operation.tls_min = 4,
            OptionID::TrEncoding => operation.transfer_encoding = on,
            OptionID::UseAscii => operation.use_ascii = on,
            OptionID::Xattr => operation.xattr = on,
            OptionID::SSLAllowBeast
            | OptionID::SSLAutoClientCert
            | OptionID::SSLNoRevoke
            | OptionID::SSLRevokeBestEffort
            | OptionID::ProxySSLAllowBeast
            | OptionID::ProxySSLAutoClientCert => {
                // Schannel and OpenSSL workarounds; BoringSSL has neither
                // knob, and curl ignores them on such backends too.
            }
            OptionID::FalseStart => Report::warn(&format!("--{} is deprecated and has no function anymore", spec.name)),
            OptionID::CompressedSSH
            | OptionID::DisableEPRT
            | OptionID::DisableEPSV
            | OptionID::EPRT
            | OptionID::EPSV
            | OptionID::FTPCreateDirs
            | OptionID::FTPPASV
            | OptionID::FTPPRET
            | OptionID::FTPSkipPASVIP
            | OptionID::FTPSSL
            | OptionID::FTPSSLCCC
            | OptionID::FTPSSLControl
            | OptionID::FTPSSLRequired
            | OptionID::SSL
            | OptionID::SSLRequired
            | OptionID::MailRcptAllowfails
            | OptionID::SASLIR
            | OptionID::SOCKS5Basic
            | OptionID::SOCKS5GSSAPINEC
            | OptionID::TFTPNoOptions => {
                operation.other_protocols.push((id, Some(on.to_string())));
            }
            _ => return Err(ParameterError::OptionUnknown),
        }
        Ok(())
    }

    /// Applies an option with an argument.
    fn argument(&mut self, spec: &'static OptionSpec, text: String, depth: usize) -> Result<(), ParameterError> {
        let id = spec.id;
        match id {
            OptionID::Config => {
                self.config_depth += 1;
                let result = ConfigFile::read(&text, self, depth);
                self.config_depth -= 1;
                return result;
            }
            OptionID::Variable => return self.variables.set(&text),
            OptionID::Stderr => {
                self.global.stderr = Some(text.clone());
                if Report::redirect(&text).is_err() {
                    Report::warn(&format!("Failed to open {}", text));
                }
                return Ok(());
            }
            OptionID::Trace | OptionID::TraceAscii => {
                let kind = if id == OptionID::Trace { TraceKind::Binary } else { TraceKind::ASCII };
                if self.global.trace.as_ref().is_some_and(|(_, earlier)| *earlier != kind) || self.global.verbose {
                    Report::warn(&format!("--{} overrides an earlier trace/verbose option", spec.name));
                }
                self.global.verbose = false;
                self.global.trace = Some((Invocation::content(Some(text))?, kind));
                return Ok(());
            }
            OptionID::TraceConfig => {
                self.global.trace_config.extend(text.split(',').map(|part| part.trim().to_string()));
                return Ok(());
            }
            OptionID::ParallelMax => {
                let value: usize = Numbers::bounded(&text, u64::MAX)?;
                self.global.parallel_max = if value == 0 { Invocation::PARALLEL_DEFAULT } else { value.min(Invocation::MAX_PARALLEL) };
                return Ok(());
            }
            OptionID::ParallelHost => {
                let value: usize = Numbers::bounded(&text, u64::MAX)?;
                self.global.parallel_host = value.min(Invocation::MAX_PARALLEL_HOST);
                return Ok(());
            }
            OptionID::LibCURL => {
                Report::warn("--libcurl option was disabled at build-time");
                return Err(ParameterError::OptionUnknown);
            }
            OptionID::SSLSessions
            | OptionID::HTTPSigAlgorithm
            | OptionID::HTTPSigHeaders
            | OptionID::HTTPSigKey
            | OptionID::HTTPSigKeyID
            | OptionID::DNSInterface
            | OptionID::DNSIPv4Addr
            | OptionID::DNSIPv6Addr
            | OptionID::DNSServers
            | OptionID::Preproxy => {
                return Err(ParameterError::Unsupported);
            }
            OptionID::Engine => {
                return if text == "list" { Err(ParameterError::EnginesRequested) } else { Err(ParameterError::Unsupported) };
            }
            _ => {}
        }
        let operation = self.current();
        match id {
            OptionID::URL => {
                if text.is_empty() {
                    return Err(ParameterError::BlankString);
                }
                if let Some(path) = text.strip_prefix('@') {
                    let octets = Operation::read_source(path)?;
                    for line in String::from_utf8_lossy(&octets).split('\n') {
                        let line = line.strip_suffix('\r').unwrap_or(line);
                        let trimmed = line.trim_start_matches([' ', '\t']);
                        if trimmed.is_empty() || trimmed.starts_with('#') {
                            continue;
                        }
                        operation.add_url(line, true);
                        operation.add_remote_name(true);
                    }
                } else {
                    operation.add_url(&text, false);
                }
            }
            OptionID::Output => operation.add_output(Some(&Invocation::content(Some(text))?)),
            OptionID::UploadFile => operation.add_upload(&text),
            OptionID::Data | OptionID::DataAscii | OptionID::DataBinary | OptionID::DataRaw | OptionID::DataURLEncode | OptionID::Json => {
                operation.add_data(id, &text)?;
                operation.choose(RequestKind::Post);
            }
            OptionID::Form | OptionID::FormString => {
                operation.form.push(FormArgument { text, literal: id == OptionID::FormString });
                operation.choose(RequestKind::MultipartPost);
            }
            OptionID::URLQuery => {
                let encoded = match text.strip_prefix('+') {
                    Some(raw) => raw.to_string(),
                    None => String::from_utf8_lossy(&Operation::urlencode_data(&text)?).into_owned(),
                };
                operation.query = Some(match operation.query.take() {
                    Some(earlier) => format!("{}&{}", earlier, encoded),
                    None => encoded,
                });
            }
            OptionID::Header => {
                let lines = Operation::header_lines(&text, false)?;
                operation.headers.extend(lines);
            }
            OptionID::ProxyHeader => {
                let lines = Operation::header_lines(&text, true)?;
                operation.proxy_headers.extend(lines);
            }
            OptionID::Request => operation.custom_request = Some(Invocation::content(Some(text))?),
            OptionID::RequestTarget => operation.request_target = Some(Invocation::content(Some(text))?),
            OptionID::User => operation.user = Some(text),
            OptionID::OAUTH2Bearer => {
                operation.auth.bearer = true;
                operation.bearer = Some(Invocation::content(Some(text))?);
            }
            OptionID::AWSSigV4 => {
                operation.auth.aws_sigv4 = true;
                operation.aws_sigv4 = Some(text);
            }
            OptionID::UserAgent => operation.user_agent = Some(text),
            OptionID::Referer => {
                let (base, auto) = match text.strip_suffix(";auto") {
                    Some(base) => (base, true),
                    None => (text.as_str(), false),
                };
                operation.auto_referer = auto;
                operation.referer = if base.is_empty() { None } else { Some(base.to_string()) };
            }
            OptionID::Cookie => {
                if text.contains('=') {
                    operation.cookies.push(text);
                } else {
                    operation.cookie_files.push(text);
                }
            }
            OptionID::CookieJar => operation.cookie_jar = Some(Invocation::content(Some(text))?),
            OptionID::MaxRedirects => {
                let value = Numbers::integer(&text)?;
                if value < -1 {
                    return Err(ParameterError::BadNumeric);
                }
                operation.max_redirects = value;
            }
            OptionID::OutputDir => operation.output_dir = Some(Invocation::content(Some(text))?),
            OptionID::CreateFileMode => operation.create_file_mode = Numbers::octal(&text, 0o777)?,
            OptionID::DumpHeader => operation.dump_header = Some(Invocation::content(Some(text))?),
            OptionID::WriteOut => {
                operation.write_out = Some(match text.strip_prefix('@') {
                    Some(path) => String::from_utf8_lossy(&Operation::read_source(path)?).replace(['\r', '\n'], ""),
                    None => text,
                });
            }
            OptionID::ConnectTimeout => operation.connect_timeout = Some(Numbers::milliseconds(&text)?),
            OptionID::MaxTime => operation.max_time = Some(Numbers::milliseconds(&text)?),
            OptionID::Expect100Timeout => operation.expect100_timeout = Some(Numbers::milliseconds(&text)?),
            OptionID::RetryDelay => operation.retry_delay = Some(Numbers::milliseconds(&text)?.min(i32::MAX as u64)),
            OptionID::RetryMaxTime => operation.retry_max_time = Some(Numbers::milliseconds(&text)?),
            OptionID::Retry => operation.retry = Numbers::unsigned(&text)?,
            OptionID::KeepaliveTime => operation.keepalive_time = Some(Numbers::unsigned(&text)?),
            OptionID::KeepaliveCNT => operation.keepalive_count = Some(Numbers::unsigned(&text)?),
            OptionID::HappyEyeballsTimeoutMS => operation.happy_eyeballs_timeout = Some(Numbers::unsigned(&text)?),
            OptionID::SpeedTime => {
                operation.speed_time = Numbers::unsigned(&text)?;
                if operation.speed_limit == 0 {
                    operation.speed_limit = 1;
                }
            }
            OptionID::SpeedLimit => {
                operation.speed_limit = Numbers::unsigned(&text)?;
                if operation.speed_time == 0 {
                    operation.speed_time = 30;
                }
            }
            OptionID::VLANPriority => operation.vlan_priority = Some(Numbers::bounded(&text, 7)?),
            OptionID::CACert => operation.cacert = Some(Invocation::existing(spec, text)?),
            OptionID::CAPath => operation.capath = Some(Invocation::content(Some(text))?),
            OptionID::Cert => {
                let (file, password) = Operation::split_certificate(&text);
                operation.cert = Some(file);
                if password.is_some() {
                    operation.key_password = password;
                }
            }
            OptionID::CertType => operation.cert_type = Some(Invocation::content(Some(text))?),
            OptionID::Key => operation.key = Some(Invocation::content(Some(text))?),
            OptionID::KeyType => operation.key_type = Some(Invocation::content(Some(text))?),
            OptionID::Pass => operation.key_password = Some(Invocation::content(Some(text))?),
            OptionID::Ciphers => operation.ciphers = Some(Invocation::content(Some(text))?),
            OptionID::TLS13Ciphers => operation.tls13_ciphers = Some(Invocation::content(Some(text))?),
            OptionID::Curves => operation.curves = Some(Invocation::content(Some(text))?),
            OptionID::SignatureAlgorithms => operation.signature_algorithms = Some(Invocation::content(Some(text))?),
            OptionID::TLSMax => {
                let value = Operation::tls_max(&text)?;
                if value != 0 && value < operation.tls_min {
                    Report::error("--tls-max set lower than minimum accepted version");
                    return Err(ParameterError::BadUse);
                }
                operation.tls_max = value;
            }
            OptionID::PinnedPubKey => operation.pinned_public_key = Some(Invocation::content(Some(text))?),
            OptionID::CRLFile => operation.crlfile = Some(Invocation::existing(spec, text)?),
            OptionID::ECH => {
                match text.as_str() {
                    "false" => operation.ech = None,
                    // These need the server's ECH configuration from DNS (or,
                    // for GREASE and the outer name, a switch the library does
                    // not have). Passed over, they would send the name they
                    // are meant to hide in the clear.
                    "grease" | "true" | "hard" => return Err(ParameterError::Unsupported),
                    _ if text.starts_with("pn:") => return Err(ParameterError::Unsupported),
                    _ if text.starts_with("ecl:") => operation.ech = Some(text),
                    _ => return Err(ParameterError::BadUse),
                }
            }
            OptionID::Range => {
                if operation.resume {
                    Report::error("--continue-at is mutually exclusive with --range");
                    return Err(ParameterError::BadUse);
                }
                if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
                    Report::warn("A specified range MUST include at least one dash (-). Appending one for you");
                    operation.range = Some(format!("{}-", text));
                } else {
                    if !text.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b',') {
                        Report::warn(
                            "Invalid character is found in given range. A specified range MUST have only digits in 'start'-'stop'. The server's response to this request is uncertain.",
                        );
                    }
                    operation.range = Some(Invocation::content(Some(text))?);
                }
            }
            OptionID::ContinueAt => {
                if operation.range.is_some() {
                    Report::error("--continue-at is mutually exclusive with --range");
                    return Err(ParameterError::BadUse);
                }
                if operation.remove_on_error {
                    Report::error("--continue-at is mutually exclusive with --remove-on-error");
                    return Err(ParameterError::BadUse);
                }
                if operation.clobber == Some(false) {
                    Report::error("--continue-at is mutually exclusive with --no-clobber");
                    return Err(ParameterError::BadUse);
                }
                if text == "-" {
                    operation.resume_current = true;
                    operation.resume_from = None;
                } else {
                    operation.resume_current = false;
                    operation.resume_from = Some(text.parse().map_err(|_| ParameterError::BadNumeric)?);
                }
                operation.resume = true;
            }
            OptionID::TimeCond => operation.time_condition = Invocation::time_condition(&text),
            OptionID::LimitRate => operation.limit_rate = Some(Numbers::size(&text)?),
            OptionID::MaxFilesize => operation.max_filesize = Some(Numbers::size(&text)?).filter(|most| *most > 0),
            OptionID::Rate => operation.rate = Some(Operation::rate(&text)?),
            OptionID::Proxy => {
                operation.proxy = Some(text);
                operation.proxy_kind = ProxyKind::HTTP;
            }
            OptionID::Proxy1_0 => {
                operation.proxy = Some(Invocation::content(Some(text))?);
                operation.proxy_kind = ProxyKind::HTTP1_0;
            }
            OptionID::SOCKS4 | OptionID::SOCKS4A | OptionID::SOCKS5 | OptionID::SOCKS5Hostname => {
                operation.proxy = Some(Invocation::content(Some(text))?);
                operation.proxy_kind = match id {
                    OptionID::SOCKS4 => ProxyKind::SOCKS4,
                    OptionID::SOCKS4A => ProxyKind::SOCKS4A,
                    OptionID::SOCKS5 => ProxyKind::SOCKS5,
                    _ => ProxyKind::SOCKS5Hostname,
                };
            }
            OptionID::Noproxy => operation.noproxy = Some(text),
            OptionID::ProxyUser => operation.proxy_user = Some(text),
            OptionID::ProxyCACert => operation.proxy_cacert = Some(Invocation::existing(spec, text)?),
            OptionID::ProxyCAPath => operation.proxy_capath = Some(Invocation::content(Some(text))?),
            OptionID::ProxyCert => {
                let (file, password) = Operation::split_certificate(&text);
                operation.proxy_cert = Some(file);
                if password.is_some() {
                    operation.proxy_key_password = password;
                }
            }
            OptionID::ProxyKey => operation.proxy_key = Some(text),
            OptionID::ProxyPass => operation.proxy_key_password = Some(text),
            OptionID::ProxyCertType => operation.proxy_cert_type = Some(Invocation::content(Some(text))?),
            OptionID::ProxyKeyType => operation.proxy_key_type = Some(Invocation::content(Some(text))?),
            OptionID::ProxyCiphers => operation.proxy_ciphers = Some(Invocation::content(Some(text))?),
            OptionID::ProxyTLS13Ciphers => operation.proxy_tls13_ciphers = Some(Invocation::content(Some(text))?),
            OptionID::ProxyPinnedPubKey => operation.proxy_pinned_public_key = Some(Invocation::content(Some(text))?),
            OptionID::ProxyCRLFile => operation.proxy_crlfile = Some(Invocation::existing(spec, text)?),
            OptionID::ProxyServiceName | OptionID::SOCKS5GSSAPIService | OptionID::ServiceName | OptionID::Delegation => {
                // Names for GSS-API, which this build does not have; curl
                // keeps them without effect when GSS-API is not used.
                operation.other_protocols.push((id, Some(text)));
            }
            OptionID::Resolve => operation.resolve.push(text),
            OptionID::ConnectTo => operation.connect_to.push(text),
            OptionID::Interface => operation.interface = Some(Invocation::content(Some(text))?),
            OptionID::LocalPort => operation.local_port = Some(Operation::local_ports(&text)?).filter(|(low, _)| *low != 0),
            OptionID::UNIXSocket => {
                operation.abstract_unix_socket = false;
                operation.unix_socket = Some(Invocation::content(Some(text))?);
            }
            OptionID::AbstractUNIXSocket => {
                operation.abstract_unix_socket = true;
                operation.unix_socket = Some(Invocation::content(Some(text))?);
            }
            OptionID::IPTOS => operation.ip_tos = Some(Operation::ip_tos(&text)?),
            OptionID::DOHURL => operation.doh_url = if text.is_empty() { None } else { Some(text) },
            OptionID::NetrcFile => operation.netrc_file = Some(Invocation::existing(spec, text)?),
            OptionID::Proto => {
                Invocation::check_protocols(&text)?;
                operation.proto = Some(text);
            }
            OptionID::ProtoRedir => {
                Invocation::check_protocols(&text).map_err(|_| ParameterError::BadUse)?;
                operation.proto_redir = Some(text);
            }
            OptionID::ProtoDefault => {
                let scheme = Invocation::content(Some(text))?;
                if !crate::protocols::Protocols::known(&scheme) {
                    Report::warn(&format!("unrecognized protocol '{}'", scheme));
                    return Err(ParameterError::UnsupportedProtocol);
                }
                operation.proto_default = Some(scheme);
            }
            OptionID::HSTS => operation.hsts = Some(text),
            OptionID::AltSvc => operation.alt_svc = Some(text),
            OptionID::ETagCompare | OptionID::ETagSave => {
                if operation.targets.iter().filter(|target| target.url.is_some()).count() > 1 {
                    Report::error("The etag options only work on a single URL");
                    return Err(ParameterError::BadUse);
                }
                let file = Invocation::content(Some(text))?;
                if id == OptionID::ETagCompare {
                    operation.etag_compare = Some(file);
                } else {
                    operation.etag_save = Some(file);
                }
            }
            OptionID::HAProxyClientIP => operation.haproxy_client_ip = Some(Invocation::content(Some(text))?),
            OptionID::IPFSGateway => operation.ipfs_gateway = Some(Invocation::content(Some(text))?),
            OptionID::UploadFlags => operation.upload_flags = Some(text),
            OptionID::PUBKEY
            | OptionID::HostPubMD5
            | OptionID::HostPubSHA256
            | OptionID::Knownhosts
            | OptionID::FTPAccount
            | OptionID::FTPAlternativeToUser
            | OptionID::FTPMethod
            | OptionID::FTPPort
            | OptionID::FTPSSLCCCMode
            | OptionID::LoginOptions
            | OptionID::MailAuth
            | OptionID::MailFrom
            | OptionID::MailRcpt
            | OptionID::Quote
            | OptionID::SASLAuthzID
            | OptionID::TelnetOption
            | OptionID::TFTPBlksize => {
                if id == OptionID::HostPubMD5 && text.len() != 32 {
                    return Err(ParameterError::BadUse);
                }
                if id == OptionID::TFTPBlksize {
                    Numbers::unsigned(&text)?;
                }
                operation.other_protocols.push((id, Some(text)));
            }
            _ => return Err(ParameterError::OptionUnknown),
        }
        Ok(())
    }

    /// Requires an argument naming a file that exists (curl's
    /// `existingfile`), refusing one that does not as bad usage.
    fn existing(spec: &OptionSpec, text: String) -> Result<String, ParameterError> {
        let text = Invocation::content(Some(text))?;
        if !std::path::Path::new(&text).exists() {
            Report::error(&format!("The file '{}' provided to --{} does not exist", text, spec.name));
            return Err(ParameterError::BadUse);
        }
        Ok(text)
    }

    /// Checks a `--proto` list: comma-separated names, each optionally
    /// prefixed with `+`, `-` or `=`; `all` stands for every protocol. An
    /// unknown name is warned about and skipped, as curl does.
    ///
    /// # Errors
    ///
    /// None at present; the signature leaves room for curl's.
    pub fn check_protocols(text: &str) -> Result<(), ParameterError> {
        for token in text.split(',').filter(|token| !token.is_empty()) {
            let name = token.trim_start_matches(['+', '-', '=']);
            if !name.eq_ignore_ascii_case("all") && !crate::protocols::Protocols::known(name) {
                Report::warn(&format!("unrecognized protocol '{}'", name));
            }
        }
        Ok(())
    }

    /// Reads a `-z` argument: a date, or the name of a file whose
    /// modification time is the date; `-` before it asks for
    /// `If-Unmodified-Since` and `=` for an exact match. A date that is
    /// neither turns the condition off with a warning.
    pub fn time_condition(text: &str) -> Option<TimeCondition> {
        let (kind, rest) = match text.as_bytes().first() {
            Some(b'+') => (0u8, &text[1..]),
            Some(b'-') => (1u8, &text[1..]),
            Some(b'=') => (2u8, &text[1..]),
            _ => (0u8, text),
        };
        let time = crate::dates::Dates::parse(rest).or_else(|| {
            let modified = std::fs::metadata(rest).and_then(|metadata| metadata.modified()).ok()?;
            Some(modified.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
        });
        match time {
            Some(seconds) => Some(match kind {
                1 => TimeCondition::UnmodifiedSince(seconds),
                2 => TimeCondition::LastModified(seconds),
                _ => TimeCondition::ModifiedSince(seconds),
            }),
            None => {
                Report::warn(
                    "Illegal date format for -z, --time-cond (and not a filename). Disabling time condition. See curl_getdate(3) for valid date syntax.",
                );
                None
            }
        }
    }
}

impl ParameterSink for Invocation {
    fn apply(&mut self, option: &'static OptionSpec, argument: Option<String>, enabled: bool, depth: usize) -> Result<(), ParameterError> {
        match argument {
            Some(text) if option.kind.takes_argument() => self.argument(option, text, depth),
            _ => self.flag(option, enabled),
        }
    }

    fn expand(&self, text: &str) -> Result<Option<String>, ParameterError> {
        self.variables.expand(text)
    }

    fn finish(&mut self) -> Result<(), ParameterError> {
        let operation = self.current();
        operation.settle()?;
        if operation.remote_header_name && operation.resume_current {
            return Err(ParameterError::ContinueAtWithRemoteHeaderName);
        }
        Ok(())
    }
}
