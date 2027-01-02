//! One loaded configuration: everything checked, compiled and ready to
//! answer requests.
//!
//! A [`Generation`] is immutable. A reload builds a whole new one and swaps
//! it in; requests already being answered keep the one they started with,
//! so no request ever sees half of one configuration and half of another.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use soyokaze::{Headers, Method, Response};

use crate::config::{ConfigFile, RequestIDSection, RouteSection, ServerHeader, ServerSection};
use crate::errors::{ConfigError, Place};
use crate::files::StaticFiles;
use crate::listener::ListenerPlan;
use crate::log::{ErrorLog, LogWriter};
use crate::matching::{Glob, PathPattern};
use crate::metrics::{ListenerMetrics, Metrics};
use crate::options::RouteOptions;
use crate::proxy::ProxyRoute;
use crate::template::Template;
use crate::upstream::UpstreamGroup;
use crate::vhost::{HostPattern, VirtualHosts};

/// What a route does.
#[derive(Debug, Clone)]
pub enum Action {
    /// Serves files.
    Files(StaticFiles),
    /// Proxies.
    Proxy(ProxyRoute),
    /// Redirects to the template's target with this status.
    Redirect(u16, Template),
    /// Answers with a fixed response.
    Respond(FixedResponse),
}

/// A fixed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedResponse {
    /// Its status.
    pub status: u16,
    /// Its fields.
    pub headers: Vec<(String, String)>,
    /// Its body.
    pub body: Bytes,
}

impl FixedResponse {
    /// The response a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for a status outside 200 to 599, or a field that
    /// is not valid.
    pub fn from_section(section: &crate::config::RespondSection) -> Result<Self, String> {
        if !(200..600).contains(&section.status) {
            return Err(format!("status {} is not from 200 to 599", section.status));
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        let rules = crate::headers::HeaderRules::from_section(&crate::config::HeaderRulesSection { set: section.headers.clone(), ..Default::default() })?;
        headers.extend(rules.set);
        let content_type = section.content_type.clone().or_else(|| (!section.body.is_empty()).then(|| "text/plain; charset=utf-8".to_owned()));
        if let Some(content_type) = content_type {
            if content_type.bytes().any(|octet| octet < 0x20 || octet == 0x7f) {
                return Err("content_type holds a control character".into());
            }
            headers.retain(|(name, _)| name != "content-type");
            headers.push(("content-type".to_owned(), content_type));
        }
        Ok(Self { status: section.status, headers, body: Bytes::from(section.body.clone()) })
    }

    /// The response.
    pub fn response(&self) -> Response {
        let mut response = Response::new(self.status);
        for (name, value) in &self.headers {
            response.headers.append(name.clone(), value.clone());
        }
        if !self.body.is_empty() {
            response.body = Some(soyokaze::Body::Data(self.body.clone()));
        }
        response
    }
}

/// A route.
#[derive(Debug, Clone)]
pub struct Route {
    /// How it matches paths.
    pub pattern: PathPattern,
    /// The methods it takes; every one when `None`.
    pub methods: Option<Vec<Method>>,
    /// Fields that must be present.
    pub header_present: Vec<String>,
    /// Fields that must have exactly these values.
    pub header_equals: Vec<(String, String)>,
    /// What it does.
    pub action: Action,
    /// Its options, with the server's inherited.
    pub options: RouteOptions,
}

impl Route {
    /// Whether `headers` meet the route's field conditions.
    pub fn headers_match(&self, headers: &Headers) -> bool {
        self.header_present.iter().all(|name| headers.contains(name))
            && self.header_equals.iter().all(|(name, value)| headers.get_all(name).any(|have| have == value))
    }
}

/// What a request's path and method select in a server.
#[derive(Debug)]
pub enum Selection<'a> {
    /// This route.
    Route(&'a Route),
    /// Routes match the path but none takes the method; these are the
    /// methods they take.
    MethodNotAllowed(Vec<Method>),
    /// No route matches.
    NotFound,
}

/// A virtual host.
#[derive(Debug, Clone)]
pub struct Site {
    /// Its routes, as written.
    pub routes: Vec<Route>,
    /// The order they are tried in ([`PathPattern::order`]).
    pub order: Vec<usize>,
    /// Its own options, which apply to the responses no route makes (`404`,
    /// `405`).
    pub options: RouteOptions,
}

impl Site {
    /// The route for `path` (normalized), `method` and `headers`.
    pub fn select(&self, path: &str, method: Method, headers: &Headers) -> Selection<'_> {
        let mut allowed: Vec<Method> = Vec::new();
        for &index in &self.order {
            let route = &self.routes[index];
            if !route.pattern.matches(path) || !route.headers_match(headers) {
                continue;
            }
            match &route.methods {
                None => return Selection::Route(route),
                Some(methods) if methods.contains(&method) => return Selection::Route(route),
                Some(methods) => allowed.extend(methods.iter().filter(|method| !allowed.contains(method)).copied().collect::<Vec<_>>()),
            }
        }
        match allowed.is_empty() {
            true => Selection::NotFound,
            false => Selection::MethodNotAllowed(allowed),
        }
    }
}

/// One listener's virtual hosts and settings.
#[derive(Debug)]
pub struct ListenerSite {
    /// The listener's plan.
    pub plan: ListenerPlan,
    /// Its virtual hosts.
    pub hosts: VirtualHosts<Arc<Site>>,
    /// Its counters.
    pub metrics: Arc<ListenerMetrics>,
}

/// A loaded configuration.
#[derive(Debug)]
pub struct Generation {
    /// The file as it was read.
    pub file: ConfigFile,
    /// The listeners, in the order written.
    pub listeners: Vec<ListenerSite>,
    /// The upstream groups.
    pub upstreams: Vec<Arc<UpstreamGroup>>,
    /// The access log.
    pub access_log: Option<LogWriter>,
    /// The error log.
    pub error_log: ErrorLog,
    /// Whether the access log records query strings.
    pub log_query: bool,
    /// The `Server` field added, if any.
    pub server_header: Option<String>,
    /// Request ID settings.
    pub request_id: RequestIDSection,
    /// The name soyox goes by in `Via`.
    pub via_name: String,
}

impl Generation {
    /// Reads and loads the configuration file at `path`.
    ///
    /// # Errors
    ///
    /// Returns where and why the file cannot be used.
    pub fn load(path: &str, metrics: &Metrics) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|error| ConfigError::file(path, error.to_string()))?;
        Self::parse(path, &text, metrics)
    }

    /// Loads a configuration from its text; `file` names it in errors.
    ///
    /// Everything is checked here: syntax and types, names that refer to
    /// one another, certificates, password files, static roots, error
    /// pages and CA bundles. Nothing is bound and no request is sent.
    ///
    /// # Errors
    ///
    /// Returns the first problem, with where it is.
    pub fn parse(file: &str, text: &str, metrics: &Metrics) -> Result<Self, ConfigError> {
        Self::parse_with(file, text, metrics, true)
    }

    /// Checks the configuration file at `path` as [`Generation::parse`]
    /// does, without opening (or creating) its log files: what
    /// `soyox --check` runs.
    ///
    /// # Errors
    ///
    /// As [`Generation::load`].
    pub fn check(path: &str) -> Result<(), ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|error| ConfigError::file(path, error.to_string()))?;
        Self::parse_with(path, &text, &Metrics::default(), false).map(drop)
    }

    /// [`Generation::parse`], opening the logs only when `open_logs`; the
    /// logs of a generation that does not open them write nothing.
    ///
    /// # Errors
    ///
    /// As [`Generation::parse`].
    pub fn parse_with(file: &str, text: &str, metrics: &Metrics, open_logs: bool) -> Result<Self, ConfigError> {
        let config: ConfigFile = toml::from_str(text).map_err(|error| ConfigError::syntax(file, text, &error))?;
        let root = Place::root(file, text);

        let mut upstreams: HashMap<String, Arc<UpstreamGroup>> = HashMap::new();
        let mut ordered = Vec::new();
        for (index, section) in config.upstreams.iter().enumerate() {
            let place = root.table("upstream", index, section.span().start);
            let group = UpstreamGroup::from_section(section.get_ref()).map_err(|message| place.error(message))?;
            let group = Arc::new(group);
            if upstreams.insert(group.name.clone(), Arc::clone(&group)).is_some() {
                return Err(place.key("name").error(format!("{:?} names two upstreams", group.name)));
            }
            ordered.push(group);
        }

        if config.listeners.is_empty() {
            return Err(root.error("there is no [[listener]], so nothing would be served"));
        }
        let mut plans = Vec::new();
        let mut names = HashSet::new();
        for (index, section) in config.listeners.iter().enumerate() {
            let place = root.table("listener", index, section.span().start);
            let plan = ListenerPlan::from_section(section.get_ref(), &config.global).map_err(|message| place.error(message))?;
            if !names.insert(plan.name.clone()) {
                return Err(place.key("name").error(format!("{:?} names two listeners", plan.name)));
            }
            plans.push(plan);
        }

        let mut hosts: Vec<VirtualHosts<Arc<Site>>> = plans.iter().map(|_| VirtualHosts::new()).collect();
        for (index, section) in config.servers.iter().enumerate() {
            let place = root.table("server", index, section.span().start);
            let server = section.get_ref();
            let site = Arc::new(Self::site(server, &upstreams, &place)?);
            let patterns =
                server.names.iter().map(|name| HostPattern::parse(name)).collect::<Result<Vec<_>, _>>().map_err(|message| place.key("names").error(message))?;
            if patterns.is_empty() && !server.default {
                return Err(place.error("a server needs names, or default = true"));
            }
            for name in &server.listeners {
                if !names.contains(name) {
                    return Err(place.key("listeners").error(format!("there is no listener named {name:?}")));
                }
            }
            for (plan, table) in plans.iter().zip(hosts.iter_mut()) {
                if server.listeners.is_empty() || server.listeners.contains(&plan.name) {
                    table.add(&patterns, server.default, Arc::clone(&site)).map_err(|message| place.error(format!("listener {:?}: {message}", plan.name)))?;
                }
            }
        }

        let log = &config.log;
        LogWriter::check(&log.access).map_err(|message| root.key("log.access").error(message))?;
        LogWriter::check(&log.error).map_err(|message| root.key("log.error").error(message))?;
        let (access_log, error_writer) = match open_logs {
            true => (
                LogWriter::open(&log.access, log.buffer, Arc::clone(&metrics.access_log_dropped)).map_err(|message| root.key("log.access").error(message))?,
                LogWriter::open(&log.error, log.buffer, Arc::clone(&metrics.error_log_dropped)).map_err(|message| root.key("log.error").error(message))?,
            ),
            false => (None, None),
        };

        let server_header = match &config.global.server_header {
            ServerHeader::Off => None,
            ServerHeader::Name(name) if name.is_empty() || name.bytes().any(|octet| octet < 0x20 || octet == 0x7f) => {
                return Err(root.key("global.server_header").error("must be a non-empty value without control characters"));
            }
            ServerHeader::Name(name) => Some(name.clone()),
        };
        let request_id = &config.global.request_id;
        if !crate::headers::HeaderRules::is_token(&request_id.header) {
            return Err(root.key("global.request_id.header").error(format!("{:?} is not a field name", request_id.header)));
        }
        if let Some(metrics) = &config.metrics {
            metrics.address.parse::<std::net::SocketAddr>().map_err(|_| root.key("metrics.address").error("not ip:port"))?;
            if !metrics.path.starts_with('/') {
                return Err(root.key("metrics.path").error("must begin with /"));
            }
        }
        if config.global.shutdown_timeout.0 > 0.0 && config.global.shutdown_timeout.0 < 0.001 {
            return Err(root.key("global.shutdown_timeout").error("too short to mean anything"));
        }

        let listeners = plans
            .into_iter()
            .zip(hosts)
            .map(|(plan, hosts)| {
                let metrics = metrics.listener(&plan.name);
                ListenerSite { plan, hosts, metrics }
            })
            .collect();

        Ok(Self {
            // RFC 9110 §7.6.3: the pseudonym is a token; the product name
            // is used when it is one, and `soyox` otherwise.
            via_name: server_header
                .as_deref()
                .and_then(|name| name.split('/').next())
                .filter(|name| crate::headers::HeaderRules::is_token(name))
                .unwrap_or("soyox")
                .to_owned(),
            listeners,
            upstreams: ordered,
            access_log,
            error_log: ErrorLog::new(error_writer, log.level),
            log_query: log.query,
            server_header,
            request_id: request_id.clone(),
            file: config,
        })
    }

    /// Compiles one virtual host.
    ///
    /// # Errors
    ///
    /// Returns the first route or option that is not usable.
    pub fn site(server: &ServerSection, upstreams: &HashMap<String, Arc<UpstreamGroup>>, place: &Place<'_>) -> Result<Site, ConfigError> {
        let options = RouteOptions::compile(&server.options, None, &place.key("options"))?;
        let mut routes = Vec::with_capacity(server.routes.len());
        for (index, section) in server.routes.iter().enumerate() {
            let place = place.table("route", index, section.span().start);
            routes.push(Self::route(section.get_ref(), &options, upstreams, &place)?);
        }
        let patterns: Vec<&PathPattern> = routes.iter().map(|route| &route.pattern).collect();
        let order = PathPattern::order(&patterns);
        Ok(Site { routes, order, options })
    }

    /// Compiles one route.
    ///
    /// # Errors
    ///
    /// Returns the first key that is not usable.
    pub fn route(
        section: &RouteSection,
        inherited: &RouteOptions,
        upstreams: &HashMap<String, Arc<UpstreamGroup>>,
        place: &Place<'_>,
    ) -> Result<Route, ConfigError> {
        let read = |key: &str, text: &str| PathPattern::read(text, key == "prefix").map_err(|message| place.key(key).error(message));
        let pattern = match (&section.exact, &section.prefix, &section.glob) {
            (Some(path), None, None) if path.starts_with('/') => PathPattern::Exact(read("exact", path)?),
            (None, Some(path), None) if path.starts_with('/') => PathPattern::Prefix(read("prefix", path)?),
            (None, None, Some(pattern)) => PathPattern::Glob(Glob::parse(&read("glob", pattern)?).map_err(|message| place.key("glob").error(message))?),
            (None, None, None) => return Err(place.error("a route needs one of exact, prefix or glob")),
            (Some(_), None, None) | (None, Some(_), None) => return Err(place.error("a route's path must begin with /")),
            _ => return Err(place.error("a route takes only one of exact, prefix and glob")),
        };

        let methods = match &section.methods {
            None => None,
            Some(names) => {
                let mut methods = Vec::new();
                for name in names {
                    let method: Method = name.parse().map_err(|_| place.key("methods").error(format!("{name:?} is not a method")))?;
                    if !methods.contains(&method) {
                        methods.push(method);
                    }
                }
                // RFC 9110 §9.3.2: HEAD is answered wherever GET is.
                if methods.contains(&Method::GET) && !methods.contains(&Method::HEAD) {
                    methods.push(Method::HEAD);
                }
                Some(methods)
            }
        };

        for name in section.header_present.iter().chain(section.header_equals.keys()) {
            if !crate::headers::HeaderRules::is_token(name) {
                return Err(place.error(format!("{name:?} is not a field name")));
            }
        }

        let actions =
            [section.files.is_some(), section.proxy.is_some(), section.redirect.is_some(), section.respond.is_some()].iter().filter(|set| **set).count();
        if actions != 1 {
            return Err(place.error("a route needs exactly one of static, proxy, redirect and respond"));
        }

        let action = if let Some(files) = &section.files {
            Action::Files(StaticFiles::from_section(files).map_err(|message| place.key("static").error(message))?)
        } else if let Some(proxy) = &section.proxy {
            let group =
                upstreams.get(&proxy.upstream).ok_or_else(|| place.key("proxy.upstream").error(format!("there is no upstream named {:?}", proxy.upstream)))?;
            Action::Proxy(ProxyRoute::from_section(proxy, Arc::clone(group)).map_err(|message| place.key("proxy").error(message))?)
        } else if let Some(redirect) = &section.redirect {
            if !matches!(redirect.status, 301 | 302 | 303 | 307 | 308) {
                return Err(place.key("redirect.status").error("must be 301, 302, 303, 307 or 308"));
            }
            let to = Template::parse(&redirect.to).and_then(|to| to.check_field().map(|()| to)).map_err(|message| place.key("redirect.to").error(message))?;
            Action::Redirect(redirect.status, to)
        } else if let Some(respond) = &section.respond {
            Action::Respond(FixedResponse::from_section(respond).map_err(|message| place.key("respond").error(message))?)
        } else {
            return Err(place.error("a route needs an action"));
        };

        let options = RouteOptions::compile(&section.options, Some(inherited), &place.key("options"))?;
        Ok(Route {
            pattern,
            methods,
            header_present: section.header_present.iter().map(|name| name.to_ascii_lowercase()).collect(),
            header_equals: section.header_equals.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.clone())).collect(),
            action,
            options,
        })
    }

    /// Starts what runs in the background: active health checks. Called on
    /// the runtime once the generation is the one in use.
    pub fn start(&self) {
        for group in &self.upstreams {
            group.start_health_checks();
        }
    }

    /// Whether `other` binds the same sockets the same way, so a reload to
    /// it needs no listener to be rebound.
    pub fn same_listeners(&self, other: &ConfigFile) -> bool {
        let ours: Vec<_> = self.file.listeners.iter().map(|section| section.get_ref().binding()).collect();
        let theirs: Vec<_> = other.listeners.iter().map(|section| section.get_ref().binding()).collect();
        ours == theirs
            && self.file.global.limits == other.global.limits
            && self.file.global.connections == other.global.connections
            && self.file.global.workers == other.global.workers
            && self.file.metrics == other.metrics
    }
}
