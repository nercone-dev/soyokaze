//! Cross-origin resource sharing (the Fetch standard's CORS protocol).

use soyokaze::{Headers, Method, Response};

use crate::compression::Vary;
use crate::config::CORSSection;

/// The CORS policy of a route.
#[derive(Debug, Clone, PartialEq)]
pub struct CORS {
    /// Origins allowed, exactly as browsers send them; empty with `any`.
    pub origins: Vec<String>,
    /// Whether every origin is allowed (`"*"`).
    pub any: bool,
    /// Methods allowed.
    pub methods: Vec<String>,
    /// Request fields allowed, lowercased.
    pub headers: Vec<String>,
    /// Response fields exposed.
    pub expose: Vec<String>,
    /// Whether credentials are allowed.
    pub credentials: bool,
    /// Seconds a preflight may be cached.
    pub max_age: Option<u64>,
}

impl CORS {
    /// The policy a section configures.
    ///
    /// # Errors
    ///
    /// Returns a message for `"*"` together with credentials, which the
    /// Fetch standard forbids browsers to honor, or a malformed entry.
    pub fn from_section(section: &CORSSection) -> Result<Self, String> {
        let any = section.origins.iter().any(|origin| origin == "*");
        if any && section.credentials {
            return Err("origins = [\"*\"] cannot be combined with credentials = true; list the origins".into());
        }
        if section.origins.is_empty() {
            return Err("origins lists nothing".into());
        }
        for method in &section.methods {
            method.parse::<Method>().map_err(|_| format!("{method:?} is not a method"))?;
        }
        for name in section.headers.iter().chain(&section.expose) {
            if !crate::headers::HeaderRules::is_token(name) {
                return Err(format!("{name:?} is not a field name"));
            }
        }
        Ok(Self {
            origins: if any { Vec::new() } else { section.origins.clone() },
            any,
            methods: section.methods.clone(),
            headers: section.headers.iter().map(|name| name.to_ascii_lowercase()).collect(),
            expose: section.expose.clone(),
            credentials: section.credentials,
            max_age: section.max_age.map(|age| age.0 as u64),
        })
    }

    /// The `Origin` a request carries, when it carries exactly one.
    pub fn origin(headers: &Headers) -> Option<&str> {
        let mut values = headers.get_all("origin");
        match (values.next(), values.next()) {
            (Some(origin), None) => Some(origin.trim()),
            _ => None,
        }
    }

    /// Whether `origin` is allowed.
    pub fn allows(&self, origin: &str) -> bool {
        self.any || self.origins.iter().any(|allowed| allowed == origin)
    }

    /// Whether a request is a preflight: `OPTIONS` with `Origin` and
    /// `Access-Control-Request-Method`.
    pub fn is_preflight(method: Method, headers: &Headers) -> bool {
        method == Method::OPTIONS && headers.contains("origin") && headers.contains("access-control-request-method")
    }

    /// The answer to a preflight. An origin, method or field that is not
    /// allowed gets a `204` without the CORS fields, which the browser reads
    /// as a refusal.
    pub fn preflight(&self, headers: &Headers) -> Response {
        let mut response = Response::new(204);
        Vary::add(&mut response.headers, "origin");
        Vary::add(&mut response.headers, "access-control-request-method");
        Vary::add(&mut response.headers, "access-control-request-headers");

        let Some(origin) = Self::origin(headers).filter(|origin| self.allows(origin)) else {
            return response;
        };
        let method = headers.get("access-control-request-method").unwrap_or("").trim();
        if !self.methods.iter().any(|allowed| allowed == method) {
            return response;
        }
        let requested: Vec<String> = headers
            .get_all("access-control-request-headers")
            .flat_map(|value| value.split(','))
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        if !requested.iter().all(|name| self.headers.contains(name)) {
            return response;
        }

        self.allow_origin(&mut response.headers, origin);
        response.headers.set("access-control-allow-methods", self.methods.join(", "));
        if !requested.is_empty() {
            response.headers.set("access-control-allow-headers", requested.join(", "));
        }
        if let Some(age) = self.max_age {
            response.headers.set("access-control-max-age", age.to_string());
        }
        response
    }

    /// Adds the CORS fields to the response to an actual (not preflight)
    /// request from an allowed origin; adds `Vary: Origin` either way when
    /// the answer depends on the origin.
    pub fn apply(&self, request: &Headers, response: &mut Headers) {
        if !self.any || self.credentials {
            Vary::add(response, "origin");
        }
        let Some(origin) = Self::origin(request).filter(|origin| self.allows(origin)) else {
            return;
        };
        self.allow_origin(response, origin);
        if !self.expose.is_empty() {
            response.set("access-control-expose-headers", self.expose.join(", "));
        }
    }

    /// `Access-Control-Allow-Origin` (and `-Credentials`) for `origin`.
    pub fn allow_origin(&self, headers: &mut Headers, origin: &str) {
        match self.any {
            true => headers.set("access-control-allow-origin", "*"),
            false => headers.set("access-control-allow-origin", origin.to_owned()),
        }
        if self.credentials {
            headers.set("access-control-allow-credentials", "true");
        }
    }
}
