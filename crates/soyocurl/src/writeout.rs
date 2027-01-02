//! `-w`, `--write-out` (curl's `src/tool_writeout.c`).
//!
//! The format is copied out as it is, except: `%{name}` writes one of the
//! variables below, `%header{name}` a response header's value(s),
//! `%time{format}` the current time in UTC (`strftime`, plus `%f` for
//! microseconds), `%output{file}` or `%output{>>file}` sends what follows to
//! a file, `%{stdout}` and `%{stderr}` choose the stream, `%{onerror}` ends
//! the output unless the transfer failed, `%%` is a percent sign, and `\n`,
//! `\r` and `\t` are escapes.

use std::io::Write;

/// What a finished transfer reports to `-w`.
#[derive(Clone, Debug)]
pub struct TransferInfo {
    /// The URL as given.
    pub url: String,
    /// The URL last fetched (after redirects).
    pub url_effective: String,
    /// Which URL of the command line this is, from 0.
    pub url_number: u64,
    /// The exit code of this transfer.
    pub exit_code: u8,
    /// The error message, if it failed.
    pub error_message: String,
    /// The last response's status code, 0 if none.
    pub response_code: u16,
    /// The CONNECT response's status code, 0 if none.
    pub connect_code: u16,
    /// The HTTP version, as curl writes it (`1.1`, `2`, `3`), or `0`.
    pub http_version: String,
    /// The method of the last request.
    pub method: String,
    /// `Content-Type` of the last response.
    pub content_type: Option<String>,
    /// The file the body was written to.
    pub filename_effective: Option<String>,
    /// `Location` resolved, when not followed.
    pub redirect_url: Option<String>,
    /// The `Referer` sent with the last request.
    pub referer: Option<String>,
    /// The scheme of the last URL, in upper case as curl writes it.
    pub scheme: String,
    /// The address connected to.
    pub remote_ip: String,
    /// The port connected to.
    pub remote_port: u16,
    /// The local address.
    pub local_ip: String,
    /// The local port.
    pub local_port: u16,
    /// Connections made.
    pub num_connects: u64,
    /// Redirects followed.
    pub num_redirects: u64,
    /// Retries made.
    pub num_retries: u64,
    /// Response headers of the last response, in order.
    pub headers: Vec<(String, String)>,
    /// Octets of body received.
    pub size_download: u64,
    /// Octets of body written out (after decoding).
    pub size_delivered: u64,
    /// Octets of response headers received.
    pub size_header: u64,
    /// Octets of request sent (head and body).
    pub size_request: u64,
    /// Octets of body sent.
    pub size_upload: u64,
    /// Seconds until the name was resolved.
    pub time_namelookup: f64,
    /// Seconds until TCP connected.
    pub time_connect: f64,
    /// Seconds until TLS completed.
    pub time_appconnect: f64,
    /// Seconds until the request was about to go out.
    pub time_pretransfer: f64,
    /// Seconds until the first octet of the response.
    pub time_starttransfer: f64,
    /// Seconds in all.
    pub time_total: f64,
    /// Seconds spent in redirects before the last request.
    pub time_redirect: f64,
    /// Seconds from the end of the transfer to the end of the upload.
    pub time_posttransfer: f64,
    /// Whether a proxy was used.
    pub proxy_used: bool,
    /// The certificate verification result (0 is success).
    pub ssl_verify_result: i64,
    /// The proxy's certificate verification result.
    pub proxy_ssl_verify_result: i64,
    /// The transfer's identifier.
    pub transfer_id: u64,
    /// The connection's identifier.
    pub connection_id: u64,
}

impl Default for TransferInfo {
    /// What a transfer that has not begun reports.
    fn default() -> Self {
        TransferInfo {
            url: String::new(),
            url_effective: String::new(),
            url_number: 0,
            exit_code: 0,
            error_message: String::new(),
            response_code: 0,
            connect_code: 0,
            http_version: "0".to_string(),
            method: String::new(),
            content_type: None,
            filename_effective: None,
            redirect_url: None,
            referer: None,
            scheme: String::new(),
            remote_ip: String::new(),
            remote_port: 0,
            local_ip: String::new(),
            local_port: 0,
            num_connects: 0,
            num_redirects: 0,
            num_retries: 0,
            headers: Vec::new(),
            size_download: 0,
            size_delivered: 0,
            size_header: 0,
            size_request: 0,
            size_upload: 0,
            time_namelookup: 0.0,
            time_connect: 0.0,
            time_appconnect: 0.0,
            time_pretransfer: 0.0,
            time_starttransfer: 0.0,
            time_total: 0.0,
            time_redirect: 0.0,
            time_posttransfer: 0.0,
            proxy_used: false,
            ssl_verify_result: 0,
            proxy_ssl_verify_result: 0,
            transfer_id: 0,
            connection_id: 0,
        }
    }
}

/// The `-w` writer.
pub struct WriteOut;

/// The value of a variable.
enum Value {
    Text(String),
    Integer(i64),
    Seconds(f64),
    Absent,
}

impl WriteOut {
    /// Every variable `%{name}` knows, sorted, for `%{json}`.
    pub const VARIABLES: &'static [&'static str] = &[
        "certs",
        "conn_id",
        "content_type",
        "errormsg",
        "exitcode",
        "filename_effective",
        "ftp_entry_path",
        "http_code",
        "http_connect",
        "http_version",
        "local_ip",
        "local_port",
        "method",
        "num_certs",
        "num_connects",
        "num_headers",
        "num_redirects",
        "num_retries",
        "proxy_ssl_verify_result",
        "proxy_used",
        "redirect_url",
        "referer",
        "remote_ip",
        "remote_port",
        "response_code",
        "scheme",
        "size_delivered",
        "size_download",
        "size_header",
        "size_request",
        "size_upload",
        "speed_download",
        "speed_upload",
        "ssl_verify_result",
        "time_appconnect",
        "time_connect",
        "time_namelookup",
        "time_posttransfer",
        "time_pretransfer",
        "time_queue",
        "time_redirect",
        "time_starttransfer",
        "time_total",
        "tls_earlydata",
        "url",
        "url.fragment",
        "url.host",
        "url.options",
        "url.password",
        "url.path",
        "url.port",
        "url.query",
        "url.scheme",
        "url.user",
        "url.zoneid",
        "url_effective",
        "urle.fragment",
        "urle.host",
        "urle.options",
        "urle.password",
        "urle.path",
        "urle.port",
        "urle.query",
        "urle.scheme",
        "urle.user",
        "urle.zoneid",
        "urlnum",
        "xfer_id",
    ];

    /// The value of `name` for `info`.
    fn value(name: &str, info: &TransferInfo) -> Option<Value> {
        let seconds = |value: f64| Value::Seconds(value);
        let text = |value: &Option<String>| value.clone().map_or(Value::Absent, Value::Text);
        let speed = |size: u64| if info.time_total > 0.0 { Value::Integer((size as f64 / info.time_total) as i64) } else { Value::Integer(0) };
        Some(match name {
            "certs" | "ftp_entry_path" => Value::Absent,
            "conn_id" => Value::Integer(info.connection_id as i64),
            "content_type" => text(&info.content_type),
            "errormsg" => Value::Text(info.error_message.clone()),
            "exitcode" => Value::Integer(i64::from(info.exit_code)),
            "filename_effective" => text(&info.filename_effective),
            "http_code" | "response_code" => Value::Text(format!("{:03}", info.response_code)),
            "http_connect" => Value::Text(format!("{:03}", info.connect_code)),
            "http_version" => Value::Text(info.http_version.clone()),
            "local_ip" => Value::Text(info.local_ip.clone()),
            "local_port" => Value::Integer(i64::from(info.local_port)),
            "method" => Value::Text(info.method.clone()),
            "num_certs" => Value::Integer(0),
            "num_connects" => Value::Integer(info.num_connects as i64),
            "num_headers" => Value::Integer(info.headers.len() as i64),
            "num_redirects" => Value::Integer(info.num_redirects as i64),
            "num_retries" => Value::Integer(info.num_retries as i64),
            "proxy_ssl_verify_result" => Value::Integer(info.proxy_ssl_verify_result),
            "proxy_used" => Value::Integer(i64::from(info.proxy_used)),
            "redirect_url" => text(&info.redirect_url),
            "referer" => text(&info.referer),
            "remote_ip" => Value::Text(info.remote_ip.clone()),
            "remote_port" => Value::Integer(i64::from(info.remote_port)),
            "scheme" => Value::Text(info.scheme.clone()),
            "size_delivered" => Value::Integer(info.size_delivered as i64),
            "size_download" => Value::Integer(info.size_download as i64),
            "size_header" => Value::Integer(info.size_header as i64),
            "size_request" => Value::Integer(info.size_request as i64),
            "size_upload" => Value::Integer(info.size_upload as i64),
            "speed_download" => speed(info.size_download),
            "speed_upload" => speed(info.size_upload),
            "ssl_verify_result" => Value::Integer(info.ssl_verify_result),
            "time_appconnect" => seconds(info.time_appconnect),
            "time_connect" => seconds(info.time_connect),
            "time_namelookup" => seconds(info.time_namelookup),
            "time_posttransfer" => seconds(info.time_posttransfer),
            "time_pretransfer" => seconds(info.time_pretransfer),
            "time_queue" => seconds(0.0),
            "time_redirect" => seconds(info.time_redirect),
            "time_starttransfer" => seconds(info.time_starttransfer),
            "time_total" => seconds(info.time_total),
            "tls_earlydata" => Value::Integer(0),
            "url" => Value::Text(info.url.clone()),
            "url_effective" => Value::Text(info.url_effective.clone()),
            "urlnum" => Value::Integer(info.url_number as i64),
            "xfer_id" => Value::Integer(info.transfer_id as i64),
            _ => {
                let (url, part) = match (name.strip_prefix("url."), name.strip_prefix("urle.")) {
                    (Some(part), _) => (&info.url, part),
                    (None, Some(part)) => (&info.url_effective, part),
                    (None, None) => return None,
                };
                return Some(WriteOut::url_part(url, part).map_or(Value::Absent, Value::Text));
            }
        })
    }

    /// One part of a URL, as `curl_url_get` gives it with the default port
    /// filled in.
    pub fn url_part(url: &str, part: &str) -> Option<String> {
        let (scheme, rest) = match url.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => ("http".to_string(), url),
        };
        let (before_fragment, fragment) = match rest.split_once('#') {
            Some((before, fragment)) => (before, Some(fragment)),
            None => (rest, None),
        };
        let (before_query, query) = match before_fragment.split_once('?') {
            Some((before, query)) => (before, Some(query)),
            None => (before_fragment, None),
        };
        let (authority, path) = match before_query.find('/') {
            Some(index) => (&before_query[..index], &before_query[index..]),
            None => (before_query, "/"),
        };
        let (userinfo, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(userinfo), host_port),
            None => (None, authority),
        };
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            match rest.split_once(']') {
                Some((host, after)) => (host.to_string(), after.strip_prefix(':')),
                None => (host_port.to_string(), None),
            }
        } else {
            match host_port.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), Some(port)),
                None => (host_port.to_string(), None),
            }
        };
        let (user, password_options) = match userinfo {
            Some(userinfo) => match userinfo.split_once(':') {
                Some((user, password)) => (Some(user), Some(password)),
                None => (Some(userinfo), None),
            },
            None => (None, None),
        };
        let (password, options) = match password_options.map(|value| value.split_once(';')) {
            Some(Some((password, options))) => (Some(password), Some(options)),
            Some(None) => (password_options, None),
            None => (None, None),
        };
        let (host, zone) = match host.split_once("%25") {
            Some((host, zone)) => (host.to_string(), Some(zone.to_string())),
            None => (host, None),
        };
        let default_port = match scheme.as_str() {
            "http" | "ws" => Some("80"),
            "https" | "wss" => Some("443"),
            _ => None,
        };
        match part {
            "scheme" => Some(scheme),
            "user" => user.map(str::to_string),
            "password" => password.map(str::to_string),
            "options" => options.map(str::to_string),
            "host" => Some(host),
            "port" => port.filter(|port| !port.is_empty()).or(default_port).map(str::to_string),
            "path" => Some(path.to_string()),
            "query" => query.map(str::to_string),
            "fragment" => fragment.map(str::to_string),
            "zoneid" => zone,
            _ => None,
        }
    }

    /// Writes a value as `-w` does.
    fn render(value: &Value) -> String {
        match value {
            Value::Text(text) => text.clone(),
            Value::Integer(number) => number.to_string(),
            Value::Seconds(seconds) => format!("{:.6}", seconds),
            Value::Absent => String::new(),
        }
    }

    /// The `%{json}` object.
    pub fn json(info: &TransferInfo) -> String {
        let mut out = String::from("{");
        let mut first = true;
        for name in WriteOut::VARIABLES {
            let Some(value) = WriteOut::value(name, info) else { continue };
            let value = match (*name, value) {
                ("http_code" | "response_code" | "http_connect", Value::Text(text)) => Value::Integer(text.parse().unwrap_or(0)),
                ("errormsg", Value::Text(text)) if text.is_empty() => Value::Absent,
                ("certs", Value::Absent) => Value::Text(String::new()),
                (_, value) => value,
            };
            let rendered = match value {
                Value::Text(text) => format!("\"{}\"", crate::variables::Variables::json(text.as_bytes())),
                Value::Integer(number) => number.to_string(),
                Value::Seconds(seconds) => format!("{:.6}", seconds),
                Value::Absent => "null".to_string(),
            };
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&format!("\"{}\":{}", name, rendered));
        }
        out.push_str(&format!(",\"curl_version\":\"{}\"}}", crate::variables::Variables::json(crate::help::Help::version_line().as_bytes())));
        out
    }

    /// The `%{header_json}` object: each header name, lower case, with the
    /// array of its values.
    pub fn header_json(info: &TransferInfo) -> String {
        let mut names: Vec<String> = Vec::new();
        for (name, _) in &info.headers {
            let lower = name.to_ascii_lowercase();
            if !names.contains(&lower) {
                names.push(lower);
            }
        }
        let fields: Vec<String> = names
            .iter()
            .map(|name| {
                let values: Vec<String> = info
                    .headers
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| format!("\"{}\"", crate::variables::Variables::json(value.as_bytes())))
                    .collect();
                format!("\"{}\":[{}]", crate::variables::Variables::json(name.as_bytes()), values.join(","))
            })
            .collect();
        format!("{{{}}}", fields.join(",\n"))
    }

    /// `%time{format}` for `now`, in UTC.
    pub fn time(format: &str, now: std::time::SystemTime) -> String {
        let since = now.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let seconds = since.as_secs() as i64;
        let days = seconds.div_euclid(86_400);
        let in_day = seconds.rem_euclid(86_400);
        let (year, month, day) = WriteOut::civil(days);
        let weekday = (days + 4).rem_euclid(7) as usize;
        const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
        const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
        let year_day = days - crate::dates::Dates::days(year, 0, 1) + 1;
        let mut out = String::new();
        let mut characters = format.chars();
        while let Some(c) = characters.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match characters.next() {
                Some('Y') => out.push_str(&year.to_string()),
                Some('y') => out.push_str(&format!("{:02}", year.rem_euclid(100))),
                Some('m') => out.push_str(&format!("{:02}", month + 1)),
                Some('d') => out.push_str(&format!("{:02}", day)),
                Some('e') => out.push_str(&format!("{:2}", day)),
                Some('H') => out.push_str(&format!("{:02}", in_day / 3600)),
                Some('I') => out.push_str(&format!("{:02}", ((in_day / 3600) + 11) % 12 + 1)),
                Some('p') => out.push_str(if in_day < 43_200 { "AM" } else { "PM" }),
                Some('M') => out.push_str(&format!("{:02}", (in_day / 60) % 60)),
                Some('S') => out.push_str(&format!("{:02}", in_day % 60)),
                Some('j') => out.push_str(&format!("{:03}", year_day)),
                Some('a') => out.push_str(&WEEKDAYS[weekday][..3]),
                Some('A') => out.push_str(WEEKDAYS[weekday]),
                Some('b') | Some('h') => out.push_str(&MONTHS[month as usize][..3]),
                Some('B') => out.push_str(MONTHS[month as usize]),
                Some('u') => out.push_str(&(if weekday == 0 { 7 } else { weekday }).to_string()),
                Some('w') => out.push_str(&weekday.to_string()),
                Some('F') => out.push_str(&format!("{}-{:02}-{:02}", year, month + 1, day)),
                Some('T') => out.push_str(&format!("{:02}:{:02}:{:02}", in_day / 3600, (in_day / 60) % 60, in_day % 60)),
                Some('f') => out.push_str(&format!("{:06}", since.subsec_micros())),
                Some('s') => out.push_str(&seconds.to_string()),
                Some('Z') => out.push_str("UTC"),
                Some('z') => out.push_str("+0000"),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        }
        out
    }

    /// Year, month (0–11) and day for days since the epoch.
    pub fn civil(days: i64) -> (i64, u8, u32) {
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        (year, (month - 1) as u8, day)
    }

    /// Writes `format` for `info` to standard output (or where the format
    /// sends it).
    pub fn write(format: &str, info: &TransferInfo, failed: bool) {
        let mut stream: Box<dyn Write> = Box::new(std::io::stdout());
        let bytes = format.as_bytes();
        let mut position = 0;
        let mut buffer: Vec<u8> = Vec::new();
        let flush = |stream: &mut Box<dyn Write>, buffer: &mut Vec<u8>| {
            let _ = stream.write_all(buffer);
            let _ = stream.flush();
            buffer.clear();
        };
        while position < bytes.len() {
            let rest = &format[position..];
            if bytes[position] == b'%' && position + 1 < bytes.len() {
                if bytes[position + 1] == b'%' {
                    buffer.push(b'%');
                    position += 2;
                } else if bytes[position + 1] == b'{' {
                    let Some(end) = rest.find('}') else {
                        buffer.extend_from_slice(b"%{");
                        position += 2;
                        continue;
                    };
                    let name = &rest[2..end];
                    position += end + 1;
                    match name {
                        "onerror" => {
                            if !failed {
                                break;
                            }
                        }
                        "stdout" => {
                            flush(&mut stream, &mut buffer);
                            stream = Box::new(std::io::stdout());
                        }
                        "stderr" => {
                            flush(&mut stream, &mut buffer);
                            stream = Box::new(crate::writeout::ReportWriter);
                        }
                        "json" => buffer.extend_from_slice(WriteOut::json(info).as_bytes()),
                        "header_json" => buffer.extend_from_slice(WriteOut::header_json(info).as_bytes()),
                        _ => match WriteOut::value(name, info) {
                            Some(value) => buffer.extend_from_slice(WriteOut::render(&value).as_bytes()),
                            None => crate::report::Report::write(
                                format!("{}: unknown --write-out variable: '{}'\n", crate::report::Report::PROGRAM, name).as_bytes(),
                            ),
                        },
                    }
                } else if rest[1..].starts_with("header{") {
                    let inner = &rest[8..];
                    let Some(end) = inner.find('}') else {
                        buffer.extend_from_slice(b"%header{");
                        position += 8;
                        continue;
                    };
                    let name = &inner[..end];
                    let values: Vec<&str> = info.headers.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str()).collect();
                    buffer.extend_from_slice(values.join(", ").as_bytes());
                    position += 8 + end + 1;
                } else if rest[1..].starts_with("time{") {
                    let inner = &rest[6..];
                    match inner.find('}') {
                        Some(end) => {
                            buffer.extend_from_slice(WriteOut::time(&inner[..end], std::time::SystemTime::now()).as_bytes());
                            position += 6 + end + 1;
                        }
                        None => {
                            buffer.extend_from_slice(b"%time{");
                            position += 6;
                        }
                    }
                } else if rest[1..].starts_with("output{") {
                    let mut inner = &rest[8..];
                    let mut skip = 8;
                    let append = inner.starts_with(">>");
                    if append {
                        inner = &inner[2..];
                        skip += 2;
                    }
                    match inner.find('}') {
                        Some(end) => {
                            let name = &inner[..end];
                            flush(&mut stream, &mut buffer);
                            let opened = std::fs::OpenOptions::new().create(true).write(true).append(append).truncate(!append).open(name);
                            if let Ok(file) = opened {
                                stream = Box::new(file);
                            }
                            position += skip + end + 1;
                        }
                        None => {
                            buffer.extend_from_slice(b"%output{");
                            position += 8;
                        }
                    }
                } else {
                    buffer.push(b'%');
                    position += 1;
                }
            } else if bytes[position] == b'\\' && position + 1 < bytes.len() {
                match bytes[position + 1] {
                    b'r' => buffer.push(b'\r'),
                    b'n' => buffer.push(b'\n'),
                    b't' => buffer.push(b'\t'),
                    _ => {
                        buffer.push(b'\\');
                        position += 1;
                        continue;
                    }
                }
                position += 2;
            } else {
                let length = format[position..].chars().next().map_or(1, char::len_utf8);
                buffer.extend_from_slice(&bytes[position..position + length]);
                position += length;
            }
        }
        flush(&mut stream, &mut buffer);
    }
}

/// A [`Write`] that goes where [`crate::report::Report`] writes.
pub struct ReportWriter;

impl Write for ReportWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        crate::report::Report::write(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
