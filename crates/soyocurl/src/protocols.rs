//! The URL schemes curl knows, and those this build transfers.

/// Scheme names.
pub struct Protocols;

impl Protocols {
    /// Every scheme curl 8.24 can be built with, for `--proto` and
    /// `--proto-default`.
    pub const KNOWN: &'static [&'static str] = &[
        "dict", "file", "ftp", "ftps", "gopher", "gophers", "http", "https", "imap", "imaps", "ipfs", "ipns", "ldap", "ldaps", "mqtt", "mqtts", "pop3", "pop3s", "rtmp", "rtmpe", "rtmps", "rtmpt",
        "rtmpte", "rtmpts", "rtsp", "scp", "sftp", "smb", "smbs", "smtp", "smtps", "telnet", "tftp", "ws", "wss",
    ];

    /// The schemes this build transfers. `ipfs` and `ipns` go through an
    /// HTTP gateway, as curl sends them.
    pub const SUPPORTED: &'static [&'static str] = &["file", "http", "https", "ipfs", "ipns", "ws", "wss"];

    /// Whether `name` is a scheme curl knows (any case).
    pub fn known(name: &str) -> bool {
        Protocols::KNOWN.iter().any(|known| known.eq_ignore_ascii_case(name))
    }

    /// Whether this build transfers `name` (any case).
    pub fn supported(name: &str) -> bool {
        Protocols::SUPPORTED.iter().any(|supported| supported.eq_ignore_ascii_case(name))
    }

    /// The set a `--proto` or `--proto-redir` list leaves allowed, starting
    /// from `initial` (curl's `proto2num`): `+name` or `name` allows, `-name`
    /// denies, `=name` allows only that, and `all` stands for every scheme.
    pub fn allowed(list: &str, initial: &[&str]) -> Vec<String> {
        let mut set: Vec<String> = initial.iter().map(|name| name.to_string()).collect();
        for token in list.split(',').filter(|token| !token.is_empty()) {
            let (action, name) = match token.as_bytes()[0] {
                b'+' => (b'+', &token[1..]),
                b'-' => (b'-', &token[1..]),
                b'=' => (b'=', &token[1..]),
                _ => (b'+', token),
            };
            let names: Vec<String> = if name.eq_ignore_ascii_case("all") {
                Protocols::KNOWN.iter().map(|known| known.to_string()).collect()
            } else if Protocols::known(name) {
                vec![name.to_ascii_lowercase()]
            } else {
                continue;
            };
            match action {
                b'-' => set.retain(|entry| !names.contains(entry)),
                b'=' => set = names,
                _ => {
                    for entry in names {
                        if !set.contains(&entry) {
                            set.push(entry);
                        }
                    }
                }
            }
        }
        set
    }
}
