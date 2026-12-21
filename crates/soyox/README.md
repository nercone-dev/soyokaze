# soyox

An HTTP server, reverse proxy and gateway built on [Soyokaze](../../README.md):
static files, load-balanced proxying over HTTP/1.1, HTTP/2 and HTTP/3,
WebSocket tunnels, redirects, and per-route options, configured by one
checked TOML file and reloaded without dropping connections.

```sh
soyox --check soyox.toml     # validate and exit
soyox --config soyox.toml    # serve; SIGHUP reloads, SIGTERM drains and exits
```

- Configuration reference and operation: [docs/soyox.md](../../docs/soyox.md)
- Design and the reasons for it: [.docs/soyox.md](../../.docs/soyox.md)
