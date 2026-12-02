# Developer notes

Notes for people working on soyokaze itself: how it is built, and why it is the
way it is. Documentation for people using the library is in
[`docs/`](../docs/README.md).

| Page | What it covers |
|---|---|
| [Architecture](architecture.md) | Layers, symmetry between versions, the C ABI and Python bindings, where tests live |
| [Application API](api.md) | `Request`, `Response`, `Handler` and friends: why they are shaped as they are, the same in Rust and Python |
| [Development](development.md) | Building, testing, benchmarking, fuzzing, releasing, and where documentation goes |
| [CI](ci.md) | What the GitHub Actions workflows run, and why |
| [Open issues](open-issues.md) | Known gaps left for later |
| [Connection reuse and redirects](client.md) | How `Client::send` pools connections, when it retries, and how it follows redirects |
| [Dates](dates.md) | `Civil`, `HTTPDate`, the cookie-date and `DateCache`: one calendar, and why |
| [Streamed bodies](streaming.md) | How files and produced bodies are sent a piece at a time, `FileResponse::serve`, and what was rejected |
| [Security decisions](security/README.md) | Why each hardening measure was made the way it was, and what was rejected |
| [The QUIC endpoint](quic.md) | How `quiche` is driven — listener, routing, driver, Retry — why `tokio-quiche` was dropped, and what was rejected |
| [HTTP/3 performance](performance/h3.md) | Where an HTTP/3 request's cost goes, and what was changed or left |

Notes record decisions: what the problem was, what was done, why, and which
alternatives were considered and rejected. When a decision changes, update the
note rather than adding a new one that contradicts it.
