# Changelog

All notable changes are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/),
and the project follows [Semantic Versioning](https://semver.org/). JSON output is versioned separately
via `schema_version`.

## [1.5.0] - 2026-12-31

### Added
- **STARTTLS audit:** `--audit` now checks TLS and certificates on `smtp`, `submission`, `imap`, `pop3`, `ftp` and
  `postgres` servers.
- **Target lists:** `-iL FILE` reads targets from a file, and `-f jsonl` prints one report per line.
- **Engagements:** `--scope FILE` (only contact listed hosts), `--no-third-party` (contact only your targets and your
  system's DNS) and `--activity-log FILE`. `netdoctor-mcp` accepts `--scope` and `--activity-log`.
- **Evidence:** audit warnings and failures show what was observed and the NIST, RFC or OWASP reference behind the
  check, in text, Markdown, HTML, JSON and SARIF.
- Finding codes `ADDRESS_OUT_OF_SCOPE`, `REDIRECT_OUT_OF_SCOPE` and `REDIRECT_NOT_FOLLOWED`.

### Fixed
- A malformed TLS ServerHello could be counted as a successful handshake.
- Services that start with TLS (such as `smtps`) were not audited when the protocol check failed.

### Changed
- A DMARC record in test mode (`t=y`) is graded by the policy that is actually applied.
- Query strings and session values are removed from header evidence.
- The forward-secrecy advice now follows RFC 10015: ECDHE only, or TLS 1.3.
- JSON audit entries gain `evidence` and `references`; `schema_version` is unchanged.

## [1.4.1] - 2026-12-28

### Fixed
- **Windows:** with a timeout of about 2 seconds or less, a closed port was reported as `filtered` (and a server
  that was switched off as timing out). Windows takes about 2 seconds to report a refusal, so NetDoctor now waits
  at least 3 seconds for a connection there.
- CI: the tests now run on Windows and macOS, and Python 3.9 on Linux uses Ubuntu 24.04.

## [1.4.0] - 2026-12-28

### Added
- **MCP server** (`netdoctor-mcp`) so AI agents can run NetDoctor. Private addresses and port scanning are off by default.
- **Audit:** TLS versions and broken cipher suites tested with NetDoctor's own handshakes, forward secrecy, post-quantum
  key exchange, certificate key, signature, chain expiry and lifetime, CORS, HTTP TRACE, `security.txt`, inline-script
  policy, MTA-STS and TLS reporting.
- **Pipelines:** `-f sarif`, `--baseline FILE` to show what changed, `--fail-on warn|fail|worse`.
- **Python:** `public_only` setting to refuse private and local addresses; `BlockedTargetError`.

### Fixed
- A name that does not exist now says so plainly, with spelling advice.
- Long DNS records shown by the audit are marked with `...` when cut.

### Changed
- JSON output gains a `changes` field (`null` unless `--baseline` is used); `schema_version` is unchanged.
- The audit reports more warnings and failures than before for the same site, because it checks more.

## [1.3.0] - 2026-12-26

### Added
- **Verdict:** every report names who is at fault (your network, your DNS, the path, the website, or unknown), with a
  confidence level and evidence. Well-known sites are compared only when a target has a problem (`--no-reference` to disable).
- **33 protocols** besides the web: `ssh://`, `smtp://`, `imap://`, `postgres://`, `ntp://`, `quic://` and more (`--list-protocols`).
- **Security audit** (`--audit`) and **port check** (`--ports`).
- **Internet check** (`--check-internet`), a plain-language mode (`--simple`), and a prompt when run with no arguments.
- **Python:** `diagnose` accepts settings as keywords; new `diagnose_async`, `audit`, `check_internet`, `scan_ports`, `list_protocols`.
- Accuracy scorecard (`scripts/scorecard.py`) and a check against real server software (`scripts/verify_real_servers.py`).

### Fixed
- A network without IPv6 made healthy sites look broken.
- A resent TCP handshake was reported as large latency and jitter; it is now counted as packet loss.
- Normal CDN answers were reported as possible DNS tampering; differing addresses are now checked against the certificate.
- A slow page behind a redirect was not reported as slow.
- A newly issued short-lived certificate was reported as about to expire.
- Only the first address of each IP family was tested.
- `localhost` was reported as sinkholed, and local names were sent to public resolvers.
- Control characters in server banners, headers or certificate names could reach the terminal.
- A redirect to a bad certificate was reported as healthy.
- DNS blocking that answers with a dead or local address was blamed on the website.
- A server that sends its reply one byte at a time could hold a run for a very long time.
- Server text could inject links or images into Markdown reports.

### Changed
- `ftp://` and other supported protocol schemes are accepted as targets instead of being rejected.
- Loss seen only by ping, with clean TCP connections, is now informational.
- A page that cannot be loaded at all is now `failing` (exit 3), not `degraded`. This affects `HTTP_FAILED`,
  `TLS_INTERFERENCE`, `TLS_HANDSHAKE_FAILED` and `TLS_UNTRUSTED_ISSUER`. **Check automation that relies on exit code 1.**
- An unknown certificate issuer is no longer blamed on the network path; the verdict is `unknown`.
- JSON output only gains fields; `schema_version` is unchanged.

## [1.2.0] - 2026-10-23

Hardening and integration release: security review artefacts, alerting, metrics, richer DNS checks and a signed release pipeline.

### Added
- **DNS**: AAAA (IPv6) answers compared per family; optional **DNS-over-HTTPS** (RFC 8484) cross-check (`--doh`, `--doh-server`);
  new finding `DNS_TAMPERING_SUSPECTED` when plain and encrypted DNS disagree.
- **Webhooks** for watch mode (`--webhook`, `--webhook-format generic|slack`, `--notify-on`): HMAC-SHA256 signed, **SSRF-protected**
  (public destinations only, DNS-rebinding-resistant IP pinning, no redirects, HTTPS required), retried with backoff, non-blocking.
- **Prometheus metrics**: `-f prometheus` (textfile collector) and `--metrics-port` (loopback by default, optional bearer token) with
  monitor-health metrics; ready-made alert rules.
- **HTML report** (`-f html`): self-contained, accessible, no JavaScript, strict CSP, light/dark/print styles.
- **Config file** (`--config`, TOML) with strict validation, `env:` secret references and `--print-config`.
- **Flap damping** (`--confirm N`) for watch mode; JSON logs (`--log-format json`, `--log-file`); `run_id` and `environment` in reports.
- **Graceful shutdown**: SIGTERM (exit 143) flushes pending notifications and prints the summary, like Ctrl-C (exit 130).
- `--out-mode` / `[output] mode` for report-file permissions. Atomic report-file writes; target-count cap (500); contextual I/O error messages.
- `docs/` (threat model, deployment guide, generated CLI/configuration/metrics references, kept in sync by tests) and `examples/`
  (annotated config, hardened systemd unit, Kubernetes manifest, Prometheus alerts).
- Supply chain: SHA-pinned GitHub Actions, `bandit` + `pip-audit` + CodeQL in CI, release workflow with Sigstore build-provenance
  attestation, SHA-256 sums and opt-in PyPI trusted publishing; hardened Dockerfile.

### Changed
- **Report files are now created owner-only (`0600`) by default** (least privilege: reports list internal hostnames and
  findings). Use the new `--out-mode` / `[output] mode` (e.g. `644` for the Prometheus textfile collector) to share them
  deliberately; world-writable modes are refused. This also applies to the `--watch -o` log file.
- The PyPI distribution is named **`netdoctor-cli`** (the name `netdoctor` is taken by an unrelated project). The command and the
  import package remain `netdoctor`.
- Shipped code no longer uses `assert` (it is stripped under `python -O`); every `bandit` suppression is justified inline.
- CLI options default to "unset" so a config file can supply them; flags always win. A watch-only flag without `--watch` is a usage error.

### Fixed
- Atomic report writes no longer change the process-wide umask (not thread-safe) or call `chmod`: the temporary file is
  created with `O_CREAT | O_EXCL` and an explicit mode, which the kernel applies atomically.
- A file descriptor was leaked when stdout was closed early (`| head`); the `--watch` output file is now closed on every path.
- A queue-overflow race in the webhook notifier no longer swallows the condition silently (logged at debug level).
- The metrics server could share its port with another process on Windows (`SO_REUSEADDR`); it no longer does.
- Console output no longer crashes on legacy code pages (non-encodable symbols degrade).

## [1.1.0] - 2026-10-23

### Added
- **Watch mode** (`-w/--watch`, `--interval`, `--max-runs`, `--heartbeat`): re-runs diagnostics on an interval and
  reports only state changes (`initial`, `change`, `recovered`, `heartbeat`, `error`) with how long each state lasted,
  plus an availability summary on exit. `--json` emits JSON Lines events that include the full report.
  Library API: `netdoctor.Watcher`, `WatchEvent`, `WatchSummary`.
- `--ca-bundle PEM` / `Config.ca_bundle`: verify TLS against a custom CA bundle (corporate proxies, private CAs).

### Fixed
- Test suite failed on Windows: TLS tests relied on `SSL_CERT_FILE` (ignored by CPython on Windows),
  closed-port tests used timeouts shorter than Windows' ~2 s connection-refused delay, one test hit the
  real internet, and TLS tests required an `openssl` binary. Tests now generate their certificate in
  Python, pass the CA explicitly, and use portable timeouts.
- Dependabot no longer raises minimum versions of Python dev tools (could break Python 3.9 support).

## [1.0.0] - 2026-10-22

Complete rewrite. The 0.1.0 prototype could not be installed or run as documented
(see "Fixed"); 1.0.0 is a ground-up, tested implementation.

### Added
- Installable `src/` package with `netdoctor` console script and `python -m netdoctor`.
- DNS cross-check against public resolvers using raw UDP (distinguishes "domain doesn't exist"
  from "blocked by your resolver"); sinkhole and resolver-mismatch detection.
- Real TCP latency / jitter / loss statistics, per port **and** per IP family (detects broken IPv6).
- TLS verification with classified failures, certificate expiry and SNI-interference detection.
- HTTP probing with manual redirect handling, per-hop timing and HTTPS→HTTP fallback detection.
- Parsed ICMP results (Linux, macOS, BSD, Windows); optional traceroute (`--traceroute`).
- Root-cause analysis engine with severities, stable finding codes and actionable hints.
- Text, Markdown and JSON output (`schema_version: 1`); `--format`, `--out`, `--color`, `--ascii`.
- Concurrency across targets and checks; hard timeouts on every operation.
- CI exit codes (0 healthy, 1 degraded, 2 usage, 3 failing).
- Test suite (no internet required), ruff, `mypy --strict`, CI matrix, Dockerfile.

### Changed
- Python requirement raised from 3.7 (EOL) to **3.9+**.
- Zero runtime dependencies (the prototype imported `requests` but declared none).
- `--json` is now a shortcut for `--format json`; `--sites` remains as an alias for positional targets.

### Fixed
- Package was uninstallable/unrunnable: modules lived at the repo root, so `find_packages()`
  found nothing and `python -m netdoctor.main` failed with `ModuleNotFoundError`.
- TCP latency was fabricated (`timeout * 100`); it is now measured.
- Ping output was never parsed, so diagnosis reported a bogus "Latency looks normal (0.0 ms)".
- README promised packet-loss, jitter and DNS-tampering detection that did not exist.
- Hostnames starting with `-` could be passed to `ping`/`traceroute` as options (argument injection).
- Missing timeouts on `ping`/`traceroute` and `getaddrinfo` could hang indefinitely.
- Default `--out` behaviour and Windows `cp1252` crashes on emoji output.
