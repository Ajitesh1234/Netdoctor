# Architecture and design decisions

This document explains how NetDoctor is put together, **why** it is built that way, which alternatives were rejected,
and what real-world runs taught us. It is written for reviewers and contributors. For *what the controls are*, see the
[threat model](THREAT_MODEL.md); for *how to run it*, see the [deployment guide](DEPLOYMENT.md).

## 1. Goals and non-goals

**Goals**

1. Explain *why* a site is slow or unreachable, naming the layer (DNS, TCP, TLS, HTTP) and the likely cause.
2. Be honest: say "possibly" when the evidence has an innocent explanation; never present a heuristic as proof.
3. Be safe to run and easy to review: standard library only, strict inputs, no telemetry, no surprising side effects.
4. Be usable both interactively (a person at a terminal) and operationally (cron, CI, a long-running monitor).

**Non-goals**

* Not a load tester, packet capture tool or vulnerability scanner.
* Not a replacement for a full observability stack; it *feeds* one (Prometheus, SIEM, webhooks).
* No inbound attack surface beyond one optional, loopback-by-default metrics endpoint.

## 2. System overview

```mermaid
flowchart TB
    subgraph Entry["Entry points"]
        CLI["cli.py<br/>flags, exit codes, signals"]
        LIB["Library API<br/>diagnose · run · Watcher"]
    end
    CLI --> SET["settings.py<br/>defaults &lt; config file &lt; flags<br/>strict validation"]
    SET --> RUN
    LIB --> RUN
    subgraph Core["Diagnosis (one run)"]
        RUN["runner.py<br/>concurrency + fault isolation"]
        CHK["checks/<br/>dns · tcp · tls · http · icmp · traceroute<br/>measure, never interpret"]
        ANA["analysis.py<br/>root-cause findings + status"]
        RUN --> CHK --> ANA
    end
    ANA --> REP["report.py · htmlreport.py · metrics.py<br/>pure renderers"]
    subgraph Watch["Continuous monitoring"]
        W["watch.py<br/>change detection · flap damping"]
        N["notify.py<br/>signed, SSRF-safe webhooks"]
        M["metrics.py<br/>/metrics server"]
        W --> N
        W --> M
    end
    CLI --> W
    LIB --> W
    W -->|"repeats"| RUN
```

### Module responsibilities

| Module | Responsibility | Deliberately does **not** |
| --- | --- | --- |
| `checks/*` | Measure one thing and return a typed result | Raise on network failure, or decide what a result *means* |
| `analysis.py` | Turn results into ranked, hedged findings and a status | Do any I/O |
| `runner.py` | Run checks concurrently; isolate crashes; order results | Know about output formats |
| `report.py`, `htmlreport.py`, `metrics.py` (renderers) | Pure functions from results to text/JSON/HTML/metrics | Touch the network or the filesystem |
| `watch.py` | Track state across runs; emit change events | Render events or send them anywhere |
| `notify.py` | Deliver events to a webhook safely | Block monitoring or raise into the caller |
| `settings.py` | Merge and validate configuration | Perform checks |
| `cli.py` | Wire everything, map outcomes to exit codes, handle signals | Contain diagnostic logic |

The separation of **measurement** (`checks`) from **interpretation** (`analysis`) is the central design choice. It makes the
interpretation table-driven and testable with hand-built results (no network), and it means a new check cannot silently
change what an existing finding means.

## 3. One diagnosis, step by step

1. **Validate** (`target.py`): reject anything unsafe (leading `-`, whitespace, credentials, bad ports) *before any traffic*.
   This is a security boundary: the validated host later reaches external binaries.
2. **DNS first** (`checks/dns.py`): the system resolver, plus optional cross-checks. If the name does not resolve nothing else runs.
3. **Probe concurrently** (`runner.py`): TCP per port and IP family, TLS, HTTP, ICMP, optionally traceroute, in one thread pool.
4. **Analyse** (`analysis.py`): rank findings, suppress downstream symptoms of a root cause, compute `healthy | degraded | failing`.
5. **Render** (`report.py` and friends) and **exit** with a code a script can act on.

## 4. Key decisions and trade-offs

### 4.1 Standard library only

*Decision:* no runtime dependencies.
*Why:* a diagnostic and security tool should have nothing third-party to audit, pin, or be compromised through. It also
makes offline and air-gapped installs trivial and the SBOM honest (one component).
*Cost:* we hand-wrote a DNS wire-format parser, manual redirect handling and a small HTTP server for metrics. Hand-written
parsers are a classic source of bugs, so the DNS parser is bounds-checked, never follows compression pointers, and is
**fuzz-tested** (random and mutated packets must only ever return a result or raise `ValueError`).
*Rejected:* `requests` + `dnspython` + `click` (faster to write, larger trusted surface).

### 4.2 Threads, not asyncio

*Decision:* `ThreadPoolExecutor` for concurrency.
*Why:* the stdlib resolver (`getaddrinfo`), `ssl` and `http.client` are blocking. Threads keep the code simple and readable,
and at the supported scale (at most 500 targets) the overhead is irrelevant. Pools are bounded.
*Gotcha handled:* `getaddrinfo` has no timeout, so it runs on a daemon thread with a hard deadline (`run_with_timeout`),
which means a hung resolver can neither block a run nor block interpreter exit.
*Rejected:* asyncio (would need a third-party DNS library, or thread offloading anyway).

### 4.3 Latency is TCP handshake time

*Decision:* measure latency, jitter and loss from repeated TCP handshakes; use ICMP only as a cross-check.
*Why:* it needs no privileges and passes firewalls that drop ICMP. Many healthy servers do not answer ping, so a missing
ping reply is only an `info` finding when TCP works.
*Cost:* it measures handshake time, not application latency; Windows `ping` output is only parsed for English locales.

### 4.4 Findings are hedged and de-duplicated

*Decision:* report the **root cause**, suppress its consequences, and word uncertain conclusions as possibilities.
*Examples:* a TCP timeout explains the HTTP timeout; an expired certificate explains the failed HTTPS request; a `403` is
"possibly bot protection" because the probe is not a browser; differing DNS answers are only `info` because CDNs do that.
*Why:* a tool that cries wolf gets ignored, and a tool that overclaims ("your ISP is censoring you") is wrong often enough to be harmful.

### 4.5 Fail fast on dead endpoints

*Decision:* stop probing an endpoint after **two consecutive failures if nothing has ever succeeded** (`GIVE_UP_AFTER`).
*Why:* found by a real run. A filtered port silently drops packets, so five samples at a 5-second timeout meant 25 seconds of
silence per port. Two failures in a row already establish "unreachable". Once any attempt succeeds the probe always runs to
the end, so *intermittent* loss is still measured accurately (this distinction is tested).
*Plus:* an interactive progress line on stderr (silent when piped).

### 4.6 DNS cross-checks: two independent channels

*Decision:* compare the system resolver against public resolvers over plain UDP **and**, optionally, DNS-over-HTTPS, for both A and AAAA.
*Why:* a network device can rewrite port-53 traffic but not an HTTPS session. So:
plain DNS and DoH **agreeing with each other but not with the system resolver** suggests a problem with your local resolver (reported as `info`, since CDNs also cause it);
plain DNS (system and UDP) **disagreeing with DoH** is flagged as possible tampering (`warning`);
a plain mismatch alone is `info`, because CDN and geo-DNS produce it constantly.
*Honest limit:* a network that lies consistently on *every* channel cannot be detected from inside it (documented).
*Transparency:* resolvers that fail to answer are listed with their error kind (`DNS_RESOLVER_UNREACHABLE`), so the tool explains its own gaps.

### 4.7 Watch mode is a small state machine

*State* per target = overall status **plus the set of warning-or-worse finding codes**. Message text is ignored.
*Why:* "latency 48 ms" vs "51 ms" is noise; `HIGH_LATENCY` appearing is an event.
*Flap damping (`--confirm N`):* a change is committed only after N consecutive identical sightings. A different candidate
restarts the count; the first observation is never delayed.
*Pure engine:* `Watcher.observe()` takes a session and returns events, with injected clock, runner and sleep, so timing,
recovery durations and heartbeats are unit-tested with no real waiting.
*Resilience:* a crashing cycle becomes an `error` event and monitoring continues.

### 4.8 Webhooks: assume the URL is hostile

A webhook makes the tool fetch a URL it was given, which is the textbook SSRF shape. Controls, in the order they act:

1. HTTPS required (explicit opt-out), no credentials in the URL, redirects **never** followed.
2. Resolve **once**; every returned address must be globally routable (loopback, RFC 1918, link-local including the cloud
   metadata address, CGNAT, NAT64 and multicast are refused). **One private answer rejects the whole set.**
3. **Pin** the connection to the validated addresses (tried in order, capped) while TLS still verifies the *original hostname*.
   This defeats DNS rebinding: a second lookup that "rebinds" to an internal address is never made.
4. Sign `timestamp.body` with HMAC-SHA256 so the receiver can authenticate and reject replays.
5. Deliver on a worker thread behind a bounded queue (drop-oldest), with retries and `Retry-After`, so a slow receiver can
   never stall monitoring, and flush on shutdown so the final alert is not lost.

*Trade-off:* Slack-format webhooks cannot carry a signature (Slack authenticates by URL secrecy), so the URL is treated as a
secret: referenced as `env:NAME`, redacted everywhere it could be printed.

### 4.9 Metrics as a pure function plus a hardened server

`render_prometheus()` is pure (and also used for one-shot textfile-collector output). The optional server binds to loopback,
is `GET`-only, supports a bearer token compared in constant time, applies socket timeouts, and logs client disconnects at debug
instead of printing tracebacks. Units follow Prometheus conventions (seconds, ratios) and label values are fully escaped,
because target names are user input.

### 4.10 Configuration: loud, not forgiving

Precedence is **defaults < config file < flags**. The TOML file is validated strictly: an unknown key is an error with a
"did you mean" hint, because in a security tool a setting that silently does not apply is worse than a crash. Secrets are
referenced (`env:NAME`, `*_env`) rather than stored. One file can serve both a cron one-shot and the monitor; only a
watch-only *flag* without `--watch` is an error. File modes must be quoted strings (TOML turns `0o640` into the integer 416,
which would be silently misread as `"416"`).

### 4.11 Reports: versioned, atomic, private by default

* JSON carries `schema_version`; additions are non-breaking, breaking changes bump it and are logged in the changelog.
* Report files are written atomically (temp file in the same directory, `fsync`, `os.replace`).
* They are created **owner-only (`0600`)** by default: a report lists internal hostnames, addresses and findings. Sharing
  (for example with the Prometheus textfile collector) is an explicit `--out-mode`; world-writable modes are refused.
  The mode is passed to `os.open` so the kernel applies it atomically: there is no `chmod` afterwards and no temporary change
  to the process-wide umask (which would race with other threads).

### 4.12 Shutdown ordering

Containers and systemd stop a process with SIGTERM, whose default behaviour kills Python instantly. In watch mode SIGTERM is
turned into the same graceful path as Ctrl-C: stop the loop, **flush queued notifications first**, stop the metrics server,
print the per-target summary, close the output file, exit `143` (`130` for Ctrl-C). This is tested with real signals.

## 5. Failure model

| What fails | How it surfaces |
| --- | --- |
| A network operation | A result with `ok=false`, a stable `error_kind`, and a hedged finding. Never an exception. |
| A check crashes (a bug) | Replaced by a failed result with an `internal error`; the rest of the report is intact. |
| A watch cycle crashes | An `error` event and the loop continues. |
| A webhook receiver is down | Retries, then counted in `netdoctor_notifications_failed_total`; monitoring unaffected. |
| The monitor itself stalls | `netdoctor_last_success_timestamp_seconds` stops advancing (there is an alert rule for it). |
| Bad flags/config/targets | Exit `2` with a specific message, before any network traffic. |
| stdout closed early (`\| head`) | Exit `141` quietly, no traceback. |

## 6. Testing strategy

* **No internet.** Tests start local HTTP, TLS (certificates generated in Python), UDP-DNS, DNS-over-HTTPS, webhook and metrics
  servers, and mock `ping`/`traceroute`. The suite is deterministic and runs the same on Linux, macOS and Windows.
* **Interpretation is table-driven** with hand-built results (`tests/test_analysis.py`).
* **Hostile input:** fuzzing for the DNS parser; SSRF, rebinding and redirect cases for webhooks; escaping tests for HTML and metric labels.
* **Docs cannot drift:** the CLI, configuration and metrics references are generated from the code, and tests fail if the
  README's finding-code table, the threat-model's test links, doc links, example flags, the Grafana queries, or the
  release workflow's invariants (SBOM kept out of `dist/`, SHA-pinned actions) disagree with reality.
* **Clocks, sleep and runners are injected** wherever time matters, so timing logic is exact and fast to test.

## 7. Lessons from running it for real

Each of these was found by CI on another OS, by a code scanner, or by actually using the tool, not by the original design:

| Found by | Lesson | Change |
| --- | --- | --- |
| Windows CI | `localhost` resolves to `::1` first on Windows; connecting only to the first address broke webhook delivery | Try each *validated* address in order |
| Windows CI | `SO_REUSEADDR` on Windows lets another process bind a port already in use | Disabled for the metrics server on Windows |
| Windows CI | Closed-port connects take about 2 s to report "refused" there | Portable timeouts in tests |
| Windows CI | `SSL_CERT_FILE` is ignored by CPython on Windows | Added an explicit `--ca-bundle`; tests pass the CA directly |
| Real run (`badssl.com`) | A filtered port made a run go silent for 25 s | Fail-fast probing and a progress line |
| Real run (`--doh`) | "2/4 resolvers answered" with no explanation | Name the failures; `DNS_RESOLVER_UNREACHABLE` |
| CodeQL | Temporarily zeroing the umask is not thread-safe | Explicit mode at `os.open`, owner-only default |
| Code review of own tests | `0o640` in TOML is the integer 416 | Mode must be a quoted string |
| SBOM tool run | An SBOM listed the helper venv's `pip` as a dependency | Generate it from a pip-free clean install |

## 8. Known limitations and what comes next

* Findings are evidence, not proof; a network that lies on every channel is undetectable from inside it.
* No independent security review or penetration test has been done.
* Windows `ping` parsing is English-only and reports no jitter there.
* The metrics endpoint has no TLS (use the token or a reverse proxy).
* Possible next steps: reproducible-build verification, HTTP/3 (QUIC) probing, a Grafana dashboard with per-finding drill-down,
  and an optional signed-report mode for non-repudiation.
