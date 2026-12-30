"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import signal
import sys
from collections.abc import Callable, Sequence
from functools import partial
from typing import Any, TextIO
from urllib.parse import urlsplit

from . import __version__, activity, baseline, local, protocols, report
from .config import Config
from .fsutil import atomic_write_text, open_private
from .htmlreport import render_html
from .logsetup import setup_logging
from .metrics import MetricsServer, render_prometheus
from .models import Culprit, SessionReport, Severity, Status, TargetReport, to_plain
from .netguard import BlockedTargetError
from .notify import NotifyError, WebhookConfig, WebhookNotifier, redact_url, resolve_destination
from .runner import admit_all, run
from .sarif import render_sarif
from .settings import (
    DEFAULT_METRICS_TOKEN_ENV,
    DEFAULT_WEBHOOK_SECRET_ENV,
    FORMATS,
    WATCH_FORMATS,
    WATCH_ONLY,
    Settings,
    SettingsError,
    apply_args,
    apply_file,
    load_file,
    parse_mode,
    resolve_env_ref,
    secret_from_env,
)
from .target import TargetError, parse_targets
from .watch import Watcher, WatchEvent, render_event_json, render_event_text, render_summary_text

EXIT_HEALTHY, EXIT_DEGRADED, EXIT_USAGE, EXIT_FAILING, EXIT_INTERRUPTED, EXIT_TERMINATED = 0, 1, 2, 3, 130, 143
EXIT_PIPE = 141  # 128 + SIGPIPE: the reader (e.g. `| head`) went away
_EXIT_FOR = {Status.HEALTHY: EXIT_HEALTHY, Status.DEGRADED: EXIT_DEGRADED, Status.FAILING: EXIT_FAILING}
_SYMBOLS = "✔ℹ⚠✖"


def build_parser() -> argparse.ArgumentParser:
    bool_opt = argparse.BooleanOptionalAction
    p = argparse.ArgumentParser(
        prog="netdoctor",
        description="Find out what is wrong with a website, server or connection, and whose fault it is.",
        epilog=(
            "Exit codes: 0 healthy, 1 degraded, 2 usage error, 3 failing (or --fail-on met), 130 interrupted (Ctrl-C), 143 terminated (SIGTERM). "
            "Precedence: built-in defaults < --config file < command-line flags."
        ),
    )
    p.add_argument(
        "targets", nargs="*", metavar="TARGET", help="host, host:port or URL (http, https, ssh, smtp, ntp, ...)"
    )
    p.add_argument(
        "-iL",
        "--targets-file",
        metavar="FILE",
        help="also check the targets listed in FILE, one per line ('-' reads standard input)",
    )
    safety = p.add_argument_group("engagements", "stay inside what you are allowed to test, and keep a record")
    safety.add_argument(
        "--scope",
        metavar="FILE",
        help="only contact hosts listed in FILE (names, *.domain, addresses, networks; '!' excludes); "
        "implies --no-third-party",
    )
    safety.add_argument(
        "--no-third-party",
        action="store_true",
        help="contact only the targets and the system's DNS: no public resolvers or reference sites",
    )
    safety.add_argument("--activity-log", metavar="FILE", help="append a record of every connection to FILE")
    p.add_argument("-s", "--simple", action="store_true", help="short plain-language answer")
    p.add_argument("--check-internet", action="store_true", help="check this computer's own internet connection")
    p.add_argument("--list-protocols", action="store_true", help="list the protocols that can be checked and exit")
    p.add_argument(
        "--audit", action="store_true", help="security audit: TLS versions, HTTP headers, DNSSEC, CAA, SPF, DMARC"
    )
    p.add_argument(
        "--ports",
        metavar="LIST",
        help="check open TCP ports: 'common' or e.g. 22,80,8000-8010 (only hosts you may test)",
    )
    p.add_argument(
        "--reference",
        action=bool_opt,
        default=None,
        help="compare with well-known sites when a target has a problem (default: on)",
    )
    p.add_argument("--sites", nargs="+", default=[], metavar="TARGET", help="alias for positional targets")
    p.add_argument("--config", metavar="FILE", help="TOML config file (unknown keys are an error)")
    p.add_argument(
        "--print-config", action="store_true", help="print the effective settings (secrets redacted) and exit"
    )
    p.add_argument("-f", "--format", choices=FORMATS, help="output format (default: text)")
    p.add_argument("--json", action="store_true", help="shortcut for --format json")
    p.add_argument("-o", "--out", metavar="FILE", help="write the report to FILE (atomically, UTF-8) instead of stdout")
    p.add_argument(
        "--out-mode",
        metavar="MODE",
        help="permissions for new report files as octal, e.g. 640 (default: 600 = owner only)",
    )
    p.add_argument("--timeout", type=float, metavar="SECONDS", help="per-operation timeout (default: 5)")
    p.add_argument("--samples", type=int, metavar="N", help="TCP/ICMP samples per endpoint (default: 5)")
    p.add_argument("--workers", type=int, metavar="N", help="targets checked in parallel (default: 4)")
    p.add_argument("--icmp", action=bool_opt, default=None, help="ping check (default: on)")
    p.add_argument("--traceroute", action=bool_opt, default=None, help="traceroute (slow; default: off)")
    d = p.add_argument_group("DNS cross-checks")
    d.add_argument(
        "--dns-compare", action=bool_opt, default=None, help="query public resolvers to cross-check DNS (default: on)"
    )
    d.add_argument("--resolver", action="append", metavar="IP", help="public resolver for the cross-check (repeatable)")
    d.add_argument("--doh", action="store_true", help="also cross-check with DNS-over-HTTPS (Cloudflare and Google)")
    d.add_argument("--doh-server", action="append", metavar="URL", help="custom DoH endpoint, https:// (repeatable)")
    p.add_argument(
        "--ca-bundle", metavar="PEM", help="trust these CAs instead of the system store (corporate proxy CA)"
    )
    g = p.add_argument_group("pipelines", "keep a --json report, then ask what changed or fail the job")
    g.add_argument("--baseline", metavar="FILE", help="show what changed since this earlier --json report")
    g.add_argument(
        "--fail-on",
        choices=["warn", "fail", "worse"],
        help="exit 3 only for warnings or worse, for failures, or for anything worse than --baseline; else exit 0",
    )
    w = p.add_argument_group("watch mode", "continuous monitoring: report only what changes")
    w.add_argument(
        "-w", "--watch", action="store_true", help="re-run forever and print only state changes (Ctrl-C to stop)"
    )
    w.add_argument("--interval", type=float, metavar="SECONDS", help="seconds between runs (default: 30, minimum 1)")
    w.add_argument("--max-runs", type=int, metavar="N", help="stop after N runs (default: until interrupted)")
    w.add_argument(
        "--heartbeat",
        type=float,
        metavar="SECONDS",
        help="emit a 'still alive' event for unchanged targets every SECONDS",
    )
    w.add_argument(
        "--confirm",
        type=int,
        metavar="N",
        help="report a change only after N consecutive sightings (flap damping; default 1)",
    )
    n = p.add_argument_group("notifications (watch mode)")
    n.add_argument(
        "--webhook",
        metavar="URL",
        help="POST events to this https URL; use env:NAME to read it from an environment variable",
    )
    n.add_argument(
        "--webhook-format",
        dest="webhook_kind",
        choices=["generic", "slack"],
        help="payload format (default: generic JSON)",
    )
    n.add_argument(
        "--notify-on",
        metavar="EVENTS",
        help="comma-separated: initial,change,recovered,heartbeat,error (default: change,recovered,error)",
    )
    n.add_argument(
        "--webhook-secret-env",
        metavar="NAME",
        help=f"env var holding the HMAC signing key (default: {DEFAULT_WEBHOOK_SECRET_ENV} if set)",
    )
    n.add_argument(
        "--webhook-allow-private",
        action="store_true",
        help="allow private/loopback destinations (disables SSRF protection)",
    )
    n.add_argument("--webhook-allow-http", action="store_true", help="allow plain http:// webhooks")
    n.add_argument("--webhook-include-report", action="store_true", help="include the full report in generic payloads")
    m = p.add_argument_group("metrics (watch mode)")
    m.add_argument("--metrics-port", type=int, metavar="PORT", help="serve Prometheus metrics at /metrics on this port")
    m.add_argument("--metrics-bind", metavar="ADDR", help="address to bind (default: 127.0.0.1)")
    m.add_argument(
        "--metrics-token-env",
        metavar="NAME",
        help=f"env var holding a bearer token (default: {DEFAULT_METRICS_TOKEN_ENV} if set)",
    )
    o = p.add_argument_group("output and logging")
    o.add_argument("--color", choices=["auto", "always", "never"])
    o.add_argument("--ascii", action="store_true", help="use ASCII symbols instead of Unicode")
    o.add_argument("-v", "--verbose", action="count", default=None, help="log more detail to stderr (-vv for debug)")
    o.add_argument("--log-format", choices=["text", "json"], help="log line format (default: text)")
    o.add_argument("--log-file", metavar="FILE", help="append logs to FILE instead of stderr")
    p.add_argument("--version", action="version", version=f"netdoctor {__version__}")
    return p


def _can_encode(stream: object, text: str) -> bool:
    try:
        text.encode(getattr(stream, "encoding", None) or "ascii")
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def _use_color(mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty() and (sys.platform != "win32" or "WT_SESSION" in os.environ)


def _silence_stdout() -> None:
    """Point stdout at /dev/null so the interpreter's exit-time flush cannot raise again."""
    with contextlib.suppress(Exception):
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)


def _write_stdout(text: str) -> None:
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:  # legacy console code pages: degrade instead of crashing
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        sys.stdout.write(text.encode(enc, "replace").decode(enc))


def resolve_settings(args: argparse.Namespace) -> Settings:
    settings = Settings()
    if args.config:
        data, base = load_file(args.config)
        apply_file(settings, data, base, path=args.config)
    apply_args(settings, args)
    return settings


def validate_settings(settings: Settings, *, need_targets: bool = True) -> None:
    """Cross-field validation. Raises SettingsError/TargetError/ValueError before any network traffic."""
    if need_targets:
        parse_targets(settings.targets)
    if settings.scope_file is not None or not settings.third_party:
        which = "--scope" if settings.scope_file is not None else "--no-third-party"
        if not need_targets:
            raise SettingsError(f"--check-internet works by contacting other servers; it cannot be used with {which}")
        asked = settings.cli_explicit & {"dns_compare", "reference"}
        if settings.doh_servers or any(getattr(settings, name) for name in asked):
            raise SettingsError(f"--dns-compare, --reference and --doh contact third parties; not with {which}")
        if settings.webhook_url and settings.scope_file is None:  # with a scope, its host is checked against it
            raise SettingsError("--webhook contacts a third party; not with --no-third-party")
    parse_mode(settings.out_mode)
    if settings.ca_bundle and not os.path.isfile(settings.ca_bundle):
        raise SettingsError(f"ca_bundle file not found: {settings.ca_bundle}")
    if settings.doh_servers and not settings.dns_compare:
        raise SettingsError("DNS-over-HTTPS needs the DNS cross-check; remove --no-dns-compare or the DoH servers")
    if settings.watch:
        if settings.format not in WATCH_FORMATS:
            raise SettingsError(f"watch mode supports formats {', '.join(WATCH_FORMATS)} (got {settings.format})")
        if settings.max_runs is not None and settings.max_runs < 1:
            raise SettingsError("max-runs must be >= 1")
    else:
        stray = sorted(settings.cli_explicit & WATCH_ONLY)
        if stray:
            raise SettingsError(f"{', '.join(stray)}: only valid in watch mode (add --watch)")
    settings.to_config()  # validates every numeric range


def _list_protocols() -> int:
    rows = [
        f"  {p.name + '://':<15}{p.port or '-':>6} {p.transport}  {p.description}" for p in protocols.all_protocols()
    ]
    web = "  http(s)://        80/443 tcp  Websites (the default)"
    _write_stdout("\n".join(["Protocols (netdoctor PROTOCOL://host[:port]):", web, *rows]) + "\n")
    return EXIT_HEALTHY


def _check_internet(s: Settings) -> int:
    try:
        result = local.check_internet(s.to_config())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    if s.format in ("json", "jsonl"):
        text = json.dumps(to_plain(result), indent=2 if s.format == "json" else None) + "\n"
    elif s.format == "simple":
        text = report.explain_connection(result) + "\n"
    else:
        ascii_only = s.ascii or not _can_encode(sys.stdout, _SYMBOLS)
        text = report.render_connection(result, ascii_only=ascii_only, color=_use_color(s.color))
    if s.out:
        try:
            atomic_write_text(s.out, text, mode=parse_mode(s.out_mode))
        except OSError as exc:
            print(f"netdoctor: error: cannot write {s.out}: {exc}", file=sys.stderr)
            return EXIT_USAGE
    else:
        _write_stdout(text)
    if any(i.grade == "fail" for i in result.items):
        return EXIT_FAILING
    warned = any(i.grade == "warn" for i in result.items)
    return EXIT_DEGRADED if warned or result.verdict.culprit is Culprit.UNKNOWN else EXIT_HEALTHY


def _ask(settings: Settings) -> None:
    """Run with no arguments in a terminal: ask what to check, and answer in plain language."""
    sys.stderr.write("Website or server to check (or press Enter to check your own internet): ")
    sys.stderr.flush()
    answer = sys.stdin.readline().strip()
    settings.targets = answer.split()
    settings.format = "simple"


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _main(argv)
    finally:
        activity.note("end")
        activity.stop()


def _main(argv: Sequence[str] | None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_protocols:
        return _list_protocols()
    internet = args.check_internet
    try:
        settings = resolve_settings(args)
        if internet and (args.targets or args.sites or settings.watch):
            parser.error("--check-internet takes no TARGET and cannot be combined with --watch")
        no_arguments = (list(argv) if argv is not None else sys.argv[1:]) == []
        if not settings.targets and no_arguments and sys.stdin and sys.stdin.isatty():
            try:
                _ask(settings)
            except KeyboardInterrupt:
                print(file=sys.stderr)
                return EXIT_INTERRUPTED
            internet = not settings.targets
        if not settings.targets and not internet:
            parser.error("at least one TARGET is required (or set 'targets' in the config file)")
        if internet:
            settings.targets = []
        validate_settings(settings, need_targets=not internet)
        if (args.baseline or args.fail_on) and (internet or settings.watch):
            raise SettingsError(
                "--baseline and --fail-on work on one check of targets, not --watch or --check-internet"
            )
        if args.fail_on == "worse" and not args.baseline:
            raise SettingsError("--fail-on worse needs --baseline FILE to compare with")
        old = baseline.load(args.baseline) if args.baseline else None
        try:
            setup_logging(settings.verbose, settings.log_format, settings.log_file)
        except OSError as exc:
            raise SettingsError(f"cannot open log file {settings.log_file}: {exc}") from exc
        if settings.activity_log is not None and not args.print_config:
            try:
                activity.start(settings.activity_log)
            except OSError as exc:
                raise SettingsError(f"cannot open activity log {settings.activity_log}: {exc}") from exc
            named = [activity.without_secrets(t) for t in settings.targets]
            activity.note("start", tool_version=__version__, targets=named, scope=settings.scope_file)
        if settings.scope_file is not None and not args.print_config:  # refuse before anything is sent anywhere
            cfg = settings.to_config()
            admit_all(parse_targets(settings.targets), cfg)
            if settings.watch and settings.webhook_url:
                _admit_webhook(resolve_env_ref(settings.webhook_url), cfg)
    except (SettingsError, TargetError, ValueError, OSError) as exc:
        print(f"netdoctor: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        if args.print_config:
            print(json.dumps(settings.redacted(), indent=2))
            return EXIT_HEALTHY
        if internet:
            return _check_internet(settings)
        if settings.watch:
            return _watch(settings)
        return _one_shot(settings, old, args.fail_on)
    except BlockedTargetError as exc:  # a name moved out of scope after the check at the start
        print(f"netdoctor: error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except BrokenPipeError:  # `netdoctor ... | head`: exit quietly instead of printing a traceback
        _silence_stdout()
        return EXIT_PIPE


# --------------------------------------------------------------------------- one-shot
def _render(session: SessionReport, s: Settings) -> str:
    if s.format == "simple":
        return "\n\n".join(report.explain_report(r) for r in session.reports) + "\n"
    if s.format == "json":
        return report.render_json(session) + "\n"
    if s.format == "jsonl":
        return "".join(report.render_json_line(r, session.tool_version) for r in session.reports)
    if s.format == "markdown":
        return report.render_markdown(session)
    if s.format == "html":
        return render_html(session)
    if s.format == "prometheus":
        return render_prometheus(session)
    if s.format == "sarif":
        return render_sarif(session) + "\n"
    to_file = bool(s.out)
    return report.render_text(
        session,
        ascii_only=s.ascii or (not to_file and not _can_encode(sys.stdout, _SYMBOLS)),
        color=False if to_file else _use_color(s.color),
    )


def _compare(session: SessionReport, old: dict[str, dict[str, Any]], fmt: str) -> bool:
    """Attach the differences to each report. Returns whether anything could not be compared."""
    incomplete = False
    for rep in session.reports:
        if rep.target not in old:
            print(f"netdoctor: warning: {rep.target} is not in the baseline", file=sys.stderr)
            incomplete = True
            continue
        rep.changes = baseline.compare(rep, old[rep.target])
        rep.compared = baseline.compared_sections(rep, old[rep.target])
        for part in baseline.not_rechecked(rep, old[rep.target]):
            print(
                f"netdoctor: warning: {rep.target}: in the baseline but not checked this time: {part}", file=sys.stderr
            )
            incomplete = True
        if fmt in ("html", "prometheus"):  # these have nowhere to show it
            for change in rep.changes:
                print(f"netdoctor: {rep.target}: {report.change_text(change)}", file=sys.stderr)
    return incomplete


def _tripped(session: SessionReport, level: str, incomplete: bool) -> bool:
    """Whether ``--fail-on`` should fail the run."""
    if level == "worse":
        return incomplete or any(c.worse for rep in session.reports for c in rep.changes or [])
    severity = Severity.WARNING if level == "warn" else Severity.CRITICAL
    grades = ("warn", "fail") if level == "warn" else ("fail",)
    statuses = (Status.DEGRADED, Status.FAILING) if level == "warn" else (Status.FAILING,)
    return any(
        rep.status in statuses
        or any(f.severity >= severity for f in rep.findings)
        or any(i.grade in grades or i.id.startswith("error-") for i in rep.audit)
        for rep in session.reports
    )


def _one_shot(s: Settings, old: dict[str, dict[str, Any]] | None = None, fail_on: str | None = None) -> int:
    stream = s.format == "jsonl" and not s.out
    incomplete = False

    def finished(rep: TargetReport) -> None:
        nonlocal incomplete
        if old is not None:
            single = SessionReport(__version__, "", [rep])
            incomplete = _compare(single, old, s.format) or incomplete
        _write_stdout(report.render_json_line(rep, __version__))
        sys.stdout.flush()

    try:
        session = run(s.targets, s.to_config(), finished if stream else None)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    if not stream:
        incomplete = _compare(session, old, s.format) if old is not None else False
    text = "" if stream else _render(session, s)
    if s.out:
        try:
            atomic_write_text(s.out, text, mode=parse_mode(s.out_mode))
        except OSError as exc:
            print(f"netdoctor: error: cannot write {s.out}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        print(f"Report written to {s.out}", file=sys.stderr)
    elif not stream:  # streamed lines are already out
        _write_stdout(text)
    if not fail_on:
        return _EXIT_FOR[session.worst_status]
    untested = sum(i.grade == "unknown" for rep in session.reports for i in rep.audit)
    if untested:
        print(f"netdoctor: note: {untested} check(s) could not be tested and are not counted", file=sys.stderr)
    return EXIT_FAILING if _tripped(session, fail_on, incomplete) else EXIT_HEALTHY


# --------------------------------------------------------------------------- watch
def _install_sigterm(flag: list[bool]) -> Callable[[], None]:
    """Turn SIGTERM (docker stop, systemd, Kubernetes) into a graceful shutdown.

    The handler raises ``KeyboardInterrupt`` so the normal cleanup path runs: pending notifications
    are flushed, the summary is printed and the metrics server is stopped. Returns a restore function.
    """

    def handler(signum: int, frame: object) -> None:
        flag.append(True)
        raise KeyboardInterrupt

    try:
        previous = signal.signal(signal.SIGTERM, handler)
    except (ValueError, OSError):  # not the main thread, or the platform has no SIGTERM
        return lambda: None

    def restore() -> None:
        signal.signal(signal.SIGTERM, previous)

    return restore


def _admit_webhook(url: str, cfg: Config) -> None:
    """With a scope, a webhook may only go to a host inside it. Checked again at every delivery."""
    host = urlsplit(url).hostname or ""
    try:
        resolve_destination(host, 443, allow_private=True, timeout=cfg.timeout, scope=cfg.scope)
    except NotifyError as exc:
        raise SettingsError(f"--webhook: {exc}") from exc


def _build_notifier(s: Settings) -> WebhookNotifier | None:
    if not s.webhook_url:
        return None
    cfg = WebhookConfig(
        url=resolve_env_ref(s.webhook_url),
        secret=secret_from_env(s.webhook_secret_env, DEFAULT_WEBHOOK_SECRET_ENV),
        kind=s.webhook_kind,
        events=frozenset(s.webhook_events),
        allow_private=s.webhook_allow_private,
        allow_http=s.webhook_allow_http,
        include_report=s.webhook_include_report,
        scope=s.to_config().scope,
        ca_bundle=s.ca_bundle,
    )
    return WebhookNotifier(cfg)


def _watch(s: Settings) -> int:
    """Watch mode. Events go to stdout (or are appended to ``--out``); chatter goes to stderr."""
    cfg = s.to_config()
    notifier: WebhookNotifier | None = None
    metrics: MetricsServer | None = None
    out_fh: TextIO | None = None
    try:
        watcher = Watcher(s.targets, cfg, interval=s.interval, heartbeat=s.heartbeat, confirm=s.confirm)
        notifier = _build_notifier(s)
        if s.metrics_port is not None:
            token = secret_from_env(s.metrics_token_env, DEFAULT_METRICS_TOKEN_ENV)
            n = notifier
            try:
                metrics = MetricsServer(
                    lambda: render_prometheus(
                        watcher.last_session,
                        runs=watcher.runs,
                        errors=watcher.errors,
                        last_success_ts=watcher.last_success_ts,
                        notifications=(n.sent, n.failed, n.dropped) if n else None,
                    ),
                    bind=s.metrics_bind,
                    port=s.metrics_port,
                    token=token,
                )
            except OSError as exc:
                raise SettingsError(
                    f"cannot start the metrics server on {s.metrics_bind}:{s.metrics_port}: {exc}"
                ) from exc
            metrics.start()
        if s.out:
            try:
                fd = open_private(s.out, os.O_WRONLY | os.O_APPEND | os.O_CREAT, parse_mode(s.out_mode))
                out_fh = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
            except OSError as exc:
                raise SettingsError(f"cannot open {s.out}: {exc}") from exc
    except (SettingsError, ValueError) as exc:
        if notifier:
            notifier.close(1.0)
        if metrics:
            metrics.stop()
        print(f"netdoctor: error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        return _watch_loop(s, watcher, notifier, metrics, out_fh)
    finally:
        if out_fh is not None:  # closed on every path, including an unexpected exception
            out_fh.close()


def _watch_loop(
    s: Settings,
    watcher: Watcher,
    notifier: WebhookNotifier | None,
    metrics: MetricsServer | None,
    out_fh: TextIO | None,
) -> int:
    ascii_only = s.ascii or (out_fh is None and not _can_encode(sys.stdout, _SYMBOLS))
    color = out_fh is None and _use_color(s.color)
    stream = out_fh or sys.stdout

    def write(line: str) -> None:
        stream.write(line + "\n")
        stream.flush()

    def emit(event: WatchEvent) -> None:
        if s.format == "json":
            write(render_event_json(event))
        else:
            write(render_event_text(event, ascii_only=ascii_only, color=color))
        if notifier is not None:
            notifier.submit(event)

    extras = []
    if s.webhook_url:
        extras.append(f"notifying {redact_url(resolve_env_ref(s.webhook_url))}")
    if metrics:
        extras.append(f"metrics on {s.metrics_bind}:{metrics.port}")
    if s.out:
        extras.append(f"appending to {s.out}")
    print(
        f"netdoctor {__version__}: watching {len(watcher.targets)} target(s) every {watcher.interval:g}s"
        + "".join(f", {e}" for e in extras)
        + " (Ctrl-C to stop)",
        file=sys.stderr,
    )
    last = None
    interrupted = False
    terminated: list[bool] = []
    restore_sigterm = _install_sigterm(terminated)
    try:
        # The batch was checked against the scope at startup; a target that leaves it later must not cost the rest.
        cycle = partial(run, admit=False) if watcher.cfg.scope else run
        last = watcher.loop(emit, max_runs=s.max_runs, runner=cycle)
    except KeyboardInterrupt:
        interrupted = True
    except BrokenPipeError:  # e.g. `netdoctor --watch ... | head`
        with contextlib.suppress(Exception):
            sys.stdout.close()
        interrupted = True
    finally:
        restore_sigterm()
        # flush pending notifications first so the final state change is not lost
        if notifier is not None:
            notifier.close()
            if notifier.failed or notifier.dropped:
                print(
                    f"netdoctor: warning: {notifier.failed} notification(s) failed, {notifier.dropped} dropped",
                    file=sys.stderr,
                )
        if metrics is not None:
            metrics.stop()
    with contextlib.suppress(BrokenPipeError, ValueError, OSError):  # stdout/out file may already be closed
        summary = watcher.summary()
        write(render_event_json(summary) if s.format == "json" else render_summary_text(summary))
    if interrupted:
        return EXIT_TERMINATED if terminated else EXIT_INTERRUPTED
    return _EXIT_FOR[last.worst_status] if last else EXIT_FAILING
