"""Run every protocol check against real server software, then against the *wrong* servers.

    python scripts/verify_real_servers.py

Needs Linux, root, and whichever servers you want covered (missing ones are skipped):
openssh-server redis-server memcached postgresql mariadb-server mosquitto rabbitmq-server slapd
dovecot-imapd dovecot-pop3d exim4-daemon-light vsftpd prosody xrdp samba coturn chrony dnsmasq-base
kamailio, plus ``pip install aioquic websockets cryptography``. Everything runs on 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import datetime
import glob
import ipaddress
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from netdoctor.config import Config
from netdoctor.runner import diagnose

WORK = Path(tempfile.mkdtemp(prefix="nd-real-"))
os.chmod(WORK, 0o755)
PROCS: list[subprocess.Popen] = []


def free_port() -> int:
    for _ in range(100):
        with socket.socket() as t, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            t.bind(("127.0.0.1", 0))
            port = t.getsockname()[1]
            try:
                u.bind(("127.0.0.1", port))
            except OSError:
                continue
            return port
    raise RuntimeError("no free port")


def certificate() -> tuple[Path, Path, Path]:
    """A throw-away CA and a server certificate for localhost / 127.0.0.1."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)

    def build(subject, issuer, key, signer, extensions):
        b = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=1))
            .not_valid_after(now + datetime.timedelta(days=90))
        )
        for ext, critical in extensions:
            b = b.add_extension(ext, critical=critical)
        return b.sign(signer, hashes.SHA256())

    ca_key = rsa.generate_private_key(65537, 2048)
    key = rsa.generate_private_key(65537, 2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "netdoctor test CA")])
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    usage = x509.KeyUsage(True, False, False, False, False, True, True, False, False)
    ca = build(
        ca_name, ca_name, ca_key, ca_key, [(x509.BasicConstraints(True, None), True), (usage, True), (ski, False)]
    )
    san = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    leaf = build(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]),
        ca_name,
        key,
        ca_key,
        [
            (san, False),
            (x509.BasicConstraints(False, None), True),
            (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False),
            (x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False),
        ],
    )
    pem = serialization.Encoding.PEM
    ca_file, cert_file, key_file = WORK / "ca.pem", WORK / "cert.pem", WORK / "key.pem"
    ca_file.write_bytes(ca.public_bytes(pem))
    cert_file.write_bytes(leaf.public_bytes(pem) + ca.public_bytes(pem))
    key_file.write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    )
    for f in (ca_file, cert_file, key_file):
        os.chmod(f, 0o644)
    return ca_file, cert_file, key_file


def which(name: str) -> str | None:
    return shutil.which(name, path=os.environ["PATH"] + ":/usr/sbin:/sbin")


def spawn(args: list[str], name: str, **kw) -> None:
    log = open(WORK / f"{name}.log", "wb")  # noqa: SIM115
    PROCS.append(subprocess.Popen(args, stdout=log, stderr=log, stdin=subprocess.DEVNULL, **kw))


def conf(name: str, text: str) -> str:
    path = WORK / name
    path.write_text(textwrap.dedent(text))
    os.chmod(path, 0o644)
    return str(path)


def private_dir(name: str, owner: str | None = None) -> Path:
    d = WORK / name
    d.mkdir(exist_ok=True)
    os.chmod(d, 0o755)
    if owner:
        shutil.chown(d, owner, owner)
    return d


def wait_tcp(port: int, seconds: float = 40) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.5):
                return True
        except OSError:
            time.sleep(0.3)
    return False


# --------------------------------------------------------------------------- servers
# each returns {scheme: port}
def start_ssh(ca, crt, key):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(WORK / "hostkey")], check=True)
    os.makedirs("/run/sshd", exist_ok=True)
    port = free_port()
    spawn([which("sshd"), "-D", "-e", "-f", "/dev/null", "-p", str(port), "-h", str(WORK / "hostkey"),
           "-o", "ListenAddress=127.0.0.1", "-o", "PidFile=none"], "ssh")  # fmt: skip
    return {"ssh": port}


def start_redis(ca, crt, key):
    port, tls = free_port(), free_port()
    spawn([which("redis-server"), "--port", str(port), "--tls-port", str(tls), "--tls-cert-file", str(crt),
           "--tls-key-file", str(key), "--tls-ca-cert-file", str(ca), "--tls-auth-clients", "no",
           "--bind", "127.0.0.1", "--save", ""], "redis")  # fmt: skip
    return {"redis": port, "rediss": tls}


def start_memcached(ca, crt, key):
    port = free_port()
    spawn([which("memcached"), "-u", "nobody", "-l", "127.0.0.1", "-p", str(port), "-U", "0"], "memcached")
    return {"memcached": port}


def start_postgres(ca, crt, key):
    bindir = Path(sorted(glob.glob("/usr/lib/postgresql/*/bin"))[-1])
    data = private_dir("pg", "postgres")
    os.chmod(data, 0o700)
    for src, name in ((crt, "server.crt"), (key, "server.key")):
        copy = WORK / name
        shutil.copy(src, copy)
        shutil.chown(copy, "postgres", "postgres")
        os.chmod(copy, 0o600)
    subprocess.run(["su", "postgres", "-c", f"{bindir}/initdb -D {data}/db"], check=True, capture_output=True)
    port = free_port()
    opts = (f"-p {port} -h 127.0.0.1 -k {data} -c ssl=on -c ssl_cert_file={WORK}/server.crt "
            f"-c ssl_key_file={WORK}/server.key")  # fmt: skip
    spawn(["su", "postgres", "-c", f"{bindir}/postgres -D {data}/db {opts}"], "postgres")
    return {"postgres": port}


def start_mysql(ca, crt, key):
    data = private_dir("maria", "mysql")
    subprocess.run(["mariadb-install-db", "--user=mysql", f"--datadir={data}/db"], check=True, capture_output=True)
    port = free_port()
    spawn([which("mariadbd"), "--no-defaults", "--user=mysql", f"--datadir={data}/db", f"--port={port}",
           "--bind-address=127.0.0.1", f"--socket={data}/s.sock"], "mysql")  # fmt: skip
    return {"mysql": port}


def start_mqtt(ca, crt, key):
    port, tls = free_port(), free_port()
    cfg = conf(
        "mosquitto.conf",
        f"""\
        user root
        allow_anonymous true
        listener {port} 127.0.0.1
        listener {tls} 127.0.0.1
        certfile {crt}
        keyfile {key}
        """,
    )
    spawn([which("mosquitto"), "-c", cfg], "mqtt")
    return {"mqtt": port, "mqtts": tls}


def start_amqp(ca, crt, key):
    port = free_port()
    home = private_dir("rabbit")
    env = dict(os.environ, HOME=str(home), RABBITMQ_NODE_PORT=str(port), RABBITMQ_NODE_IP_ADDRESS="127.0.0.1",
               RABBITMQ_MNESIA_BASE=str(home / "mnesia"), RABBITMQ_LOG_BASE=str(home / "log"),
               RABBITMQ_DIST_PORT=str(free_port()), RABBITMQ_NODENAME="ndtest@localhost")  # fmt: skip
    script = glob.glob("/usr/lib/rabbitmq/lib/rabbitmq_server-*/sbin/rabbitmq-server")[0]
    spawn([script], "amqp", env=env)
    return {"amqp": port}


def start_ldap(ca, crt, key):
    port, tls = free_port(), free_port()
    data = private_dir("ldapdata")
    cfg = conf(
        "slapd.conf",
        f"""\
        include /etc/ldap/schema/core.schema
        modulepath /usr/lib/ldap
        moduleload back_mdb
        TLSCertificateFile {crt}
        TLSCertificateKeyFile {key}
        allow bind_v2
        database mdb
        suffix "dc=example,dc=com"
        directory {data}
        """,
    )
    spawn([which("slapd"), "-d", "0", "-f", cfg, "-h", f"ldap://127.0.0.1:{port}/ ldaps://127.0.0.1:{tls}/"], "ldap")
    return {"ldap": port, "ldaps": tls}


def start_dovecot(ca, crt, key):
    ports = {n: free_port() for n in ("imap", "imaps", "pop3", "pop3s")}
    base = private_dir("dovecot")
    listeners = "".join(
        f"service {svc}-login {{\n inet_listener {plain} {{\n port={ports[plain]}\n }}\n"
        f" inet_listener {plain}s {{\n port={ports[plain + 's']}\n ssl=yes\n }}\n}}\n"
        for svc, plain in (("imap", "imap"), ("pop3", "pop3"))
    )
    cfg = conf(
        "dovecot.conf",
        f"""\
        protocols = imap pop3
        listen = 127.0.0.1
        base_dir = {base}
        log_path = {WORK}/dovecot-main.log
        ssl = yes
        ssl_cert = <{crt}
        ssl_key = <{key}
        passdb {{
          driver = static
          args = password=unused
        }}
        userdb {{
          driver = static
          args = uid=nobody gid=nogroup home=/tmp
        }}
        """,
    )
    Path(cfg).write_text(Path(cfg).read_text() + listeners)
    spawn([which("dovecot"), "-F", "-c", cfg], "dovecot")
    return ports


def start_smtp(ca, crt, key):
    ports = {"smtp": free_port(), "smtps": free_port()}
    spool = private_dir("exim", "Debian-exim")
    for src, name in ((crt, "exim.crt"), (key, "exim.key")):
        shutil.copy(src, spool / name)
        shutil.chown(spool / name, "Debian-exim", "Debian-exim")
    cfg = conf(
        "exim.conf",
        f"""\
        primary_hostname = localhost
        spool_directory = {spool}
        log_file_path = {spool}/%slog
        daemon_smtp_ports = {ports["smtp"]} : {ports["smtps"]}
        local_interfaces = 127.0.0.1
        tls_on_connect_ports = {ports["smtps"]}
        tls_advertise_hosts = *
        tls_certificate = {spool}/exim.crt
        tls_privatekey = {spool}/exim.key
        exim_user = Debian-exim
        begin routers
        begin transports
        """,
    )
    os.chown(cfg, 0, 0)
    spawn([which("exim4"), "-bdf", "-C", cfg], "smtp")
    return {**ports, "submission": ports["smtp"]}


def start_ftp(ca, crt, key):
    port = free_port()
    os.makedirs("/var/run/vsftpd/empty", exist_ok=True)
    cfg = conf(
        "vsftpd.conf",
        f"""\
        listen=YES
        listen_address=127.0.0.1
        listen_port={port}
        background=NO
        anonymous_enable=NO
        local_enable=YES
        ssl_enable=YES
        rsa_cert_file={crt}
        rsa_private_key_file={key}
        seccomp_sandbox=NO
        """,
    )
    spawn([which("vsftpd"), cfg], "ftp")
    return {"ftp": port}


def start_xmpp(ca, crt, key):
    port = free_port()
    data = private_dir("prosody", "prosody")
    cfg = conf(
        "prosody.cfg.lua",
        f"""\
        data_path = "{data}"
        pidfile = "{data}/pid"
        interfaces = {{ "127.0.0.1" }}
        c2s_ports = {{ {port} }}
        s2s_ports = {{ {free_port()} }}
        modules_enabled = {{ "roster"; "saslauth"; "disco"; }}
        authentication = "internal_plain"
        log = {{ info = "*console" }}
        VirtualHost "127.0.0.1"
        """,
    )
    spawn(["su", "prosody", "-s", "/bin/sh", "-c", f"prosody -F --config {cfg}"], "xmpp")
    return {"xmpp": port}


def start_rdp(ca, crt, key):
    port = free_port()
    spawn([which("xrdp"), "--nodaemon", "--port", f"tcp://127.0.0.1:{port}"], "rdp")
    return {"rdp": port}


def start_smb(ca, crt, key):
    port = free_port()
    base = private_dir("samba")
    cfg = conf(
        "smb.conf",
        f"""\
        [global]
        smb ports = {port}
        interfaces = 127.0.0.1/8
        bind interfaces only = yes
        private dir = {base}
        lock directory = {base}
        state directory = {base}
        cache directory = {base}
        pid directory = {base}
        ncalrpc dir = {base}/ncalrpc
        """,
    )
    spawn([which("smbd"), "-F", "--no-process-group", f"--configfile={cfg}"], "smb")
    return {"smb": port}


def start_stun(ca, crt, key):
    port = free_port()
    spawn([which("turnserver"), "-n", "--listening-ip", "127.0.0.1", "--listening-port", str(port), "--no-tls",
           "--no-dtls", "--no-cli", "--log-file", "stdout", "--pidfile", str(WORK / "turn.pid")], "stun")  # fmt: skip
    return {"stun": port}


def start_ntp(ca, crt, key):
    port = free_port()
    cfg = conf(
        "chrony.conf",
        f"""\
        port {port}
        bindaddress 127.0.0.1
        allow 127.0.0.1
        local stratum 8
        cmdport 0
        pidfile {WORK}/chrony.pid
        """,
    )
    spawn([which("chronyd"), "-d", "-x", "-f", cfg], "ntp")
    return {"ntp": port}


def start_dns(ca, crt, key):
    port = free_port()
    spawn([which("dnsmasq"), "-k", f"--port={port}", "--listen-address=127.0.0.1", "--bind-interfaces",
           "--no-resolv", "--no-hosts", "--user=root", f"--pid-file={WORK}/dnsmasq.pid"], "dns")  # fmt: skip
    return {"dns": port}


def start_sip(ca, crt, key):
    port = free_port()
    cfg = conf(
        "kamailio.cfg",
        f"""\
        #!KAMAILIO
        listen=udp:127.0.0.1:{port}
        children=1
        loadmodule "sl.so"
        request_route {{
            sl_send_reply("200", "OK");
        }}
        """,
    )
    run_dir = private_dir("kamailio")
    spawn([which("kamailio"), "-DD", "-E", "-f", cfg, "-Y", str(run_dir), "-P", str(run_dir / "pid")], "sip")
    return {"sip": port}


def _in_thread(main) -> None:
    threading.Thread(target=lambda: asyncio.run(main()), daemon=True).start()


def start_websocket(ca, crt, key):
    import ssl

    import websockets

    port, tls = free_port(), free_port()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)

    async def echo(ws):
        async for message in ws:
            await ws.send(message)

    async def main():
        async with websockets.serve(echo, "127.0.0.1", port), websockets.serve(echo, "127.0.0.1", tls, ssl=ctx):
            await asyncio.Future()

    _in_thread(main)
    return {"ws": port, "wss": tls}


def start_quic(ca, crt, key):
    from aioquic.asyncio import serve
    from aioquic.quic.configuration import QuicConfiguration

    port = free_port()
    configuration = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    configuration.load_cert_chain(crt, key)

    async def main():
        await serve("127.0.0.1", port, configuration=configuration)
        await asyncio.Future()

    _in_thread(main)
    return {"quic": port}


STARTERS = [
    ("sshd", start_ssh), ("redis-server", start_redis), ("memcached", start_memcached), ("su", start_postgres),
    ("mariadbd", start_mysql), ("mosquitto", start_mqtt), ("rabbitmq-server", start_amqp), ("slapd", start_ldap),
    ("dovecot", start_dovecot), ("exim4", start_smtp), ("vsftpd", start_ftp), ("prosody", start_xmpp),
    ("xrdp", start_rdp), ("smbd", start_smb), ("turnserver", start_stun), ("chronyd", start_ntp),
    ("dnsmasq", start_dns), ("kamailio", start_sip), ("python3", start_websocket), ("python3", start_quic),
]  # fmt: skip
UDP = {"dns", "ntp", "stun", "quic", "sip"}
# probes that may legitimately succeed against a server started under another name
SAME = [{"smtp", "submission"}, {"smtps"}]


def compatible(probe: str, server: str) -> bool:
    return probe == server or any(probe in group and server in group for group in SAME)


def main() -> int:
    ca, crt, key = certificate()
    servers: dict[str, int] = {}
    skipped: list[str] = []
    for binary, starter in STARTERS:
        if which(binary) is None:
            skipped.append(starter.__name__[6:])
            continue
        try:
            servers.update(starter(ca, crt, key))
        except Exception as exc:  # noqa: BLE001
            skipped.append(f"{starter.__name__[6:]} ({exc})")
    for name, port in servers.items():
        if name not in UDP and not wait_tcp(port):
            print(f"!! {name} did not start; see {WORK}")
    time.sleep(5)

    cfg = Config(timeout=4, samples=2, icmp=False, reference=(), ca_bundle=str(ca))
    failures = 0
    print("== each check against its real server")
    for name, port in sorted(servers.items()):
        rep = diagnose(f"{name}://localhost:{port}", cfg)
        svc = rep.service
        good = svc is not None and svc.ok
        failures += not good
        extra = "" if svc is None else (svc.banner or str(svc.details) if good else f"{svc.error_kind}: {svc.error}")
        codes = ",".join(f.code for f in rep.findings if f.code != "ALL_CLEAR")
        print(f"  {'PASS' if good else 'FAIL'} {name:<11} {rep.status.value:<8} {codes:<24} {extra[:60]}")

    print("== each check against every *other* server (must never say OK)")
    quick = Config(timeout=1.5, samples=1, icmp=False, reference=(), ca_bundle=str(ca))
    tried, wrong = 0, []
    from concurrent.futures import ThreadPoolExecutor

    cases = [
        (probe, server, port)
        for server, port in servers.items()
        for probe in servers
        if not compatible(probe, server) and (probe in UDP) == (server in UDP)
    ]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = pool.map(lambda c: (c, diagnose(f"{c[0]}://localhost:{c[2]}", quick)), cases)
        for (probe, server, _), rep in results:
            tried += 1
            if rep.service is not None and rep.service.ok:
                wrong.append(f"{probe} said OK against {server}")
    for line in wrong:
        print("  FALSE POSITIVE:", line)
    print(f"  {tried - len(wrong)}/{tried} correctly rejected")
    if skipped:
        print("skipped (not installed):", ", ".join(skipped))
    print("not covered by any real server here: mongodb")
    return 1 if failures or wrong else 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        for p in PROCS:
            p.terminate()
        subprocess.run("pkill -f nd-real- ; pkill -f ndtest@localhost", shell=True, check=False)
    sys.exit(code)
