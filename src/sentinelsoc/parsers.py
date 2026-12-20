"""Normaliza logs de Linux (auth.log / sshd / sudo) y de Nginx (formato combined) a campos estilo ECS.

Cada evento es un dict plano con claves como "source.ip", "user.name", "event.action". Una línea que no se
entiende no se descarta en silencio: queda como evento "unparsed" para que se vea en el panel.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from urllib.parse import unquote_plus, urlsplit

SYSLOG = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2}))|(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
SSH_FAILED = re.compile(r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")
SSH_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")
SSH_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:TTY=(?P<tty>\S+) ; )?PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.+)$")
NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<ruser>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>\S+) (?P<proto>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-) "(?P<referer>[^"]*)" "(?P<ua>[^"]*)"')


def _id(source: str, line: str, n: int) -> str:
    """ID por contenido: reenviar el mismo log (en otras tandas) no duplica eventos. n distingue líneas idénticas."""
    return hashlib.sha256(f"{source}|{n}|{line}".encode()).hexdigest()[:16]


def _ts_syslog(m, year: int) -> str:
    if m.group("iso"):
        return datetime.fromisoformat(m.group("iso").replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
    dt = datetime.strptime(f"{year} {m.group('bsd')}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
    return dt.isoformat()


def parse_linux_auth(line: str, n: int = 0, year: int | None = None) -> dict:
    line = line.rstrip("\n")
    ev = {"event.id": _id("linux_auth", line, n), "event.dataset": "linux.auth", "event.original": line}
    m = SYSLOG.match(line)
    if not m:
        return ev | {"event.action": "unparsed", "@timestamp": datetime.now(timezone.utc).isoformat()}
    ev |= {"@timestamp": _ts_syslog(m, year or datetime.now(timezone.utc).year), "host.name": m.group("host"),
           "process.name": m.group("proc"), "message": m.group("msg")}
    msg = m.group("msg")
    if (x := SSH_FAILED.match(msg)):
        return ev | {"event.action": "ssh_login", "event.outcome": "failure", "user.name": x.group("user"),
                     "source.ip": x.group("ip"), "source.port": int(x.group("port")),
                     "auth.method": x.group("method"), "user.exists": not bool(x.group("invalid"))}
    if (x := SSH_ACCEPTED.match(msg)):
        return ev | {"event.action": "ssh_login", "event.outcome": "success", "user.name": x.group("user"),
                     "source.ip": x.group("ip"), "source.port": int(x.group("port")), "auth.method": x.group("method"),
                     "user.exists": True}
    if (x := SSH_INVALID.match(msg)):
        return ev | {"event.action": "ssh_invalid_user", "event.outcome": "failure", "user.name": x.group("user"),
                     "source.ip": x.group("ip"), "user.exists": False}
    if m.group("proc") == "sudo" and (x := SUDO.match(msg)):
        return ev | {"event.action": "sudo", "event.outcome": "success", "user.name": x.group("user"),
                     "user.target.name": x.group("target"), "process.command_line": x.group("cmd").strip(),
                     "process.working_directory": x.group("pwd")}
    return ev | {"event.action": "other"}


def parse_nginx(line: str, n: int = 0) -> dict:
    line = line.rstrip("\n")
    ev = {"event.id": _id("nginx", line, n), "event.dataset": "nginx.access", "event.original": line}
    m = NGINX.match(line)
    if not m:
        return ev | {"event.action": "unparsed", "@timestamp": datetime.now(timezone.utc).isoformat()}
    ts = datetime.strptime(m.group("time"), "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).isoformat()
    parts = urlsplit(m.group("target"))
    status = int(m.group("status"))
    return ev | {
        "@timestamp": ts, "event.action": "http_request", "event.outcome": "failure" if status >= 400 else "success",
        "source.ip": m.group("ip"), "http.request.method": m.group("method"),
        "url.original": m.group("target"), "url.path": unquote_plus(parts.path),
        "url.query": unquote_plus(parts.query), "http.response.status_code": status,
        "http.response.body.bytes": 0 if m.group("bytes") == "-" else int(m.group("bytes")),
        "user_agent.original": m.group("ua"), "http.request.referrer": m.group("referer"),
    }


PARSERS = {"linux_auth": parse_linux_auth, "nginx": parse_nginx}


def parse_lines(source: str, lines: list[str], year: int | None = None) -> list[dict]:
    if source not in PARSERS:
        raise ValueError(f"fuente desconocida: {source} (usa {', '.join(PARSERS)})")
    out, seen = [], {}
    for line in lines:
        if not line.strip():
            continue
        line = line.rstrip("\r\n")
        n = seen[line] = seen.get(line, -1) + 1  # 0 para la primera copia de una línea, 1 para la segunda…
        ev = parse_linux_auth(line, n, year) if source == "linux_auth" else parse_nginx(line, n)
        out.append(ev)
    return out
