"""Tráfico SINTÉTICO etiquetado para el laboratorio de Acme Andina.

Genera auth.log y access.log de Nginx con tráfico normal (incluidos casos difíciles que NO deben alertar) y un
ataque de principio a fin. Cada línea lleva su etiqueta: "benign" o el tipo de ataque. Las IPs del atacante son
de los rangos de documentación (RFC 5737), así que no apuntan a nadie real.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

ATTACKER = "203.0.113.66"  # escanea, inyecta SQL, hace fuerza bruta, entra y escala privilegios
SCANNER = "198.51.100.23"  # solo escaneo web
INTERNAL_SCANNER = "10.20.0.15"  # escáner autorizado de la empresa: no debe alertar
HOST = "web-01"
EMPLOYEES = {"ana": "10.0.4.21", "luis": "10.0.4.37", "deploy": "10.0.9.5", "carla": "10.0.4.52"}
PAGES = ["/", "/productos", "/productos/cafe-tostado", "/carrito", "/contacto", "/blog/como-preparar-cafe",
         "/static/app.js", "/static/estilos.css", "/api/stock?id=12", "/buscar?q=cafe+organico"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1",
       "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15"]


def _auth(t: datetime, msg: str, proc: str = "sshd", pid: int = 1000) -> str:
    return f"{t.strftime('%Y-%m-%dT%H:%M:%S')}+00:00 {HOST} {proc}[{pid}]: {msg}"


def _nginx(t: datetime, ip: str, method: str, target: str, status: int, ua: str, size: int = 512) -> str:
    return f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "{method} {target} HTTP/1.1" {status} {size} "-" "{ua}"'


def generate(start: datetime | None = None, seed: int = 42, hours: int = 6) -> dict[str, list[tuple[str, str]]]:
    rng = random.Random(seed)
    start = start or datetime(2026, 12, 18, 8, 0, tzinfo=timezone.utc)
    auth: list[tuple[datetime, str, str]] = []
    web: list[tuple[datetime, str, str]] = []

    # ---- tráfico normal ----
    for _ in range(hours * 220):
        t = start + timedelta(seconds=rng.randint(0, hours * 3600))
        ip = f"181.{rng.randint(48, 63)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        page = rng.choice(PAGES)
        web.append((t, _nginx(t, ip, "GET", page, rng.choice([200] * 20 + [304, 404]), rng.choice(UAS),
                              rng.randint(300, 9000)), "benign"))
    # casos difíciles que NO son ataques
    for i, q in enumerate(["/buscar?q=select+comfort+silla", "/buscar?q=cafe+union+de+productores",
                           "/blog/por-que-1=1-no-es-magia", "/productos?orden=precio&dir=asc"]):
        t = start + timedelta(minutes=30 + i * 40)
        web.append((t, _nginx(t, "181.52.10.8", "GET", q, 200, UAS[0]), "benign"))
    for i in range(6):  # el escáner autorizado de la empresa
        t = start + timedelta(hours=1, minutes=i)
        web.append((t, _nginx(t, INTERNAL_SCANNER, "GET", rng.choice(["/", "/.env", "/login"]), 404,
                              "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"), "benign"))

    for user, ip in EMPLOYEES.items():
        for d in range(0, hours * 60, 95):
            t = start + timedelta(minutes=d + rng.randint(0, 20))
            if rng.random() < 0.35:  # se equivoca 1 a 3 veces antes de entrar
                for k in range(rng.randint(1, 3)):
                    auth.append((t + timedelta(seconds=k * 6), _auth(t + timedelta(seconds=k * 6),
                                 f"Failed password for {user} from {ip} port {rng.randint(40000, 60000)} ssh2"), "benign"))
                t += timedelta(seconds=25)
            auth.append((t, _auth(t, f"Accepted publickey for {user} from {ip} port {rng.randint(40000, 60000)} ssh2"),
                         "benign"))
            if user in ("deploy", "ana") and rng.random() < 0.5:
                t2 = t + timedelta(minutes=2)
                cmd = rng.choice(["/usr/bin/systemctl restart nginx", "/usr/bin/apt-get update", "/usr/bin/journalctl -u app"])
                auth.append((t2, _auth(t2, f"{user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}", "sudo", 2000),
                             "benign"))
    t = start + timedelta(hours=4)  # cuenta de emergencia documentada: tampoco alerta
    auth.append((t, _auth(t, "breakglass : TTY=pts/1 ; PWD=/root ; USER=root ; COMMAND=/bin/bash", "sudo", 2001), "benign"))

    # ---- el ataque ----
    t0 = start + timedelta(hours=2, minutes=10)
    nikto = "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)"
    for i, path in enumerate(["/admin", "/phpmyadmin/", "/backup.zip", "/server-status", "/cgi-bin/test.cgi"]):
        t = t0 + timedelta(seconds=i)
        web.append((t, _nginx(t, SCANNER, "GET", path, 404, nikto), "scanner"))
    for i, path in enumerate(["/.env", "/.git/config", "/wp-config.php.bak"]):
        t = t0 + timedelta(seconds=10 + i)
        web.append((t, _nginx(t, SCANNER, "GET", path, 404, nikto), "sensitive"))

    t1 = start + timedelta(hours=3)
    sqlmap = "sqlmap/1.8.11#stable (https://sqlmap.org)"
    for i, q in enumerate(["id=12%27%20OR%20%271%27%3D%271", "id=12%20UNION%20ALL%20SELECT%20NULL%2Cusername%2Cpassword%20FROM%20users--",
                           "id=12%20AND%20SLEEP(5)", "id=12%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables"]):
        t = t1 + timedelta(seconds=i * 3)
        web.append((t, _nginx(t, ATTACKER, "GET", f"/api/stock?{q}", 500, sqlmap), "sqli"))
    for i, target in enumerate(["/static/../../../../etc/passwd", "/descargas?archivo=..%2f..%2f..%2fetc%2fpasswd"]):
        t = t1 + timedelta(seconds=20 + i)
        web.append((t, _nginx(t, ATTACKER, "GET", target, 400, UAS[0]), "traversal"))

    t2 = t1 + timedelta(minutes=5)
    for i in range(40):
        t = t2 + timedelta(seconds=i * 4)
        user = rng.choice(["root", "admin", "deploy", "oracle", "test", "ubuntu"])
        invalid = "" if user in ("root", "deploy") else "invalid user "
        auth.append((t, _auth(t, f"Failed password for {invalid}{user} from {ATTACKER} port {rng.randint(30000, 65000)} ssh2",
                              pid=3000 + i), "bruteforce"))
    t = t2 + timedelta(seconds=170)
    auth.append((t, _auth(t, f"Accepted password for deploy from {ATTACKER} port 51123 ssh2", pid=3100), "compromise"))
    t = t + timedelta(minutes=1)
    auth.append((t, _auth(t, "deploy : TTY=pts/2 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash", "sudo", 3101),
                 "privesc"))

    auth.sort(key=lambda x: x[0])
    web.sort(key=lambda x: x[0])
    return {"linux_auth": [(line, label) for _, line, label in auth], "nginx": [(line, label) for _, line, label in web]}


# Qué regla debe cubrir cada etiqueta de ataque (verdad de referencia para las métricas)
EXPECTED = {
    "scanner": {"web_scanner_ua"},
    "sensitive": {"web_sensitive_files", "web_scanner_ua"},
    "sqli": {"web_sqli", "web_scanner_ua"},
    "traversal": {"web_path_traversal"},
    "bruteforce": {"ssh_bruteforce", "ssh_bruteforce_then_success"},
    "compromise": {"ssh_bruteforce_then_success"},
    "privesc": {"sudo_root_shell"},
}
