"""Nombres de MITRE ATT&CK (Enterprise) de las técnicas y tácticas que usan las reglas."""

TACTICS = [
    ("reconnaissance", "Reconocimiento"),
    ("initial_access", "Acceso inicial"),
    ("execution", "Ejecución"),
    ("persistence", "Persistencia"),
    ("privilege_escalation", "Escalada de privilegios"),
    ("defense_evasion", "Evasión de defensas"),
    ("credential_access", "Acceso a credenciales"),
    ("discovery", "Descubrimiento"),
    ("lateral_movement", "Movimiento lateral"),
    ("collection", "Recolección"),
    ("exfiltration", "Exfiltración"),
    ("impact", "Impacto"),
]

TECHNIQUES = {
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "initial_access"),
    "T1078": ("Valid Accounts", "initial_access"),
    "T1110.001": ("Brute Force: Password Guessing", "credential_access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "credential_access"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "privilege_escalation"),
    "T1083": ("File and Directory Discovery", "discovery"),
}


def url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


def describe(technique: str) -> dict:
    name, tactic = TECHNIQUES.get(technique, (technique, ""))
    return {"id": technique, "name": name, "tactic": tactic, "url": url(technique)}
