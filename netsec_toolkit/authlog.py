"""Analyse d'un journal d'authentification SSH (format sshd / auth.log).

Objectif : repérer les adresses IP avec beaucoup d'échecs de connexion,
signe possible d'une attaque par force brute.
"""
import re
from collections import Counter

# Exemple de ligne : Dec 30 08:12:01 serveur sshd[1234]: Failed password
# for invalid user admin from 203.0.113.10 port 51234 ssh2
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9.]+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9.]+)"
)


def analyze_auth_log(lines, threshold: int = 5) -> dict:
    """Compte les échecs par IP et signale celles au-dessus du seuil."""
    failed_by_ip = Counter()
    failed_by_user = Counter()
    accepted = 0
    for line in lines:
        match = FAILED_RE.search(line)
        if match:
            failed_by_ip[match.group("ip")] += 1
            failed_by_user[match.group("user")] += 1
            continue
        if ACCEPTED_RE.search(line):
            accepted += 1
    suspicious = [
        {"ip": ip, "failed_attempts": count}
        for ip, count in failed_by_ip.most_common()
        if count >= threshold
    ]
    return {
        "total_failed": sum(failed_by_ip.values()),
        "total_accepted": accepted,
        "failed_by_ip": dict(failed_by_ip.most_common()),
        "failed_by_user": dict(failed_by_user.most_common()),
        "threshold": threshold,
        "suspicious_ips": suspicious,
    }
