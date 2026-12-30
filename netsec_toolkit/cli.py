"""Interface en ligne de commande de netsec-toolkit.

Exemples :
    python -m netsec_toolkit subnet 192.168.1.10/24
    python -m netsec_toolkit headers --url https://example.com
    python -m netsec_toolkit authlog samples/auth.log --threshold 3
    python -m netsec_toolkit password "Phrase-De-Passe-2026!"
"""
import argparse
import getpass
import json
import sys

from .authlog import analyze_auth_log
from .headers import check_headers, fetch_headers
from .password import check_password
from .subnet import calculate_subnet


def _print_json(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="netsec-toolkit",
                                     description="Boîte à outils réseau et sécurité.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("subnet", help="Calculer un sous-réseau IPv4 (CIDR)")
    p.add_argument("cidr", help="Exemple : 192.168.1.10/24")

    p = sub.add_parser("headers", help="Vérifier les en-têtes de sécurité HTTP")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL à tester (requête réelle)")
    group.add_argument("--file", help="Fichier JSON contenant les en-têtes")

    p = sub.add_parser("authlog", help="Analyser un journal d'authentification SSH")
    p.add_argument("file", help="Chemin du fichier de log")
    p.add_argument("--threshold", type=int, default=5,
                   help="Seuil d'échecs pour signaler une IP (défaut : 5)")

    p = sub.add_parser("password", help="Vérifier une politique de mot de passe")
    p.add_argument("password", nargs="?", help="Mot de passe (sinon saisie masquée)")

    args = parser.parse_args(argv)
    try:
        if args.command == "subnet":
            _print_json(calculate_subnet(args.cidr))
        elif args.command == "headers":
            if args.url:
                headers = fetch_headers(args.url)
            else:
                with open(args.file, encoding="utf-8") as fh:
                    headers = json.load(fh)
            _print_json(check_headers(headers))
        elif args.command == "authlog":
            with open(args.file, encoding="utf-8", errors="ignore") as fh:
                _print_json(analyze_auth_log(fh, threshold=args.threshold))
        elif args.command == "password":
            password = args.password or getpass.getpass("Mot de passe à tester : ")
            _print_json(check_password(password))
    except (ValueError, OSError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 1
    return 0
