# netsec-toolkit

Petite boîte à outils **réseau et sécurité** en Python, sans aucune
dépendance externe (bibliothèque standard uniquement). Projet
d'apprentissage réalisé dans le cadre de la constitution d'un portfolio
en cybersécurité : le code est volontairement simple, commenté et
testable, pour pouvoir être relu et expliqué en entretien.

## Outils

| Commande | Rôle | Ce que ça démontre |
|---|---|---|
| `subnet` | Calculateur de sous-réseau IPv4 (CIDR → réseau, broadcast, plage d'hôtes, nombre d'hôtes) | Adressage IP et masques de sous-réseau |
| `headers` | Vérification des en-têtes de sécurité HTTP (HSTS, CSP, X-Frame-Options...) | Durcissement d'un serveur web, mitigation XSS/clickjacking |
| `authlog` | Analyse d'un journal SSH : échecs de connexion par IP, détection de force brute | Lecture de logs, détection d'anomalies, expressions régulières |
| `password` | Vérification d'une politique de mot de passe | Politiques d'authentification |

## Prérequis

Python 3.10 ou plus. Rien à installer.

## Utilisation

```bash
# Sous-réseau
python -m netsec_toolkit subnet 192.168.1.10/24

# En-têtes de sécurité d'un site (ou depuis un fichier JSON d'exemple)
python -m netsec_toolkit headers --url https://example.com
python -m netsec_toolkit headers --file samples/headers-example.json

# Journal d'authentification (fichier d'exemple fourni, IP de documentation)
python -m netsec_toolkit authlog samples/auth.log --threshold 5

# Politique de mot de passe (saisie masquée si aucun argument)
python -m netsec_toolkit password
```

Chaque commande affiche un rapport JSON lisible.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limites assumées

- IPv4 uniquement pour le calculateur de sous-réseau.
- Le contrôle de mot de passe est pédagogique : en production, privilégier
  des phrases de passe longues, l'authentification multifacteur et un
  gestionnaire de mots de passe.
- L'analyse de log couvre le format `sshd` classique (auth.log).

## Licence

MIT — voir [LICENSE](LICENSE).
