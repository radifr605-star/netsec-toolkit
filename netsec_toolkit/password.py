"""Vérification d'une politique de mot de passe (longueur, diversité...).

Note : ce contrôle est pédagogique. En production, on privilégie des
phrases de passe longues et un gestionnaire de mots de passe.
"""
import string

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "azerty", "admin",
    "letmein", "motdepasse", "password123", "12345678", "111111",
}


def check_password(password: str, min_length: int = 12) -> dict:
    """Retourne un score /100, le détail des règles et des conseils."""
    checks = {
        "longueur_minimale": len(password) >= min_length,
        "majuscule": any(c.isupper() for c in password),
        "minuscule": any(c.islower() for c in password),
        "chiffre": any(c.isdigit() for c in password),
        "caractere_special": any(c in string.punctuation for c in password),
        "pas_un_mot_de_passe_courant": password.lower() not in COMMON_PASSWORDS,
    }
    advice = []
    if not checks["longueur_minimale"]:
        advice.append(f"Utiliser au moins {min_length} caractères (une phrase de passe est idéale).")
    if not checks["majuscule"]:
        advice.append("Ajouter au moins une majuscule.")
    if not checks["minuscule"]:
        advice.append("Ajouter au moins une minuscule.")
    if not checks["chiffre"]:
        advice.append("Ajouter au moins un chiffre.")
    if not checks["caractere_special"]:
        advice.append("Ajouter au moins un caractère spécial (!, ?, #, ...).")
    if not checks["pas_un_mot_de_passe_courant"]:
        advice.append("Ce mot de passe figure parmi les plus courants : le changer immédiatement.")
    score = round(100 * sum(checks.values()) / len(checks))
    return {"score": score, "checks": checks, "advice": advice,
            "conforme": all(checks.values())}
