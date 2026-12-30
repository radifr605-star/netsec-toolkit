"""Vérification des en-têtes de sécurité HTTP d'une réponse web."""
import urllib.request

# En-têtes attendus : nom -> (rôle, recommandation)
EXPECTED_HEADERS = {
    "Strict-Transport-Security": (
        "Force le navigateur à utiliser HTTPS (protection contre le downgrade).",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "Content-Security-Policy": (
        "Limite les sources de scripts/styles autorisées (mitigation XSS).",
        "Content-Security-Policy: default-src 'self'",
    ),
    "X-Content-Type-Options": (
        "Empêche le navigateur de deviner le type MIME (MIME sniffing).",
        "X-Content-Type-Options: nosniff",
    ),
    "X-Frame-Options": (
        "Empêche l'affichage du site dans une iframe (clickjacking).",
        "X-Frame-Options: DENY (ou frame-ancestors dans la CSP)",
    ),
    "Referrer-Policy": (
        "Contrôle les informations envoyées dans l'en-tête Referer.",
        "Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "Permissions-Policy": (
        "Désactive les API du navigateur non utilisées (caméra, micro...).",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    ),
}


def check_headers(headers: dict) -> dict:
    """Analyse un dictionnaire d'en-têtes HTTP et retourne un rapport.

    La comparaison des noms est insensible à la casse, comme en HTTP.
    """
    normalized = {str(k).lower(): v for k, v in headers.items()}
    present, missing = [], []
    for name, (role, recommendation) in EXPECTED_HEADERS.items():
        if name.lower() in normalized:
            present.append({"header": name, "value": normalized[name.lower()], "role": role})
        else:
            missing.append({"header": name, "role": role, "recommendation": recommendation})
    total = len(EXPECTED_HEADERS)
    return {
        "present": present,
        "missing": missing,
        "score": f"{len(present)}/{total}",
        "score_percent": round(100 * len(present) / total),
    }


def fetch_headers(url: str, timeout: int = 10) -> dict:
    """Récupère les en-têtes d'une URL (requête HEAD, sinon GET)."""
    request = urllib.request.Request(url, method="HEAD",
                                     headers={"User-Agent": "netsec-toolkit/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return dict(response.headers.items())
    except Exception:
        # Certains serveurs refusent HEAD : on réessaie en GET.
        request = urllib.request.Request(url, headers={"User-Agent": "netsec-toolkit/1.0"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return dict(response.headers.items())
