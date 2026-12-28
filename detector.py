import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = ("login", "verify", "account", "password", "secure")


def analyser_url_details(url: str) -> dict:
    """Analyse a URL with simple, explainable phishing heuristics.

    This educational heuristic does not determine whether a website is safe.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Veuillez saisir une URL.")

    url = url.strip()
    parsed = urlparse(url)

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL invalide : utilisez une adresse complète en http:// ou https://.")

    score = 0
    indicators = []

    if parsed.scheme.lower() == "http":
        score += 1
        indicators.append("Le site utilise HTTP (connexion non chiffrée).")

    searchable = f"{parsed.hostname}{parsed.path}{parsed.query}".lower()
    matched_keywords = [word for word in SUSPICIOUS_KEYWORDS if word in searchable]
    if matched_keywords:
        score += len(matched_keywords)
        indicators.append("Mots-clés sensibles présents : " + ", ".join(matched_keywords))

    if len(url) > 75:
        score += 1
        indicators.append("URL particulièrement longue (plus de 75 caractères).")

    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        pass
    else:
        score += 1
        indicators.append("L'hôte est une adresse IP plutôt qu'un nom de domaine.")

    hostname = parsed.hostname.rstrip(".")
    if hostname.count(".") >= 4:
        score += 1
        indicators.append("Le nom d'hôte contient de nombreux sous-domaines.")

    if "@" in parsed.netloc:
        score += 1
        indicators.append("La partie autorité de l'URL contient le caractère @.")

    if score >= 4:
        niveau = "ÉLEVÉ"
    elif score >= 2:
        niveau = "MOYEN"
    else:
        niveau = "FAIBLE"

    return {"score": score, "niveau": niveau, "indicators": indicators}


def analyser_url(url: str) -> tuple[int, str]:
    """Compatibility wrapper used by the command-line demo."""
    result = analyser_url_details(url)
    return result["score"], result["niveau"]
