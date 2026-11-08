import ipaddress
from urllib.parse import urlparse


def analyser_url(url):

    score = 0
    resultat = urlparse(url)

    print("Analyse de l'URL :", url)

    # Règle 1 : vérifier le protocole
    if resultat.scheme == "http":
        print("Attention : connexion non sécurisée")
        score += 1

    # Règle 2 : rechercher les mots suspects
    mots_suspects = ["login", "verify", "account", "password", "secure"]

    for mot in mots_suspects:
        if mot in url.lower():
            print("Mot suspect détecté :", mot)
            score += 1

    # Règle 3 : vérifier la longueur de l'URL
    if len(url) > 75:
        print("Attention : URL très longue")
        score += 1

    # Règle 4 : détecter une adresse IP
    try:
        if resultat.hostname:
            ipaddress.ip_address(resultat.hostname)
            print("Attention : adresse IP détectée")
            score += 1

    except ValueError:
        pass

    # Règle 5 : détecter les sous-domaines nombreux
    if resultat.hostname and resultat.hostname.count(".") >= 4:
        print("Attention : nombreux sous-domaines détectés")
        score += 1

    # Règle 6 : détecter le caractère @
    if "@" in url:
        print("Attention : caractère @ détecté")
        score += 1

    # Déterminer le niveau de risque
    if score >= 4:
        niveau = "ÉLEVÉ"

    elif score >= 2:
        niveau = "MOYEN"

    else:
        niveau = "FAIBLE"

    print("Score de suspicion :", score)

    return score, niveau