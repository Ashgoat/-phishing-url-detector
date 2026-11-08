# Phishing URL Detector 

## Présentation

Phishing URL Detector est un projet développé en Python dont l'objectif est d'analyser des URL afin de détecter des caractéristiques potentiellement suspectes et d'évaluer leur niveau de risque.

Le projet utilise un système de détection basé sur plusieurs règles et attribue un score de suspicion à chaque URL analysée.

## Fonctionnalités

- Analyse des URL.
- Détection du protocole HTTP.
- Recherche de mots suspects (login, verify, account, password, secure).
- Détection des URL longues.
- Détection des adresses IP.
- Détection des sous-domaines nombreux.
- Détection du caractère `@`.
- Calcul d'un score de suspicion.
- Classification du risque : FAIBLE, MOYEN ou ÉLEVÉ.
- Interface graphique avec Streamlit.

## Technologies utilisées

- Python
- Streamlit
- urllib.parse
- ipaddress

## Installation

1. Cloner le projet :

   ```bash
   git clone URL_DU_DEPOT
   ```

2. Accéder au dossier :

   ```bash
   cd phishing-url-detector
   ```

3. Créer un environnement virtuel :

   ```bash
   python -m venv venv
   ```

4. Activer l'environnement virtuel sous Windows :

   ```powershell
   .\venv\Scripts\Activate.ps1
   ```

5. Installer Streamlit :

   ```bash
   pip install streamlit
   ```

## Lancement du projet

Exécuter la commande suivante :

```bash
streamlit run app.py
```

L'application sera accessible depuis le navigateur.

## Fonctionnement

Le détecteur attribue des points selon les caractéristiques suspectes présentes dans une URL.

Le niveau de risque est déterminé selon le score obtenu :

- 0 à 1 point : FAIBLE
- 2 à 3 points : MOYEN
- 4 points ou plus : ÉLEVÉ

## Limites

Ce détecteur repose sur des règles simples. Il ne garantit pas la détection de tous les sites de phishing et peut produire des faux positifs ou des faux négatifs.

Il s'agit d'un outil pédagogique de sensibilisation à la cybersécurité.