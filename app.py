import streamlit as st
from detector import analyser_url

# Configuration de la page
st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️"
)

# Titre
st.title("🛡️ Phishing URL Detector")

# Présentation
st.write("Bienvenue dans notre détecteur de liens frauduleux.")

# Zone de saisie
url = st.text_input("Entrez une URL à analyser :")

# Bouton d'analyse
if st.button("Analyser"):

    if url.strip():

        score, niveau = analyser_url(url)

        st.write("Score de suspicion :", score)

        if niveau == "FAIBLE":
            st.success("Risque FAIBLE")

        elif niveau == "MOYEN":
            st.warning("Risque MOYEN")

        else:
            st.error("Risque ÉLEVÉ")

    else:
        st.warning("Veuillez entrer une URL.")