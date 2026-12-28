import streamlit as st
from detector import analyser_url_details

st.set_page_config(
    page_title="Phishing URL Detector",
    page_icon="🛡️",
    layout="centered",
)

st.title("🛡️ Phishing URL Detector")
st.caption("Educational URL-risk analysis using transparent heuristic rules.")

st.info(
    "This prototype highlights suspicious URL characteristics. "
    "It does not verify website ownership, reputation, page content or certificates, "
    "and cannot guarantee that a URL is safe."
)

url = st.text_input("URL to analyse", placeholder="https://example.com")

if st.button("Analyse URL", type="primary"):
    try:
        result = analyser_url_details(url)
    except ValueError as error:
        st.error(str(error))
    else:
        left, right = st.columns(2)
        left.metric("Suspicion score", result["score"])
        right.metric("Estimated risk", result["niveau"])

        if result["niveau"] == "ÉLEVÉ":
            st.error("High heuristic risk")
        elif result["niveau"] == "MOYEN":
            st.warning("Medium heuristic risk")
        else:
            st.success("Low heuristic risk")

        st.subheader("Indicators")
        if result["indicators"]:
            for indicator in result["indicators"]:
                st.write(f"- {indicator}")
        else:
            st.write("No indicators were triggered by the current rules.")

        st.caption(
            "A low score is not proof that a website is legitimate. "
            "Do not enter credentials on a site solely because this tool reports low risk."
        )
