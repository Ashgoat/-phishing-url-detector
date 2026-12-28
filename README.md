# Phishing URL Detector

A small Python and Streamlit project that analyses URL characteristics and assigns an explainable heuristic risk score.

> **Educational scope:** this is a rule-based learning project, not a commercial phishing intelligence service. It does not browse the website, query threat-intelligence feeds, inspect page content or guarantee that a URL is safe.

## Features

- Validate that an input is a complete HTTP or HTTPS URL.
- Flag non-encrypted HTTP URLs.
- Check for sensitive keywords such as `login`, `verify`, `account`, `password` and `secure`.
- Flag unusually long URLs.
- Detect IP addresses used as hosts.
- Flag hostnames with many subdomains.
- Detect an `@` character in the authority component.
- Display the score, risk band and triggered indicators in Streamlit.
- Unit tests for key detection rules and input validation.

## Technologies

- Python 3
- Streamlit
- `urllib.parse`
- `ipaddress`
- `unittest`

## Getting started

### 1. Clone the repository

```bash
git clone https://github.com/Ashgoat/-phishing-url-detector.git
cd "./-phishing-url-detector"
```

### 2. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Launch the application

```bash
streamlit run app.py
```

### 5. Run the tests

```bash
python -m unittest discover -v
```

## Scoring

The current prototype adds one point for each triggered rule, with an additional point for each matched sensitive keyword.

| Score | Heuristic category |
|---:|---|
| 0–1 | FAIBLE |
| 2–3 | MOYEN |
| 4 or more | ÉLEVÉ |

The score is an educational indicator, not a probability that a URL is malicious. Legitimate sites can trigger rules (false positives), and malicious URLs can evade them (false negatives).

## Project structure

| File | Purpose |
|---|---|
| `app.py` | Streamlit user interface |
| `detector.py` | URL validation, heuristic scoring and indicators |
| `main.py` | Small command-line example |
| `test_detector.py` | Automated unit tests |
| `requirements.txt` | Application dependencies |

## Limitations and possible improvements

- No domain reputation or threat-intelligence lookups.
- No DNS, certificate, redirect-chain or webpage-content analysis.
- Heuristic rules can produce false positives and false negatives.
- Future work could add safe threat-intelligence integrations, more test cases and a configurable scoring policy.

## Disclaimer

Use this project for learning and demonstration only. A low-risk result must never be treated as proof that a website is legitimate.
