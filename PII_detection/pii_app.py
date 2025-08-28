import streamlit as st, re
try:
    import spacy
    nlp = spacy.load("en_core_web_sm")
except Exception:
    nlp = None
    st.warning("spaCy or model missing. Run: pip install spacy && python -m spacy download en_core_web_sm")

PRESIDIO_AVAILABLE = False
try:
    from presidio_analyzer import AnalyzerEngine
    from presidio_anonymizer import AnonymizerEngine
    analyzer = AnalyzerEngine(); anonymizer = AnonymizerEngine()
    PRESIDIO_AVAILABLE = True
except Exception:
    PRESIDIO_AVAILABLE = False

def detect_pii_regex(text):
    patterns = {
        "Email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "Phone": r"\b(?:\+91[ -]?)?[6-9]\d{9}\b",
        "Aadhaar": r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b",
        "PAN": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        "CreditCard": r"\b(?:\d[ -]*?){13,19}\b",
        "IPv4": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b",
    }
    out = {}
    for k, p in patterns.items():
        m = re.findall(p, text)
        if m: out[k] = list(dict.fromkeys(m))
    return out

def detect_pii_spacy(text):
    if nlp is None: return {}
    doc = nlp(text)
    ents = {}
    for e in doc.ents:
        if e.label_ in ["PERSON","GPE","ORG","DATE","LOC","NORP","FAC"]:
            ents.setdefault(e.label_, []).append(e.text)
    for k,v in ents.items():
        ents[k] = list(dict.fromkeys(v))
    return ents

def detect_pii_presidio(text):
    if not PRESIDIO_AVAILABLE: return []
    res = analyzer.analyze(text=text, language="en")
    return [{"entity_type": r.entity_type, "text": text[r.start:r.end], "score": r.score} for r in res]

def mask_text_with_regex(text, mask="[REDACTED]"):
    for patt in [
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        r"\b(?:\+91[ -]?)?[6-9]\d{9}\b",
        r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b",
        r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
        r"\b(?:\d[ -]*?){13,19}\b",
    ]:
        text = re.sub(patt, mask, text)
    return text

st.title("🔍 PII Detection App")
st.caption("Regex + spaCy + optional Presidio (runs locally)")

use_presidio = st.checkbox("Use Presidio (if available)", value=False)
text_input = st.text_area("Enter text to analyze", height=160)

if st.button("Analyze"):
    if not text_input.strip():
        st.warning("Please enter some text")
    else:
        st.subheader("Regex Detection")
        st.json(detect_pii_regex(text_input))

        st.subheader("spaCy Detection")
        st.json(detect_pii_spacy(text_input))

        if use_presidio:
            st.subheader("Presidio Detection")
            st.json(detect_pii_presidio(text_input))

        st.subheader("Masked Text (Regex-based)")
        st.code(mask_text_with_regex(text_input))
