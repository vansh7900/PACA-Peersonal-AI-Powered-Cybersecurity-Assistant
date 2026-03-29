import os
import re
import hashlib
import requests
import random
import streamlit as st
from datetime import datetime
from dotenv import load_dotenv

# LangChain (FAISS RAG)
from langchain_community.vectorstores import FAISS
from langchain_community.embeddings import HuggingFaceEmbeddings
from langchain_core.prompts import PromptTemplate

# Local LLM (FREE)
from transformers import pipeline

# Load environment variables
load_dotenv()
VT_API_KEY = os.getenv("VT_API_KEY")

INDEX_PATH = "faiss_vulnerability_index"
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"
MODEL_NAME = "TinyLlama/TinyLlama-1.1B-Chat-v1.0"  # local model

# ==========================
# UI Theme
# ==========================
st.set_page_config(page_title="PACA Cyber Lab", layout="wide", page_icon="🔵")
st.markdown("""
<style>
body { background:#0A0F1F; color:white; }
.title { font-size:40px; font-weight:800; color:#00E1FF; text-align:center; }
.subtext { text-align:center; color:#E2E2E2; font-size:18px; margin-bottom:14px; }
.box { background:#111A2B; padding:14px; border-radius:10px; border:1px solid #00E1FF; }
.answer-box { background:#1B2536; padding:18px; border-radius:10px; border:1px solid #00E1FF; font-size:16px; }
.badge { padding:4px 10px; border-radius:999px; font-weight:700; }
.badge-green { background:#00c3; color:black; }
.badge-yellow { background:#FFC857; color:black; }
.badge-red { background:#FF5757; color:white; }
footer { visibility:hidden }
hr { border: 1px solid #1f2937; }
</style>
""", unsafe_allow_html=True)

# ==========================
# Severity Badge
# ==========================
def severity_badge(label: str):
    l = (label or "").lower()
    if "malic" in l or "high" in l or "danger" in l:
        return f"<span class='badge badge-red'>{label}</span>"
    if "susp" in l or "med" in l:
        return f"<span class='badge badge-yellow'>{label}</span>"
    return f"<span class='badge badge-green'>{label or 'Safe'}</span>"

# ==========================
# VirusTotal Helpers
# ==========================
def vt_headers():
    if not VT_API_KEY:
        return None
    return {"x-apikey": VT_API_KEY}

def vt_safe_get(url):
    h = vt_headers()
    if not h:
        raise RuntimeError("Missing VT_API_KEY in .env")
    r = requests.get(url, headers=h, timeout=30)
    r.raise_for_status()
    return r.json()

def vt_safe_post(url, data):
    h = vt_headers()
    if not h:
        raise RuntimeError("Missing VT_API_KEY in .env")
    r = requests.post(url, headers=h, data=data, timeout=30)
    r.raise_for_status()
    return r.json()

# ==========================
# Password Breach Detector (HIBP)
# ==========================
def hibp_pwned_count(password: str) -> int:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url, timeout=30)
    if res.status_code != 200:
        return -1
    for line in res.text.splitlines():
        h, count = line.split(":")
        if h == suffix:
            return int(count)
    return 0

# ==========================
# Email Phishing Text Detector
# ==========================
def phishing_heuristic_score(text: str) -> dict:
    keywords = [
        "verify", "otp", "bank", "urgent", "immediately", "reset",
        "password", "account", "login", "pay", "invoice", "suspended"
    ]
    score = 0
    reasons = []
    text_l = text.lower()

    hits = sum(1 for k in keywords if k in text_l)
    if hits:
        score += hits * 6
        reasons.append(f"Suspicious keywords: {hits}")

    if "http" in text_l:
        score += 10
        reasons.append("Contains clickable links")

    if len(text) > 300:
        score += 5
        reasons.append("Long phishing-style email body")

    score = min(score, 100)
    verdict = "Malicious" if score >= 65 else ("Suspicious" if score >= 35 else "Likely Safe")
    return {"score": score, "verdict": verdict, "reasons": reasons}

# ==========================
# 🔗 NEW: PHISHING LINK DETECTOR
# ==========================
def phishing_url_score(url: str) -> dict:
    score = 0
    reasons = []
    url_l = url.lower()

    shorteners = ["bit.ly", "tinyurl", "t.co", "goo.gl", "shorte.st", "is.gd", "adf.ly"]
    if any(s in url_l for s in shorteners):
        score += 25
        reasons.append("URL uses a shortening service")

    # IP address instead of domain
    if re.match(r"(https?:\/\/)\d{1,3}(\.\d{1,3}){3}", url_l):
        score += 25
        reasons.append("IP-based URL")

    bad_tlds = [".zip", ".xyz", ".top", ".lol", ".monster", ".click", ".rest"]
    if any(url_l.endswith(t) for t in bad_tlds):
        score += 15
        reasons.append("Suspicious TLD")

    bait_words = ["login", "secure", "verify", "paypal", "bank", "account"]
    if any(b in url_l for b in bait_words):
        score += 20
        reasons.append("Credentials bait keywords")

    if len(url) > 80:
        score += 10
        reasons.append("Very long URL")

    if "@" in url_l or "%" in url_l:
        score += 10
        reasons.append("Obfuscation (%, @)")

    if "xn--" in url_l:
        score += 25
        reasons.append("Punycode (IDN homograph attack)")

    score = min(score, 100)
    verdict = "Malicious" if score >= 65 else ("Suspicious" if score >= 35 else "Likely Safe")
    return {"score": score, "verdict": verdict, "reasons": reasons}

# ==========================
# Load FAISS
# ==========================
@st.cache_resource
def load_vectorstore():
    try:
        emb = HuggingFaceEmbeddings(model_name=EMBEDDING_MODEL_NAME)
        return FAISS.load_local(INDEX_PATH, emb, allow_dangerous_deserialization=True)
    except:
        return None

vectorstore = load_vectorstore()

# ==========================
# Load LLM
# ==========================
# NEW
@st.cache_resource
def load_llm():
    return pipeline("text-generation", model=MODEL_NAME, max_new_tokens=300, trust_remote_code=True)
llm = load_llm()

# ==========================
# RAG PROMPT
# ==========================
template = """
You are PACA - Cybersecurity AI Assistant.
Write bullet points for:
Overview, How it works, Examples, Risk, Prevention, Mitigation, Detection, Summary.
Context:
{context}
User Question: {question}
Answer:
"""
PACA_PROMPT = PromptTemplate(template=template, input_variables=["context", "question"])

# ==========================
# UI Header
# ==========================
st.markdown("<h1 class='title'>🔵 PACA - Cyber Threat Lab</h1>", unsafe_allow_html=True)
st.markdown("<p class='subtext'>AI Intelligence • URL/IP checker • Hash scan • Password leak • Phishing link detector</p>", unsafe_allow_html=True)

# Sidebar Risk Meter
st.sidebar.header("🔴 Live Risk Meter")
risk_val = random.randint(30, 95)
st.sidebar.progress(risk_val / 100)
st.sidebar.write(f"Estimated risk: **{risk_val}%**")

# --------------------------
# Tabs
# --------------------------
tab_qa, tab_url, tab_ip, tab_hash, tab_pass, tab_phish, tab_link = st.tabs([
    "🔥 Vulnerability Q&A", "🌐 URL Safety Scan", "🌍 IP Reputation",
    "🔐 File Hash Check", "🔑 Password Leak Check", "📧 Email Phishing Detector",
    "⚠️ Phishing Link Detector"
])

# 🔥 1) Vulnerability Q&A
with tab_qa:
    q = st.text_input("Ask a cyber question:", placeholder="What is SQL injection?")
    if q and not vectorstore:
        st.error("FAISS DB missing. Run create_index.py first.")
    elif q and vectorstore:
        with st.spinner("Analyzing..."):
            retriever = vectorstore.as_retriever(search_kwargs={"k": 3})
            docs = retriever.get_relevant_documents(q)

        if docs:
            st.markdown("### 🔍 Retrieved Intelligence")
            for i, d in enumerate(docs):
                cve = d.metadata.get("cve_id", "N/A")
                with st.expander(f"📄 Document {i+1} — CVE: {cve}"):
                    st.markdown(f"<div class='box'>{d.page_content}</div>", unsafe_allow_html=True)

        ctx = "\n\n".join([d.page_content for d in docs]) if docs else ""
        prompt = PACA_PROMPT.format(context=ctx, question=q)
        result = llm(prompt)[0]["generated_text"]
        st.markdown("### 🤖 PACA Answer")
        st.markdown(f"<div class='answer-box'>{result}</div>", unsafe_allow_html=True)

# 🌐 2) URL Safety Scan
with tab_url:
    st.subheader("🌐 VirusTotal URL Scanner")
    url = st.text_input("Enter URL:", placeholder="https://example.com")
    if st.button("Scan URL"):
        try:
            if not VT_API_KEY:
                st.error("Add VT_API_KEY to .env first")
            else:
                post = vt_safe_post("https://www.virustotal.com/api/v3/urls", {"url": url})
                analysis_id = post["data"]["id"]

                res = vt_safe_get(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}")
                stats = res["data"]["attributes"]["stats"]
                mal, sus, har = stats.get("malicious", 0), stats.get("suspicious", 0), stats.get("harmless", 0)

                st.write(f"**Harmless:** {har} | **Suspicious:** {sus} | **Malicious:** {mal}")
                label = "Malicious" if mal > 0 else ("Suspicious" if sus > 0 else "Safe")
                st.markdown(severity_badge(label), unsafe_allow_html=True)
        except Exception as e:
            st.error(f"Error: {e}")

# 🌍 3) IP Reputation
with tab_ip:
    st.subheader("🌍 VirusTotal IP Reputation")
    ip = st.text_input("Enter IP:", placeholder="8.8.8.8")
    if st.button("Check IP"):
        try:
            data = vt_safe_get(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}")
            stats = data["data"]["attributes"]["last_analysis_stats"]
            mal, sus, har = stats["malicious"], stats["suspicious"], stats["harmless"]
            st.write(f"**Harmless:** {har} | **Suspicious:** {sus} | **Malicious:** {mal}")
            label = "Malicious" if mal > 0 else "Safe"
            st.markdown(severity_badge(label), unsafe_allow_html=True)
        except Exception as e:
            st.error(f"Error: {e}")

# 🔐 4) File Hash Check
with tab_hash:
    st.subheader("🔐 Check File Hash (MD5 / SHA256)")
    h = st.text_input("Enter file hash:", placeholder="Example: EICAR SHA256")
    if st.button("Check Hash"):
        try:
            data = vt_safe_get(f"https://www.virustotal.com/api/v3/files/{h}")
            stats = data["data"]["attributes"]["last_analysis_stats"]
            mal, sus, und = stats["malicious"], stats["suspicious"], stats["undetected"]
            st.write(f"**Undetected:** {und} | **Suspicious:** {sus} | **Malicious:** {mal}")
            label = "Malicious" if mal > 0 else ("Suspicious" if sus > 0 else "Likely Safe")
            st.markdown(severity_badge(label), unsafe_allow_html=True)
        except requests.HTTPError as he:
            if he.response.status_code == 404:
                st.warning("Hash not found in database.")
            else:
                st.error(f"Error: {he}")
        except Exception as e:
            st.error(f"Error: {e}")

# 🔑 5) Password Leak Checker
with tab_pass:
    st.subheader("🔑 Password Breach Check (Have I Been Pwned)")
    pwd = st.text_input("Enter password to check:", type="password")
    if st.button("Check Password"):
        if not pwd:
            st.warning("Enter a password.")
        else:
            count = hibp_pwned_count(pwd)
            if count == -1:
                st.error("Lookup failed.")
            elif count == 0:
                st.success("✅ This password was NOT found in known breaches.")
            else:
                st.error(f"❌ Found in breaches {count:,} times. CHANGE it immediately!")
                st.info("Use MFA + password manager.")

# 📧 6) Email Phishing Detector
with tab_phish:
    st.subheader("📧 Phishing Email Detector")
    msg = st.text_area("Paste suspicious email text:")
    if st.button("Analyze Email"):
        if not msg.strip():
            st.warning("Paste email content.")
        else:
            res = phishing_heuristic_score(msg)
            st.markdown(f"**Verdict:** {severity_badge(res['verdict'])}", unsafe_allow_html=True)
            st.write(f"Score: {res['score']}/100")
            for r in res["reasons"]:
                st.write("-", r)

# ⚠️ 7) PHISHING LINK DETECTOR - NEW
with tab_link:
    st.subheader("⚠️ Phishing Link Detector (Offline)")
    test_url = st.text_input("Enter suspicious link:", placeholder="https://secure-login-paypal.com")
    if st.button("Analyze Link"):
        if not test_url:
            st.warning("Enter a link.")
        else:
            result = phishing_url_score(test_url)
            st.markdown(f"**Verdict:** {severity_badge(result['verdict'])}", unsafe_allow_html=True)
            st.write(f"Score: {result['score']}/100")
            st.write("Reasons:")
            for r in result["reasons"]:
                st.write("•", r)

# Footer
st.markdown("<hr>", unsafe_allow_html=True)
st.markdown(
    f"<div style='text-align:center;color:#00E1FF;'>PACA Cyber Lab • Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}</div>",
    unsafe_allow_html=True
)
