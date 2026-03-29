# PACA Cyber Lab 🔵

**AI-powered Cybersecurity Assistant**  
Built with Streamlit + LangChain + FAISS + VirusTotal API

---

## Project Structure

```
PACA_PROJECT/
├── faiss_vulnerability_index/    ← Generated after running create_index.py
│   ├── index.faiss
│   └── index.pkl
├── venv/                         ← Python virtual environment
├── .env                          ← API keys (DO NOT commit)
├── create_index.py               ← Build FAISS vector index from CSV
├── paca_app.py                   ← Main Streamlit app
├── vulnerability_data.csv        ← CVE vulnerability dataset
└── requirements.txt
```

---

## Setup Instructions

### 1. Create & Activate Virtual Environment

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# Mac/Linux
source venv/bin/activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure API Keys

Copy `.env.example` to `.env` and fill in your keys:

```bash
cp .env.example .env
```

Edit `.env`:
```
REPLICATE_API_TOKEN=your_replicate_token
VT_API_KEY=your_virustotal_api_key
```

- Get VirusTotal API key free at: https://www.virustotal.com/gui/join-us
- REPLICATE token (optional): https://replicate.com/

### 4. Build FAISS Index

```bash
python create_index.py
```

This creates `faiss_vulnerability_index/index.faiss` and `index.pkl`.

### 5. Run the App

```bash
streamlit run paca_app.py
```

---

## Features

| Tab | Description |
|-----|-------------|
| 🔥 Vulnerability Q&A | RAG-powered CVE question answering |
| 🌐 URL Safety Scan | VirusTotal URL scanning |
| 🌍 IP Reputation | VirusTotal IP reputation check |
| 🔐 File Hash Check | MD5/SHA256 malware lookup |
| 🔑 Password Leak Check | Have I Been Pwned integration |
| 📧 Email Phishing Detector | Heuristic email analysis |
| ⚠️ Phishing Link Detector | Offline URL phishing detection |

---

## Notes

- The LLM used is `google/flan-t5-large` (free, runs locally)
- FAISS index must be built before using Vulnerability Q&A tab
- VirusTotal free API: 500 requests/day limit
- Password check uses k-anonymity (your full password is never sent)
