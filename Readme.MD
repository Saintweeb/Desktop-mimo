# MIMO v7 — Cyber Intelligence Platform

A local AI-powered cybersecurity platform with pentest tools, CVE database, OSINT, missions, bug bounty tracker, and live threat monitoring.

---

## Quick Start

### Windows
```
Double-click START_MIMO.bat
```

### Linux / macOS
```bash
chmod +x start_mimo.sh && ./start_mimo.sh
```

Browser opens automatically at **http://localhost:8000/ui**

---

## Manual Setup

```bash
pip install -r requirements.txt

# Terminal 1
python mimo_backend.py

# Terminal 2
python mimo_extensions.py
```

---

## AI Setup

**Ollama (free, local)**
```bash
ollama run llama3.2
```

**Anthropic Claude**
```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

Priority: Ollama → Anthropic → Mock fallback

---

## Features

| Panel | Description |
|-------|-------------|
| 🏠 Home | AI chat (MIMO) |
| 💻 Codespace | Python, JS, Bash, C, Rust, Go via WSL2 Kali |
| 🔴 CVE DB | NVD real-time + AI exploit analysis |
| 💀 Pentest | AI hacking mentor |
| 🔍 OSINT | IP, email, username, domain, hash lookup |
| 🎯 Missions | CTF + pentest scenario labs |
| 📡 News | r/netsec + HackerNews feeds |
| ⚠ Threats | Local network monitor |
| 🌍 Map | Global threat IP map |
| 💰 Bounty | Bug bounty tracker + AI report writer |

---

## Stack

- **Frontend** — Single HTML file, zero build tools
- **Backend** — FastAPI + Uvicorn (Python 3.8+)
- **AI** — Ollama (local) or Anthropic Claude API
- **Ports** — 8000 (main), 8001 (extensions)

---

> ⚠ For authorized security testing and education only.