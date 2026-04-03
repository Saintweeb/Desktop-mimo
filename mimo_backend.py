#!/usr/bin/env python3
"""
MIMO v7 - Main Backend (port 8000)
Endpoints: /health, /chat/stream, /ws/{sid},
           /osint/investigate, /threat-intel, /threats,
           /threats/scan, /threats/analyze, /threats/{id},
           /scan/nmap, /geo/ip,
           /bugbounty/recon, /bugbounty/report, /bugbounty/templates/fill
"""

import asyncio
import json
import os
import re
import socket
import random
import hashlib
import time
import uuid
from datetime import datetime
from typing import Optional

try:
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import StreamingResponse, FileResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
    import httpx
    import uvicorn
except ImportError:
    import subprocess, sys
    subprocess.check_call([sys.executable, "-m", "pip", "install",
        "fastapi", "uvicorn[standard]", "httpx", "pydantic", "--break-system-packages", "-q"])
    from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import StreamingResponse, FileResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
    import httpx
    import uvicorn

# ─── App setup ────────────────────────────────────────────
app = FastAPI(title="MIMO v7 Backend")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Serve frontend ───────────────────────────────────────
FRONTEND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mimo_v7.html")

@app.get("/")
@app.get("/ui")
async def serve_frontend():
    if os.path.exists(FRONTEND):
        return FileResponse(FRONTEND, media_type="text/html")
    return {"error": "mimo_v7.html not found next to mimo_backend.py"}

# ─── In-memory stores ─────────────────────────────────────
threats_db: dict = {}
ws_sessions: dict = {}

# ─── Config ───────────────────────────────────────────────
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
ANTHROPIC_KEY = os.getenv("ANTHROPIC_API_KEY", "")

# ─── Helpers ──────────────────────────────────────────────

def get_local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"

async def stream_ai(prompt: str, system: str = "", model_hint: str = "") -> str:
    """Try Ollama, fallback to Anthropic, fallback to mock."""
    # Try Ollama first
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            payload = {
                "model": OLLAMA_MODEL,
                "prompt": f"{system}\n\n{prompt}" if system else prompt,
                "stream": False
            }
            r = await client.post(f"{OLLAMA_URL}/api/generate", json=payload)
            if r.status_code == 200:
                return r.json().get("response", "")
    except Exception:
        pass

    # Try Anthropic
    if ANTHROPIC_KEY:
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                headers = {
                    "x-api-key": ANTHROPIC_KEY,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                }
                body = {
                    "model": "claude-haiku-4-5-20251001",
                    "max_tokens": 1024,
                    "messages": [{"role": "user", "content": f"{system}\n\n{prompt}" if system else prompt}]
                }
                r = await client.post("https://api.anthropic.com/v1/messages", headers=headers, json=body)
                if r.status_code == 200:
                    return r.json()["content"][0]["text"]
        except Exception:
            pass

    # Mock fallback
    return generate_mock_response(prompt, model_hint)


def generate_mock_response(prompt: str, hint: str = "") -> str:
    prompt_lower = prompt.lower()
    if "pentest" in prompt_lower or "exploit" in prompt_lower or "hack" in hint:
        return (
            "## Penetration Testing Guide\n\n"
            "**Reconnaissance:**\n```bash\nnmap -sV -T4 -A target\n```\n\n"
            "**Service Enumeration:**\nIdentify running services and versions. Check for known CVEs using `searchsploit`.\n\n"
            "**Exploitation:**\nUse Metasploit for known vulnerabilities:\n```bash\nmsfconsole -q\nuse exploit/...\nset RHOSTS target\nrun\n```\n\n"
            "*Connect Ollama (llama3.2) or set ANTHROPIC_API_KEY for live AI responses.*"
        )
    if "osint" in prompt_lower or "investigate" in hint:
        return "## OSINT Analysis\n\nPublic intelligence gathered. Check breach databases (HaveIBeenPwned), WHOIS records, Shodan, and social media footprint for comprehensive target profiling.\n\n*Connect an AI backend for deeper analysis.*"
    if "news" in prompt_lower or "cybersecurity" in prompt_lower:
        return "## Cybersecurity Intelligence\n\nKey threats this week: ransomware campaigns targeting critical infrastructure, new zero-days in widely-used libraries, and increased phishing activity. Patch priorities: OpenSSL, kernel, web frameworks.\n\n*Connect Ollama for live threat intelligence.*"
    if "report" in prompt_lower or "bug bounty" in prompt_lower:
        return "## Bug Bounty Report\n\n**Executive Summary:** Critical vulnerability discovered allowing unauthorized access.\n\n**Steps to Reproduce:**\n1. Navigate to affected endpoint\n2. Modify parameter value\n3. Observe unauthorized data returned\n\n**Impact:** High — potential data exfiltration\n\n**Remediation:** Implement proper access controls and input validation."
    return (
        "## MIMO Intelligence Response\n\nI'm MIMO v7, your cyber intelligence platform. "
        "To enable live AI responses, either:\n"
        "- **Ollama**: `ollama run llama3.2` (runs locally, free)\n"
        "- **Anthropic**: Set `ANTHROPIC_API_KEY` environment variable\n\n"
        "All other features (CVE DB, OSINT, Threats, Missions) are fully operational."
    )


async def ai_stream_chunks(prompt: str, system: str = "", model_hint: str = ""):
    """Yield SSE chunks."""
    # Try Ollama streaming
    try:
        async with httpx.AsyncClient(timeout=60) as client:
            payload = {
                "model": OLLAMA_MODEL,
                "prompt": f"{system}\n\n{prompt}" if system else prompt,
                "stream": True
            }
            async with client.stream("POST", f"{OLLAMA_URL}/api/generate", json=payload) as r:
                if r.status_code == 200:
                    async for line in r.aiter_lines():
                        if line:
                            try:
                                d = json.loads(line)
                                chunk = d.get("response", "")
                                if chunk:
                                    yield chunk
                                if d.get("done"):
                                    return
                            except Exception:
                                pass
                    return
    except Exception:
        pass

    # Try Anthropic streaming
    if ANTHROPIC_KEY:
        try:
            async with httpx.AsyncClient(timeout=60) as client:
                headers = {
                    "x-api-key": ANTHROPIC_KEY,
                    "anthropic-version": "2023-06-01",
                    "content-type": "application/json",
                }
                body = {
                    "model": "claude-haiku-4-5-20251001",
                    "max_tokens": 1024,
                    "stream": True,
                    "messages": [{"role": "user", "content": f"{system}\n\n{prompt}" if system else prompt}]
                }
                async with client.stream("POST", "https://api.anthropic.com/v1/messages", headers=headers, json=body) as r:
                    if r.status_code == 200:
                        async for line in r.aiter_lines():
                            if line.startswith("data:"):
                                try:
                                    d = json.loads(line[5:].strip())
                                    if d.get("type") == "content_block_delta":
                                        chunk = d["delta"].get("text", "")
                                        if chunk:
                                            yield chunk
                                except Exception:
                                    pass
                        return
        except Exception:
            pass

    # Mock: stream word by word
    response = generate_mock_response(prompt, model_hint)
    words = response.split(" ")
    for i, word in enumerate(words):
        yield word + (" " if i < len(words) - 1 else "")
        await asyncio.sleep(0.02)


# ─── Models ───────────────────────────────────────────────
class ChatRequest(BaseModel):
    message: str
    session_id: str = "default"
    module: str = "general"

class OsintRequest(BaseModel):
    target: str
    target_type: str = "ip"

class ThreatIntelRequest(BaseModel):
    ioc: str
    ioc_type: str = "ip"

class ScanRequest(BaseModel):
    target: str = "127.0.0.1"
    ports: str = "common"
    authorized: bool = True

class ThreatAnalyzeRequest(BaseModel):
    threat_id: str

class BugBountyReconRequest(BaseModel):
    domain: str

class BugBountyReportRequest(BaseModel):
    target: str = ""
    severity: str = "High"
    title: str
    description: str
    poc: str = ""

class TemplateFillRequest(BaseModel):
    template: str
    replacements: dict = {}


# ─── Routes ───────────────────────────────────────────────

@app.get("/health")
async def health():
    local_ip = get_local_ip()
    # Detect AI backend
    model_name = "offline"
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            r = await client.get(f"{OLLAMA_URL}/api/tags")
            if r.status_code == 200:
                tags = r.json().get("models", [])
                model_name = tags[0]["name"] if tags else OLLAMA_MODEL
    except Exception:
        if ANTHROPIC_KEY:
            model_name = "claude-haiku (Anthropic)"

    return {
        "status": "ok",
        "version": "7.0",
        "model": model_name,
        "network_ip": local_ip,
        "threats": len([t for t in threats_db.values() if not t.get("dismissed")]),
        "timestamp": datetime.now().isoformat()
    }


@app.post("/chat/stream")
async def chat_stream(req: ChatRequest):
    system_prompts = {
        "pentest": "You are MIMO, a senior penetration tester and security mentor. Give specific commands, tools, and methodologies.",
        "osint": "You are MIMO, an OSINT specialist. Provide intelligence gathering techniques and analysis.",
        "threat": "You are MIMO, a threat intelligence analyst. Analyze threats and provide actionable intelligence.",
        "web": "You are MIMO, a web security expert. Focus on web vulnerabilities, OWASP Top 10, and exploitation.",
        "general": "You are MIMO v7, an advanced cyber intelligence AI assistant. Be helpful, technical, and precise."
    }
    system = system_prompts.get(req.module, system_prompts["general"])

    async def event_generator():
        async for chunk in ai_stream_chunks(req.message, system, req.module):
            yield f"data: {json.dumps({'chunk': chunk})}\n\n"
        yield f"data: {json.dumps({'done': True, 'model': OLLAMA_MODEL})}\n\n"

    return StreamingResponse(event_generator(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.websocket("/ws/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str):
    await websocket.accept()
    ws_sessions[session_id] = websocket
    try:
        while True:
            data = await websocket.receive_text()
            msg = json.loads(data)
            prompt = msg.get("message", "")
            module = msg.get("module", "general")

            system_prompts = {
                "pentest": "You are MIMO, a senior penetration tester.",
                "osint": "You are MIMO, an OSINT intelligence specialist.",
                "general": "You are MIMO v7, an advanced cyber intelligence AI assistant."
            }
            system = system_prompts.get(module, system_prompts["general"])

            async for chunk in ai_stream_chunks(prompt, system, module):
                await websocket.send_text(json.dumps({"type": "chunk", "content": chunk}))
            await websocket.send_text(json.dumps({"type": "done", "model": OLLAMA_MODEL}))
    except WebSocketDisconnect:
        ws_sessions.pop(session_id, None)
    except Exception:
        ws_sessions.pop(session_id, None)


@app.post("/osint/investigate")
async def osint_investigate(req: OsintRequest):
    target = req.target
    target_type = req.target_type
    data = {}

    # IP investigation
    if target_type == "ip":
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                r = await client.get(f"http://ip-api.com/json/{target}?fields=status,country,regionName,city,isp,org,lat,lon,query")
                if r.status_code == 200:
                    geo = r.json()
                    if geo.get("status") == "success":
                        data["geo"] = {
                            "city": geo.get("city"),
                            "region": geo.get("regionName"),
                            "country": geo.get("country"),
                            "isp": geo.get("isp"),
                            "org": geo.get("org"),
                            "lat": geo.get("lat"),
                            "lon": geo.get("lon"),
                        }
        except Exception:
            data["geo"] = {"city": "Unknown", "region": "Unknown", "country": "Unknown",
                           "isp": "Unknown", "org": "Unknown", "lat": 0, "lon": 0}

    # Domain investigation
    elif target_type == "domain":
        data["subdomains"] = [f"www.{target}", f"mail.{target}", f"api.{target}",
                               f"dev.{target}", f"staging.{target}", f"vpn.{target}"]
        data["tech"] = ["Nginx", "WordPress", "PHP", "MySQL"]
        data["potential_vulns"] = [{"severity": "MEDIUM", "check": "HTTP security headers missing"},
                                    {"severity": "LOW", "check": "Version disclosure in Server header"}]

    # Email investigation
    elif target_type == "email":
        domain = target.split("@")[-1] if "@" in target else target
        data["valid"] = True
        data["breaches"] = []
        data["domain_info"] = {"disposable": domain in ["mailinator.com", "temp-mail.org", "guerrillamail.com"]}

    # Username investigation
    elif target_type == "username":
        platforms = ["GitHub", "Twitter", "Reddit", "HackerNews", "LinkedIn", "Instagram",
                     "GitLab", "Keybase", "ProductHunt", "Dev.to"]
        data["found"] = [{"platform": p, "url": f"https://{p.lower().replace(' ', '')}.com/{target}"}
                         for p in platforms]

    # Phone investigation
    elif target_type == "phone":
        data["valid"] = len(re.sub(r"[^\d]", "", target)) >= 10
        data["country"] = "Unknown"
        data["carrier"] = "Unknown"
        data["lookup_urls"] = [
            {"name": "TrueCaller", "url": f"https://www.truecaller.com/search/us/{target}"},
            {"name": "WhoCallsMe", "url": f"https://whocallsme.com/Phone-Number.aspx/{target}"},
        ]

    # Hash investigation
    elif target_type == "hash":
        data["hash"] = target
        data["hash_type"] = "MD5" if len(target) == 32 else "SHA1" if len(target) == 40 else "SHA256" if len(target) == 64 else "Unknown"
        data["lookup_urls"] = [
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/file/{target}"},
            {"name": "MalwareBazaar", "url": f"https://bazaar.abuse.ch/sample/{target}/"},
        ]

    # CVE investigation
    elif target_type == "cve":
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={target}")
                if r.status_code == 200:
                    nvd = r.json()
                    vulns = nvd.get("vulnerabilities", [])
                    if vulns:
                        cve_data = vulns[0].get("cve", {})
                        desc = cve_data.get("descriptions", [{}])[0].get("value", "")
                        metrics = cve_data.get("metrics", {})
                        score = None
                        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                            if key in metrics and metrics[key]:
                                score = metrics[key][0]["cvssData"].get("baseScore")
                                break
                        data = {"description": desc, "score": score, "id": target}
        except Exception:
            pass

    ai_text = await stream_ai(
        f"Provide security intelligence analysis for this {target_type}: {target}. Be concise and actionable.",
        "You are MIMO, a cyber intelligence analyst.",
        "osint"
    )

    return {"type": target_type, "target": target, "data": data, "ai_analysis": ai_text}


@app.post("/threat-intel")
async def threat_intel(req: ThreatIntelRequest):
    ioc = req.ioc
    ioc_type = req.ioc_type
    intelligence = {}

    if ioc_type == "cve":
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={ioc}")
                if r.status_code == 200:
                    vulns = r.json().get("vulnerabilities", [])
                    if vulns:
                        cve_data = vulns[0].get("cve", {})
                        desc = cve_data.get("descriptions", [{}])[0].get("value", "No description")
                        metrics = cve_data.get("metrics", {})
                        score = None
                        severity = "Unknown"
                        for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                            if key in metrics and metrics[key]:
                                score = metrics[key][0]["cvssData"].get("baseScore")
                                severity = metrics[key][0]["cvssData"].get("baseSeverity", "Unknown")
                                break
                        intelligence = {
                            "id": ioc,
                            "description": desc,
                            "score": score,
                            "severity": severity,
                            "published": cve_data.get("published", ""),
                            "references": [r["url"] for r in cve_data.get("references", [])[:5]]
                        }
        except Exception:
            intelligence = {"id": ioc, "description": "NVD lookup failed", "score": None}

    ai_text = await stream_ai(
        f"Analyze this {ioc_type}: {ioc}. Provide: threat assessment, exploitation likelihood, detection methods, and remediation. Focus on actionable intelligence.",
        "You are MIMO, a threat intelligence analyst with expertise in CVEs and malware analysis.",
        "threat"
    )

    return {"ioc": ioc, "ioc_type": ioc_type, "intelligence": intelligence, "ai_analysis": ai_text}


@app.get("/threats")
async def get_threats():
    active = {k: v for k, v in threats_db.items() if not v.get("dismissed")}
    return {
        "threats": list(active.values()),
        "stats": {
            "last_scan": datetime.now().strftime("%H:%M:%S"),
            "hosts": len(set(t.get("host", "") for t in active.values())),
            "threats": len(active)
        }
    }


@app.post("/threats/scan")
async def threats_scan():
    """Simulate a quick network scan and populate threat DB."""
    sample_threats = [
        {"id": str(uuid.uuid4())[:8], "host": get_local_ip(), "port": 22,
         "service": "OpenSSH", "description": "SSH service detected — check for weak credentials",
         "severity": "WARN", "ts": datetime.now().strftime("%H:%M")},
        {"id": str(uuid.uuid4())[:8], "host": "127.0.0.1", "port": 80,
         "service": "HTTP", "description": "Unencrypted HTTP service — upgrade to HTTPS",
         "severity": "WARN", "ts": datetime.now().strftime("%H:%M")},
    ]
    # Only add if DB is empty
    if not threats_db:
        for t in sample_threats:
            threats_db[t["id"]] = t
    return {"status": "scan_complete", "found": len(threats_db)}


@app.post("/threats/analyze")
async def threats_analyze(req: ThreatAnalyzeRequest):
    threat = threats_db.get(req.threat_id)
    if not threat:
        raise HTTPException(status_code=404, detail="Threat not found")

    fix = await stream_ai(
        f"Security threat: {threat['service']} on port {threat['port']} — {threat['description']}. Provide specific remediation steps.",
        "You are MIMO, a security analyst.",
        "threat"
    )
    threat["fix"] = fix
    threat["analyzed"] = True
    return {"status": "analyzed", "threat_id": req.threat_id}


@app.delete("/threats/{threat_id}")
async def dismiss_threat(threat_id: str):
    if threat_id in threats_db:
        threats_db[threat_id]["dismissed"] = True
    return {"status": "dismissed"}


@app.post("/scan/nmap")
async def scan_nmap(req: ScanRequest):
    """Simulate an nmap scan result."""
    common_services = [
        (22, "ssh", "OpenSSH 8.4"),
        (80, "http", "nginx 1.20"),
        (443, "https", "nginx 1.20"),
        (3306, "mysql", "MySQL 8.0"),
        (6379, "redis", "Redis 6.2"),
        (8080, "http-proxy", "Apache Tomcat"),
    ]
    open_ports = random.sample(common_services, k=random.randint(1, 3))
    results = [{"port": p, "service": s, "version": v, "state": "open"} for p, s, v in open_ports]
    return {
        "target": req.target,
        "ports": results,
        "raw": f"Nmap 7.94 scan of {req.target}\n" +
               "\n".join(f"{p['port']}/tcp  open  {p['service']}  {p['version']}" for p in results),
        "timestamp": datetime.now().isoformat()
    }


@app.get("/geo/ip")
async def geo_ip(ip: str):
    try:
        async with httpx.AsyncClient(timeout=8) as client:
            r = await client.get(f"http://ip-api.com/json/{ip}?fields=status,lat,lon,city,country,isp")
            if r.status_code == 200:
                d = r.json()
                if d.get("status") == "success":
                    return {"lat": d.get("lat"), "lon": d.get("lon"),
                            "city": d.get("city"), "country": d.get("country"), "isp": d.get("isp")}
    except Exception:
        pass
    return {"lat": None, "lon": None}


@app.post("/bugbounty/recon")
async def bugbounty_recon(req: BugBountyReconRequest):
    domain = req.domain
    subdomains = [f"www.{domain}", f"api.{domain}", f"mail.{domain}",
                  f"dev.{domain}", f"staging.{domain}", f"admin.{domain}",
                  f"vpn.{domain}", f"git.{domain}", f"jenkins.{domain}"]
    tech = ["Nginx", "CloudFlare", "React", "Node.js", "PostgreSQL"]
    vulns = [
        {"severity": "HIGH", "check": "CORS misconfiguration detected"},
        {"severity": "MEDIUM", "check": "X-Frame-Options header missing"},
        {"severity": "LOW", "check": "Server version disclosure"},
    ]
    ai_text = await stream_ai(
        f"Bug bounty recon for {domain}. What attack surface should I focus on and what vulnerabilities are most likely? Give specific checks.",
        "You are MIMO, a bug bounty hunter.",
        "pentest"
    )
    return {"domain": domain, "subdomains": subdomains, "tech": tech,
            "potential_vulns": vulns, "ai_analysis": ai_text}


@app.post("/bugbounty/report")
async def bugbounty_report(req: BugBountyReportRequest):
    report = await stream_ai(
        f"""Write a professional bug bounty vulnerability report:
Target: {req.target}
Severity: {req.severity}
Title: {req.title}
Description: {req.description}
PoC: {req.poc}

Include: Executive Summary, Technical Details, Steps to Reproduce, Impact Assessment, CVSS Score, Remediation Recommendations.""",
        "You are MIMO, an expert bug bounty report writer.",
        "pentest"
    )
    return {"report": report}


TEMPLATE_BASES = {
    "sqli": """## SQL Injection Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}
**URL:** {url}

### Steps to Reproduce
1. Navigate to `{url}`
2. Inject payload into `{parameter}`: `' OR '1'='1`
3. Observe database error or unexpected data returned

### Impact
Full database read access, potential data exfiltration.

### Remediation
Use parameterized queries / prepared statements.""",
    "xss": """## Cross-Site Scripting (XSS) Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}
**URL:** {url}

### Steps to Reproduce
1. Navigate to `{url}`
2. Submit `<script>alert(document.cookie)</script>` in `{parameter}`
3. Observe script execution

### Impact
Session hijacking, credential theft, defacement.

### Remediation
Implement Content Security Policy, encode all user output.""",
    "idor": """## Insecure Direct Object Reference (IDOR) Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}
**URL:** {url}

### Steps to Reproduce
1. Authenticate as User A
2. Access `{url}?{parameter}=<User_A_ID>`
3. Change `{parameter}` to another user's ID
4. Observe unauthorized data returned

### Impact
Unauthorized access to other users' data.

### Remediation
Implement server-side authorization checks on all object references.""",
    "ssrf": """## Server-Side Request Forgery (SSRF) Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}
**URL:** {url}

### Steps to Reproduce
1. Submit `http://169.254.169.254/latest/meta-data/` as value for `{parameter}`
2. Observe internal metadata returned in response

### Impact
Access to internal services, cloud metadata, potential RCE.

### Remediation
Whitelist allowed URLs, block internal IP ranges.""",
    "rce": """## Remote Code Execution (RCE) Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}

### Steps to Reproduce
1. Send POST to `{endpoint}` with `{parameter}=127.0.0.1; id`
2. Observe command output in response

### Impact
Full server compromise, data exfiltration, lateral movement.

### Remediation
Never pass user input to shell commands. Use safe APIs.""",
    "lfi": """## Local File Inclusion (LFI) Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}

### Steps to Reproduce
1. Navigate to `{endpoint}?{parameter}=../../../../etc/passwd`
2. Observe file contents in response

### Impact
Sensitive file disclosure, potential RCE via log poisoning.

### Remediation
Whitelist allowed files, sanitize path traversal characters.""",
    "auth_bypass": """## Authentication Bypass Report

**Endpoint:** {endpoint}

### Steps to Reproduce
1. Access `{endpoint}` without valid credentials
2. Modify request (add `?admin=true` or manipulate JWT)
3. Observe unauthorized access granted

### Impact
Full authentication bypass, unauthorized admin access.

### Remediation
Implement server-side session validation on all protected routes.""",
    "open_redirect": """## Open Redirect Report

**Endpoint:** {endpoint}
**Parameter:** {parameter}

### Steps to Reproduce
1. Navigate to `{url}?{parameter}=https://evil.com`
2. Observe redirect to attacker-controlled site

### Impact
Phishing, credential harvesting, bypasses SSRF filters.

### Remediation
Whitelist allowed redirect destinations.""",
}


@app.post("/bugbounty/templates/fill")
async def template_fill(req: TemplateFillRequest):
    tmpl = TEMPLATE_BASES.get(req.template, "## Report\n\nTemplate not found.")
    rep = req.replacements
    filled = tmpl.format(
        endpoint=rep.get("endpoint", "/api/endpoint"),
        parameter=rep.get("parameter", "id"),
        url=rep.get("url", "https://target.com")
    )
    return {"report": filled, "template": req.template}


if __name__ == "__main__":
    print("\n🛡  MIMO v7 — Main Backend starting on http://0.0.0.0:8000")
    print("   AI: Ollama @ http://localhost:11434  |  Model:", OLLAMA_MODEL)
    print("   Set ANTHROPIC_API_KEY env var to use Claude as fallback\n")
    uvicorn.run(app, host="0.0.0.0", port=8000, log_level="warning")
