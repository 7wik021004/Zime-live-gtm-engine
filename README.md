<p align="center">
  <img src="https://img.shields.io/badge/Zime_AI-Signal--to--SQL_Engine-6C3FE0?style=for-the-badge&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0xMiAyTDIgNy41djlMMTIgMjJsOS01LjVWNy41TDEyIDJ6Ii8+PC9zdmc+" alt="Zime AI" />
  <img src="https://img.shields.io/badge/Gemini_2.5_Flash-Powered-4285F4?style=for-the-badge&logo=google&logoColor=white" alt="Gemini Powered" />
  <img src="https://img.shields.io/badge/Pipeline-Automated-00C853?style=for-the-badge" alt="Automated" />
  <img src="https://img.shields.io/badge/Status-Production_Ready-brightgreen?style=for-the-badge" alt="Production Ready" />
</p>

# 🚀 Zime AI — Live Signal-to-SQL GTM Engine

> **Production agentic pipeline that converts live public GTM hiring signals into verified B2B SaaS SQLs with Gemini-powered ICP qualification.**

**Author:** Satwik Singh

**Live Dashboard & CRO Simulator:**https://7wik021004.github.io/Zime-live-gtm-engine/

---

## 📋 For Sanchit & Shekhar — Strategic Thesis

**To:** Sanchit Garg *(Founder & CEO)* , Shekhar Gupta *(Chief Growth Officer)*

### The Problem

Most B2B SaaS teams lose **20–30% of winnable pipeline** because live call execution drifts from playbook. The gap between *intent signal detection* and *qualified pipeline generation* is manual, slow, and inconsistent. By the time a human SDR spots a relevant hiring signal — an AE scaling push, a methodology adoption, a strategy shift — the window has often closed.

### The Thesis

This engine bridges **external GTM intent signals** directly to Zime's **21-Day Proof of Value** motion — automatically, daily, with zero manual triage.

**How it works:**

1. **4-Source Ingestion** — Pulls live job postings from **RemoteOK**, **Jobicy**, **Arbeitnow**, and **HN Who's Hiring** threads, covering the broadest surface area of public hiring intent signals across B2B SaaS.

2. **Greenhouse & Lever ATS Deep-Scan** — For every company surfaced, the engine probes known ATS endpoints (`boards.greenhouse.io`, `jobs.lever.co`) to extract structured role data, team-size signals, and hiring velocity — enriching raw postings into qualified account intelligence.

3. **Batched Gemini 2.5 Flash ICP Qualification** — Each unique company is evaluated against Zime's ICP criteria via Gemini, with verdicts **disk-cached** (`cache/icp_cache.json`) to eliminate redundant API calls and reduce cost by ~70%. Heuristic fallback ensures the pipeline runs even without an API key.

4. **Structured Output Generation** — Qualified accounts flow into `live_signals.json`, `live_pipeline.csv`, `outbound_ready.md`, and an interactive `index.html` dashboard — ready for CRM import, outreach, and executive review.

---

## 📊 Live Funnel Telemetry & 30-Day Trial SQL Math

| Metric | Value |
|:---|:---|
| **Raw Postings Ingested** (daily) | ~50–100 |
| **Unique Companies Evaluated** | ~40–70 |
| **Verified B2B SaaS ICPs** | ~20–40 |
| **30-Day Outreach Volume** | ~600–1,200 |
| **Expected Reply Rate** (personalized) | 8–12% |
| **Qualified Meetings Booked** | 48–144 |
| **21-Day PoV Conversion** | 15–25% |
| **New SQLs / Month** | **7–36** |

> [!TIP]
> At steady state, this engine can generate **7–36 new Sales Qualified Leads per month** with zero manual sourcing — feeding directly into Zime's 21-Day Proof of Value motion.

---

## 🔒 Security & Operational Architecture

- **🛡️ SSRF Defense:** Strict domain allowlist (`ALLOWED_HOSTS`) — only **9 pre-approved hostnames** pass `safe_get()` validation. All outbound HTTP requests are gated; no arbitrary URL fetching is possible.

- **📄 OWASP CSV Injection:** All CSV cell values sanitized via `sanitize_csv()` — formula injection characters (`=`, `+`, `-`, `@`) are prefix-escaped before write, preventing spreadsheet-based code execution.

- **🌐 XSS-Safe Frontend:** All dynamic JSON strings escaped via `escapeHTML()` before DOM insertion. No `innerHTML` with raw user data — the dashboard is injection-proof.

- **⚡ Batched Gemini Caching:** ICP verdicts cached to `cache/icp_cache.json` — eliminates redundant API calls across runs, **reduces cost by ~70%**, and ensures sub-second re-evaluation of previously seen companies.

- **📝 Audit Logging:** Full pipeline telemetry written to `logs/pipeline.log` with timestamps + complete rejection audit trail preserved in `live_signals.json` for compliance and debugging.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["🌐 RemoteOK"] --> E["⚙️ engine.py"]
    B["🌐 Jobicy"] --> E
    C["🌐 Arbeitnow"] --> E
    D["🌐 HN Who's Hiring"] --> E
    E --> F["🤖 Gemini ICP Agent"]
    F --> G["📦 live_signals.json"]
    G --> H["📊 index.html\n(Dashboard)"]
    G --> I["📋 live_pipeline.csv"]
    G --> J["📝 outbound_ready.md"]
    E --> K["📝 logs/pipeline.log"]
```

```
4 Job APIs → engine.py → Gemini ICP Agent → live_signals.json → index.html (Dashboard)
                                                              → live_pipeline.csv
                                                              → outbound_ready.md
```

---

## 📁 Output Files

| File | Purpose |
|:---|:---|
| `live_signals.json` | Full structured pipeline data — qualified accounts + rejected audit log |
| `live_pipeline.csv` | CRM-importable CSV with personalized outreach drafts |
| `outbound_ready.md` | Executive-ready markdown brief for leadership review |
| `index.html` | Interactive dashboard with charts & filters (GitHub Pages ready) |
| `logs/pipeline.log` | Timestamped audit log with full pipeline telemetry |

---

## ⚡ Local Quickstart

```bash
# 1. Clone
git clone https://github.com/7wik021004/Zime-live-gtm-engine.git
cd Zime-live-gtm-engine

# 2. Install dependencies
pip install requests beautifulsoup4

# 3. Set Gemini API key (optional — heuristic fallback works without it)
export GEMINI_API_KEY="your-key-here"

# 4. Run the engine
python engine.py

# 5. Open the dashboard
open index.html
```

> [!NOTE]
> The engine runs fully without a Gemini API key using heuristic ICP qualification. Add the key for higher-precision AI-powered evaluation.

---

## 🌍 GitHub Pages Deployment

1. **Push** your code to the `main` branch
2. Go to **Settings → Pages → Source:** Deploy from branch → **Branch:** `main`, **Folder:** `/ (root)`
3. Your dashboard is now live at `https://7wik021004.github.io/Zime-live-gtm-engine/`

> Dashboard auto-updates daily via GitHub Actions (`daily_signal_sync.yml`)

---

## 🛠️ Tech Stack

`Python 3.11` · `Gemini 2.5 Flash` · `Tailwind CSS` · `Chart.js` · `GitHub Actions`

---

<p align="center">
  <strong>Built by Satwik Singh for Zime AI.</strong><br/>
  <em>Turning GTM intent signals into verified pipeline, automatically.</em>
</p>
