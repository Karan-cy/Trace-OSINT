# Trace | OSINT Attack Surface & Threat Intelligence Dashboard

**Trace** is a containerized, full-stack Open Source Intelligence (OSINT) and Attack Surface Management (ASM) platform built with **FastAPI**, **Celery**, **Redis**, **PostgreSQL**, and **Docker**. It automates passive domain reconnaissance, digital image forensics, and international telecom intelligence through a responsive, Apple-inspired UI with built-in Light and Dark modes.

Built by **[Karan-Cy](https://github.com/Karan-Cy)** · [LinkedIn](https://www.linkedin.com/in/ksmalhari05/)

---

## Dashboard Preview

### Light Mode
![Trace OSINT Dashboard - Light Mode](assets/dashboard-light.png)

---

## Key Features

### 1. Surface Monitor (Attack Surface & Vulnerability Mapping)
* **Automated Subdomain Enumeration:** Queries Certificate Transparency logs via `crt.sh` with automatic retry/backoff logic and DNS fallback resolution (`domain` and `www.<domain>`).
* **Exposed Service & Port Discovery:** Resolves discovered assets to IP addresses and queries the **Shodan API** to enumerate open ports, transport protocols, and service banners.
* **Domain Registration Intelligence:** Extracts registrar details, creation dates, and expiration dates via **WHOIS**.
* **Delta Analysis & Real-Time Discord Alerts:** Compares each scan against historical baselines in PostgreSQL and triggers instant **Discord Webhook** notifications whenever a new subdomain or newly opened port is detected.
* **Interactive Analytics & Reporting:** Visualizes port distributions using **Chart.js**, provides one-click historical baseline reloads, and exports findings to **JSON** or **CSV**.

### 2. Forensic Exif Viewer (Image Metadata & Tamper Analysis)
* **Hardware Fingerprinting:** Extracts camera make, model, lens specifications, orientation, and capture timestamps using **Pillow**.
* **Software Tamper Detection:** Flags editing software signatures (e.g., Photoshop, Lightroom) embedded in image metadata.
* **GPS Coordinate Extraction:** Converts rational Degrees/Minutes/Seconds (DMS) EXIF GPS tags into decimal latitude/longitude with direct **Google Maps** links.
* **Upload Guardrails:** Enforces strict MIME-type validation (`JPEG`, `TIFF`, `WebP`) and a 10 MB file-size limit.

### 3. Line Intelligence (Telecom & Burner Detection)
* **Geographic & Carrier Resolution:** Parses international E.164 phone numbers using Google's `phonenumbers` library to identify country/region and carrier metadata.
* **VoIP / Burner Line Detection:** Classifies line types (`Mobile`, `Landline`, `Toll-Free`, `VoIP / Virtual`) to help flag virtual or disposable numbers.
* **Local Timezone Mapping:** Resolves active timezones associated with the target number.

### 4. Production Hardening & Scheduled Monitoring
* **Asynchronous Task Queue:** Offloads long-running scans to background **Celery** workers backed by **Redis** so the web API remains non-blocking.
* **Automated Daily Re-Scans:** Includes a **Celery Beat** scheduler to re-scan tracked domains every 24 hours for continuous attack surface monitoring.
* **Security Controls:** Enforces HTTP security headers via `secure`, endpoint rate limiting via `slowapi`, and optional `X-API-Key` authentication.

---

## Architecture & Tech Stack

```text
┌──────────────┐      HTTP / REST      ┌───────────────────┐
│   Frontend   │ ◄───────────────────► │   FastAPI (Web)   │
│ HTML/JS/CSS  │                       │  Uvicorn + Secure │
│  + Chart.js  │                       └─────────┬─────────┘
└──────────────┘                                 │ Queue Tasks (.delay)
                                                 ▼
┌──────────────┐      Read / Write     ┌───────────────────┐
│  PostgreSQL  │ ◄───────────────────► │  Redis (Broker)   │
│  SQLAlchemy  │                       └─────────┬─────────┘
└──────▲───────┘                                 │ Consume Jobs
       │                                         ▼
       │        Persist Baselines      ┌───────────────────┐
       └───────────────────────────────┤ Celery Worker &   │
                                       │ Beat Scheduler    │
                                       └─────────┬─────────┘
                                                 │ Query & Alert
                                                 ▼
                                       ┌───────────────────┐
                                       │ crt.sh · Shodan   │
                                       │ WHOIS · Discord   │
                                       └───────────────────┘