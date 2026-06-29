# 🛡️ CyberGuard AI – Intelligent Threat Detection & Security Advisor

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask)
![Scikit-learn](https://img.shields.io/badge/scikit--learn-1.4-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)

> An AI-powered cybersecurity platform that analyzes URLs, emails, and text messages for phishing attempts, social engineering, and malicious patterns — generating real-time risk scores and actionable security recommendations.

---

##  Features

- **Multi-Modal Analysis** – URLs, emails, and SMS/text messages
- **AI Risk Scoring** – 0–100 risk score via Random Forest + rule engine
- **20+ Threat Indicators** – Phishing, social engineering, brand impersonation, suspicious domains, credential harvesting, and more
- **Explainable AI** – Every detected threat includes a plain-English explanation
- **Security Recommendations** – Prioritized, actionable steps for each threat
- **Interactive Dashboard** – Charts, trends, and analytics powered by Chart.js
- **Scan History** – Searchable and filterable history of all analyses
- **About Page** – Developer profile with GitHub and LinkedIn links, mission overview, and platform details
- **Full Security Reports** – Exportable reports with IOC extraction and compliance notes
- **Zero Cost** – 100% free and open-source stack

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    Browser (Client)                       │
│          HTML5 + CSS3 + Vanilla JS + Chart.js            │
└──────────────────────┬───────────────────────────────────┘
                       │ HTTP/REST
┌──────────────────────▼───────────────────────────────────┐
│                Flask Web Server (Python)                  │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────┐  │
│  │  Route Layer │  │  API Layer   │  │ Report Gen    │  │
│  └──────┬───────┘  └──────┬───────┘  └───────┬───────┘  │
│         └─────────────────┼────────────────────┘         │
│                    ┌──────▼───────┐                       │
│                    │ThreatAnalyzer│                       │
│  ┌─────────────────┴─────────────────────────────────┐   │
│  │   Feature Extraction  │  Rule Engine  │ ML Scorer  │   │
│  │  URLFeatureExtractor  │  RuleEngine   │RandomForest │   │
│  │  TextFeatureExtractor │  (20+ rules)  │  Pipeline  │   │
│  └───────────────────────────────────────────────────┘   │
│                    ┌──────▼───────┐                       │
│                    │  SQLite DB   │                       │
│                    │ (scans +     │                       │
│                    │  threat_log) │                       │
│                    └──────────────┘                       │
└──────────────────────────────────────────────────────────┘
```

---

## 📁 Folder Structure

```
cyberguard-ai/
├── app.py                    # Flask application entry point
├── requirements.txt          # Python dependencies
├── README.md
│
├── utils/
│   ├── __init__.py
│   ├── analyzer.py           # Core threat analysis engine
│   │   ├── URLFeatureExtractor    (22 URL features)
│   │   ├── TextFeatureExtractor   (15 text features)
│   │   ├── RuleEngine             (deterministic rules)
│   │   ├── MLScorer               (Random Forest)
│   │   └── RecommendationEngine   (actionable advice)
│   ├── database.py           # SQLite data layer
│   └── report_generator.py   # Structured report generation
│
├── templates/
│   ├── base.html             # Sidebar nav + layout
│   ├── dashboard.html        # Analytics dashboard
│   ├── analyze.html          # Threat analyzer UI
│   ├── history.html          # Scan history table
│   ├── report.html           # Detailed security report
│   ├── about.html            # About page and developer profile
│   └── password_security.html # Password security evaluator UI
│
├── static/
│   ├── css/
│   │   ├── main.css          # Main application styles
│   │   └── about.css         # About page styles
│   └── js/
│       ├── main.js           # Global utilities
│       ├── analyzer.js       # Analyzer page interactions
│       ├── about.js          # About page animations and interactions
│       └── password_security.js # Password strength page logic
│
└── data/
    ├── cyberguard.db         # SQLite database (auto-created)
    └── rf_model.pkl          # Trained ML model (auto-created)
```

---

## ⚙️ Installation & Setup

### Prerequisites
- Python 3.11+
- pip

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/cyberguard-ai.git
cd cyberguard-ai

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py

# 5. Open browser
# Navigate to: http://localhost:5000
```

The ML model trains automatically on first startup (~2 seconds).

---

## 🧠 Machine Learning Model

| Component | Details |
|-----------|---------|
| Algorithm | Random Forest Classifier |
| Library | Scikit-learn |
| Features (URL) | 22 engineered features (entropy, TLD, length, IP detection, etc.) |
| Features (Text) | 15 engineered features (urgency patterns, phishing language, etc.) |
| Pipeline | StandardScaler → RandomForestClassifier (100 estimators) |
| Training | Synthetic data + rule-based signal on startup |
| Output | Probability score (0–1) contributing up to 40 points to final risk score |

### Feature Engineering Highlights

**URL Features:**
- Shannon entropy of hostname (detects DGA domains)
- Suspicious TLD detection (.tk, .ml, .xyz, etc.)
- Brand keyword in non-HTTPS context (impersonation detection)
- Subdomain depth (paypal.login.evil.com pattern)
- Character ratio analysis (digit-heavy domains)

**Text Features:**
- Urgency phrase count and ratio
- Regex-based phishing pattern matching (10 patterns)
- Credential request detection (password, SSN, PIN, CVV)
- Threat/coercion language detection
- Grammar anomaly estimation

---

## 🔌 API Reference

### POST /api/analyze
Analyze content for threats.

**Request:**
```json
{
  "content": "http://paypal-secure.tk/login",
  "type": "url"
}
```

**Response:**
```json
{
  "risk_score": 72,
  "threat_level": "HIGH",
  "threats": [
    {
      "type": "SUSPICIOUS_TLD",
      "severity": "HIGH",
      "score_impact": 20,
      "detail": "The domain uses a top-level domain (.tk) heavily abused for phishing..."
    }
  ],
  "recommendations": [
    {
      "priority": "HIGH",
      "text": "Be extremely cautious with this domain extension..."
    }
  ],
  "details": {
    "ml_probability": 0.84,
    "rule_score": 55,
    "ml_contribution": 17.0
  },
  "scan_id": 42
}
```

### GET /api/stats
Dashboard statistics.

### GET /api/history?limit=50
Recent scan history.

### GET /api/threat-chart
Threat type distribution for charts.

### GET /api/risk-trend
7-day risk score trend data.

### GET /api/report/{scan_id}
Full structured security report for a scan.

---

## 🎯 Detected Threat Types

| Threat | Severity | Description |
|--------|----------|-------------|
| IP_AS_HOST | HIGH | URL uses raw IP address instead of domain |
| NO_HTTPS | MEDIUM | Unencrypted connection |
| SUSPICIOUS_TLD | HIGH | Known-abused free TLD |
| BRAND_IMPERSONATION | CRITICAL | Brand keyword without HTTPS |
| EXCESSIVE_SUBDOMAINS | MEDIUM | 3+ subdomain levels |
| HIGH_ENTROPY_DOMAIN | MEDIUM | DGA-like domain name |
| AT_SIGN_IN_URL | HIGH | @ trick to hide real destination |
| URGENCY_MANIPULATION | HIGH | 3+ urgency phrases |
| PHISHING_LANGUAGE | CRITICAL | 2+ phishing language patterns |
| CREDENTIAL_HARVESTING | CRITICAL | Requests passwords/SSN/card |
| THREAT_COERCION | HIGH | Legal/authority threats |
| SOCIAL_ENGINEERING | HIGH | Lottery/inheritance/exclusive patterns |
| FINANCIAL_SCAM | CRITICAL | Money + credential combination |
| SUSPICIOUS_SENDER | HIGH | High-risk sender domain |
| POOR_GRAMMAR | LOW | Grammar anomalies |
| MULTIPLE_URLS | MEDIUM | Excessive links in message |

---

## 🗄️ Database Schema

```sql
CREATE TABLE scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    content         TEXT    NOT NULL,
    content_type    TEXT    NOT NULL,        -- url | email | text
    risk_score      INTEGER NOT NULL,        -- 0-100
    threat_level    TEXT    NOT NULL,        -- SAFE|LOW|MEDIUM|HIGH|CRITICAL
    threats_detected TEXT,                   -- JSON array
    recommendations  TEXT,                   -- JSON array
    analysis_details TEXT,                   -- JSON object
    timestamp       TEXT    NOT NULL
);

CREATE TABLE threat_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER REFERENCES scans(id),
    threat_type TEXT,
    severity    TEXT,
    score_impact INTEGER,
    logged_at   TEXT DEFAULT (datetime('now'))
);
```

---

## 🛣️ Implementation Roadmap

### Day 1 – Foundation
- [ ] Set up Flask app & virtual environment
- [ ] Implement `URLFeatureExtractor` and `TextFeatureExtractor`
- [ ] Build `RuleEngine` with core threat patterns
- [ ] Set up SQLite database with schema
- [ ] Create base HTML template with sidebar

### Day 2 – AI Engine & Core UI
- [ ] Implement `MLScorer` with Random Forest pipeline
- [ ] Train demo model with synthetic data
- [ ] Build `ThreatAnalyzer` orchestrator
- [ ] Create `/api/analyze` endpoint
- [ ] Build Analyzer page with type tabs and results display
- [ ] Implement arc risk meter visualization

### Day 3 – Dashboard, Polish & Testing
- [ ] Build Dashboard with Chart.js visualizations
- [ ] Create History page with search/filter
- [ ] Create Report detail page
- [ ] Implement `ReportGenerator`
- [ ] Add responsive CSS
- [ ] Test with real phishing examples
- [ ] Final cleanup and documentation

---

## 🚀 Future Enhancements

1. **VirusTotal API Integration** – Real-time URL reputation lookup
2. **WHOIS Domain Analysis** – Domain age, registrar, registration country
3. **Email Header Parsing** – SPF, DKIM, DMARC validation
4. **Browser Extension** – Real-time protection while browsing
5. **REST API with JWT Auth** – Enterprise integration capability
6. **User Accounts & Teams** – Multi-user dashboard with role-based access
7. **Webhook Alerts** – Slack/email notifications for critical threats
8. **Threat Intelligence Feeds** – OSINT feed integration (OpenPhish, PhishTank)
9. **PDF Report Export** – Downloadable professional reports
10. **Active Model Retraining** – Learn from user feedback to improve accuracy
11. **Docker Deployment** – One-command containerized deployment
12. **SIEM Integration** – Export to Splunk/Elastic format

---

## 📊 Resume Description

> **CyberGuard AI** – Intelligent Threat Detection & Security Advisor | Python, Flask, Scikit-learn, SQLite, JavaScript
>
> Architected and built an end-to-end AI-powered cybersecurity platform that analyzes URLs, emails, and text messages for phishing, social engineering, and malicious patterns. Engineered 37 security-focused features extracted from content, trained a Random Forest classifier pipeline achieving high precision on threat detection, and implemented a 20-rule deterministic engine covering OWASP threat categories. Designed a RESTful API serving analysis results to a real-time dashboard with Chart.js visualizations, scan history, and exportable security reports. Used SQLite for persistence with analytics queries powering threat distribution and risk trend charts.

---

## 📄 License

MIT License – see [LICENSE](LICENSE) for details.

---

## 🤝 Contributing

Pull requests are welcome. For major changes, open an issue first to discuss what you'd like to change.

---

*Built as an IBM Internship project demonstrating applied AI in cybersecurity.*
