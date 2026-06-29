# CyberGuard AI – Complete Implementation Guide
## Step-by-Step Build Plan (3 Days)

---

## DAY 1: Foundation & Core Engine

### Hour 1–2: Project Setup
```bash
# Create project
mkdir cyberguard-ai && cd cyberguard-ai
python -m venv venv && source venv/bin/activate

# Install dependencies
pip install flask scikit-learn numpy

# Create folder structure
mkdir -p static/{css,js,images} templates utils data tests
touch utils/__init__.py app.py requirements.txt
```

**Checkpoint:** Virtual environment active, all folders created.

---

### Hour 3–5: Feature Extractors (utils/analyzer.py)

Build in this order:
1. `URLFeatureExtractor.extract(url)` → returns dict of 22 features
   - Test with: `http://paypal.tk`, `https://google.com`, `http://192.168.1.1/login`
   - Verify entropy calculation with a known value

2. `TextFeatureExtractor.extract(text)` → returns dict of 15 features
   - Test with: "Your account is suspended, verify immediately!"
   - Verify urgency count hits correctly

**Test in Python REPL:**
```python
from utils.analyzer import URLFeatureExtractor, TextFeatureExtractor
ue = URLFeatureExtractor()
print(ue.extract("http://paypa1-secure.tk/login"))
# Should show: has_ip=0, has_https=0, has_suspicious_tld=1, has_brand_keyword=1

te = TextFeatureExtractor()
print(te.extract("Your account SUSPENDED! Verify immediately or be deleted!"))
# Should show: urgency_count=2+, phishing_pattern_count=1+
```

---

### Hour 6–8: Rule Engine & Database

1. `RuleEngine.analyze_url(url, features)` → list of threat dicts
2. `RuleEngine.analyze_text(text, features)` → list of threat dicts
3. `DatabaseManager` → copy from provided code, run `db.init_db()`

**Verify DB:**
```bash
python -c "
from utils.database import DatabaseManager
db = DatabaseManager('data/test.db')
db.init_db()
print('DB created successfully')
"
```

---

## DAY 2: ML Model & Core API

### Hour 1–2: ML Scorer

Implement `MLScorer` with:
1. `_train_demo_model()` – generates 1000 synthetic samples (500 benign, 500 malicious)
2. `score_url(features)` – returns 0-1 probability
3. `score_text(features)` – returns 0-1 probability

**Verify training:**
```bash
python -c "
import os; os.makedirs('data', exist_ok=True)
from utils.analyzer import ThreatAnalyzer
a = ThreatAnalyzer()
a.load_models()
print('Model trained:', os.path.exists('data/rf_model.pkl'))
"
```

---

### Hour 3–4: ThreatAnalyzer Orchestrator

Implement `ThreatAnalyzer.analyze(content, content_type)`:
- For URLs: features → rules → ML → combine → level → recs
- For text: features → rules → ML → extract URLs → combine → level → recs

**Test all paths:**
```python
from utils.analyzer import ThreatAnalyzer
a = ThreatAnalyzer()
a.load_models()

# Test 1: Phishing URL
r = a.analyze("http://paypa1.tk/login", "url")
print(r['risk_score'], r['threat_level'])  # Should be HIGH/CRITICAL

# Test 2: Safe URL
r = a.analyze("https://www.google.com", "url")
print(r['risk_score'], r['threat_level'])  # Should be SAFE/LOW

# Test 3: Phishing email
r = a.analyze("Your account suspended! Verify password immediately!", "email")
print(r['risk_score'], r['threat_level'])  # Should be HIGH
```

---

### Hour 5–6: Flask App & API

Implement `app.py`:
1. Route: `GET /` → dashboard
2. Route: `GET /analyze` → analyzer page
3. Route: `POST /api/analyze` → main analysis endpoint

**Test API with curl:**
```bash
python app.py &
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"content":"http://paypal.tk/login","type":"url"}'
# Should return JSON with risk_score, threats, recommendations
```

---

### Hour 7–8: Base Template & Analyze Page

1. Create `templates/base.html` with sidebar navigation
2. Create `templates/analyze.html` with type tabs and results panel
3. Create `static/css/main.css` with the dark cyber design system
4. Create `static/js/analyzer.js` for frontend interactions

**Visual checkpoint:** Load `http://localhost:5000/analyze` – should show dark UI with tabs and textarea.

---

## DAY 3: Dashboard, Polish & Testing

### Hour 1–3: Dashboard & Charts

1. Create `templates/dashboard.html` with stats grid
2. Add `/api/stats`, `/api/threat-chart`, `/api/risk-trend` endpoints
3. Add Chart.js integration for trend + distribution charts

**Verify with seed data:**
```python
# Run a few analyses first to populate DB
import requests
for url in ["http://evil.tk/phish", "https://google.com", "http://192.168.1.1"]:
    requests.post("http://localhost:5000/api/analyze",
        json={"content": url, "type": "url"})
# Then reload dashboard – should show populated charts
```

---

### Hour 4–5: History & Reports

1. Create `templates/history.html` with searchable table
2. Create `templates/report.html` with full threat details
3. Implement `ReportGenerator` with IOC extraction and compliance notes
4. Add `/api/report/{id}` endpoint

---

### Hour 6–7: Testing & Edge Cases

Test these scenarios and verify correct detection:

| Input | Expected | Notes |
|-------|----------|-------|
| `http://192.168.1.1/admin` | HIGH | IP as host |
| `http://paypal.com.secure-login.tk/` | CRITICAL | Brand + bad TLD |
| `https://github.com` | SAFE | Legitimate |
| Email with "verify your password" | HIGH | Credential harvest |
| SMS "You won $500,000 lottery" | CRITICAL | Financial scam |
| `http://normal-url.com` with @ sign | HIGH | @ trick |

---

### Hour 8: Final Polish

- [ ] Test on mobile viewport (Chrome DevTools)
- [ ] Verify all API endpoints return proper JSON
- [ ] Check dark mode renders correctly in Firefox
- [ ] Add `404.html` template for missing reports
- [ ] Update README with your name and screenshots
- [ ] Push to GitHub with clear commit messages

---

## Common Issues & Solutions

**Issue:** `ModuleNotFoundError: No module named 'sklearn'`
```bash
pip install scikit-learn  # Not sklearn!
```

**Issue:** Model file not found
```bash
python -c "from utils.analyzer import ThreatAnalyzer; ThreatAnalyzer().load_models()"
```

**Issue:** Database locked
```bash
# Kill any running Flask instances and restart
pkill -f "python app.py"
python app.py
```

**Issue:** Charts not rendering
- Verify Chart.js CDN is accessible
- Check browser console for JavaScript errors
- Ensure API endpoints return `Content-Type: application/json`

**Issue:** CSS not loading
- Check `url_for('static', filename='css/main.css')` path
- Clear browser cache (Ctrl+Shift+R)

---

## Scoring Rubric (Self-Evaluation)

| Criteria | Points | Status |
|----------|--------|--------|
| All 7 API endpoints working | 20 | |
| URL feature extraction (15+ features) | 15 | |
| Text feature extraction (10+ features) | 15 | |
| ML model trains and scores | 15 | |
| Dashboard with working charts | 15 | |
| History page with search/filter | 10 | |
| Report page with full details | 10 | |
| **Total** | **100** | |
