"""
CyberGuard AI – Threat Analyzer
Core ML + rule-based engine for multi-modal threat detection.
"""

import re
import math
import json
import pickle
import os
import numpy as np
from urllib.parse import urlparse
from datetime import datetime


# ─────────────────────────────────────────
# FEATURE EXTRACTORS
# ─────────────────────────────────────────

class URLFeatureExtractor:
    """Extract 20+ security-relevant features from a URL."""

    SUSPICIOUS_TLDS = {'.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top',
                       '.club', '.work', '.date', '.loan', '.download'}

    BRAND_KEYWORDS = ['paypal','', 'amazon', 'google', 'apple', 'microsoft',
                      'facebook', 'netflix', 'instagram', 'twitter', 'bank',
                      'secure', 'update', 'verify', 'login', 'signin',
                      'account', 'billing', 'support', 'ebay', 'chase']

    IP_PATTERN = re.compile(
        r'^(\d{1,3}\.){3}\d{1,3}$'
    )

    def extract(self, url: str) -> dict:
        try:
            parsed = urlparse(url if '://' in url else 'http://' + url)
        except Exception:
            return self._empty()

        hostname = parsed.hostname or ''
        path = parsed.path or ''
        query = parsed.query or ''
        full = url.lower()

        features = {
            # Length-based
            'url_length': len(url),
            'hostname_length': len(hostname),
            'path_length': len(path),
            'query_length': len(query),

            # Special character counts
            'dot_count': url.count('.'),
            'hyphen_count': url.count('-'),
            'at_count': url.count('@'),
            'slash_count': url.count('/'),
            'question_count': url.count('?'),
            'equals_count': url.count('='),
            'percent_count': url.count('%'),
            'digit_count': sum(c.isdigit() for c in url),

            # Boolean flags (0/1)
            'has_https': int(parsed.scheme == 'https'),
            'has_ip': int(bool(self.IP_PATTERN.match(hostname))),
            'has_suspicious_tld': int(any(
                hostname.endswith(t) for t in self.SUSPICIOUS_TLDS
            )),
            'has_brand_keyword': int(any(
                kw in full for kw in self.BRAND_KEYWORDS
            )),
            'subdomain_count': len(hostname.split('.')) - 2 if hostname else 0,
            'has_port': int(bool(parsed.port)),
            'path_depth': len([p for p in path.split('/') if p]),
            'has_double_slash': int('//' in path),
            'entropy': self._entropy(hostname),
            'digit_ratio': sum(c.isdigit() for c in hostname) / max(len(hostname), 1),
        }
        return features

    def _entropy(self, s: str) -> float:
        if not s:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        n = len(s)
        return -sum((v / n) * math.log2(v / n) for v in freq.values())

    def _empty(self) -> dict:
        return {k: 0 for k in [
            'url_length', 'hostname_length', 'path_length', 'query_length',
            'dot_count', 'hyphen_count', 'at_count', 'slash_count',
            'question_count', 'equals_count', 'percent_count', 'digit_count',
            'has_https', 'has_ip', 'has_suspicious_tld', 'has_brand_keyword',
            'subdomain_count', 'has_port', 'path_depth', 'has_double_slash',
            'entropy', 'digit_ratio'
        ]}


class TextFeatureExtractor:
    """Extract features from email/SMS/text content."""

    URGENCY_PHRASES = [
        'urgent', 'immediately', 'act now', 'limited time', 'expires',
        'suspended', 'verify now', 'click here', 'update required',
        'your account', 'confirm your', 'failure to', 'will be terminated',
        'within 24 hours', 'as soon as possible', 'action required'
    ]

    PHISHING_PATTERNS = [
        r'(?i)dear\s+(customer|user|member|valued)',
        r'(?i)click\s+(here|below|this link)',
        r'(?i)your\s+account\s+(has been|will be|is)',
        r'(?i)(verify|confirm|validate)\s+your',
        r'(?i)(suspended|blocked|locked|disabled)',
        r'(?i)win(ner|ning|s)?.*prize',
        r'(?i)congratulations.*selected',
        r'(?i)(send|wire|transfer).*\$[\d,]+',
        r'(?i)password.*reset.*required',
        r'(?i)security.*alert.*unusual',
    ]

    SOCIAL_ENGINEERING = [
        'secret', 'confidential', 'private', 'not share', 'do not tell',
        'exclusive offer', 'only for you', 'selected users', 'lucky winner',
        'government', 'irs', 'fbi', 'police', 'lawsuit', 'legal action',
        'inheritance', 'lottery', 'million dollars', 'unclaimed funds'
    ]

    def extract(self, text: str) -> dict:
        lower = text.lower()
        words = lower.split()
        n_words = max(len(words), 1)

        urgency_hits = sum(1 for p in self.URGENCY_PHRASES if p in lower)
        phishing_hits = sum(
            1 for p in self.PHISHING_PATTERNS if re.search(p, text)
        )
        social_hits = sum(1 for p in self.SOCIAL_ENGINEERING if p in lower)

        urls_in_text = re.findall(
            r'https?://[^\s]+|www\.[^\s]+', text, re.IGNORECASE
        )

        features = {
            'text_length': len(text),
            'word_count': n_words,
            'urgency_count': urgency_hits,
            'phishing_pattern_count': phishing_hits,
            'social_engineering_count': social_hits,
            'url_count': len(urls_in_text),
            'exclamation_count': text.count('!'),
            'question_count': text.count('?'),
            'capital_ratio': sum(c.isupper() for c in text) / max(len(text), 1),
            'has_money_mention': int(bool(re.search(r'\$[\d,]+|\d+\s*dollars?', lower))),
            'has_credential_request': int(bool(re.search(
                r'(?i)(password|username|ssn|social security|credit card|cvv|pin)', text
            ))),
            'has_threat': int(bool(re.search(
                r'(?i)(arrest|jail|lawsuit|penalty|fine|suspend|terminate)', text
            ))),
            'sender_mismatch': int(bool(re.search(
                r'(?i)from:.*@(?!gmail|yahoo|outlook|hotmail)[^\s]+\.(ru|cn|tk|ml)', text
            ))),
            'grammar_errors': self._estimate_grammar_errors(text),
            'urgency_ratio': urgency_hits / n_words,
        }
        return features

    def _estimate_grammar_errors(self, text: str) -> int:
        errors = 0
        # Double spaces
        errors += len(re.findall(r'  +', text))
        # Missing space after period
        errors += len(re.findall(r'\.[A-Z]', text))
        # All caps words (crude approximation)
        errors += sum(1 for w in text.split() if w.isupper() and len(w) > 3)
        return errors


# ─────────────────────────────────────────
# RULE ENGINE
# ─────────────────────────────────────────

class RuleEngine:
    """Deterministic rules that produce threat signals & human explanations."""

    def analyze_url(self, url: str, features: dict) -> list:
        threats = []

        if features['has_ip']:
            threats.append({
                'type': 'IP_AS_HOST',
                'severity': 'HIGH',
                'score_impact': 25,
                'detail': f'URL uses a raw IP address instead of a domain name. '
                          f'Legitimate services almost never do this.'
            })

        if not features['has_https']:
            threats.append({
                'type': 'NO_HTTPS',
                'severity': 'MEDIUM',
                'score_impact': 15,
                'detail': 'Connection is unencrypted (HTTP). Any data you submit '
                          'could be intercepted by a third party.'
            })

        if features['has_suspicious_tld']:
            threats.append({
                'type': 'SUSPICIOUS_TLD',
                'severity': 'HIGH',
                'score_impact': 20,
                'detail': 'The domain uses a top-level domain (.tk, .ml, .xyz etc.) '
                          'heavily abused for phishing because they offer free registration.'
            })

        if features['has_brand_keyword'] and not features['has_https']:
            threats.append({
                'type': 'BRAND_IMPERSONATION',
                'severity': 'CRITICAL',
                'score_impact': 35,
                'detail': 'URL contains a well-known brand name but lacks HTTPS. '
                          'This is a classic phishing pattern designed to trick users.'
            })

        if features['subdomain_count'] >= 3:
            threats.append({
                'type': 'EXCESSIVE_SUBDOMAINS',
                'severity': 'MEDIUM',
                'score_impact': 15,
                'detail': f'{features["subdomain_count"]} subdomain levels detected. '
                          f'Attackers nest brand names in subdomains (e.g. paypal.login.evil.com).'
            })

        if features['entropy'] > 4.0:
            threats.append({
                'type': 'HIGH_ENTROPY_DOMAIN',
                'severity': 'MEDIUM',
                'score_impact': 12,
                'detail': f'Domain entropy of {features["entropy"]:.2f} suggests a '
                          f'randomly generated or DGA (Domain Generation Algorithm) name.'
            })

        if features['url_length'] > 100:
            threats.append({
                'type': 'LONG_URL',
                'severity': 'LOW',
                'score_impact': 8,
                'detail': f'URL length is {features["url_length"]} characters. '
                          f'Phishing URLs are often long to hide the real destination.'
            })

        if features['at_count'] > 0:
            threats.append({
                'type': 'AT_SIGN_IN_URL',
                'severity': 'HIGH',
                'score_impact': 20,
                'detail': 'The @ symbol in a URL redirects the browser to the part '
                          'after @, discarding the displayed domain. Classic deception trick.'
            })

        return threats

    def analyze_text(self, text: str, features: dict) -> list:
        threats = []

        if features['urgency_count'] >= 3:
            threats.append({
                'type': 'URGENCY_MANIPULATION',
                'severity': 'HIGH',
                'score_impact': 20,
                'detail': f'Found {features["urgency_count"]} urgency phrases. '
                          f'Creating artificial time pressure is a core social-engineering tactic.'
            })

        if features['phishing_pattern_count'] >= 2:
            threats.append({
                'type': 'PHISHING_LANGUAGE',
                'severity': 'CRITICAL',
                'score_impact': 35,
                'detail': f'{features["phishing_pattern_count"]} phishing language patterns '
                          f'detected (e.g., "verify your account", "click here immediately").'
            })

        if features['has_credential_request']:
            threats.append({
                'type': 'CREDENTIAL_HARVESTING',
                'severity': 'CRITICAL',
                'score_impact': 40,
                'detail': 'Message requests sensitive credentials (password, SSN, credit card, PIN). '
                          'Legitimate organizations never request these via email or SMS.'
            })

        if features['has_threat']:
            threats.append({
                'type': 'THREAT_COERCION',
                'severity': 'HIGH',
                'score_impact': 25,
                'detail': 'Message contains legal/authority threats (arrest, lawsuit, penalty). '
                          'Scammers impersonate IRS, police, or legal entities to coerce victims.'
            })

        if features['social_engineering_count'] >= 2:
            threats.append({
                'type': 'SOCIAL_ENGINEERING',
                'severity': 'HIGH',
                'score_impact': 20,
                'detail': 'Social engineering vocabulary detected (lottery, inheritance, '
                          'exclusive offer). Designed to manipulate trust or greed.'
            })

        if features['has_money_mention'] and features['has_credential_request']:
            threats.append({
                'type': 'FINANCIAL_SCAM',
                'severity': 'CRITICAL',
                'score_impact': 40,
                'detail': 'Combination of money mention and credential request. '
                          'Hallmark of financial fraud and advance-fee scams.'
            })

        if features['sender_mismatch']:
            threats.append({
                'type': 'SUSPICIOUS_SENDER',
                'severity': 'HIGH',
                'score_impact': 20,
                'detail': 'Sender domain originates from a country/TLD often associated '
                          'with spam operations (.ru, .cn, .tk, .ml).'
            })

        if features['grammar_errors'] > 5:
            threats.append({
                'type': 'POOR_GRAMMAR',
                'severity': 'LOW',
                'score_impact': 8,
                'detail': f'{features["grammar_errors"]} grammar/formatting anomalies found. '
                          f'Phishing messages frequently have spelling and grammar issues.'
            })

        if features['url_count'] > 2:
            threats.append({
                'type': 'MULTIPLE_URLS',
                'severity': 'MEDIUM',
                'score_impact': 12,
                'detail': f'{features["url_count"]} URLs found in message. '
                          f'Excessive links can indicate spam or redirect chains.'
            })

        return threats


# ─────────────────────────────────────────
# ML SCORER
# ─────────────────────────────────────────

class MLScorer:
    """
    Scikit-learn based risk scorer.
    Uses a Random Forest trained on engineered features.
    Falls back to heuristic scoring when model isn't trained yet.
    """

    MODEL_PATH = 'data/rf_model.pkl'

    def __init__(self):
        self.model = None
        self._try_load()

    def _try_load(self):
        if os.path.exists(self.MODEL_PATH):
            try:
                with open(self.MODEL_PATH, 'rb') as f:
                    self.model = pickle.load(f)
            except Exception:
                self.model = None

    def score_url(self, features: dict) -> float:
        """Return 0-1 probability of being malicious."""
        keys = [
            'url_length', 'hostname_length', 'dot_count', 'hyphen_count',
            'has_https', 'has_ip', 'has_suspicious_tld', 'has_brand_keyword',
            'subdomain_count', 'entropy', 'digit_ratio', 'at_count',
            'slash_count', 'path_depth', 'has_double_slash'
        ]
        return self._score(features, keys)

    def score_text(self, features: dict) -> float:
        keys = [
            'urgency_count', 'phishing_pattern_count', 'social_engineering_count',
            'url_count', 'has_credential_request', 'has_threat', 'has_money_mention',
            'sender_mismatch', 'capital_ratio', 'grammar_errors', 'urgency_ratio'
        ]
        return self._score(features, keys)

    def _score(self, features: dict, keys: list) -> float:
        if self.model:
            try:
                vec = np.array([[features.get(k, 0) for k in keys]])
                return float(self.model.predict_proba(vec)[0][1])
            except Exception:
                pass
        # Heuristic fallback: weighted sum
        return self._heuristic(features, keys)

    def _heuristic(self, features: dict, keys: list) -> float:
        """Simple weighted heuristic when ML model unavailable."""
        total = sum(features.get(k, 0) for k in keys)
        # Normalise to 0-1
        return min(total / max(len(keys) * 2, 1), 1.0)


# ─────────────────────────────────────────
# RECOMMENDATION ENGINE
# ─────────────────────────────────────────

class RecommendationEngine:
    """Generate actionable, prioritized security recommendations."""

    RECS = {
        'IP_AS_HOST': "Do not visit URLs that use a raw IP address. "
                      "Contact the legitimate organization directly through their official website.",
        'NO_HTTPS': "Never submit personal information on HTTP pages. "
                    "Look for the padlock icon and 'https://' before entering any data.",
        'SUSPICIOUS_TLD': "Be extremely cautious with this domain extension. "
                          "Verify the URL independently through the organization's official channels.",
        'BRAND_IMPERSONATION': "This appears to impersonate a known brand. "
                               "Navigate directly to the official website by typing it in your browser.",
        'EXCESSIVE_SUBDOMAINS': "Check the actual domain (last two parts before the TLD). "
                                "Don't be fooled by brand names appearing in subdomains.",
        'HIGH_ENTROPY_DOMAIN': "This domain appears algorithmically generated. "
                               "Avoid clicking links with random-looking domain names.",
        'LONG_URL': "Hover over the link to see its full destination before clicking. "
                    "Use a URL expander service for shortened URLs.",
        'AT_SIGN_IN_URL': "STOP – this URL is using the @ trick to hide its real destination. "
                          "The browser will navigate to the address AFTER the @ sign.",
        'URGENCY_MANIPULATION': "Pause before acting. Legitimate organizations don't create "
                                "artificial deadlines. Contact the organization directly to verify.",
        'PHISHING_LANGUAGE': "This message uses classic phishing language. "
                             "Do not click any links. Report it as phishing to your email provider.",
        'CREDENTIAL_HARVESTING': "NEVER provide passwords, PINs, or SSNs via email/SMS. "
                                 "No legitimate company will request these through such channels.",
        'THREAT_COERCION': "Do not panic – this is a common scam tactic. "
                           "Verify directly with the relevant authority through official channels.",
        'SOCIAL_ENGINEERING': "This message is designed to manipulate emotions. "
                              "Verify any claims independently before taking any action.",
        'FINANCIAL_SCAM': "This shows classic signs of a financial scam. "
                          "Block the sender and report to your financial institution.",
        'SUSPICIOUS_SENDER': "Verify the sender's email domain carefully. "
                             "Check if it matches the organization's official domain exactly.",
        'POOR_GRAMMAR': "Poor grammar is a red flag. Legitimate companies proofread communications. "
                        "Treat this message with extra skepticism.",
        'MULTIPLE_URLS': "Be cautious of messages with many links. "
                         "Hover over each to inspect the destination before clicking.",
    }

    GENERAL_RECS = {
        'LOW': [
            "Always verify sender information independently.",
            "Enable multi-factor authentication on all important accounts."
        ],
        'MEDIUM': [
            "Do not click links in this content without verification.",
            "Report suspicious content to your IT/security team.",
            "Keep your browser and antivirus software updated."
        ],
        'HIGH': [
            "Do NOT interact with this content.",
            "Delete this message immediately.",
            "Change any passwords if you already interacted.",
            "Report this to relevant authorities (FBI IC3, FTC)."
        ],
        'CRITICAL': [
            "STOP – treat this as a confirmed threat.",
            "Do NOT click any links or provide any information.",
            "If already compromised: change passwords, contact your bank, file a police report.",
            "Report to IC3 (ic3.gov) and the FTC (reportfraud.ftc.gov)."
        ]
    }

    def generate(self, threats: list, threat_level: str) -> list:
        recs = []
        seen = set()
        for threat in threats:
            t = threat['type']
            if t in self.RECS and t not in seen:
                recs.append({'priority': threat['severity'], 'text': self.RECS[t]})
                seen.add(t)
        recs += [
            {'priority': 'INFO', 'text': r}
            for r in self.GENERAL_RECS.get(threat_level, [])
        ]
        return recs


# ─────────────────────────────────────────
# MAIN ANALYZER
# ─────────────────────────────────────────

class ThreatAnalyzer:
    """Orchestrates all analysis components."""

    THREAT_LEVELS = {
        (0, 20): 'SAFE',
        (20, 40): 'LOW',
        (40, 60): 'MEDIUM',
        (60, 80): 'HIGH',
        (80, 101): 'CRITICAL'
    }

    def __init__(self):
        self.url_extractor = URLFeatureExtractor()
        self.text_extractor = TextFeatureExtractor()
        self.rule_engine = RuleEngine()
        self.ml_scorer = MLScorer()
        self.recommender = RecommendationEngine()

    def load_models(self):
        """Called at app startup – trains a demo model if none exists."""
        if not os.path.exists(MLScorer.MODEL_PATH):
            self._train_demo_model()

    def analyze(self, content: str, content_type: str) -> dict:
        if content_type == 'url':
            return self._analyze_url(content)
        else:
            return self._analyze_text(content, content_type)

    def _analyze_url(self, url: str) -> dict:
        features = self.url_extractor.extract(url)
        rule_threats = self.rule_engine.analyze_url(url, features)
        ml_prob = self.ml_scorer.score_url(features)

        rule_score = sum(t['score_impact'] for t in rule_threats)
        ml_score = ml_prob * 40  # ML contributes up to 40 points
        raw_score = min(rule_score + ml_score, 100)
        risk_score = round(raw_score)

        threat_level = self._get_level(risk_score)
        recs = self.recommender.generate(rule_threats, threat_level)

        return {
            'risk_score': risk_score,
            'threat_level': threat_level,
            'threats': rule_threats,
            'recommendations': recs,
            'details': {
                'features': features,
                'ml_probability': round(ml_prob, 4),
                'rule_score': rule_score,
                'ml_contribution': round(ml_score, 2),
                'content_type': 'url'
            }
        }

    def _analyze_text(self, text: str, content_type: str) -> dict:
        features = self.text_extractor.extract(text)
        rule_threats = self.rule_engine.analyze_text(text, features)
        ml_prob = self.ml_scorer.score_text(features)

        # If text contains URLs, also analyze the first one
        urls = re.findall(r'https?://[^\s]+|www\.[^\s]+', text)
        url_threats = []
        if urls:
            url_features = self.url_extractor.extract(urls[0])
            url_threats = self.rule_engine.analyze_url(urls[0], url_features)
            # Deduplicate
            existing_types = {t['type'] for t in rule_threats}
            url_threats = [t for t in url_threats if t['type'] not in existing_types]

        all_threats = rule_threats + url_threats
        rule_score = sum(t['score_impact'] for t in all_threats)
        ml_score = ml_prob * 35
        raw_score = min(rule_score + ml_score, 100)
        risk_score = round(raw_score)

        threat_level = self._get_level(risk_score)
        recs = self.recommender.generate(all_threats, threat_level)

        return {
            'risk_score': risk_score,
            'threat_level': threat_level,
            'threats': all_threats,
            'recommendations': recs,
            'details': {
                'features': features,
                'ml_probability': round(ml_prob, 4),
                'rule_score': round(rule_score, 2),
                'ml_contribution': round(ml_score, 2),
                'content_type': content_type,
                'urls_found': urls[:5]
            }
        }

    def _get_level(self, score: int) -> str:
        for (lo, hi), level in self.THREAT_LEVELS.items():
            if lo <= score < hi:
                return level
        return 'CRITICAL'

    def _train_demo_model(self):
        """Train a demo Random Forest on synthetic data for immediate use."""
        try:
            from sklearn.ensemble import RandomForestClassifier
            from sklearn.preprocessing import StandardScaler
            from sklearn.pipeline import Pipeline
            import numpy as np

            rng = np.random.default_rng(42)

            # Synthetic training data – 500 benign, 500 malicious
            n = 500
            # Benign: low entropy, https, short, no IPs
            benign = np.column_stack([
                rng.integers(10, 50, n),   # url_length
                rng.integers(5, 20, n),    # hostname_length
                rng.integers(1, 3, n),     # dot_count
                rng.integers(0, 1, n),     # hyphen_count
                np.ones(n),                # has_https
                np.zeros(n),               # has_ip
                np.zeros(n),               # has_suspicious_tld
                np.zeros(n),               # has_brand_keyword
                rng.integers(0, 1, n),     # subdomain_count
                rng.uniform(2.0, 3.5, n),  # entropy
                rng.uniform(0, 0.1, n),    # digit_ratio
                np.zeros(n),               # at_count
                rng.integers(1, 4, n),     # slash_count
                rng.integers(0, 2, n),     # path_depth
                np.zeros(n),               # has_double_slash
            ])
            # Malicious: inverse characteristics
            malicious = np.column_stack([
                rng.integers(80, 200, n),
                rng.integers(20, 60, n),
                rng.integers(4, 10, n),
                rng.integers(3, 10, n),
                rng.integers(0, 1, n),
                rng.integers(0, 2, n),
                rng.integers(0, 2, n),
                rng.integers(0, 2, n),
                rng.integers(3, 6, n),
                rng.uniform(3.5, 5.0, n),
                rng.uniform(0.2, 0.5, n),
                rng.integers(0, 2, n),
                rng.integers(5, 15, n),
                rng.integers(3, 8, n),
                rng.integers(0, 2, n),
            ])

            X = np.vstack([benign, malicious])
            y = np.array([0] * n + [1] * n)

            model = Pipeline([
                ('scaler', StandardScaler()),
                ('clf', RandomForestClassifier(n_estimators=100, random_state=42))
            ])
            model.fit(X, y)

            os.makedirs('data', exist_ok=True)
            with open(MLScorer.MODEL_PATH, 'wb') as f:
                pickle.dump(model, f)
        except Exception as e:
            print(f"[CyberGuard] Model training skipped: {e}")
