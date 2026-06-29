# """
# CyberGuard AI – Intelligent Threat Detection & Security Advisor
# Main Flask Application Entry Point
# """

# from flask import Flask, render_template, request, jsonify
# from datetime import datetime
# import json
# import os
# import sqlite3

# from utils.analyzer import ThreatAnalyzer
# from utils.database import DatabaseManager
# from utils.report_generator import ReportGenerator

# app = Flask(__name__)
# app.config['SECRET_KEY'] = 'cyberguard-secret-2024'
# app.config['DATABASE'] = 'data/cyberguard.db'

# # Initialize components
# analyzer = ThreatAnalyzer()
# db = DatabaseManager(app.config['DATABASE'])
# reporter = ReportGenerator()

# # ─────────────────────────────────────────
# # ROUTES – Pages
# # ─────────────────────────────────────────

# @app.route('/')
# def dashboard():
#     stats = db.get_dashboard_stats()
#     recent = db.get_recent_scans(limit=5)
#     return render_template('dashboard.html', stats=stats, recent=recent)

# @app.route('/analyze')
# def analyze_page():
#     return render_template('analyze.html')

# @app.route('/history')
# def history():
#     scans = db.get_all_scans()
#     return render_template('history.html', scans=scans)

# @app.route('/report/<int:scan_id>')
# def report(scan_id):
#     scan = db.get_scan_by_id(scan_id)
#     if not scan:
#         return render_template('404.html'), 404
#     return render_template('report.html', scan=scan)

# # ─────────────────────────────────────────
# # API ENDPOINTS
# # ─────────────────────────────────────────

# @app.route('/api/analyze', methods=['POST'])
# def api_analyze():
#     """Primary analysis endpoint – accepts URL, email, or text."""
#     data = request.get_json()
#     if not data or 'content' not in data:
#         return jsonify({'error': 'No content provided'}), 400

#     content = data.get('content', '').strip()
#     content_type = data.get('type', 'text')   # url | email | text

#     if not content:
#         return jsonify({'error': 'Content cannot be empty'}), 400

#     # Run analysis
#     result = analyzer.analyze(content, content_type)

#     # Persist to DB
#     scan_id = db.save_scan({
#         'content': content,
#         'content_type': content_type,
#         'risk_score': result['risk_score'],
#         'threat_level': result['threat_level'],
#         'threats_detected': json.dumps(result['threats']),
#         'recommendations': json.dumps(result['recommendations']),
#         'analysis_details': json.dumps(result['details']),
#         'timestamp': datetime.now().isoformat()
#     })
#     result['scan_id'] = scan_id
#     return jsonify(result)

# @app.route('/api/stats', methods=['GET'])
# def api_stats():
#     """Dashboard statistics."""
#     return jsonify(db.get_dashboard_stats())

# @app.route('/api/history', methods=['GET'])
# def api_history():
#     """Scan history with optional limit."""
#     limit = request.args.get('limit', 50, type=int)
#     scans = db.get_recent_scans(limit=limit)
#     return jsonify(scans)

# @app.route('/api/scan/<int:scan_id>', methods=['GET'])
# def api_scan_detail(scan_id):
#     """Full detail for a single scan."""
#     scan = db.get_scan_by_id(scan_id)
#     if not scan:
#         return jsonify({'error': 'Scan not found'}), 404
#     return jsonify(scan)

# @app.route('/api/report/<int:scan_id>', methods=['GET'])
# def api_generate_report(scan_id):
#     """Generate downloadable JSON report."""
#     scan = db.get_scan_by_id(scan_id)
#     if not scan:
#         return jsonify({'error': 'Scan not found'}), 404
#     report = reporter.generate(scan)
#     return jsonify(report)

# @app.route('/api/threat-chart', methods=['GET'])
# def api_threat_chart():
#     """Threat distribution data for charts."""
#     return jsonify(db.get_threat_distribution())

# @app.route('/api/risk-trend', methods=['GET'])
# def api_risk_trend():
#     """Risk score trend over time."""
#     return jsonify(db.get_risk_trend())

# # ─────────────────────────────────────────
# # INIT
# # ─────────────────────────────────────────

# def init_app():
#     os.makedirs('data', exist_ok=True)
#     db.init_db()
#     analyzer.load_models()

# if __name__ == '__main__':
#     init_app()
#     app.run(debug=True, host='0.0.0.0', port=5000)


"""
CyberGuard AI – Intelligent Threat Detection & Security Advisor
Main Flask Application Entry Point
"""

from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
from datetime import datetime
import json
import os
import sqlite3

from utils.analyzer import ThreatAnalyzer
from utils.database import DatabaseManager
from utils.report_generator import ReportGenerator

app = Flask(__name__)
app.config['SECRET_KEY'] = 'cyberguard-secret-2024'
app.config['DATABASE'] = 'data/cyberguard.db'

# Enable CORS so frontend can call Flask APIs
CORS(app)

# Initialize components
analyzer = ThreatAnalyzer()
db = DatabaseManager(app.config['DATABASE'])
reporter = ReportGenerator()

# ─────────────────────────────────────────
# ROUTES – Pages
# ─────────────────────────────────────────

@app.route('/')
def dashboard():
    stats = db.get_dashboard_stats()
    recent = db.get_recent_scans(limit=5)
    return render_template('dashboard.html', stats=stats, recent=recent)

@app.route('/analyze')
def analyze_page():
    return render_template('analyze.html')

@app.route('/history')
def history():
    scans = db.get_all_scans()
    return render_template('history.html', scans=scans)

@app.route('/password-security')
def password_security():
    return render_template('password_security.html')

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/report/<int:scan_id>')
def report(scan_id):
    scan = db.get_scan_by_id(scan_id)
    if not scan:
        return render_template('404.html'), 404
    return render_template('report.html', scan=scan)

# ─────────────────────────────────────────
# API ENDPOINTS
# ─────────────────────────────────────────

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """Primary analysis endpoint – accepts URL, email, or text."""
    data = request.get_json()

    if not data or 'content' not in data:
        return jsonify({'error': 'No content provided'}), 400

    content = data.get('content', '').strip()
    content_type = data.get('type', 'text')  # url | email | text

    if not content:
        return jsonify({'error': 'Content cannot be empty'}), 400

    # Run analysis
    result = analyzer.analyze(content, content_type)

    # Persist to DB
    scan_id = db.save_scan({
        'content': content,
        'content_type': content_type,
        'risk_score': result['risk_score'],
        'threat_level': result['threat_level'],
        'threats_detected': json.dumps(result['threats']),
        'recommendations': json.dumps(result['recommendations']),
        'analysis_details': json.dumps(result['details']),
        'timestamp': datetime.now().isoformat()
    })

    result['scan_id'] = scan_id

    return jsonify(result)


@app.route('/api/stats', methods=['GET'])
def api_stats():
    """Dashboard statistics."""
    return jsonify(db.get_dashboard_stats())


@app.route('/api/history', methods=['GET'])
def api_history():
    """Scan history with optional limit."""
    limit = request.args.get('limit', 50, type=int)
    scans = db.get_recent_scans(limit=limit)
    return jsonify(scans)


@app.route('/api/scan/<int:scan_id>', methods=['GET'])
def api_scan_detail(scan_id):
    """Full detail for a single scan."""
    scan = db.get_scan_by_id(scan_id)

    if not scan:
        return jsonify({'error': 'Scan not found'}), 404

    return jsonify(scan)


@app.route('/api/report/<int:scan_id>', methods=['GET'])
def api_generate_report(scan_id):
    """Generate downloadable JSON report."""
    scan = db.get_scan_by_id(scan_id)

    if not scan:
        return jsonify({'error': 'Scan not found'}), 404

    report = reporter.generate(scan)
    return jsonify(report)


@app.route('/api/threat-chart', methods=['GET'])
def api_threat_chart():
    """Threat distribution data for charts."""
    return jsonify(db.get_threat_distribution())


@app.route('/api/risk-trend', methods=['GET'])
def api_risk_trend():
    """Risk score trend over time."""
    return jsonify(db.get_risk_trend())


# ─────────────────────────────────────────
# INIT
# ─────────────────────────────────────────

def init_app():
    os.makedirs('data', exist_ok=True)
    db.init_db()
    analyzer.load_models()


if __name__ == '__main__':
    init_app()
    app.run(debug=True, host='0.0.0.0', port=5000)