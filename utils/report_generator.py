"""
CyberGuard AI – Report Generator
Produces structured security reports for export.
"""

from datetime import datetime
import json


class ReportGenerator:

    def generate(self, scan: dict) -> dict:
        threats = scan.get('threats_detected', [])
        recs = scan.get('recommendations', [])
        details = scan.get('analysis_details', {})

        critical_threats = [t for t in threats if t.get('severity') == 'CRITICAL']
        high_threats = [t for t in threats if t.get('severity') == 'HIGH']

        return {
            'report_id': f"CG-{scan['id']:05d}",
            'generated_at': datetime.now().isoformat(),
            'executive_summary': self._executive_summary(scan, critical_threats),
            'scan_metadata': {
                'scan_id': scan['id'],
                'timestamp': scan.get('timestamp'),
                'content_type': scan.get('content_type'),
                'analyzed_content': scan.get('content', '')[:200] + '...'
                    if len(scan.get('content', '')) > 200 else scan.get('content', '')
            },
            'risk_assessment': {
                'risk_score': scan.get('risk_score'),
                'threat_level': scan.get('threat_level'),
                'total_threats_found': len(threats),
                'critical_threats': len(critical_threats),
                'high_threats': len(high_threats),
            },
            'threat_details': threats,
            'recommendations': recs,
            'technical_details': details,
            'ioc_summary': self._extract_iocs(scan),
            'compliance_notes': self._compliance_notes(scan),
        }

    def _executive_summary(self, scan: dict, critical: list) -> str:
        score = scan.get('risk_score', 0)
        level = scan.get('threat_level', 'UNKNOWN')
        n_threats = len(scan.get('threats_detected', []))

        if score == 0:
            return "Analysis found no significant threat indicators. Content appears safe."
        if level == 'CRITICAL':
            return (f"CRITICAL THREAT DETECTED. Risk score: {score}/100. "
                    f"{n_threats} threat indicators identified including "
                    f"{len(critical)} critical-severity patterns. "
                    "Immediate action required – do not interact with this content.")
        if level == 'HIGH':
            return (f"HIGH RISK content detected. Risk score: {score}/100. "
                    f"{n_threats} threat indicators found. "
                    "Avoid interacting and verify through official channels.")
        return (f"Threat level: {level}. Risk score: {score}/100. "
                f"{n_threats} indicator(s) detected. Exercise caution.")

    def _extract_iocs(self, scan: dict) -> dict:
        """Extract Indicators of Compromise."""
        import re
        content = scan.get('content', '')
        return {
            'urls': re.findall(r'https?://[^\s]+', content),
            'ip_addresses': re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', content),
            'email_addresses': re.findall(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}', content),
            'domains': re.findall(r'(?:https?://)?(?:www\.)?([a-zA-Z0-9\-]+\.[a-zA-Z]{2,})', content),
        }

    def _compliance_notes(self, scan: dict) -> list:
        notes = []
        score = scan.get('risk_score', 0)
        if score >= 60:
            notes.append("NIST CSF: Potential incident – initiate Respond phase procedures.")
            notes.append("ISO 27001: Document and escalate per Information Security Incident Management policy.")
        if score >= 80:
            notes.append("GDPR: If PII exposure suspected, breach notification may be required within 72 hours.")
            notes.append("SOC 2: Log this event in your Security Incident Response tracker.")
        return notes
