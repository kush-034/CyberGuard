"""
CyberGuard AI – Database Manager
SQLite persistence layer for scan history and analytics.
"""

import sqlite3
import json
from datetime import datetime, timedelta
from contextlib import contextmanager


class DatabaseManager:

    def __init__(self, db_path: str):
        self.db_path = db_path

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ─────────────────────────────────────────
    # SETUP
    # ─────────────────────────────────────────

    def init_db(self):
        with self._conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scans (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    content         TEXT    NOT NULL,
                    content_type    TEXT    NOT NULL,
                    risk_score      INTEGER NOT NULL,
                    threat_level    TEXT    NOT NULL,
                    threats_detected TEXT,
                    recommendations  TEXT,
                    analysis_details TEXT,
                    timestamp       TEXT    NOT NULL
                );

                CREATE TABLE IF NOT EXISTS threat_log (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id     INTEGER REFERENCES scans(id),
                    threat_type TEXT,
                    severity    TEXT,
                    score_impact INTEGER,
                    logged_at   TEXT DEFAULT (datetime('now'))
                );

                CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(timestamp);
                CREATE INDEX IF NOT EXISTS idx_scans_threat ON scans(threat_level);
            """)

    # ─────────────────────────────────────────
    # CRUD
    # ─────────────────────────────────────────

    def save_scan(self, data: dict) -> int:
        with self._conn() as conn:
            cur = conn.execute("""
                INSERT INTO scans
                    (content, content_type, risk_score, threat_level,
                     threats_detected, recommendations, analysis_details, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                data['content'], data['content_type'], data['risk_score'],
                data['threat_level'], data['threats_detected'],
                data['recommendations'], data['analysis_details'],
                data['timestamp']
            ))
            scan_id = cur.lastrowid

            # Log individual threats
            threats = json.loads(data.get('threats_detected', '[]'))
            for t in threats:
                conn.execute("""
                    INSERT INTO threat_log (scan_id, threat_type, severity, score_impact)
                    VALUES (?, ?, ?, ?)
                """, (scan_id, t.get('type'), t.get('severity'), t.get('score_impact', 0)))

            return scan_id

    def get_scan_by_id(self, scan_id: int) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if not row:
                return None
            return self._row_to_dict(row)

    def get_recent_scans(self, limit: int = 20) -> list:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_all_scans(self) -> list:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY timestamp DESC"
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    # ─────────────────────────────────────────
    # ANALYTICS
    # ─────────────────────────────────────────

    def get_dashboard_stats(self) -> dict:
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            critical = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE threat_level IN ('CRITICAL','HIGH')"
            ).fetchone()[0]
            avg_risk = conn.execute(
                "SELECT AVG(risk_score) FROM scans"
            ).fetchone()[0] or 0
            today = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE timestamp >= date('now')"
            ).fetchone()[0]

            by_level = {}
            for row in conn.execute(
                "SELECT threat_level, COUNT(*) as cnt FROM scans GROUP BY threat_level"
            ).fetchall():
                by_level[row['threat_level']] = row['cnt']

            by_type = {}
            for row in conn.execute(
                "SELECT content_type, COUNT(*) as cnt FROM scans GROUP BY content_type"
            ).fetchall():
                by_type[row['content_type']] = row['cnt']

            return {
                'total_scans': total,
                'threats_detected': critical,
                'avg_risk_score': round(avg_risk, 1),
                'scans_today': today,
                'by_threat_level': by_level,
                'by_content_type': by_type
            }

    def get_threat_distribution(self) -> dict:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT threat_type, COUNT(*) as cnt FROM threat_log GROUP BY threat_type ORDER BY cnt DESC LIMIT 10"
            ).fetchall()
            return {
                'labels': [r['threat_type'] for r in rows],
                'values': [r['cnt'] for r in rows]
            }

    def get_risk_trend(self, days: int = 7) -> dict:
        with self._conn() as conn:
            rows = conn.execute("""
                SELECT date(timestamp) as day, AVG(risk_score) as avg_score, COUNT(*) as count
                FROM scans
                WHERE timestamp >= date('now', '-7 days')
                GROUP BY date(timestamp)
                ORDER BY day
            """).fetchall()
            return {
                'dates': [r['day'] for r in rows],
                'scores': [round(r['avg_score'], 1) for r in rows],
                'counts': [r['count'] for r in rows]
            }

    # ─────────────────────────────────────────
    # HELPERS
    # ─────────────────────────────────────────

    def _row_to_dict(self, row) -> dict:
        d = dict(row)
        for field in ('threats_detected', 'recommendations', 'analysis_details'):
            if d.get(field):
                try:
                    d[field] = json.loads(d[field])
                except Exception:
                    pass
        return d
