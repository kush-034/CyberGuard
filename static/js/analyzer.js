/* CyberGuard AI – analyzer.js */

(function () {
  let activeType = 'url';

  // ─── TYPE TABS ───────────────────────────
  document.querySelectorAll('.type-tab').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.type-tab').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeType = btn.dataset.type;

      document.querySelectorAll('.hint').forEach(h => h.classList.remove('active'));
      const hintEl = document.getElementById(`hint-${activeType}`);
      if (hintEl) hintEl.classList.add('active');

      const ta = document.getElementById('contentInput');
      ta.placeholder = {
        url:   'Paste a URL or link to analyze...',
        email: 'Paste full email content (headers, body, links)...',
        text:  'Paste SMS, chat message, or text to analyze...'
      }[activeType];
    });
  });

  // ─── EXAMPLE BUTTONS ─────────────────────
  document.querySelectorAll('.example-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.getElementById('contentInput').value = btn.dataset.content;
      // Switch to correct type
      const type = btn.dataset.type || 'text';
      document.querySelectorAll('.type-tab').forEach(t => {
        t.classList.toggle('active', t.dataset.type === type);
      });
      activeType = type;
      document.querySelectorAll('.hint').forEach(h => h.classList.remove('active'));
      const hintEl = document.getElementById(`hint-${type}`);
      if (hintEl) hintEl.classList.add('active');
    });
  });

  // ─── ANALYZE ─────────────────────────────
  document.getElementById('analyzeBtn').addEventListener('click', runAnalysis);
  document.getElementById('contentInput').addEventListener('keydown', e => {
    if (e.ctrlKey && e.key === 'Enter') runAnalysis();
  });

  async function runAnalysis() {
    const content = document.getElementById('contentInput').value.trim();
    if (!content) {
      showError('Please enter some content to analyze.');
      return;
    }

    setLoading(true);

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content, type: activeType })
      });
      const data = await res.json();

      if (data.error) throw new Error(data.error);
      renderResults(data);
    } catch (err) {
      showError('Analysis failed: ' + err.message);
    } finally {
      setLoading(false);
    }
  }

  // ─── RENDER ──────────────────────────────
  function renderResults(data) {
    const panel = document.getElementById('resultsPanel');
    panel.style.display = 'block';
    panel.scrollIntoView({ behavior: 'smooth', block: 'start' });

    // Risk meter
    CG.formatScore(data.risk_score);
    const badge = document.getElementById('riskBadge');
    badge.textContent = data.threat_level;
    badge.className = 'risk-badge badge ' + CG.levelClass(data.threat_level);

    document.getElementById('riskDesc').textContent = CG.levelText(data.threat_level);

    // Threats
    const threatCount = document.getElementById('threatCount');
    threatCount.textContent = data.threats.length;

    const threatsList = document.getElementById('threatsList');
    if (data.threats.length === 0) {
      threatsList.innerHTML = '<div class="empty-state">✅ No threats detected.</div>';
    } else {
      threatsList.innerHTML = data.threats.map(t => `
        <div class="threat-item severity-${t.severity.toLowerCase()}">
          <div class="threat-header">
            <div class="threat-type-row">
              <span class="threat-badge sev-${t.severity.toLowerCase()}">${t.severity}</span>
              <span class="threat-type">${t.type.replace(/_/g, ' ')}</span>
            </div>
            <span class="threat-impact">+${t.score_impact} pts</span>
          </div>
          <p class="threat-detail">${escHtml(t.detail)}</p>
        </div>
      `).join('');
    }

    // Recommendations
    const recsList = document.getElementById('recsList');
    if (data.recommendations.length === 0) {
      recsList.innerHTML = '<div class="empty-state">No additional recommendations.</div>';
    } else {
      recsList.innerHTML = data.recommendations.map(r => `
        <div class="rec-item priority-${r.priority.toLowerCase()}">
          <div class="rec-priority">${r.priority}</div>
          <p class="rec-text">${escHtml(r.text)}</p>
        </div>
      `).join('');
    }

    // Report link
    if (data.scan_id) {
      document.getElementById('reportLink').href = `/report/${data.scan_id}`;
    }
  }

  // ─── HELPERS ─────────────────────────────
  function setLoading(on) {
    document.getElementById('loadingOverlay').style.display = on ? 'flex' : 'none';
    const btn = document.getElementById('analyzeBtn');
    btn.classList.toggle('loading', on);
    btn.querySelector('span').textContent = on ? 'Analyzing...' : 'Analyze Threat';
  }

  function showError(msg) {
    alert(msg); // Simple for now; can replace with toast
  }

  function escHtml(str) {
    return str.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }
})();
