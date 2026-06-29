/* CyberGuard AI – main.js (global utilities) */

// Utility: format threat level → CSS class & human text
window.CG = {
  levelClass: (level) => ({
    CRITICAL: 'badge-critical',
    HIGH: 'badge-high',
    MEDIUM: 'badge-medium',
    LOW: 'badge-low',
    SAFE: 'badge-safe'
  }[level] || 'badge-low'),

  levelColor: (score) => {
    if (score >= 80) return '#ef4444';
    if (score >= 60) return '#f97316';
    if (score >= 40) return '#eab308';
    if (score >= 20) return '#00d4ff';
    return '#22c55e';
  },

  levelText: (level) => ({
    CRITICAL: 'Critical Threat – Do NOT interact.',
    HIGH:     'High Risk – Avoid and verify.',
    MEDIUM:   'Moderate Risk – Exercise caution.',
    LOW:      'Low Risk – Minor indicators found.',
    SAFE:     'No threats detected – Appears safe.'
  }[level] || ''),

  formatScore: (score) => {
    const el = document.getElementById('arcScore');
    const pathEl = document.getElementById('arcPath');
    const labelEl = document.getElementById('arcLevel');

    if (!el) return;

    // Animate counter
    let current = 0;
    const step = score / 40;
    const interval = setInterval(() => {
      current = Math.min(current + step, score);
      el.textContent = Math.round(current);
      if (current >= score) clearInterval(interval);
    }, 25);

    // Arc animation (total arc length ≈ 251)
    if (pathEl) {
      const filled = (score / 100) * 251;
      pathEl.style.strokeDasharray = `${filled} 251`;
      pathEl.style.stroke = CG.levelColor(score);
    }
    if (labelEl) labelEl.textContent = '';
  }
};
