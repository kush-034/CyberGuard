/* About Page Interaction Logic */
(function () {
  const accordionButtons = document.querySelectorAll('.accordion-item');
  const backTop = document.getElementById('backTop');
  const counters = document.querySelectorAll('.stat-counter');

  accordionButtons.forEach(button => {
    button.addEventListener('click', () => {
      const expanded = button.getAttribute('aria-expanded') === 'true';
      button.setAttribute('aria-expanded', String(!expanded));
      const panel = button.nextElementSibling;
      if (panel) {
        panel.classList.toggle('active', !expanded);
      }
    });
  });

  backTop?.addEventListener('click', () => {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          if (entry.target.classList.contains('stat-counter')) {
            animateCounter(entry.target);
          }
        }
      });
    }, { threshold: 0.25 });

    document.querySelectorAll('.section-card, .mission-card, .feature-card, .tech-card, .security-card, .roadmap-card, .developer-card, .timeline-item, .stat-card, .contact-card, .repo-card, .about-hero').forEach(el => {
      el.classList.add('reveal');
      observer.observe(el);
    });
    counters.forEach(counter => observer.observe(counter));
  }

  function animateCounter(counter) {
    if (counter.dataset.animated) return;
    counter.dataset.animated = 'true';
    const target = Number(counter.dataset.target) || 0;
    let current = 0;
    const duration = 1200;
    const step = Math.max(1, Math.round(target / (duration / 20)));
    const interval = setInterval(() => {
      current += step;
      if (current >= target) {
        counter.querySelector('span').textContent = target === 100 ? '100%' : target === 4 ? '4+' : target;
        clearInterval(interval);
      } else {
        counter.querySelector('span').textContent = current;
      }
    }, 20);
  }

  document.querySelectorAll('a[href^="#"]').forEach(link => {
    link.addEventListener('click', (event) => {
      const targetId = link.getAttribute('href').slice(1);
      if (!targetId) return;
      const target = document.getElementById(targetId);
      if (target) {
        event.preventDefault();
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  });
})();
