// MedHE Secure AI : animations (aucune modification du SVG à faire à la main)
(() => {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches || !('animate' in Element.prototype)) return;

  const $$ = (selector) => document.querySelectorAll(selector);
  const ease = 'cubic-bezier(.2,.7,.2,1)';
  const enter = (el, delay, from = '0 24px') =>
    el.animate(
      [{ opacity: 0, translate: from }, { opacity: 1, translate: '0 0' }],
      { duration: 800, delay, easing: ease, fill: 'backwards' }
    );

  // 1. Séquence d'ouverture
  $$('.hero-copy > *, .page-hero-content > *, .auth-intro > *').forEach((el, i) => enter(el, i * 120));
  $$('.hero-art, .auth-card').forEach((el) => enter(el, 250, '40px 0'));

  // 2. Illustration : tracés ECG, éléments flottants, flux chiffré
  $$('.hero-art path[d^="M27 89"], .brand-mark path[d^="M9 22"]').forEach((path) => {
    path.setAttribute('pathLength', '1');
    path.classList.add('a-ecg');
  });

  // Une enveloppe <g> préserve les attributs transform existants
  const ns = 'http://www.w3.org/2000/svg';
  $$('.hero-art g[filter], .hero-art g[stroke="#fff"][stroke-width="3"]').forEach((group, i) => {
    const wrapper = document.createElementNS(ns, 'g');
    wrapper.classList.add('a-float');
    wrapper.style.animationDelay = `${-i * 1.4}s`;
    group.replaceWith(wrapper);
    wrapper.append(group);
  });

  const svg = document.querySelector('.hero-art svg');
  if (svg) {
    const flow = document.createElementNS(ns, 'path');
    Object.entries({
      d: 'M60 390C160 300 120 130 300 70S450 90 500 150',
      fill: 'none', stroke: '#007f91', 'stroke-width': '4', 'stroke-linecap': 'round', class: 'a-flow'
    }).forEach(([name, value]) => flow.setAttribute(name, value));
    svg.append(flow);
  }

  // 3. Apparition au défilement
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver((entries) => {
      entries.filter((e) => e.isIntersecting).forEach((entry, i) => {
        entry.target.classList.remove('a-wait');
        enter(entry.target, Math.min(i, 5) * 100);
        observer.unobserve(entry.target);
      });
    }, { threshold: 0.1 });
    $$('.feature-card, .technology-item, .strip-motto, .section-heading, .step-card, .results-section > *, .about-section > *, ' +
      '.page-section-heading, .module-card, .result-card, .principle-card, .permission-card, .content-panel, .notice-panel, .roadmap-list li')
      .forEach((el) => { el.classList.add('a-wait'); observer.observe(el); });
  }

  // 4. Barre de progression
  const bar = document.createElement('div');
  bar.className = 'a-progress';
  bar.setAttribute('aria-hidden', 'true');
  document.body.append(bar);
  const update = () => {
    const max = document.documentElement.scrollHeight - innerHeight;
    bar.style.transform = `scaleX(${max > 0 ? scrollY / max : 0})`;
  };
  addEventListener('scroll', update, { passive: true });
  addEventListener('resize', update);
  update();
})();