// MedHE Secure AI : animations à chaque clic (aucun CSS à ajouter)
(() => {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const colors = ['#0799a5', '#54c7c6', '#102a4b', '#18b2bb'];
  const ease = 'cubic-bezier(.15,.7,.3,1)';

  // Élément décoratif temporaire, qui ne bloque jamais les clics
  const spawn = (style, frames, duration, parent = document.body) => {
    const el = document.createElement('span');
    el.setAttribute('aria-hidden', 'true');
    el.style.cssText = 'position:fixed;pointer-events:none;z-index:9999;' + style;
    parent.append(el);
    el.animate(frames, { duration, easing: ease, fill: 'forwards' }).onfinish = () => el.remove();
    return el;
  };
  const center = (x, y, size) =>
    `left:${x - size / 2}px;top:${y - size / 2}px;width:${size}px;height:${size}px;`;

  document.addEventListener('pointerdown', (event) => {
    const { clientX: x, clientY: y } = event;

    // 1. Anneau qui s'élargit
    spawn(center(x, y, 70) + 'border:3px solid #0799a5;border-radius:50%;',
      [{ scale: .1, opacity: 1 }, { scale: 1.3, opacity: 0 }], 600);

    // 2. Éclat de croix médicales et de points
    for (let i = 0; i < 12; i++) {
      const angle = (Math.PI * 2 * i) / 12;
      const distance = 40 + Math.random() * 45;
      const size = 7 + Math.random() * 6;
      const shape = i % 2
        ? 'border-radius:50%;'
        : 'clip-path:polygon(35% 0,65% 0,65% 35%,100% 35%,100% 65%,65% 65%,65% 100%,35% 100%,35% 65%,0 65%,0 35%,35% 35%);';
      spawn(center(x, y, size) + shape + `background:${colors[i % colors.length]};`, [
        { translate: '0 0', rotate: '0deg', opacity: 1 },
        { translate: `${Math.cos(angle) * distance}px ${Math.sin(angle) * distance}px`, rotate: '180deg', opacity: 0 }
      ], 750);
    }

    // 3. Onde et rebond sur les boutons et les cartes
    const target = event.target.closest(
      'button, .button, .login-button, .nav-link, .feature-card, .step-card, .module-card, .result-card, .principle-card, .permission-card'
    );
    if (!target || target.disabled) return;
    const box = target.getBoundingClientRect();
    const clip = spawn(
      `left:${box.left}px;top:${box.top}px;width:${box.width}px;height:${box.height}px;overflow:hidden;border-radius:${getComputedStyle(target).borderRadius};`,
      [{ opacity: 1 }, { opacity: 1 }], 700);
    const radius = Math.hypot(box.width, box.height);
    spawn(center(x - box.left, y - box.top, radius * 2) + 'position:absolute;border-radius:50%;background:rgb(84 199 198 / 40%);',
      [{ scale: 0, opacity: 1 }, { scale: 1, opacity: 0 }], 650, clip);
    target.animate([{ scale: 1 }, { scale: .95 }, { scale: 1.02 }, { scale: 1 }], { duration: 350, easing: ease });
  });

  // 4. Transition entre les pages du site
  const main = () => document.querySelector('main') || document.body;
  let leaving;

  document.addEventListener('click', (event) => {
    const link = event.target.closest('a[href]');
    if (!link || event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    if (link.target === '_blank' || link.hasAttribute('download')) return;
    const url = new URL(link.href);
    if (url.origin !== location.origin || (url.pathname === location.pathname && url.search === location.search)) return;

    event.preventDefault();
    leaving = main().animate(
      [{ opacity: 1, translate: '0 0' }, { opacity: 0, translate: '0 -20px' }],
      { duration: 280, easing: 'ease-in', fill: 'forwards' });
    leaving.onfinish = () => { location.href = url.href; };
  });

  // Réaffiche la page à l'arrivée et après le bouton « Retour »
  addEventListener('pageshow', () => {
    if (leaving) leaving.cancel();
    main().animate([{ opacity: 0, translate: '0 20px' }, { opacity: 1, translate: '0 0' }],
      { duration: 450, easing: ease });
  });
})();