// Sentier de traces de renard : pose des empreintes le long d'un chemin qui serpente entre les
// haltes (.halt) de chaque .trail de la page, presque en ligne comme un vrai renard. La couleur
// suit l'aurore de la première halte à la dernière. Les empreintes qui mènent à une halte
// « à venir » (halt--soon) sont pâles. Sans JS, il reste une simple liste numérotée.
(() => {
  const NS = 'http://www.w3.org/2000/svg';
  const STEP = 30;   // distance entre deux empreintes (px)
  const GAP = 26;    // espace laissé libre autour de chaque anneau
  const SIDE = 1.5;  // un renard marche presque en ligne : léger décalage gauche/droite
  const AURORA = ['--brand-teal', '--brand-cyan', '--brand-lime', '--brand-pink'];

  // Une empreinte de renard, doigts vers le haut (-y) : ovale, deux longs doigts avant serrés,
  // deux doigts sur les côtés, un petit coussinet en chevron, une griffe devant chaque doigt
  const PAW = `
    <ellipse cx="-1.15" cy="-3.1" rx="0.85" ry="1.9" transform="rotate(-5 -1.15 -3.1)" />
    <ellipse cx="1.15" cy="-3.1" rx="0.85" ry="1.9" transform="rotate(5 1.15 -3.1)" />
    <ellipse cx="-2.6" cy="-0.3" rx="0.8" ry="1.35" transform="rotate(-18 -2.6 -0.3)" />
    <ellipse cx="2.6" cy="-0.3" rx="0.8" ry="1.35" transform="rotate(18 2.6 -0.3)" />
    <path d="M -1.6 3.9 Q -1.75 2.25 0 1.95 Q 1.75 2.25 1.6 3.9 Q 0 4.55 -1.6 3.9 Z" />
    <circle cx="-1.3" cy="-5.6" r="0.33" />
    <circle cx="1.3" cy="-5.6" r="0.33" />
    <circle cx="-3.2" cy="-2.15" r="0.28" />
    <circle cx="3.2" cy="-2.15" r="0.28" />`;

  function auroraAt(f) {
    const pos = Math.min(Math.max(f, 0), 1) * (AURORA.length - 1);
    const i = Math.min(Math.floor(pos), AURORA.length - 2);
    const r = Math.round((pos - i) * 100);
    return `color-mix(in oklch, var(${AURORA[i]}) ${100 - r}%, var(${AURORA[i + 1]}) ${r}%)`;
  }

  document.querySelectorAll('.trail').forEach((trail, n) => {
    // Calque des empreintes, décoratif : caché aux lecteurs d'écran
    const pawId = `paw-${n}`;
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('class', 'trail__prints');
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    const defs = document.createElementNS(NS, 'defs');
    const paw = document.createElementNS(NS, 'g');
    paw.id = pawId;
    paw.setAttribute('transform', 'scale(1.25)');
    paw.innerHTML = PAW;
    defs.appendChild(paw);
    const layer = document.createElementNS(NS, 'g');
    svg.append(defs, layer);
    trail.prepend(svg);

    function draw() {
      const box = trail.getBoundingClientRect();
      const halts = [...trail.querySelectorAll('.halt')];
      const pts = halts.map((h) => {
        const r = h.querySelector('.halt__ring').getBoundingClientRect();
        return { x: r.left + r.width / 2 - box.left, y: r.top + r.height / 2 - box.top };
      });
      svg.setAttribute('viewBox', `0 0 ${box.width} ${box.height}`);
      layer.replaceChildren();
      if (pts.length < 2) return;
      const top = pts[0].y, height = pts[pts.length - 1].y - top || 1;

      let foot = 0;
      for (let i = 0; i < pts.length - 1; i++) {
        const a = pts[i], b = pts[i + 1];
        const midY = (a.y + b.y) / 2;
        // Chemin de mesure invisible : certains navigateurs ne mesurent que les chemins affichés
        const guide = document.createElementNS(NS, 'path');
        guide.setAttribute('d', `M ${a.x} ${a.y} C ${a.x} ${midY}, ${b.x} ${midY}, ${b.x} ${b.y}`);
        guide.setAttribute('fill', 'none');
        layer.appendChild(guide);
        const len = guide.getTotalLength();
        const soon = halts[i + 1].classList.contains('halt--soon');

        for (let s = GAP; s <= len - GAP; s += STEP) {
          const p = guide.getPointAtLength(s);
          const q = guide.getPointAtLength(Math.min(s + 1, len));
          const angle = Math.atan2(q.y - p.y, q.x - p.x);
          const side = foot++ % 2 ? SIDE : -SIDE;
          const x = p.x - Math.sin(angle) * side;
          const y = p.y + Math.cos(angle) * side;
          const print = document.createElementNS(NS, 'use');
          print.setAttribute('href', `#${pawId}`);
          print.setAttribute('transform', `translate(${x.toFixed(1)} ${y.toFixed(1)}) rotate(${(angle * 180 / Math.PI + 90).toFixed(1)})`);
          print.setAttribute('class', soon ? 'print print--soon' : 'print');
          print.style.fill = auroraAt((p.y - top) / height);
          layer.appendChild(print);
        }
        guide.remove();
      }
    }

    new ResizeObserver(draw).observe(trail);
    document.fonts?.ready.then(draw);
  });
})();
