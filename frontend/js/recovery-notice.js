// Notification du propriétaire quand la clé de secours a été recréée par la personne qui gère le
// serveur (clea recover ou clea new-recovery-key). Affichée en haut à droite sur toutes les pages
// du propriétaire. Le serveur répond 401/403 à tout autre que lui : alors rien ne s'affiche.
// Elle reste jusqu'à ce que le propriétaire la ferme (ici ou dans Mon profil), vérifie la clé ou
// la remplace : le serveur garde cet état, il est donc le même sur toutes les pages et tous les appareils.
(function () {
  'use strict';

  function show() {
    const box = document.createElement('div');
    box.className = 'notice-toast glass glow-border';

    // Petite étiquette avec une icône de clé, comme les cartes du tableau de bord (mockup__card-label)
    const label = document.createElement('p');
    label.className = 'notice-toast__label';
    const NS = 'http://www.w3.org/2000/svg';
    const icon = document.createElementNS(NS, 'svg');
    icon.setAttribute('width', '14'); icon.setAttribute('height', '14');
    icon.setAttribute('viewBox', '0 0 24 24'); icon.setAttribute('fill', 'none');
    icon.setAttribute('stroke', 'currentColor'); icon.setAttribute('stroke-width', '2');
    icon.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(NS, 'path');
    path.setAttribute('d', 'M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z');
    const dot = document.createElementNS(NS, 'circle');
    dot.setAttribute('cx', '16.5'); dot.setAttribute('cy', '7.5'); dot.setAttribute('r', '.5');
    icon.append(path, dot);
    label.append(icon, document.createTextNode('Clé de secours'));
    box.setAttribute('role', 'alert');

    const text = document.createElement('p');
    text.className = 'notice-toast__text';
    text.textContent = 'Ta clé de secours a été recréée par la personne qui gère ou maintient le serveur. '
      + 'Ton ancienne clé ne marche plus.';

    const link = document.createElement('a');
    link.className = 'notice-toast__link';
    link.href = '/profile#recovery-title';
    link.textContent = 'Voir dans Mon profil';

    const close = document.createElement('button');
    close.type = 'button';
    close.className = 'notice-toast__close';
    close.setAttribute('aria-label', 'Fermer la notification');
    close.textContent = '×';

    function hide() {
      box.remove();
      document.removeEventListener('keydown', onKey);
      // Cache aussi l'encadré de Mon profil si cette page est Mon profil
      document.getElementById('recovery-host-hint')?.classList.remove('visible');
      fetch('/api/recovery-key/notice/dismiss', { method: 'POST' }).catch(() => {});
    }
    function onKey(e) { if (e.key === 'Escape') hide(); }

    close.addEventListener('click', hide);
    document.addEventListener('keydown', onKey);

    box.append(label, close, text, link);
    document.body.append(box);
  }

  fetch('/api/recovery-key')
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => {
      if (!data) return;
      if (data.notice === true) show();
    })
    .catch(() => { /* no notice if the server cannot be reached */ });
})();
