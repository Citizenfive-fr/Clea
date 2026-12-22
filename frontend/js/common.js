// Petites fonctions partagées par les pages de l'app.
// À charger avant le <script> de la page : <script src="/js/common.js"></script>

const byId = (id) => document.getElementById(id);

// Crée un élément sans passer par innerHTML : le texte venant de l'API reste du texte.
// Les enfants null ou vides sont ignorés.
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  node.append(...children.filter(c => c !== null && c !== ''));
  return node;
}

// Date seule, en toutes lettres (« 19 décembre 2026 »). Rend la valeur telle quelle si elle
// n'est pas une date.
function formatDay(value) {
  const d = new Date(value);
  return isNaN(d) ? value : d.toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric' });
}

// Corps JSON d'une réponse, ou {} s'il est absent ou illisible (ex. erreur du proxy).
function readJson(res) {
  return res.json().catch(() => ({}));
}

// Bouton d'aide « ? » : affiche ou cache le texte désigné par aria-controls.
function toggleHelp(btn) {
  const open = btn.getAttribute('aria-expanded') !== 'true';
  btn.setAttribute('aria-expanded', String(open));
  byId(btn.getAttribute('aria-controls')).hidden = !open;
}
