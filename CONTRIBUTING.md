# Contribuer à Cléa

Merci de vouloir aider ! Les issues et les pull requests sont les bienvenues.

## Avant de commencer

- Pour un changement important, ouvre d'abord une issue : on en discute avant que tu y passes du temps.
- Pour une faille de sécurité, **n'ouvre pas d'issue publique** : suis [SECURITY.md](SECURITY.md).

## Les règles du projet

- **Sécurité et accessibilité d'abord.** Ce sont les deux exigences non négociables de Cléa.
- **Tout ce qui peut être chiffré l'est.** Une donnée enregistrée en base est chiffrée avec la clé de l'organisation.
- **Pas de télémétrie, pas de dépendance propriétaire, pas de ressource externe** dans les pages (polices et scripts sont hébergés par Cléa).
- **L'interface tutoie** la personne qui l'utilise, avec des phrases simples et sans jargon.

## Le contenu juridique

Le contenu juridique de Cléa (RGPD, documentation) est écrit par un humain. Si tu repères une erreur ou un oubli, ouvre une issue : on en discute, puis le texte est corrigé à la main.

## Le développement assisté par IA

La partie technique de Cléa est développée avec l'assistance de l'IA (voir le [README](README.md)). Tu peux être assisté.e par une IA toi aussi, à condition de relire et de comprendre ce que tu proposes : tu en restes responsable.

## Proposer une modification

1. Pars de la branche `main` et crée ta propre branche.
2. Côté serveur, depuis `backend/` : `cargo fmt`, `cargo clippy` et `cargo test` doivent passer.
3. **Signe tes commits** (GPG ou SSH) : la branche `main` n'accepte que des commits signés.
4. Ouvre une pull request qui explique ce que tu changes et pourquoi.

## Licence

En contribuant, tu acceptes que ton travail soit publié sous la licence du projet, [AGPL-3.0](LICENSE).
