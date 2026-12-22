# syntax=docker/dockerfile:1

# --- Étape de compilation ---
FROM docker.io/library/rust:1-slim-bookworm AS builder
WORKDIR /build/backend

# cargo-auditable écrit la liste des dépendances dans le binaire : on peut vérifier après
# installation s'il contient une version touchée par une faille (cargo audit bin ./clea).
# Pas suivi par Dependabot : version à mettre à jour à la main. release.yml la lit ici pour
# l'app de bureau : garder la forme ARG CARGO_AUDITABLE_VERSION=X.Y.Z.
ARG CARGO_AUDITABLE_VERSION=0.7.8
RUN cargo install --locked cargo-auditable --version "$CARGO_AUDITABLE_VERSION"

# Compile d'abord les dépendances, pour les garder en cache entre deux changements de code
COPY backend/Cargo.toml backend/Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY backend/migrations ./migrations
COPY backend/src ./src
# touch : le vrai code doit paraître plus récent que le programme vide compilé au-dessus,
# sinon cargo le croit à jour (la 0.3.8 a été publiée avec le programme vide). La dernière
# ligne refuse l'image si le binaire n'est pas le vrai Cléa.
RUN touch src/main.rs \
    && cargo auditable build --release --locked \
    && ./target/release/clea help 2>&1 | grep -q "clea console"
# Dossier des sauvegardes vide, appartenant à l'utilisateur d'exécution (distroless n'a pas de shell pour le créer)
RUN mkdir -p /out/backups

# --- Étape d'exécution : pas de shell, pas de gestionnaire de paquets, pas root ---
FROM gcr.io/distroless/cc-debian12:nonroot
# Rattache l'image au dépôt sur le registre de GitHub (ghcr.io)
LABEL org.opencontainers.image.source="https://github.com/Citizenfive-fr/Clea"
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
WORKDIR /app/backend

# L'app sert les fichiers de ../frontend (relatif au dossier de travail)
COPY --from=builder /build/backend/target/release/clea ./clea
COPY frontend/ /app/frontend/
COPY --from=builder --chown=65532:65532 /out/backups /app/backups

USER nonroot
EXPOSE 8080
ENTRYPOINT ["./clea"]
