# KaraChat for a home server. Build context: the repo root. Nothing but the built app and server is in the result.
FROM rust:1-slim-bookworm AS wasm
RUN rustup target add wasm32-unknown-unknown && apt-get update && apt-get install -y --no-install-recommends pkg-config && cargo install wasm-bindgen-cli --version 0.2.130 --locked
WORKDIR /src
COPY crates crates
RUN cargo build --manifest-path crates/kcore/Cargo.toml --target wasm32-unknown-unknown --release --lib --locked --target-dir /target \
 && wasm-bindgen --target web --out-dir /wasm --out-name kcore /target/wasm32-unknown-unknown/release/kcore.wasm

FROM node:24-bookworm-slim AS build
WORKDIR /src
COPY package.json package-lock.json .npmrc ./
RUN npm ci
COPY . .
COPY --from=wasm /wasm frontend/src/kcore/wasm
# The Android app in public/ belongs to one AWS deployment, so a home server doesn't carry it.
RUN rm -rf frontend/public/download frontend/public/.well-known && VITE_KC_HOST=home npm run build && npm run build:home

FROM node:24-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /src/frontend/dist site
COPY --from=build /src/hosting/home/dist/server.mjs server.mjs
RUN mkdir -m 700 /data && chown node:node /data
USER node
VOLUME /data
CMD ["node", "server.mjs", "serve"]
