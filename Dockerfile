# syntax=docker/dockerfile:1
# Two images from one build. From the project directory:
#   docker build --target manager -t ca-manager:dev .
#   docker build --target node    -t ca-node:dev .
# Only the binaries (statically linked, linux/amd64) and their licenses into ./dist:
#   docker build --target dist --output dist .

# ---- Web UI -----------------------------------------------------------------
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---- Binaries (statically linked against musl) ------------------------------
FROM rust:1.100.1-alpine AS build
ARG VERSION=
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY --from=web /src/web/dist/ web/dist/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    CA_MANAGER_VERSION="${VERSION}" cargo build --release --locked -p ca-manager -p ca-node \
 && install -D -t /out target/release/ca-manager target/release/ca-node

# ---- Licenses of the included software --------------------------------------
# Separate from the build, so that a change here does not rebuild the binaries.
# Runs at the same time as the build, so it must not share its cargo cache: with an
# empty cache, both would unpack the same crates and fail.
FROM rust:1.100.1-alpine AS licenses
RUN apk add --no-cache python3
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY web/package-lock.json web/
COPY --from=web /src/web/node_modules/ web/node_modules/
COPY scripts/third-party-licenses.py scripts/
RUN python3 scripts/third-party-licenses.py

# ---- Binaries and licenses only (for the release) ---------------------------
FROM scratch AS dist
COPY --from=build /out/ /
COPY --from=licenses /src/THIRD_PARTY_LICENSES.md /

# ---- CA server without web UI -----------------------------------------------
FROM alpine:3.22 AS node
ARG VERSION=dev
LABEL org.opencontainers.image.title="ca-node" \
      org.opencontainers.image.description="CA server controlled by CA Manager" \
      org.opencontainers.image.source="https://github.com/Smyksche/ca-manager" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates-bundle tzdata \
 && adduser -D -u 1000 canode \
 && mkdir -p /data && chown canode:canode /data
COPY --from=build /out/ca-node /usr/local/bin/
COPY LICENSE NOTICE /usr/share/licenses/ca-manager/
COPY --from=licenses /src/THIRD_PARTY_LICENSES.md /usr/share/licenses/ca-manager/
USER canode
ENV CA_NODE_ADDR=":9443" \
    CA_NODE_DATA_DIR="/data"
VOLUME ["/data"]
# Control port for CA Manager and HTTPS endpoints of the CAs (--ca-ports).
EXPOSE 9443 9000-9099
HEALTHCHECK --interval=30s --timeout=3s CMD nc -z 127.0.0.1 9443 || exit 1
ENTRYPOINT ["ca-node"]
CMD ["serve"]

# ---- CA Manager (default target) --------------------------------------------
FROM alpine:3.22 AS manager
ARG VERSION=dev
LABEL org.opencontainers.image.title="ca-manager" \
      org.opencontainers.image.description="Run your own certificate authorities (X.509, ACME, SSH) with a web UI" \
      org.opencontainers.image.source="https://github.com/Smyksche/ca-manager" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN apk add --no-cache ca-certificates-bundle tzdata \
 && adduser -D -u 1000 camanager \
 && mkdir -p /data && chown camanager:camanager /data
COPY --from=build /out/ca-manager /usr/local/bin/
COPY LICENSE NOTICE /usr/share/licenses/ca-manager/
COPY --from=licenses /src/THIRD_PARTY_LICENSES.md /usr/share/licenses/ca-manager/
USER camanager
ENV CA_MANAGER_ADDR=":8080" \
    CA_MANAGER_DATA_DIR="/data"
VOLUME ["/data"]
# Web UI and HTTPS endpoints of the CAs (--ca-ports).
EXPOSE 8080 9000-9099
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null || exit 1
ENTRYPOINT ["ca-manager"]
CMD ["serve"]
