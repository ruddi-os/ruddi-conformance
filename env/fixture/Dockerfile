# SPDX-License-Identifier: AGPL-3.0-or-later
# Fixture upstream image. Build from the repository root:
#   docker build -f env/fixture/Dockerfile -t ruddi-conformance-fixture:dev .
FROM docker.io/library/rust:1.97-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --locked -p ruddi-fixture-dns

FROM docker.io/library/alpine:3.21
COPY --from=build /src/target/release/ruddi-fixture-dns /usr/local/bin/ruddi-fixture-dns
COPY fixtures /fixtures
USER 65534:65534
EXPOSE 53/udp 53/tcp 80/tcp 8053/tcp
ENTRYPOINT ["/usr/local/bin/ruddi-fixture-dns", "--config", "/fixtures/fixture.toml", \
            "--dns", "0.0.0.0:53", "--control", "0.0.0.0:8053", "--http", "0.0.0.0:80"]
