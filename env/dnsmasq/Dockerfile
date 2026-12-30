# SPDX-License-Identifier: AGPL-3.0-or-later
# dnsmasq from the Ubuntu 24.04 archive, used as a black-box reference.
FROM docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
 && apt-get install -y --no-install-recommends dnsmasq-base \
 && rm -rf /var/lib/apt/lists/*
COPY dnsmasq.conf /etc/dnsmasq-conformance.conf
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
