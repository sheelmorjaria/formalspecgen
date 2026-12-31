# syntax=docker/dockerfile:1
# Linux x86_64 dependency/discovery image. Strict execution requires qualification.
FROM ubuntu:24.04@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a AS base
ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/opt/formalspecgen/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    FORMALSPECGEN_REQUIRE_QUALIFIED_CLAIM_CORE=1
WORKDIR /opt/formalspecgen/source
# The minimal Ubuntu image has no TLS trust bundle yet. Extract the fixed CA
# package before accessing the HTTPS snapshot (APT signature checks stay on).
ADD --checksum=sha256:641de77d8f142cfd62a1a6f964ba67b20754d3337c480efb529d086075a06c9a https://archive.ubuntu.com/ubuntu/pool/main/c/ca-certificates/ca-certificates_20240203_all.deb /tmp/ca-certificates.deb
RUN dpkg-deb --extract /tmp/ca-certificates.deb /tmp/ca-bootstrap \
    && mkdir -p /etc/ssl/certs \
    && cat /tmp/ca-bootstrap/usr/share/ca-certificates/mozilla/*.crt > /etc/ssl/certs/ca-certificates.crt \
    && rm -rf /tmp/ca-bootstrap /tmp/ca-certificates.deb
COPY environments/ubuntu.snapshot /tmp/ubuntu.snapshot
RUN snapshot="$(cat /tmp/ubuntu.snapshot)" \
    && apt-get -o APT::Update::Error-Mode=any update --snapshot "$snapshot" \
    && apt-get install --yes --no-install-recommends --snapshot "$snapshot" \
       ca-certificates python3.12 python3.12-venv python3-pip \
       bubblewrap util-linux z3 libgomp1 \
    && rm -rf /var/lib/apt/lists/* \
    && python3.12 -m venv /opt/formalspecgen/venv
COPY environments/python.lock environments/build.lock /tmp/locks/
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --require-hashes --only-binary=:all: -r /tmp/locks/python.lock -r /tmp/locks/build.lock
COPY . .
RUN pip install --no-deps --no-build-isolation . \
    && pip check \
    && dpkg-query -W > /opt/formalspecgen/system-packages.tsv \
    && pip freeze --all > /opt/formalspecgen/python-packages.txt \
    && useradd --uid 10001 --create-home fsg \
    && mkdir -p /workspace /evidence /opt/formalspecgen/judges \
    && chown fsg:fsg /workspace /evidence
ENV HOME=/home/fsg
USER fsg

WORKDIR /workspace
ENTRYPOINT ["/opt/formalspecgen/source/docker/entrypoint.sh"]
CMD ["formalspecgen", "doctor"]

FROM base AS security
USER root
RUN python -m venv /opt/formalspecgen-semgrep
RUN --mount=type=cache,target=/root/.cache/pip \
    /opt/formalspecgen-semgrep/bin/pip install --require-hashes --only-binary=:all: \
      -r /opt/formalspecgen/source/environments/security.lock
ENV SEMGREP_BIN=/opt/formalspecgen-semgrep/bin/semgrep \
    XDG_CONFIG_HOME=/tmp \
    XDG_CACHE_HOME=/tmp \
    SEMGREP_SETTINGS_FILE=/tmp/formalspecgen-semgrep-settings.yml \
    SEMGREP_LOG_FILE=/tmp/formalspecgen-semgrep.log \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0
USER fsg

FROM base AS architecture
USER root
RUN snapshot="$(cat /tmp/ubuntu.snapshot)" \
    && apt-get -o APT::Update::Error-Mode=any update --snapshot "$snapshot" \
    && apt-get install --yes --no-install-recommends --snapshot "$snapshot" openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=cache,target=/var/cache/formalspecgen-judges \
    python /opt/formalspecgen/source/scripts/install_judges.py \
      --profile architecture --prefix /opt/formalspecgen/judges --cache /var/cache/formalspecgen-judges \
    && dpkg-query -W > /opt/formalspecgen/system-packages.tsv
ENV TLC_JAR=/opt/formalspecgen/judges/tla2tools.jar
USER fsg

FROM architecture AS java
USER root
RUN --mount=type=cache,target=/var/cache/formalspecgen-judges \
    python /opt/formalspecgen/source/scripts/install_judges.py \
      --profile java --prefix /opt/formalspecgen/judges --cache /var/cache/formalspecgen-judges
ENV OPENJML_BIN=/opt/formalspecgen/judges/openjml-dist/openjml \
    OPENJML_HOME=/opt/formalspecgen/judges/openjml-dist
USER fsg

# Bundle acquisition only: Rust toolchain provisioning remains a separate stage.
FROM architecture AS rust-bundles
USER root
ARG PRUSTI_ARCHIVE_URL=
ARG PRUSTI_ARCHIVE_NAME=prusti-release-ubuntu-2024-03-26-1504.zip
ARG JUDGE_CACHE_ID=formalspecgen-judges-rust
RUN --mount=type=cache,id=${JUDGE_CACHE_ID},target=/var/cache/formalspecgen-judges \
    --mount=type=bind,from=prusti-archives,target=/operator-archives \
    set --; \
    if [ -f "/operator-archives/$PRUSTI_ARCHIVE_NAME" ]; then \
      set -- "$@" --archive "prusti=/operator-archives/$PRUSTI_ARCHIVE_NAME"; \
    fi; \
    if [ -n "$PRUSTI_ARCHIVE_URL" ]; then \
      set -- "$@" --archive-url "prusti=$PRUSTI_ARCHIVE_URL"; \
    fi; \
    python /opt/formalspecgen/source/scripts/install_judges.py \
      --profile rust-bundles --prefix /opt/formalspecgen/judges --cache /var/cache/formalspecgen-judges \
      "$@"
USER fsg

FROM base AS c-cpp
USER root
RUN snapshot="$(cat /tmp/ubuntu.snapshot)" \
    && apt-get -o APT::Update::Error-Mode=any update --snapshot "$snapshot" \
    && apt-get install --yes --no-install-recommends --snapshot "$snapshot" \
       build-essential clang-18 libgmp10 libmpfr6 libncurses6 libtinfo6 \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=cache,target=/var/cache/formalspecgen-judges \
    python /opt/formalspecgen/source/scripts/install_judges.py \
      --profile c-cpp --prefix /opt/formalspecgen/judges --cache /var/cache/formalspecgen-judges \
    && dpkg-query -W > /opt/formalspecgen/system-packages.tsv
ENV FRAMAC_BIN=/opt/formalspecgen/judges/frama-package/bin/frama-c \
    PATH=/opt/formalspecgen/judges/esbmc/release/bin:/usr/lib/llvm-18/bin:$PATH \
    CLANG_BIN=clang-18
USER fsg
