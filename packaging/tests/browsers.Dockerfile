# Browsers and tools for browsers.py.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update && apt-get install --yes --no-install-recommends \
    ca-certificates chromium firefox-esr iproute2 libnss3-tools openssl python3 && rm -rf /var/lib/apt/lists/*
