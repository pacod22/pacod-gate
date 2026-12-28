# Browsers and tools for browsers.py.
FROM debian:13-slim
RUN apt-get update && apt-get install --yes --no-install-recommends \
    ca-certificates chromium firefox-esr iproute2 libnss3-tools openssl python3 && rm -rf /var/lib/apt/lists/*
