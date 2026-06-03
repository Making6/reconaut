# syntax=docker/dockerfile:1
#
# reconaut — all-in-one image bundling the Python package with the external
# reconnaissance tools it orchestrates. Multi-stage: Go tools are compiled in a
# builder, then copied into a slim Python runtime.

# ---- Stage 1: compile the Go-based recon tools ----
FROM golang:1.24-bookworm AS gobuild
ENV GOBIN=/out CGO_ENABLED=0 GOTOOLCHAIN=auto
RUN mkdir -p /out && \
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install github.com/ffuf/ffuf/v2@latest && \
    go install github.com/OJ/gobuster/v3@latest && \
    go install github.com/lc/gau/v2/cmd/gau@latest && \
    go install github.com/tomnomnom/waybackurls@latest && \
    go install github.com/sensepost/gowitness@latest

# ---- Stage 2: runtime ----
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/opt/pipx/bin \
    PATH="/opt/tools:/opt/pipx/bin:${PATH}"

# OS-level tools (nmap, sslscan, whatweb, whois, dig, ...).
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap sslscan masscan whatweb whois dnsutils ca-certificates git pipx \
    && rm -rf /var/lib/apt/lists/*

# Python-based tools, each isolated in its own venv via pipx.
RUN pipx install wafw00f && pipx install sslyze \
    && chmod -R a+rx /opt/pipx

# Go tools compiled in stage 1.
COPY --from=gobuild /out/ /opt/tools/
RUN chmod -R a+rx /opt/tools

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

# Drop privileges. nmap/naabu use connect scans, which need no extra capabilities.
RUN useradd --create-home --uid 1000 recon && mkdir -p /app/output && chown -R recon:recon /app
USER recon

ENTRYPOINT ["reconaut"]
CMD ["--help"]
