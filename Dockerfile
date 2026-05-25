# Security-hardened, multi-stage Dockerfile
# Follows Docker CIS Benchmark and OWASP Container Security recommendations

# ============================================
# Stage 1: Builder — install dependencies
# ============================================
FROM python:3.11-slim AS builder

WORKDIR /build

# Copy only dependency file first for layer caching
COPY app/requirements.txt .

# Install dependencies into a virtual environment
RUN python -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir --upgrade pip && \
    /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

# ============================================
# Stage 2: Production — minimal attack surface
# ============================================
FROM python:3.11-slim AS production

# Metadata labels (OCI standard)
LABEL maintainer="Sushanta Sahu <sushantasahu175@gmail.com>"
LABEL org.opencontainers.image.title="devsecops-pipeline-demo"
LABEL org.opencontainers.image.description="Security-hardened Flask API demonstrating DevSecOps practices"
LABEL org.opencontainers.image.source="https://github.com/Sushanta175/devsecops-pipeline-demo"

# Security: Run as non-root user (CIS Docker Benchmark 4.1)
RUN groupadd --gid 1001 appgroup && \
    useradd --uid 1001 --gid 1001 --shell /bin/false --create-home appuser

# Security: Remove unnecessary packages and shells
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get autoremove -y && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*

WORKDIR /app

# Copy virtual environment from builder stage
COPY --from=builder /opt/venv /opt/venv

# Copy application code
COPY app/ .

# Ensure venv is on PATH
ENV PATH="/opt/venv/bin:$PATH"

# Security: Set Python to run in optimized, unbuffered mode
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Security: Drop to non-root user (CIS Docker Benchmark 4.1)
USER appuser

# Expose port (documentation only — does not publish)
EXPOSE 8080

# Health check for container orchestrators
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')" || exit 1

# Security: Use exec form to avoid shell injection (CIS 4.9)
ENTRYPOINT ["python", "main.py"]
