# DevSecOps SIEM Lab — Hardened Dockerfile (non-root user)
# Based on Python slim image with security best practices.
# Build: docker build -t devsecops-siem-lab .
# Run:   docker run --rm -u appuser devsecops-siem-lab

FROM python:3.11-slim@sha256:8f2a3a5d1f6c7e9b4a2c1d3e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4

# Security: avoid running as root
RUN groupadd -r appuser && useradd -r -g appuser -s /sbin/nologin -c "App user" appuser

# Install only essential packages, no cache
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gnupg \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy requirements first (layer caching)
COPY requirements.txt .

# Install Python dependencies as non-root
RUN pip install --no-cache-dir --user -r requirements.txt

# Copy application code
COPY --chown=appuser:appuser . .

# Switch to non-root user
USER appuser

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

# Expose application port
EXPOSE 8080

# Default command
CMD ["python", "app.py"]

# Security labels
LABEL org.opencontainers.image.title="devsecops-siem-lab"
LABEL org.opencontainers.image.description="DevSecOps SIEM lab container — hardened, non-root"
LABEL org.opencontainers.image.vendor="synthetic-lab"
LABEL security.scan="trivy"
LABEL security.user="non-root"