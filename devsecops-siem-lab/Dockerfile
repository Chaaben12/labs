# DevSecOps SIEM Lab — Hardened Dockerfile (non-root user)
# Digest verified via `docker pull python:3.11-slim` (2026-12-31).
# Build: docker build -t devsecops-siem-lab .
# Run:   docker run --rm -p 8080:8080 devsecops-siem-lab

FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

# Security: pin exact Python packaging tool versions (reproducible builds;
# these are the versions resolved for python:3.11-slim digest above) to patch
# known CVEs, and create a dedicated non-root user with a home for pip --user
RUN pip install --no-cache-dir \
        pip==26.3.1 \
        setuptools==84.2.1 \
        wheel==0.48.0 \
    && groupadd -r appuser \
    && useradd -r -m -g appuser -s /usr/sbin/nologin -c "App user" appuser \
    && mkdir -p /app \
    && chown appuser:appuser /app

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/appuser/.local/bin:${PATH}"

# Copy dependency list and install as non-root user
COPY --chown=appuser:appuser requirements.txt .
USER appuser
RUN pip install --no-cache-dir --user -r requirements.txt

# Copy only the runtime application file
COPY --chown=appuser:appuser app.py .

# Health check using Python stdlib (no curl needed)
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3).read()"]

EXPOSE 8080

CMD ["python", "app.py"]

# Security metadata labels
LABEL org.opencontainers.image.title="devsecops-siem-lab"
LABEL org.opencontainers.image.description="DevSecOps SIEM lab container — hardened, non-root"
LABEL org.opencontainers.image.vendor="synthetic-lab"
LABEL security.scan="trivy"
LABEL security.user="non-root"
