FROM python:3.12-alpine

LABEL org.opencontainers.image.source="https://github.com/YarnePaternotte/rose-hud" \
      org.opencontainers.image.description="Rose HUD: the full-screen assistant HUD for any browser, fed by LinuxFlow" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HUD_STATIC=/app/hud
COPY hud_service.py /app/hud_service.py
COPY hud /app/hud

USER 65534:65534
EXPOSE 8774
HEALTHCHECK --interval=60s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8774/health', timeout=3)"
CMD ["python", "/app/hud_service.py"]
