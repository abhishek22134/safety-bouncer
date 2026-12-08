FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    BOUNCER_POLICY_PATH=/app/rules/policies.yaml \
    BOUNCER_DB_PATH=/app/data/bouncer.db

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY rules/ ./rules/

RUN mkdir -p /app/data && adduser --disabled-password --gecos "" bouncer \
    && chown -R bouncer:bouncer /app

USER bouncer

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

CMD ["uvicorn", "bouncer.api:app", "--host", "0.0.0.0", "--port", "8000"]