FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# No system packages needed: psycopg[binary] ships its own libpq.

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Run as an unprivileged user. The code stays owned by root, so a
# compromised process cannot rewrite the application it is running.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin corvin
USER 10001

EXPOSE 8000

# Healthy only when the app answers and its database does (see /healthz).
# The start period covers waiting for the database and running migrations.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
