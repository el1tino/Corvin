#!/bin/sh
set -e

# Waits for the database, then brings the schema up to date. When the role in
# DATABASE_URL may not change the schema (docker-compose.yml's web and worker),
# this only checks that the migrate service has done it.
echo "Checking the database schema..."
python -m scripts.migrate

# Everything below runs as the app, which must not hold the login of the
# tables' owner (brief item M4).
unset MIGRATION_DATABASE_URL

# Demo accounts use a password published in the README, so they are never
# created in production. The settings check reads APP_ENV from the
# environment or .env, exactly as the app does.
if python -c "import sys; from app.config import get_settings; sys.exit(0 if get_settings().is_production else 1)"; then
    echo "APP_ENV=production: skipping demo seed."
else
    echo "Seeding demo data (idempotent, no-op if already seeded)..."
    python -m scripts.demo_seed || true
fi

exec "$@"
