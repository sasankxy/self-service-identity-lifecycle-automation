#!/bin/sh
# Container entrypoint: fix the database URL for asyncpg, migrate, seed once, then serve.
set -e

# Render hands out postgres:// or postgresql:// URLs; SQLAlchemy needs the asyncpg driver named.
case "$DATABASE_URL" in
  postgres://*)   DATABASE_URL="postgresql+asyncpg://${DATABASE_URL#postgres://}" ;;
  postgresql://*) DATABASE_URL="postgresql+asyncpg://${DATABASE_URL#postgresql://}" ;;
esac
export DATABASE_URL

python -m alembic upgrade head

# Seed the demo directory only on a fresh database, so testers' changes survive restarts.
if [ "${SEED_DEMO_DATA:-true}" = "true" ]; then
  python - <<'PY' && python -m scripts.seed
import asyncio, sys
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from app.core.config import get_settings

async def main():
    engine = create_async_engine(get_settings().database_url)
    async with engine.connect() as c:
        n = (await c.execute(text("select count(*) from identities"))).scalar_one()
    await engine.dispose()
    print(f"identities in database: {n}")
    sys.exit(0 if n == 0 else 1)

asyncio.run(main())
PY
fi

# Create the first Super Administrator when its password is provided (no-op promote if it exists).
if [ -n "$BOOTSTRAP_ADMIN_PASSWORD" ] && [ -n "$BOOTSTRAP_ADMIN_EMAIL" ]; then
  python -m scripts.create_admin --email "$BOOTSTRAP_ADMIN_EMAIL" --name "${BOOTSTRAP_ADMIN_NAME:-Administrator}" || echo "admin bootstrap skipped"
fi

exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-10000}" --proxy-headers --forwarded-allow-ips='*'
