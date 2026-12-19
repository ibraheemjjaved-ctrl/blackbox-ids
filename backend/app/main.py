"""BlackBox-IDS API - Phase 1 health check + Phase 2 database overview."""
import os

import psycopg
from fastapi import FastAPI

app = FastAPI(
    title="BlackBox-IDS API",
    docs_url="/api/docs",              # interactive API page (turn off before the final demo)
    openapi_url="/api/openapi.json",
    redoc_url=None,
)

# "db" is the database container's name; Docker's private network turns it into an address
DB_CONN = (
    f"host=db dbname={os.environ['POSTGRES_DB']} "
    f"user={os.environ['POSTGRES_USER']} password={os.environ['DB_PASSWORD']}"
)


@app.get("/api/health")
def health():
    """Answers 'is the API running, and can it talk to the database?'"""
    try:
        with psycopg.connect(DB_CONN, connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        database = "connected"
    except Exception:
        database = "unreachable"
    return {"status": "ok", "database": database}


@app.get("/api/db/overview")
def db_overview():
    """Lists every table and partition with its row count - proves Phase 2 worked.
    (Temporary: this will be locked to Admins once logins exist in Phase 7.)"""
    query = """
        SELECT c.relname,
               COALESCE(p.relname, '') AS parent,
               c.reltuples::bigint      AS approx_rows
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
        LEFT JOIN pg_inherits i ON i.inhrelid = c.oid
        LEFT JOIN pg_class p ON p.oid = i.inhparent
        WHERE c.relkind IN ('r', 'p')
        ORDER BY COALESCE(p.relname, c.relname), c.relname
    """
    with psycopg.connect(DB_CONN, connect_timeout=3) as conn:
        rows = conn.execute(query).fetchall()
    tables = [r[0] for r in rows if r[1] == ""]
    partitions = {}
    for name, parent, _ in rows:
        if parent:
            partitions.setdefault(parent, []).append(name)
    return {"tables": tables, "partitions": partitions}
