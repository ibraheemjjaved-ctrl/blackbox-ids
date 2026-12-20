"""BlackBox-IDS API - health check (P1), database overview (P2), encryption self-test (P3), dataset stats (P4)."""
import os

import psycopg
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI

from app import crypto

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


@app.get("/api/crypto/selftest")
def crypto_selftest():
    """Shows that encryption works, without saving anything.
    (Temporary: will be locked to Admins in Phase 7.)"""
    sample_ip = "192.168.43.10"
    try:
        enc1 = crypto.encrypt(sample_ip)
        enc2 = crypto.encrypt(sample_ip)
        decrypted = crypto.decrypt(enc1)

        tampered = bytearray(enc1)
        tampered[-1] ^= 0x01            # change a single bit of the stored data
        try:
            crypto.decrypt(bytes(tampered))
            tamper_result = "NOT detected (problem!)"
        except InvalidTag:
            tamper_result = "detected and rejected"

        return {
            "original_ip": sample_ip,
            "encrypted_1 (what the database stores)": enc1.hex(),
            "encrypted_2 (same IP, encrypted again)": enc2.hex(),
            "same_ip_gives_different_ciphertext": enc1 != enc2,
            "decrypted_back": decrypted,
            "decryption_correct": decrypted == sample_ip,
            "blind_index_1": crypto.blind_index(sample_ip),
            "blind_index_2": crypto.blind_index(sample_ip),
            "blind_index_is_repeatable": crypto.blind_index(sample_ip) == crypto.blind_index(sample_ip),
            "guest_sees": crypto.mask_ip(sample_ip),
            "tampering": tamper_result,
        }
    except RuntimeError as e:          # a key is missing or wrong in .env
        return {"error": str(e)}


@app.get("/api/db/stats")
def db_stats():
    """How many connections are stored, split by label and by source.
    (Temporary: will be locked to Admins in Phase 7.)"""
    with psycopg.connect(DB_CONN, connect_timeout=3) as conn:
        total = conn.execute("SELECT count(*) FROM flows").fetchone()[0]
        by_label = conn.execute(
            "SELECT label, count(*) FROM flows GROUP BY label ORDER BY count(*) DESC").fetchall()
        by_source = conn.execute(
            "SELECT source, count(*) FROM flows GROUP BY source ORDER BY source").fetchall()
        span = conn.execute("SELECT min(ts), max(ts) FROM flows WHERE source = 'cicids2017'").fetchone()
    return {
        "total_rows": total,
        "by_label": {label: n for label, n in by_label},
        "by_source": {src: n for src, n in by_source},
        "dataset_time_range": {"from": span[0], "to": span[1]},
    }
