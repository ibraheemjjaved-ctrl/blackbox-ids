"""load_cicids.py - Phase 4: load the CIC-IDS2017 dataset into PostgreSQL, encrypted.

Run it with:   docker compose run --rm loader
Quick test:    docker compose run --rm loader --limit 20000

It reads every .csv file under /data/cicids2017 (the project's data/cicids2017 folder),
cleans each row, encrypts the IP addresses (Phase 3), and bulk-loads the rows into
the flows table with PostgreSQL's COPY command.
"""
import argparse
import functools
import glob
import os
import sys
import time

import pandas as pd
import psycopg

from app import crypto

DATA_DIR = "/data/cicids2017"

# CIC-IDS2017 label  ->  our label   (anything not listed is skipped)
LABEL_MAP = {
    "BENIGN": "Normal",
    "PortScan": "PortScan",
    "DDoS": "Flood",
    "DoS Hulk": "Flood",
    "DoS GoldenEye": "Flood",
    "DoS slowloris": "Flood",
    "DoS Slowhttptest": "Flood",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
}
PROTOCOLS = {6: "TCP", 17: "UDP", 1: "ICMP"}

# the columns we need from the CSV (names after removing extra spaces)
NEEDED = ["Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol",
          "Timestamp", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
          "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label"]

COPY_SQL = """COPY flows (ts, src_ip_enc, src_ip_idx, dst_ip_enc, src_port, dst_port,
                          protocol, packets, bytes, duration_ms, label, source)
              FROM STDIN"""


def db_conn():
    return psycopg.connect(
        f"host=db dbname={os.environ['POSTGRES_DB']} "
        f"user={os.environ['POSTGRES_USER']} password={os.environ['DB_PASSWORD']}"
    )


def parse_timestamps(col: pd.Series) -> pd.Series:
    """CIC-IDS2017 writes dates day-first (5/7/2017 = 5 July) and afternoon times
    without AM/PM (1:30 means 13:30). Capture ran ~8:30 to ~17:30 Atlantic time."""
    ts = pd.to_datetime(col.str.strip(), dayfirst=True, format="mixed", errors="coerce")
    afternoon = ts.dt.hour < 8                       # 1:00-7:59 can only be p.m.
    ts = ts + pd.to_timedelta(afternoon.astype("int64") * 12, unit="h")
    return ts.dt.tz_localize("America/Halifax", ambiguous="NaT", nonexistent="NaT").dt.tz_convert("UTC")


def clean(chunk: pd.DataFrame) -> pd.DataFrame:
    chunk.columns = [c.strip() for c in chunk.columns]
    chunk = chunk.dropna(subset=["Source IP", "Destination IP", "Label", "Timestamp"])
    if chunk.empty:              # e.g. the Thursday file ends with ~288,000 completely empty rows
        return chunk
    chunk = chunk[chunk["Label"].astype(str).str.strip().isin(LABEL_MAP)]
    if chunk.empty:
        return chunk

    out = pd.DataFrame(index=chunk.index)
    out["ts"] = parse_timestamps(chunk["Timestamp"].astype(str))
    out["src_ip"] = chunk["Source IP"].astype(str).str.strip()
    out["dst_ip"] = chunk["Destination IP"].astype(str).str.strip()

    num = lambda c: pd.to_numeric(chunk[c], errors="coerce")
    out["src_port"] = num("Source Port")
    out["dst_port"] = num("Destination Port")
    out["protocol"] = num("Protocol").map(PROTOCOLS).fillna("OTHER")
    out["packets"] = num("Total Fwd Packets") + num("Total Backward Packets")
    out["bytes"] = num("Total Length of Fwd Packets") + num("Total Length of Bwd Packets")
    out["duration_ms"] = num("Flow Duration") / 1000.0          # dataset uses microseconds
    out["label"] = chunk["Label"].astype(str).str.strip().map(LABEL_MAP)

    out = out.dropna(subset=["ts", "src_port", "dst_port"])
    out = out[out["src_port"].between(0, 65535) & out["dst_port"].between(0, 65535)]
    # a few rows in the dataset have negative or broken numbers -> store as empty (NULL)
    for c in ["packets", "bytes", "duration_ms"]:
        out[c] = out[c].where(out[c] >= 0)
    return out


@functools.lru_cache(maxsize=200_000)
def cached_index(ip: str) -> str:
    """The same IP appears thousands of times; compute its blind index once."""
    return crypto.blind_index(ip)


def as_int(v):
    return None if pd.isna(v) else int(v)


def load_file(path: str, conn, limit: int | None, totals: dict) -> None:
    name = os.path.basename(path)
    loaded = 0
    reader = pd.read_csv(path, encoding="latin-1", chunksize=100_000, low_memory=False,
                         skipinitialspace=True)
    for raw in reader:
        totals["read"] += len(raw)
        rows = clean(raw)
        if limit is not None:
            rows = rows.head(max(limit - loaded, 0))
        if rows.empty:
            if limit is not None and loaded >= limit:
                break
            continue
        with conn.cursor() as cur, cur.copy(COPY_SQL) as copy:
            for r in rows.itertuples(index=False):
                copy.write_row((
                    r.ts.to_pydatetime(),
                    crypto.encrypt(r.src_ip),          # AES-256-GCM
                    cached_index(r.src_ip),            # HMAC blind index
                    crypto.encrypt(r.dst_ip),
                    as_int(r.src_port), as_int(r.dst_port), r.protocol,
                    as_int(r.packets), as_int(r.bytes), as_int(r.duration_ms),
                    r.label, "cicids2017",
                ))
        conn.commit()
        loaded += len(rows)
        totals["loaded"] += len(rows)
        print(f"  {name}: {loaded:,} rows loaded", flush=True)
        if limit is not None and loaded >= limit:
            break


def main():
    parser = argparse.ArgumentParser(description="Load CIC-IDS2017 into PostgreSQL (encrypted)")
    parser.add_argument("--limit", type=int, default=None, help="max rows per file (for a quick test)")
    parser.add_argument("--keep", action="store_true", help="don't delete previously loaded dataset rows")
    args = parser.parse_args()

    files = sorted(glob.glob(os.path.join(DATA_DIR, "**", "*.csv"), recursive=True))
    if not files:
        sys.exit(f"No .csv files found in {DATA_DIR}. Put the CIC-IDS2017 CSVs in the project's data/cicids2017 folder.")

    try:
        crypto.encrypt("test")
        crypto.blind_index("test")
    except RuntimeError as e:
        sys.exit(f"Encryption keys problem: {e}")

    print(f"Found {len(files)} CSV files.")
    start = time.time()
    totals = {"read": 0, "loaded": 0}
    with db_conn() as conn:
        if not args.keep:
            conn.execute("TRUNCATE flows_2017_07")    # start clean (dataset rows only)
            conn.execute("DELETE FROM flows_other WHERE source = 'cicids2017'")
            conn.commit()
        for path in files:
            print(f"Loading {os.path.basename(path)} ...", flush=True)
            load_file(path, conn, args.limit, totals)
        print("Updating database statistics (ANALYZE) ...", flush=True)
        conn.execute("ANALYZE flows")
        conn.commit()

    mins = (time.time() - start) / 60
    skipped = totals["read"] - totals["loaded"]
    print(f"\nDone in {mins:.1f} minutes: {totals['loaded']:,} rows loaded, "
          f"{skipped:,} skipped (other attack types or broken rows).")


if __name__ == "__main__":
    main()
