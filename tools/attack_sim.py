"""attack_sim.py - fake attacks for testing BlackBox-IDS. Runs on the SECOND laptop.

    python attack_sim.py --target 192.168.43.10 --mode portscan
    python attack_sim.py --target 192.168.43.10 --mode flood
    python attack_sim.py --target 192.168.43.10 --mode bruteforce

ONLY point this at your own demo laptop on your own phone hotspot.
Scanning, flooding or guessing passwords on anything else (the university network,
websites, other people's devices) can break university rules and the law.

Built-in limits so it can't be aimed anywhere else or get out of hand:
  - the target must be a private address (192.168.x.x, 10.x.x.x, 172.16-31.x.x) or this computer
  - every run stops by itself after at most 60 seconds
  - the flood is capped at 200 requests per second
  - the brute force only ever talks to BlackBox-IDS's own login page, with a made-up test user
Needs only Python - nothing to install.
"""
import argparse
import http.client
import ipaddress
import socket
import ssl
import sys
import threading
import time

MAX_SECONDS = 60
FLOOD_MAX_PER_SECOND = 200
FLOOD_WORKERS = 20
BRUTE_USER = "attack-test"          # a user that doesn't exist - every guess is wrong on purpose
BRUTE_MAX_TRIES = 200


def check_target(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        sys.exit(f"'{text}' is not an IP address. Use the demo laptop's IP, e.g. 192.168.43.10")
    if ip.version != 4 or not (ip.is_private or ip.is_loopback) or ip.is_link_local:
        sys.exit(f"Refusing {ip}: only private addresses on your own hotspot are allowed.")
    return str(ip)


def https_conn(target):
    # The demo laptop uses a mkcert certificate made for "localhost", which this laptop
    # doesn't trust and which doesn't match the IP. It's our own test laptop, so we
    # skip the certificate check here - never do this for a real website.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return http.client.HTTPSConnection(target, 443, timeout=3, context=ctx)


# ------------------------------------------------------------------ port scan
def portscan(target, seconds):
    """Knock on ports 1-1024 one after another (a 'TCP connect' scan, like nmap -sT)."""
    print(f"Port scan: trying ports 1-1024 on {target}")
    open_ports, end = [], time.time() + seconds
    for port in range(1, 1025):
        if time.time() > end:
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            if s.connect_ex((target, port)) == 0:
                open_ports.append(port)
        except OSError:
            pass
        finally:
            s.close()
        if port % 100 == 0:
            print(f"  checked up to port {port}")
    print(f"Done. Open ports found: {open_ports or 'none'}")


# ---------------------------------------------------------------------- flood
def flood(target, seconds):
    """Many fresh HTTPS requests to the website's front page, from several threads."""
    print(f"Flood: up to {FLOOD_MAX_PER_SECOND} requests/second to https://{target}/ for {seconds} s")
    end = time.time() + seconds
    gap = FLOOD_WORKERS / FLOOD_MAX_PER_SECOND          # each worker waits this long between requests
    counts = {"ok": 0, "failed": 0}
    lock = threading.Lock()

    def worker():
        while time.time() < end:
            started = time.time()
            try:
                conn = https_conn(target)               # new connection every time, like a real flood
                conn.request("GET", "/")
                conn.getresponse().read()
                conn.close()
                result = "ok"
            except OSError:
                result = "failed"
            with lock:
                counts[result] += 1
            time.sleep(max(0.0, gap - (time.time() - started)))

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(FLOOD_WORKERS)]
    for t in threads:
        t.start()
    while any(t.is_alive() for t in threads):
        time.sleep(5)
        print(f"  sent {counts['ok'] + counts['failed']} requests ({counts['failed']} failed)")
    print("Done.")


# ----------------------------------------------------------------- brute force
def bruteforce(target, seconds):
    """Wrong passwords against BlackBox-IDS's own login page for a test user that doesn't exist.
    After 5 tries the server's rate limit answers 429 - that's expected and still counts as traffic."""
    print(f"Brute force: up to {BRUTE_MAX_TRIES} wrong passwords for user '{BRUTE_USER}' "
          f"on https://{target}/api/auth/login")
    end, replies = time.time() + seconds, {}
    for i in range(BRUTE_MAX_TRIES):
        if time.time() > end:
            break
        body = f'{{"username": "{BRUTE_USER}", "password": "wrong-guess-{i:04d}"}}'
        try:
            conn = https_conn(target)
            conn.request("POST", "/api/auth/login", body, {"Content-Type": "application/json"})
            status = conn.getresponse().status
            conn.close()
        except OSError:
            status = "failed"
        replies[status] = replies.get(status, 0) + 1
        if (i + 1) % 25 == 0:
            print(f"  {i + 1} guesses, replies so far: {replies}")
        time.sleep(0.1)                                  # about 10 guesses per second
    print(f"Done. Replies: {replies}  (401 = wrong password, 429 = blocked by the rate limit)")


def main():
    p = argparse.ArgumentParser(description="Test attacks for BlackBox-IDS - own demo laptop only.")
    p.add_argument("--target", required=True, help="the demo laptop's IP on your hotspot")
    p.add_argument("--mode", required=True, choices=["portscan", "flood", "bruteforce"])
    p.add_argument("--seconds", type=int, default=20, help=f"how long to run (max {MAX_SECONDS})")
    args = p.parse_args()

    target = check_target(args.target)
    seconds = max(1, min(args.seconds, MAX_SECONDS))
    print(f"Target {target}. This must be YOUR demo laptop on YOUR hotspot.")
    if input("Type yes to start: ").strip().lower() != "yes":
        sys.exit("Cancelled.")

    {"portscan": portscan, "flood": flood, "bruteforce": bruteforce}[args.mode](target, seconds)


if __name__ == "__main__":
    main()
