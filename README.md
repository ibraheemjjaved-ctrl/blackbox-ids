# BlackBox-IDS

A real-time, encrypted network intrusion detector and log analyzer (FastAPI, PostgreSQL, scikit-learn, React).

> Status: Phase 1 - Docker skeleton (NGINX + API + PostgreSQL with network isolation).

## Run it (Windows)

1. Install Docker Desktop and mkcert.
2. `copy .env.example .env` and change `DB_PASSWORD`.
3. Make the HTTPS certificate:
   ```
   mkcert -install
   mkcert -cert-file nginx/certs/localhost.pem -key-file nginx/certs/localhost-key.pem localhost 127.0.0.1
   ```
4. `docker compose up -d --build`
5. Open https://localhost

> Only run the attack simulator (later phases) against devices you own, on your own private network.
