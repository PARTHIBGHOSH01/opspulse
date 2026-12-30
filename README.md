# OpsPulse — Service operations and incident response

By Parthib Ghosh. A working enterprise IT operations portfolio application. Register monitored services, receive real heartbeat telemetry, flag failures, triage incidents, track SLA deadlines and record root-cause findings.

## Run
Requires Node.js **22.13+** (uses built-in SQLite). No npm dependencies.
```bash
npm start
```
Open http://localhost:8000 and create an account (password >=10 characters). Six clearly marked fictional sample services and three incidents make the first-run experience useful.

## Live monitoring
1. Open **Services → Register service**.
2. Copy the displayed heartbeat command or retain the token privately. It is only displayed once and stored as a hash on the server.
3. Send a POST to /api/heartbeat with the service bearer token and JSON { "status": "Operational", "latency": 120 }. Allowed states are Operational, Degraded and Offline.
4. For continuous testing, set OPS_URL (OpsPulse base URL), OPS_TOKEN (service token), HEALTH_URL (a health endpoint you have permission to monitor) and run:
```bash
node agent/heartbeat.mjs
```
The agent checks a health URL every minute and reports status and latency. An HTTP error or timeout is Offline; successful requests above 1 second are Degraded. A new degraded/offline service heartbeat creates an incident without duplicating an existing automatic unresolved incident. A missed heartbeat for three minutes becomes Offline when a workspace read occurs; the UI refreshes every 15 seconds. Synthetic services never participate in heartbeat timeout checks.

## Incident workflow
P1 critical = 1h; P2 high = 4h; P3 medium = 24h; P4 low = 72h. Record an assignee, status, root cause and notes. Resolution requires a non-empty cause or resolution. Dashboard reports active incidents, SLA breaches, service health and resolved-within-SLA percentage. Export incident CSV and review the activity timeline.

## Architecture
Responsive HTML/CSS/JS → Node.js HTTP server → SQLite. Uses scrypt salted password hashes, hashed bearer/session tokens, HttpOnly and SameSite cookies, basic per-IP login throttling, per-account workspace records and service credentials.

## Tests
```bash
npm test
```
End-to-end workflow includes registration, account isolation, service creation, authenticated heartbeats, automatic incident deduplication, SLA-related status handling, CSV export, logout.

## Deployment
```bash
docker build -t opspulse .
docker run --rm -p 8000:8000 opspulse
```
For Render, use Node 22+, build command `npm install`, start command `npm start`, health path /api/health and SECURE_COOKIES=1 for HTTPS. Set DATABASE_PATH on durable storage for persistent records. Local SQLite is not suitable for horizontally scaled instances. No hosting deployment has been assumed.

## Limitations
This is a portfolio implementation, not a production NOC system. Monitoring timeouts are evaluated on workspace reads rather than a continuously running background worker; refresh is polling, not WebSockets. No external incident notifications, ML-based root-cause model, multi-user team permissions, email verification or password reset. For production use, add durable managed database storage, background monitoring, robust auth and role controls, token rotation, monitoring retention and security review. Never share real service credentials publicly.
