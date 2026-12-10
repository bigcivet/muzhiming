[中文版](README.md)

# Muzhiming （墓志铭）

A diary app with an ending built in. You write a little every day; if you go quiet for longer than the thresholds you set, the app sends reminder emails, and if there is still no reply, it asks an AI to write your epitaph from your diaries and sends it to the person you named.

Two kinds of writing:

- A short epitaph.
- A long life review, chaptered along your timeline.

Live site: https://ny.aisort.cc.cd/

## Stack

- Backend: Python 3 standard library only, no third-party dependencies. SQLite storage.
- Frontend: a single static HTML file (plus a separate admin page).
- Served behind nginx, run as a systemd service.
- AI: AMD DeepSeek-V4-Flash. Mail: Resend.

## Run it

```bash
python3 server.py   # listens on 127.0.0.1:8000
```

The backend reads secrets from files outside the repo — nothing secret is committed here:

- `/root/.config/amd/api_key` — LLM API key
- `/root/.config/resend/api_key` — Resend API key
- `/root/.config/muzhiming/cron_secret` — secret for the daily reminder timer
- `/root/.config/muzhiming/admin_password_hash` — pbkdf2 hash of the admin password

SQLite database: `/var/lib/muzhiming/muzhiming.db`.

## Deploy

- `deploy/muzhiming-api.service` — systemd unit (runs the backend).
- `deploy/nginx-muzhiming.conf` — nginx site: HTTPS, static frontend, `/api/` proxied to the backend with `CF-Connecting-IP` forwarded for rate limiting.
- Serve `index.html` as the site root. Serve `admin.html` from a non-guessable path; it has its own password, separate from user accounts.

## Notes

- Registration blocks disposable email domains and requires a password strength score of 3+.
- Verification codes are rate-limited per IP and globally.
- Summaries are generated automatically for finished weeks, months and years, layered so generation only reads the summaries plus up to ten important original entries.
