<div align="center">

# 🛡️ WardenCok

**Live security telemetry — one dashboard per server.**

![Version](https://img.shields.io/badge/version-v1.0.0-38BDF8?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Leaflet](https://img.shields.io/badge/maps-Leaflet-1E293B?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-22C55E?style=for-the-badge)

<br/>

<img src="docs/preview.jpg" alt="WardenCok dashboard preview — global attack map and live KPIs" width="860">

<br/>

> 🌐 World map • 📡 Live attack feed • 🥇 Top attackers • 📜 Raw logs • 🔐 Fail2ban status

</div>

---

## 📖 Overview

**WardenCok** is a self-hosted, Dockerized console that collects attack signals from servers you register and visualizes them in real time. Each server receives a unique token and its own isolated dashboard view.

The monitored servers **push** their logs to the dashboard — no inbound port, VPN, or agent listener is required.

Current sources: **SSH**, **Postfix SASL / relay**. More sources are planned.

---

## ✨ Features

| | Feature | Description |
|---|---|---|
| 🗺️ | **Global attack map** | Country pin for every detected source IP, with bundled country outlines (no tile server dependency) |
| ⚡ | **Live attack feed** | Newest attempts, capped at 10 rows, configurable refresh (5s / 15s / 30s / 60s, default 15s) |
| 🥇 | **Top attackers** | Ranked IPs with **BANNED / ACTIVE** status and an attack-type badge (SSH / SASL / RELAY / TLS / AUTH) |
| 📜 | **Raw log stream** | Exact log lines from monitored sources, with filters and search |
| 📊 | **KPI & timeline** | 24-hour metrics and hourly histogram |
| 🖥️ | **Multi-server** | Add/remove servers, reveal tokens, switch between dedicated dashboards |
| 🔐 | **Account** | PBKDF2 password hashing, signed sessions, in-app password change |
| 🌓 | **Appearance** | Auto system theme, glassmorphism style, sky-blue accent, compact layout |
| 📄 | **About** | What the project does, roadmap, and author |

---

## 🏗️ Architecture

```text
 ┌──────────────────┐        push (outbound HTTP)        ┌────────────────────┐
 │  Monitored host  │  ───────────────────────────────▶  │   WardenCok        │
 │  auth.log        │   /api/ingest  + server token      │   Fast stdlib API  │
 │  mail.log        │                                    │   SQLite + GeoIP   │
 │  fail2ban        │  ◀───────────────────────────────  │   Dashboard UI     │
 └──────────────────┘        banned IP list              └────────────────────┘
```

No dependency on third-party Python packages — standard library only.

---

## 🚀 Quick start

```bash
git clone https://github.com/nandaanubis/wardencok.git
cd wardencok
cp .env.example .env
# edit .env and set a strong ADMIN_PASSWORD and your PUBLIC_URL
docker compose up -d --build
```

Open `http://<your-dashboard-host>:8123` and sign in with the credentials from `.env`.

> 💡 If `ADMIN_PASSWORD` is not set, WardenCok generates a random initial password and prints it once in `docker logs wardencok-attack-monitor`. Change it after login.

---

## 🔌 Connect a server

1. Dashboard → **Servers → Add a server** → enter a display name and optional host.
2. Copy the generated token.
3. On the target server as root:

```bash
umask 077
curl -fsSL http://<your-dashboard-host>:8123/agent/<TOKEN>.sh -o /tmp/wardencok-agent.sh
sudo bash /tmp/wardencok-agent.sh
sudo systemctl status wardencok-agent
```

The installer tails `/var/log/auth.log`, `/var/log/secure`, `/var/log/mail.log`, `/var/log/maillog`, and falls back to `journalctl -f -u ssh -u sshd` on journald-only systems. It also reports `fail2ban-client banned` for status badges.

Variables: `AGENT_INTERVAL` (default `15` seconds, minimum `5`) and `AGENT_BACKFILL` (default `3000` lines on first run).

---

## 🛡️ Fail2ban setup

### Debian / Ubuntu

```bash
sudo apt update && sudo apt install -y fail2ban

sudo tee /etc/fail2ban/jail.d/sshd.conf >/dev/null <<'EOF'
[sshd]
enabled  = true
port     = ssh
filter   = sshd[mode=aggressive]
backend  = auto
logpath  = /var/log/auth.log
maxretry = 5
findtime = 10m
bantime  = -1
EOF

sudo tee /etc/fail2ban/jail.d/postfix.conf >/dev/null <<'EOF'
[postfix]
enabled  = true
port     = smtp,465,submission
filter   = postfix[mode=aggressive]
logpath  = /var/log/mail.log
maxretry = 6
findtime = 10m
bantime  = -1
EOF

sudo systemctl enable --now fail2ban
sudo fail2ban-client status
```

> ℹ️ On Ubuntu 24.04 / Debian 12 without rsyslog, use `backend = systemd` and `journalmatch = _SYSTEMD_UNIT=sshd.service + _COMM=sshd` (or `_SYSTEMD_UNIT=postfix.service`).

### CentOS / RHEL / Alma / Rocky

```bash
sudo dnf install -y epel-release          # yum on CentOS 7
sudo dnf install -y fail2ban ipset

sudo tee /etc/fail2ban/jail.d/sshd.conf >/dev/null <<'EOF'
[sshd]
enabled      = true
port         = ssh
filter       = sshd[mode=aggressive]
backend      = systemd
journalmatch = _SYSTEMD_UNIT=sshd.service + _COMM=sshd
banaction    = firewallcmd-ipset
maxretry     = 5
findtime     = 10m
bantime      = -1
EOF

sudo tee /etc/fail2ban/jail.d/postfix.conf >/dev/null <<'EOF'
[postfix]
enabled      = true
port         = smtp,465,submission
filter       = postfix[mode=aggressive]
backend      = systemd
journalmatch = _SYSTEMD_UNIT=postfix.service
banaction    = firewallcmd-ipset
maxretry     = 6
findtime     = 10m
bantime      = -1
EOF

sudo systemctl enable --now fail2ban
sudo fail2ban-client status
```

> ℹ️ If rsyslog is available, use `backend = auto` with `/var/log/secure` and `/var/log/maillog`. Keep your existing `ignoreip` list.

---

## 🔐 Security

- Bound SQL parameters everywhere; numeric filters coerced with `int()`.
- All untrusted output HTML-escaped; map popups built as DOM nodes with `textContent`.
- PBKDF2 (200k iterations) + random salt; HMAC-signed, HttpOnly, SameSite sessions tied to the password hash.
- Login rate limit, CSRF origin checks, CSP, `X-Frame-Options: DENY`, `nosniff`, `no-store`.
- Request body cap, path-traversal protection, agent files `0600`, no agent listener port.
- Dependency note: Leaflet 1.9.4 CVE-2025-69993 is mitigated by avoiding raw HTML in `bindPopup`/`bindTooltip`.

---

## 🧭 Roadmap

- [ ] More log sources beyond SSH and Postfix
- [ ] Alerting and notification channels
- [ ] Historical reporting and export
- [ ] Multi-user roles and permissions
- [ ] TLS reverse-proxy example

---

## 📝 Release notes

### v1.0.0

- First public release 🎉
- Live SSH / Postfix SASL & relay telemetry
- GeoIP world map with country pins
- Top attackers with ban status and attack-type badges
- Multi-server dashboards with unique tokens
- Login, in-app password change, auto theme, compact glassmorphism UI
- Agent with backfill, rate limiting, and Fail2ban status integration

---

## 👤 Author

**Nanda Anubis** — creator and maintainer.

> _Built for people who want to see attacks as they happen._

---

## 📄 License

MIT © 2026 Nanda Anubis
