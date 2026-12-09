# ⚡ Locis VPN - Commercial VPN Platform (Archived)

> **Project Status:** Archived (Sunsetting).  
> **Active Period:** 2025 – 2026 (~6+ months of operation).  
> **Scale & Reach:** ~500 Monthly Active Users (MAU).  
> **Role:** Solo Developer / Full-Stack Engineer (Architecture, Backend, Infrastructure, iOS Routing, Telegram Bot & Monetization).

---

## 📌 Executive Summary

**Locis VPN** was a full-cycle commercial VPN ecosystem built for privacy, performance, and cross-platform flexibility. The project provided automated subscription management, payment gateway integration, dynamic client configuration headers, per-subscription device limiting, and custom routing for geo-blocked services (AI tools, restricted domain bypass).

The platform operated for over half a year before being officially archived. The public-facing reason for the closure may not fully reflect the underlying circumstances: the primary reason for shutting down the project was **the need to protect the safety and privacy of my family in the context of the legal and regulatory environment in the Russian Federation**.

At the time the project was opened/launched, I was **16 years old** (04.04.2026). At the time it was closed/archived, I was **17 years old** (09.10.2026). This context is relevant to understanding the circumstances under which the project was developed, operated, and ultimately discontinued.

The code in this repository is the **security-hardened archive version**: after the shutdown I reviewed the original code, documented its weaknesses and fixed them (see [Security Design](#-security-design)).

---

## 🏗 System Architecture & Technology Stack

```mermaid
graph TD
    UI[Telegram User Interface] --> Bot[Telegram Bot Engine - Python]

    subgraph Core Logic
        Bot --> DB[(SQLite Local DB)]
        Robo[Robokassa Gateway] -->|Signed webhook| Bot
        Bot -->|REST API + secret token + op_id| API[Node.js Middleware API]
    end

    subgraph Service Layer
        API --> DevCtrl[Device Limit Control]
        API --> SubGen[Dynamic VLESS Config]
        API --> XUI[3X-UI Admin API]
    end

    subgraph Infrastructure & Routing
        XUI --> Xray[Xray Core Engine]
        Xray -->|Direct| Net[Internet]
        Xray -->|WARP Tunnel| AI[Geo-Blocked Google AI Services]
    end
```

### 🧰 Tech Stack

- **Languages:** Python 3.11+, JavaScript (Node.js 18+), JSON.
- **Protocol & Core:** Xray-core / V2Ray, VLESS + REALITY, XTLS-Vision.
- **Telegram Framework:** python-telegram-bot (async), aiohttp web server for payment webhooks.
- **Backend & Middleware:** Node.js, Express.js, SQLite3, Axios, express-rate-limit.
- **Panel Integration:** 3X-UI REST API with automatic session renewal.
- **Routing & Client Side:** Cloudflare WARP (WireGuard outbound), Custom iOS Routing Ruleset (uglyRaze/Locis-R).
- **Payment Processing:** Robokassa webhook engine (signature-verified, exactly-once processing, multi-tier subscription extension).

---

## 🚀 Key Features & Implementation Details

### 1. Automated Telegram Commerce Bot (`bot.py`)

- **Subscription Management:** 2-day trial (once per user), plan selection (1 / 3 / 12 months), instant key delivery, and extension of existing subscriptions with an ownership check.
- **Robokassa Payment Processing:** Server-side orders (plan, price and duration are never taken from the callback), signature + amount + owner verification, and an `pending → processing → paid` state machine so a repeated or concurrent callback can never deliver twice.
- **2-Tier Referral Engine:**
  - **Trial Reward:** +7 free days for the inviter when a referred friend activates a trial (capped at 10 friends per inviter to prevent farming).
  - **First-Purchase Bonus:** +30 free days credited to the inviter after the friend's first payment.
  - Self-referrals and referrals of existing users are rejected; rewards are marked as granted only after they actually succeed.
- **Expiration Alerts:** Asynchronous background loop sending a reminder 24 hours before expiry (daytime hours only, once per subscription).
- **Operations Alerts:** Failed deliveries, amount mismatches and unknown orders are reported to the admin chat.

### 2. Middleware API (`server.js`)

- **Authenticated Management API:** `/create-key` and `/extend-subscription` require a secret token and can be restricted to specific IP addresses.
- **Idempotent Operations:** Every state-changing call carries an `op_id`; the plan is persisted before side effects, so a retry (gateway retry, timeout, crash) returns the same result and never creates or extends twice.
- **Device Limit:** A soft limit of up to 7 distinct devices per subscription, identified by a hashed `X-Hwid` (User-Agent fallback). It uses a sliding window: devices not seen for 3 days are dropped. Hard enforcement at connection level is delegated to 3X-UI's `limitIp` (requires its IP Limit / Fail2ban feature).
- **X-UI Integration:** Programmatic client creation and extension via `/panel/api/inbounds/addClient` and `/updateClient`, with automatic re-login when the panel session expires.
- **Dynamic Subscription Endpoint (`/sub/:key`):** Delivers Base64-encoded VLESS configurations with rich client headers (`Profile-Title`, `Profile-Update-Interval`, `Support-Url`, `Announce`, `Subscription-Userinfo`).

### 3. Server Routing & Anti-Block (`xray-config.json`)

- **WARP Split-Tunneling:** Routes Google AI services (Gemini and related Google domains) and `cloudflare.com` through a WireGuard Cloudflare WARP outbound to avoid regional blocks; everything else goes out directly.
- **Traffic Protection:** BitTorrent protocol blocking (requires sniffing to be enabled on the inbound in 3X-UI).
- The VLESS + REALITY inbound itself is created and managed by 3X-UI, so it is not part of this file.

### 4. Custom Client Routing Integration (uglyRaze/Locis-R)

Native integration with custom iOS/macOS routing rule sets, ensuring that local traffic remains unproxied for high bandwidth while strictly routing blocked/restricted domains through the VPN pipeline.

---

## 🛡 Security Design

| Area | Measure |
|---|---|
| Management API | Secret `X-Api-Token` (constant-time comparison), optional IP allow-list, rate limiting, 10 KB body limit, strict input validation |
| Transport | TLS certificates are always verified (bot → API, API → 3X-UI); a self-signed panel needs an explicit CA or a loopback-only opt-in |
| Payments | Signature check with constant-time compare, order ownership + amount verification, exactly-once fulfilment, automatic retry path for failed deliveries, admin alerts |
| Idempotency | `op_id` journal in the API, stable `order-<id>` operation ids from the bot |
| Secrets | No defaults in code: the services refuse to start when a secret is missing; the Telegram token is kept out of logs |
| Privacy | Device identifiers are stored only as truncated hashes |
| Abuse | Trial once per user, referral caps, self-referral blocking, per-endpoint rate limits |

### Known Limitations

- The device limit on `/sub` is a **soft** limit; it cannot stop someone who already holds a working `vless://` link (use 3X-UI `limitIp` for that).
- SQLite and in-process locks assume a **single instance** of each service; scaling out would need a shared database and distributed locking.
- Trial abuse via multiple Telegram accounts is only mitigated by the mandatory channel subscription.

---

## 📁 Repository Structure

```text
.
├── bot.py                # Telegram bot + Robokassa payment webhook
├── server.js             # Node.js API middleware (X-UI sync, device limit, subscription handler)
├── xray-config.json      # Xray routing template (WARP split-tunneling, BitTorrent blocking)
├── .env.example          # All required configuration, without values
└── README.md             # Architecture overview & project documentation
```

SQLite databases (`keys.db`, `bot_data.db`) are created automatically on first start and are intentionally not part of the repository.

---

## 🛠 Deployment & Setup Instructions

### Configuration

Copy `.env.example` to `.env`, fill it in and **never commit it**. Generate the shared API secret with:

```bash
openssl rand -hex 32   # use the same value as API_TOKEN in both services
```

The services read plain environment variables. Minimum required set:

```bash
# Shared
API_TOKEN=...

# server.js
XUI_BASE_URL=http://127.0.0.1:54321
XUI_BASE_PATH=/your_xui_secret_path
XUI_USERNAME=...
XUI_PASSWORD=...
SERVER_DOMAIN=yourdomain.com
REALITY_SNI=...
REALITY_PBK=...
REALITY_SID=...

# bot.py
BOT_TOKEN=...
BOT_USERNAME=...
CHANNEL_ID=@your_channel
ADMIN_ID=...
ROBO_LOGIN=...
ROBO_PASS1=...
ROBO_PASS2=...
ROBO_HASH=sha256      # must match the algorithm set in the Robokassa cabinet
API_BASE_URL=https://yourdomain.com:3001
```

### Installation

**Node.js Middleware** (TLS certificate paths via `SSL_CERT_PATH` / `SSL_KEY_PATH`):

```bash
npm install express sqlite3 axios express-rate-limit
node --env-file=.env server.js        # Node.js 20.6+; otherwise export the variables first
```

**Telegram Bot:**

```bash
pip install python-telegram-bot aiohttp pytz
set -a; source .env; set +a
python bot.py
```

The payment webhook listens on `127.0.0.1:8000` by default. Put it behind a reverse proxy with TLS and set the Robokassa *Result URL* to `https://yourdomain.com/robokassa/result/`.

---

## 🔒 Anonymization Notice

All private IP addresses, domain names, SSL certificates, API tokens, admin IDs, and cryptographic secrets have been removed and replaced with environment variables/placeholders for public archiving.

---

## 🔗 Related Repositories

- 🌐 **Locis-R** (iOS Custom Routing Rules) — Custom domain and IP ruleset for optimal iOS/macOS traffic routing.

## 📷 Applications

VPN in Happ:

<img width="872" height="451" alt="Screenshot 2026-09-17 235223" src="https://github.com/user-attachments/assets/9034411b-cbb3-4642-a4b5-b4bea88b13a7" />

Telegram-bot:

<img width="544" height="436" alt="Screenshot 2026-09-17 235100" src="https://github.com/user-attachments/assets/5e8d693a-e6f5-4d58-b18a-f0e2cf6a9ede" />
<img width="658" height="839" alt="Screenshot 2026-09-17 234735" src="https://github.com/user-attachments/assets/edefbe76-20f0-4fa4-8c5c-f25813099bd9" />
<img width="657" height="622" alt="Screenshot 2026-09-17 234813" src="https://github.com/user-attachments/assets/8f82da20-519b-4deb-b5d4-a85f1f74ef10" />

Statistic on 9/18/26:

<img width="1899" height="968" alt="image" src="https://github.com/user-attachments/assets/c9873031-f8c3-474e-a9b0-88ba7fd0d398" />

(green - active, blue - all users, yellow - paid users, purple - new users of 24h)
