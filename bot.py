"""
Locis VPN – Telegram bot + Robokassa webhook (hardened version)

Security model
  * No secrets have defaults – the process refuses to start if one is missing.
  * The bot authenticates to the middleware API with a secret token, verifies the
    API's TLS certificate, and sends an `op_id` with every state-changing call so
    retries can never create / extend anything twice.
  * Robokassa callbacks are verified (signature, order exists, order owner,
    amount) and processed exactly once: orders move pending → processing → paid,
    and a repeated callback for a paid order just answers OK.
  * Plan, price and duration always come from the server-side order, never from
    the callback payload. Subscription ownership is checked before extending.
  * Referral / trial rewards are claimed atomically, capped, and only marked as
    granted after the reward really succeeded.
"""
import asyncio
import contextlib
import hashlib
import hmac
import logging
import os
import re
import sqlite3
import ssl
import sys
import time
import urllib.parse
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation

import aiohttp
import pytz
from aiohttp import web
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.error import BadRequest
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes
from telegram.request import HTTPXRequest

# ─── LOGGING ───────────────────────────────────────────────────────────
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=logging.INFO,
)
# httpx logs full request URLs, and Telegram URLs contain the bot token.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("locis-bot")


# ─── CONFIGURATION (fail fast, no secret defaults) ─────────────────────
def require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        sys.exit(f"Missing required environment variable: {name}")
    return value


BOT_TOKEN = require_env("BOT_TOKEN")
BOT_USERNAME = require_env("BOT_USERNAME")
CHANNEL_ID = require_env("CHANNEL_ID")  # e.g. "@my_channel"
ADMIN_ID = int(require_env("ADMIN_ID"))

ROBO_LOGIN = require_env("ROBO_LOGIN")
ROBO_PASS1 = require_env("ROBO_PASS1")
ROBO_PASS2 = require_env("ROBO_PASS2")
ROBO_HASH = os.getenv("ROBO_HASH", "md5").lower()  # must match the algorithm set in the Robokassa cabinet
if ROBO_HASH not in {"md5", "sha1", "sha256", "sha384", "sha512"}:
    sys.exit("ROBO_HASH must be one of: md5, sha1, sha256, sha384, sha512")
IS_TEST = 1 if os.getenv("IS_TEST", "0") == "1" else 0

API_BASE_URL = require_env("API_BASE_URL").rstrip("/")
API_TOKEN = require_env("API_TOKEN")
API_CA_PATH = os.getenv("API_CA_PATH") or None  # optional private CA; certificates are ALWAYS verified

WEBHOOK_HOST = os.getenv("WEBHOOK_HOST", "127.0.0.1")  # keep behind a reverse proxy
WEBHOOK_PORT = int(os.getenv("WEBHOOK_PORT", "8000"))
DB_PATH = os.getenv("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "bot_data.db"))

CHANNEL_URL = f"https://t.me/{CHANNEL_ID.lstrip('@')}"
TERMS_URL = os.getenv("TERMS_URL")
PHOTO_MAIN = os.getenv("PHOTO_MAIN", "https://placehold.co/600x400/png?text=Locis+VPN+Main")

TRIAL_DAYS = 2
REF_PAID_BONUS_DAYS = 30
REF_TRIAL_BONUS_DAYS = 7
REF_TRIAL_BONUS_CAP = 10  # max "friend started a trial" rewards per inviter (anti-farming)
STALE_PROCESSING_SECONDS = 120

MOSCOW = pytz.timezone("Europe/Moscow")

PLANS = {
    "plan_1m": {"label": "🟢 1 Month", "price": Decimal("80"), "days": 30},
    "plan_3m": {"label": "🔵 3 Months", "price": Decimal("200"), "days": 90},
    "plan_1y": {"label": "⭐ 1 Year", "price": Decimal("700"), "days": 365},
}

HAPP_LINKS = {
    "Windows": "https://github.com/Happ-proxy/happ-desktop/releases/latest",
    "Android": "https://play.google.com/store/apps/details?id=com.happproxy",
    "macOS": "https://apps.apple.com/app/happ-proxy-utility-plus/id6746188973",
    "iOS": "https://apps.apple.com/app/happ-proxy-utility/id6504287215",
}

WELCOME_CAPTION = (
    "🔒 *Welcome to Locis VPN!*\n\n"
    "⚡ High-speed connection\n"
    "💰 Affordable access\n"
    "🛡 Robust privacy protection\n\n"
    "Select an option below 👇"
)

bot_app: "Application | None" = None
FILE_ID_MAIN = None


# ─── DATABASE (SQLite) ─────────────────────────────────────────────────
def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA busy_timeout = 10000")
    return conn


def db_read(query: str, params=(), one: bool = False):
    with contextlib.closing(_connect()) as conn:
        cur = conn.execute(query, params)
        return cur.fetchone() if one else cur.fetchall()


def db_write(query: str, params=()):
    """Run a write; returns (rowcount, lastrowid)."""
    with contextlib.closing(_connect()) as conn:
        with conn:
            cur = conn.execute(query, params)
            return cur.rowcount, cur.lastrowid


def _ensure_column(table: str, column: str, ddl: str) -> None:
    # table/column/ddl are code constants, never user input.
    if column not in [r[1] for r in db_read(f"PRAGMA table_info({table})")]:
        db_write(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


def init_db() -> None:
    with contextlib.closing(_connect()) as conn:
        conn.execute("PRAGMA journal_mode = WAL")
    db_write("CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY, created_at INTEGER)")
    db_write(
        """CREATE TABLE IF NOT EXISTS subscriptions
           (user_id INTEGER NOT NULL, plan TEXT, expire TEXT, key TEXT NOT NULL, sub_link TEXT)"""
    )
    db_write("CREATE TABLE IF NOT EXISTS trials (user_id INTEGER PRIMARY KEY)")
    db_write(
        """CREATE TABLE IF NOT EXISTS referrals
           (user_id INTEGER PRIMARY KEY, inviter_id INTEGER, reward_given INTEGER DEFAULT 0)"""
    )
    db_write(
        """CREATE TABLE IF NOT EXISTS orders
           (inv_id INTEGER PRIMARY KEY, user_id INTEGER, plan_name TEXT, days INTEGER, extend_sub_idx INTEGER)"""
    )
    db_write("CREATE TABLE IF NOT EXISTS warnings (key TEXT PRIMARY KEY, warn_date TEXT)")

    # Migrations for databases created by the earlier version.
    _ensure_column("referrals", "trial_reward_given", "INTEGER DEFAULT 0")
    _ensure_column("orders", "extend_key", "TEXT")
    _ensure_column("orders", "amount", "TEXT")
    _ensure_column("orders", "status", "TEXT DEFAULT 'pending'")
    _ensure_column("orders", "created_at", "INTEGER")
    _ensure_column("orders", "updated_at", "INTEGER")
    try:
        db_write("CREATE UNIQUE INDEX IF NOT EXISTS idx_subs_key ON subscriptions(key)")
    except sqlite3.IntegrityError:
        logger.warning("Duplicate subscription keys found; unique index not created")
    db_write("CREATE INDEX IF NOT EXISTS idx_subs_user ON subscriptions(user_id)")


def now_ts() -> int:
    return int(time.time())


def ms_to_date(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, MOSCOW).strftime("%d.%m.%Y")


# users / subscriptions / trials ---------------------------------------
def db_touch_user(uid: int) -> bool:
    """Register the user; True if this is the first time we see them."""
    rowcount, _ = db_write("INSERT OR IGNORE INTO users (user_id, created_at) VALUES (?, ?)", (uid, now_ts()))
    return rowcount == 1


def db_user_exists(uid: int) -> bool:
    return db_read("SELECT 1 FROM users WHERE user_id = ?", (uid,), one=True) is not None


def db_save_sub(uid: int, plan: str, expire: str, key: str, sub_link: str) -> None:
    db_write(
        "INSERT OR IGNORE INTO subscriptions (user_id, plan, expire, key, sub_link) VALUES (?, ?, ?, ?, ?)",
        (uid, plan, expire, key, sub_link),
    )


def db_get_subs(uid: int):
    rows = db_read("SELECT plan, expire, key, sub_link FROM subscriptions WHERE user_id = ? ORDER BY rowid", (uid,))
    return [{"plan": r[0], "expire": r[1], "key": r[2], "sub_link": r[3]} for r in rows]


def db_update_sub(key: str, new_expire: str, new_plan: "str | None" = None) -> None:
    if new_plan:
        db_write("UPDATE subscriptions SET expire = ?, plan = ? WHERE key = ?", (new_expire, new_plan, key))
    else:
        db_write("UPDATE subscriptions SET expire = ? WHERE key = ?", (new_expire, key))


def db_user_owns_key(uid: int, key: str) -> bool:
    return db_read("SELECT 1 FROM subscriptions WHERE user_id = ? AND key = ?", (uid, key), one=True) is not None


def db_check_trial(uid: int) -> bool:
    return db_read("SELECT 1 FROM trials WHERE user_id = ?", (uid,), one=True) is not None


def db_claim_trial(uid: int) -> bool:
    rowcount, _ = db_write("INSERT OR IGNORE INTO trials (user_id) VALUES (?)", (uid,))
    return rowcount == 1


# referrals ------------------------------------------------------------
def db_register_ref(uid: int, inviter: int) -> bool:
    if uid == inviter or not db_user_exists(inviter):
        return False
    rowcount, _ = db_write("INSERT OR IGNORE INTO referrals (user_id, inviter_id) VALUES (?, ?)", (uid, inviter))
    return rowcount == 1


def db_get_inviter(uid: int):
    row = db_read("SELECT inviter_id FROM referrals WHERE user_id = ?", (uid,), one=True)
    return row[0] if row else None


def db_check_ref_rewarded(uid: int) -> bool:
    row = db_read("SELECT reward_given FROM referrals WHERE user_id = ?", (uid,), one=True)
    return bool(row and row[0] == 1)


def db_mark_ref_rewarded(uid: int) -> None:
    db_write("UPDATE referrals SET reward_given = 1 WHERE user_id = ?", (uid,))


def db_get_ref_count(inviter: int) -> int:
    row = db_read("SELECT COUNT(*) FROM referrals WHERE inviter_id = ?", (inviter,), one=True)
    return row[0] if row else 0


def db_claim_trial_reward(uid: int, inviter: int) -> bool:
    """Atomically claim the 'friend started a trial' reward, respecting the per-inviter cap."""
    given = db_read(
        "SELECT COUNT(*) FROM referrals WHERE inviter_id = ? AND trial_reward_given = 1", (inviter,), one=True
    )[0]
    if given >= REF_TRIAL_BONUS_CAP:
        return False
    rowcount, _ = db_write(
        "UPDATE referrals SET trial_reward_given = 1 WHERE user_id = ? AND trial_reward_given = 0", (uid,)
    )
    return rowcount == 1


def db_release_trial_reward(uid: int) -> None:
    db_write("UPDATE referrals SET trial_reward_given = 0 WHERE user_id = ?", (uid,))


# orders ---------------------------------------------------------------
def db_create_order(uid: int, plan_name: str, days: int, amount: str, extend_key: "str | None") -> int:
    ts = now_ts()
    _, inv_id = db_write(
        """INSERT INTO orders (user_id, plan_name, days, amount, extend_key, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
        (uid, plan_name, days, amount, extend_key, ts, ts),
    )
    return inv_id


def db_get_order(inv_id: int):
    row = db_read(
        "SELECT inv_id, user_id, plan_name, days, amount, extend_key, status FROM orders WHERE inv_id = ?",
        (inv_id,),
        one=True,
    )
    if not row:
        return None
    return {
        "inv_id": row[0], "user_id": row[1], "plan": row[2], "days": row[3],
        "amount": row[4], "extend_key": row[5], "status": row[6] or "pending",
    }


def db_claim_order(inv_id: int) -> bool:
    """pending/failed (or a stale 'processing') → processing. True if this caller owns the order now."""
    ts = now_ts()
    rowcount, _ = db_write(
        """UPDATE orders SET status = 'processing', updated_at = ?
           WHERE inv_id = ? AND (status IN ('pending', 'failed')
                                 OR (status = 'processing' AND updated_at < ?))""",
        (ts, inv_id, ts - STALE_PROCESSING_SECONDS),
    )
    return rowcount == 1


def db_set_order_status(inv_id: int, status: str) -> None:
    db_write("UPDATE orders SET status = ?, updated_at = ? WHERE inv_id = ?", (status, now_ts(), inv_id))


# ─── MIDDLEWARE API CLIENT ─────────────────────────────────────────────
class ApiError(Exception):
    pass


_SSL_CTX = ssl.create_default_context(cafile=API_CA_PATH)  # full verification, always


async def _api_post(path: str, payload: dict) -> dict:
    headers = {"X-Api-Token": API_TOKEN}
    timeout = aiohttp.ClientTimeout(total=15)
    last_error = "unknown"
    for attempt in range(3):
        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(
                    f"{API_BASE_URL}{path}", json=payload, headers=headers, ssl=_SSL_CTX
                ) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        if data.get("ok"):
                            return data
                        raise ApiError("api_not_ok")
                    if 400 <= resp.status < 500:
                        raise ApiError(f"api_rejected_{resp.status}")  # client error: retrying will not help
                    last_error = f"http_{resp.status}"
        except ApiError:
            raise
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            last_error = type(exc).__name__
        await asyncio.sleep(2 ** attempt)  # safe to retry: the API is idempotent per op_id
    raise ApiError(last_error)


async def api_create(days: int, op_id: str) -> dict:
    data = await _api_post("/create-key", {"days": days, "op_id": op_id})
    if not (data.get("key") and data.get("sub_link") and data.get("expiry")):
        raise ApiError("malformed_create_response")
    return data


async def api_extend(key: str, days: int, op_id: str) -> int:
    data = await _api_post("/extend-subscription", {"key": key, "days": days, "op_id": op_id})
    if not data.get("new_expiry"):
        raise ApiError("malformed_extend_response")
    return int(data["new_expiry"])


# ─── NOTIFICATIONS ─────────────────────────────────────────────────────
async def notify_user(chat_id: int, text: str, markdown: bool = True) -> bool:
    try:
        await bot_app.bot.send_message(chat_id=chat_id, text=text, parse_mode="Markdown" if markdown else None)
        return True
    except Exception as exc:  # user blocked the bot, etc. – never let this break payment handling
        logger.warning("Could not notify %s: %s", chat_id, type(exc).__name__)
        return False


async def notify_admin(text: str) -> None:
    await notify_user(ADMIN_ID, f"🚨 {text}", markdown=False)


# ─── ROBOKASSA ─────────────────────────────────────────────────────────
def robo_sign(*parts: str) -> str:
    return hashlib.new(ROBO_HASH, ":".join(parts).encode()).hexdigest()


def get_payment_link(inv_id: int, amount: str, user_id: int) -> str:
    signature = robo_sign(ROBO_LOGIN, amount, str(inv_id), ROBO_PASS1, f"Shp_user_id={user_id}")
    query = urllib.parse.urlencode(
        {
            "MerchantLogin": ROBO_LOGIN,
            "OutSum": amount,
            "InvId": inv_id,
            "Description": "VPN_Subscription",
            "SignatureValue": signature,
            "IsTest": IS_TEST,
            "Shp_user_id": user_id,
            "SuccessURL": f"https://t.me/{BOT_USERNAME}?start=pay_ok",
        }
    )
    return f"https://auth.robokassa.ru/Merchant/Index.aspx?{query}"


async def grant_bonus_days(user_id: int, days: int, op_id: str) -> str:
    """Add bonus days to the user's latest subscription (or issue a fresh key). Returns the new expiry date."""
    subs = db_get_subs(user_id)
    if subs:
        key = subs[-1]["key"]
        expire = ms_to_date(await api_extend(key, days, f"{op_id}-e"))
        db_update_sub(key, expire)
        return expire
    created = await api_create(days, f"{op_id}-c")
    expire = ms_to_date(created["expiry"])
    db_save_sub(user_id, "🎁 Bonus", expire, created["key"], created["sub_link"])
    return expire


async def reward_inviter_for_payment(user_id: int) -> None:
    inviter = db_get_inviter(user_id)
    if not inviter or db_check_ref_rewarded(user_id):
        return
    expire = await grant_bonus_days(inviter, REF_PAID_BONUS_DAYS, f"refpay-{user_id}")
    db_mark_ref_rewarded(user_id)  # only after the reward really succeeded
    await notify_user(
        inviter,
        f"🎁 Your referred friend paid for a subscription!\nYou received *+{REF_PAID_BONUS_DAYS} bonus days*. "
        f"New expiry date: *{expire}*",
    )


async def reward_inviter_for_trial(user_id: int) -> None:
    inviter = db_get_inviter(user_id)
    if not inviter or not db_claim_trial_reward(user_id, inviter):
        return
    try:
        expire = await grant_bonus_days(inviter, REF_TRIAL_BONUS_DAYS, f"reftrial-{user_id}")
    except Exception:
        db_release_trial_reward(user_id)
        raise
    await notify_user(
        inviter,
        f"🎁 A friend joined via your link!\nYou received *+{REF_TRIAL_BONUS_DAYS} bonus days*. "
        f"New expiry date: *{expire}*",
    )


async def fulfil_order(order: dict) -> str:
    """Deliver what was paid for. Idempotent per order (op_id = order-<inv_id>). Returns the user message."""
    op_id = f"order-{order['inv_id']}"
    if order["extend_key"]:
        expire = ms_to_date(await api_extend(order["extend_key"], order["days"], op_id))
        db_update_sub(order["extend_key"], expire, new_plan=order["plan"])
        return f"✅ *Subscription Extended!*\nUpdated Plan: *{order['plan']}*\nNew Expiry: *{expire}*"
    created = await api_create(order["days"], op_id)
    expire = ms_to_date(created["expiry"])
    db_save_sub(order["user_id"], order["plan"], expire, created["key"], created["sub_link"])
    return (
        f"🎉 *Payment Successful!*\nPlan: *{order['plan']}*\nExpires: *{expire}*\n"
        "Your key has been added to your account (🖥 Manage Subscription)."
    )


def _text(text: str, status: int = 200) -> web.Response:
    return web.Response(text=text, status=status, content_type="text/plain")


async def robokassa_result(request: web.Request) -> web.Response:
    try:
        data = await request.post()
    except Exception:
        return _text("bad request", 400)

    out_sum = str(data.get("OutSum", ""))
    inv_raw = str(data.get("InvId", ""))
    uid_raw = str(data.get("Shp_user_id", ""))
    signature = str(data.get("SignatureValue", ""))
    if not (out_sum and signature and inv_raw.isdigit() and uid_raw.isdigit()):
        return _text("bad request", 400)

    # 1) authenticity
    expected = robo_sign(out_sum, inv_raw, ROBO_PASS2, f"Shp_user_id={uid_raw}")
    if not hmac.compare_digest(expected.lower(), signature.lower()):
        logger.warning("Robokassa callback with invalid signature (InvId=%s)", inv_raw)
        return _text("bad signature", 400)

    inv_id, user_id = int(inv_raw), int(uid_raw)

    # 2) the order must exist, belong to this user and match the amount we asked for
    order = db_get_order(inv_id)
    if not order or order["user_id"] != user_id:
        logger.error("Callback for unknown/mismatched order %s", inv_id)
        await notify_admin(f"Robokassa callback for unknown or mismatched order {inv_id} (user {user_id})")
        return _text("order mismatch", 400)
    try:
        if Decimal(out_sum) != Decimal(order["amount"]):
            raise ValueError("amount mismatch")
    except (InvalidOperation, TypeError, ValueError):
        logger.error("Amount mismatch on order %s: paid=%s expected=%s", inv_id, out_sum, order["amount"])
        await notify_admin(f"Amount mismatch on order {inv_id}: paid {out_sum}, expected {order['amount']}")
        return _text("amount mismatch", 400)

    # 3) exactly-once processing
    if order["status"] == "paid":
        return _text(f"OK{inv_id}")
    if not db_claim_order(inv_id):
        current = db_get_order(inv_id)
        if current and current["status"] == "paid":
            return _text(f"OK{inv_id}")
        return _text("busy", 503)  # another callback is being processed; Robokassa will retry

    try:
        message = await fulfil_order(order)
    except Exception as exc:
        db_set_order_status(inv_id, "failed")  # the next Robokassa retry may claim it again
        logger.error("Fulfilment failed for order %s: %s", inv_id, exc)
        await notify_admin(f"Fulfilment FAILED for paid order {inv_id} (user {user_id}): {exc}. Robokassa will retry.")
        return _text("error", 500)

    db_set_order_status(inv_id, "paid")

    # Everything below is best-effort and can never turn a paid order into an error.
    await notify_user(user_id, message)
    try:
        await reward_inviter_for_payment(user_id)
    except Exception as exc:
        logger.error("Referral reward failed for user %s: %s", user_id, exc)
        await notify_admin(f"Referral reward failed for user {user_id}: {exc}")
    return _text(f"OK{inv_id}")


def build_web_app() -> web.Application:
    app = web.Application(client_max_size=16 * 1024)
    app.router.add_post("/robokassa/result/", robokassa_result)
    return app


# ─── EXPIRATION REMINDERS ──────────────────────────────────────────────
async def check_expiring_subs_task(app: Application) -> None:
    while True:
        try:
            now = datetime.now(MOSCOW)
            if 9 <= now.hour < 22:  # no night-time pings
                tomorrow = (now + timedelta(days=1)).strftime("%d.%m.%Y")
                rows = db_read("SELECT user_id, plan, key FROM subscriptions WHERE expire = ?", (tomorrow,))
                for uid, plan, key in rows:
                    if db_read("SELECT 1 FROM warnings WHERE key = ? AND warn_date = ?", (key, tomorrow), one=True):
                        continue
                    sent = await notify_user(
                        uid,
                        f"⏳ *Reminder!*\n\nYour subscription *{plan}* expires tomorrow ({tomorrow}).\n"
                        "Please extend it via '🖥 Manage Subscription' to stay connected!",
                    )
                    if sent:
                        db_write("INSERT OR REPLACE INTO warnings VALUES (?, ?)", (key, tomorrow))
        except Exception as exc:
            logger.error("Expiration checker loop error: %s", exc)
        await asyncio.sleep(3600)


# ─── BOT UI ────────────────────────────────────────────────────────────
def main_keyboard():
    rows = [
        [InlineKeyboardButton("🖥 Manage Subscription", callback_data="subscription")],
        [InlineKeyboardButton("❓ About Locis VPN", callback_data="about_locis")],
        [InlineKeyboardButton("👥 Referral Program", callback_data="referral")],
        [InlineKeyboardButton("📢 Telegram Channel", url=CHANNEL_URL)],
        [InlineKeyboardButton("📖 Setup Guide", callback_data="manual")],
    ]
    if TERMS_URL:
        rows.append([InlineKeyboardButton("📜 Terms of Service", url=TERMS_URL)])
    return rows


BACK_BUTTON = [InlineKeyboardButton("⬅️ Back", callback_data="menu")]


async def check_user_sub(user_id: int, bot) -> bool:
    try:
        member = await bot.get_chat_member(chat_id=CHANNEL_ID, user_id=user_id)
        return member.status in ("creator", "administrator", "member")
    except Exception as exc:
        logger.error("Channel subscription check error: %s", type(exc).__name__)
        return False


async def ensure_subscribed(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    if await check_user_sub(update.effective_user.id, context.bot):
        return True
    caption = (
        "⚠️ *Please subscribe to our Telegram channel to use this bot!*\n\n"
        f"Join [our channel]({CHANNEL_URL}) and click *«✅ I Subscribed»*."
    )
    kb = InlineKeyboardMarkup(
        [
            [InlineKeyboardButton("📢 Join Channel", url=CHANNEL_URL)],
            [InlineKeyboardButton("✅ I Subscribed", callback_data="check_sub")],
        ]
    )
    if update.callback_query:
        await update.callback_query.answer("❌ Please subscribe first!", show_alert=True)
        try:
            await update.callback_query.edit_message_caption(caption=caption, parse_mode="Markdown", reply_markup=kb)
        except BadRequest:
            pass
    elif update.message:
        await update.message.reply_photo(
            photo=FILE_ID_MAIN or PHOTO_MAIN, caption=caption, parse_mode="Markdown", reply_markup=kb
        )
    return False


async def render(update: Update, text: str, keyboard) -> None:
    markup = InlineKeyboardMarkup(keyboard)
    query = update.callback_query
    if query:
        try:
            await query.edit_message_caption(caption=text, parse_mode="Markdown", reply_markup=markup)
        except BadRequest as exc:
            if "not modified" not in str(exc).lower():
                await query.message.reply_text(text, parse_mode="Markdown", reply_markup=markup)
    else:
        await update.message.reply_text(text, parse_mode="Markdown", reply_markup=markup)


async def send_main_menu(update: Update) -> None:
    global FILE_ID_MAIN
    target = update.message or update.callback_query.message
    msg = await target.reply_photo(
        photo=FILE_ID_MAIN or PHOTO_MAIN,
        caption=WELCOME_CAPTION,
        parse_mode="Markdown",
        reply_markup=InlineKeyboardMarkup(main_keyboard()),
    )
    if not FILE_ID_MAIN and msg.photo:
        FILE_ID_MAIN = msg.photo[-1].file_id


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    uid = update.effective_user.id
    is_new = db_touch_user(uid)
    # Referral deep link: only for brand-new users, never self-referral, inviter must be a known user.
    if is_new and context.args:
        match = re.fullmatch(r"ref_(\d{1,15})", context.args[0])
        if match:
            db_register_ref(uid, int(match.group(1)))
    if not await ensure_subscribed(update, context):
        return
    await send_main_menu(update)


def _sub_line(i: int, sub: dict) -> str:
    try:
        active = datetime.strptime(sub["expire"], "%d.%m.%Y").date() >= datetime.now(MOSCOW).date()
    except (ValueError, TypeError):
        active = False
    status = "🟢 active" if active else "🔴 expired"
    return f"*#{i}* {sub['plan']} — until *{sub['expire']}* ({status})\n`{sub['sub_link']}`"


def _plans_keyboard(target: str):
    rows = [
        [InlineKeyboardButton(f"{p['label']} — {p['price']} ₽", callback_data=f"buy:{pk}:{target}")]
        for pk, p in PLANS.items()
    ]
    rows.append(BACK_BUTTON)
    return rows


async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    data = query.data or ""
    uid = update.effective_user.id
    db_touch_user(uid)

    if not await ensure_subscribed(update, context):
        return
    await query.answer()

    if data in ("check_sub", "menu"):
        await send_main_menu(update)

    elif data == "subscription":
        subs = db_get_subs(uid)
        text = "🖥 *Your subscriptions*\n\n" + ("\n\n".join(_sub_line(i, s) for i, s in enumerate(subs, 1)) if subs else "You have no subscriptions yet.")
        kb = [[InlineKeyboardButton(f"🔄 Extend #{i}", callback_data=f"ext:{s['key']}")] for i, s in enumerate(subs[:5], 1)]
        kb.append([InlineKeyboardButton("🛒 New subscription", callback_data="plans:new")])
        if not db_check_trial(uid):
            kb.append([InlineKeyboardButton(f"🎁 Free {TRIAL_DAYS}-day trial", callback_data="trial")])
        kb.append(BACK_BUTTON)
        await render(update, text, kb)

    elif data == "plans:new":
        await render(update, "Choose a plan:", _plans_keyboard("new"))

    elif (m := re.fullmatch(r"ext:([a-f0-9]{32})", data)):
        if not db_user_owns_key(uid, m.group(1)):
            await query.answer("Subscription not found.", show_alert=True)
            return
        await render(update, "Choose a plan to extend with:", _plans_keyboard(m.group(1)))

    elif (m := re.fullmatch(r"buy:(plan_1m|plan_3m|plan_1y):(new|[a-f0-9]{32})", data)):
        plan = PLANS[m.group(1)]
        extend_key = None if m.group(2) == "new" else m.group(2)
        if extend_key and not db_user_owns_key(uid, extend_key):  # ownership check, never trust callback data
            await query.answer("Subscription not found.", show_alert=True)
            return
        amount = format(plan["price"], "f")
        inv_id = db_create_order(uid, plan["label"], plan["days"], amount, extend_key)
        kb = [[InlineKeyboardButton("💳 Pay", url=get_payment_link(inv_id, amount, uid))], BACK_BUTTON]
        await render(update, f"Order *#{inv_id}*: {plan['label']} — *{amount} ₽*\nPress the button to pay 👇", kb)

    elif data == "trial":
        if db_check_trial(uid):
            await query.answer("You have already used the trial.", show_alert=True)
            return
        try:
            created = await api_create(TRIAL_DAYS, f"trial-{uid}")  # idempotent: double clicks yield the same key
        except ApiError as exc:
            logger.error("Trial creation failed for %s: %s", uid, exc)
            await render(update, "⚠️ Could not create the trial right now. Please try again later.", [BACK_BUTTON])
            return
        if not db_claim_trial(uid):
            await query.answer("You have already used the trial.", show_alert=True)
            return
        expire = ms_to_date(created["expiry"])
        db_save_sub(uid, "🎁 Trial", expire, created["key"], created["sub_link"])
        await render(update, f"🎁 *Trial activated until {expire}*\n\n`{created['sub_link']}`", [BACK_BUTTON])
        try:
            await reward_inviter_for_trial(uid)
        except Exception as exc:
            logger.error("Trial referral reward failed for %s: %s", uid, exc)

    elif data == "referral":
        link = f"https://t.me/{BOT_USERNAME}?start=ref_{uid}"
        text = (
            "👥 *Referral program*\n\n"
            f"Invite friends and get *+{REF_TRIAL_BONUS_DAYS} days* when they activate a trial "
            f"(up to {REF_TRIAL_BONUS_CAP} friends) and *+{REF_PAID_BONUS_DAYS} days* after their first payment.\n\n"
            f"Your link:\n`{link}`\n\nFriends invited: *{db_get_ref_count(uid)}*"
        )
        await render(update, text, [BACK_BUTTON])

    elif data == "about_locis":
        await render(update, "❓ *Locis VPN*\n\nFast, private access built on VLESS + REALITY.", [BACK_BUTTON])

    elif data == "manual":
        kb = [[InlineKeyboardButton(f"📲 Happ for {name}", url=url)] for name, url in HAPP_LINKS.items()]
        kb.append(BACK_BUTTON)
        await render(update, "📖 *Setup guide*\n\n1. Install Happ for your platform.\n2. Open your subscription link in Happ.\n3. Connect.", kb)


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.error("Unhandled error: %s", context.error, exc_info=context.error)


# ─── ENTRY POINT ───────────────────────────────────────────────────────
async def main() -> None:
    global bot_app
    init_db()

    bot_app = Application.builder().token(BOT_TOKEN).request(HTTPXRequest(read_timeout=30, write_timeout=30)).build()
    bot_app.add_handler(CommandHandler("start", start))
    bot_app.add_handler(CallbackQueryHandler(on_callback))
    bot_app.add_error_handler(on_error)

    await bot_app.initialize()
    await bot_app.start()
    await bot_app.updater.start_polling(drop_pending_updates=True)

    runner = web.AppRunner(build_web_app())
    await runner.setup()
    await web.TCPSite(runner, WEBHOOK_HOST, WEBHOOK_PORT).start()
    reminder_task = asyncio.create_task(check_expiring_subs_task(bot_app))
    logger.info("Bot and webhook service started (webhook on %s:%s).", WEBHOOK_HOST, WEBHOOK_PORT)

    try:
        await asyncio.Event().wait()
    finally:
        reminder_task.cancel()
        await bot_app.updater.stop()
        await bot_app.stop()
        await bot_app.shutdown()
        await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
