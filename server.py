#!/usr/bin/env python3
"""墓志铭后端 v3.6：持久存储 + 分层摘要 + 从摘要生成 + 邮箱注册登录 + 提醒/托付邮件。
只监听 127.0.0.1:8000，由 nginx 反代 /api/。
数据：SQLite /var/lib/muzhiming/muzhiming.db。
  users 用户（email 唯一、pbkdf2 密码哈希），sessions 登录 token（30 天，滑动续期），
  entries 日记原文（按 user_id 隔离），summaries 周/月/年摘要（按 user_id 隔离），
  settings 托付设置（每用户一份），reminder_state 提醒进度（最后活跃日/已发到第几封/是否已寄出），
  sent_mails 已发邮件记录（提醒/墓志铭，simulated=1 为模拟时间测试发出）。
密钥只存在服务端文件里，绝不发给浏览器。
模型：AMD DeepSeek-V4-Flash。
v3.5：定时摘要（POST /api/summarize/run-scheduled，需 X-Cron-Secret）：
  每周一 00:00 UTC 与每月 1 日 00:00 UTC 由服务器定时器调用，给所有用户补齐缺失的摘要，
  像企业微信每周总结一样固定时间出周记/月记；年记随每月任务自动补齐。
v3.6：摘要完全自动生成，前端手动“生成摘要”按钮已去掉；定时任务用户随机错开时间
  （顺序打乱、每人之间随机停 0-120 秒）；只对已结束的周期生成摘要，未结束的周/月/年
  不生成，避免一份不完整摘要占位；墓志铭/人生回顾生成时不再触发摘要补生成，
  直接用已有摘要 + 重要日记原文取材，无摘要时只用日记原文（新用户日记本来就没几篇）。

接口（除 /health 与注册登录外，其余均需 Authorization: Bearer <token>）：
  POST   /api/send-code {email}          -> {ok:true}（6 位验证码，10 分钟有效，60 秒内不重发；Resend 发件）
  POST   /api/register {email, password, code} -> {user:{id,email}, token}（201，需验证码；可附 confirm_password 二次确认）
  POST   /api/forgot-password {email}    -> {ok:true}（发找回密码验证码，需该邮箱已注册）
  POST   /api/reset-password {email, code, new_password} -> {ok:true}（验证码通过后重置密码并注销全部登录）
  POST   /api/change-password {current_password, new_password} -> {ok:true}（登录状态下改密码，需验旧密码；可附 confirm_password）
  POST   /api/login    {email, password} -> {user:{id,email}, token}
  POST   /api/logout                     -> {ok:true}
  GET    /api/me                         -> {user:{id,email}}
  GET    /api/entries                    -> {entries:[{id,date,title,body,mood}]}
  POST   /api/entries {date,title,body,mood} -> {entry}
  PUT    /api/entries/<id> {...}        -> {entry}
  DELETE /api/entries/<id>              -> {ok:true}
  GET    /api/summaries                 -> {summaries:[{period,key,content,source_count,updated_at}]}
  POST   /api/summarize {period:"auto"} 或 {period:"week"|"month"|"year", key:"..."} -> {done:[...]}
  POST   /api/epitaph {name, style, kind}              -> 从库里摘要+重要日记取材
  POST   /api/epitaph {name, style, kind, diaries:[...]} -> 老做法：直接用给的日记
  GET    /api/settings                   -> {settings:{name,birth,email,recipient,d1,d2,d3}}
  PUT    /api/settings {name,birth,email,recipient,d1,d2,d3} -> {settings}
  POST   /api/reminders/send {kind:"reminder",stage:1|2|3,now?} 或 {kind:"final",now?}
         -> {ok:true, sent:{to,subject}}（模拟时间测试发真实邮件；now 缺省为今天；不改动真实提醒进度）
  POST   /api/reminders/run-daily        -> {checked:N, sent:[...]}（需 X-Cron-Secret，供服务器每日定时任务调用）
  管理员（独立密码，首次在管理页设置，哈希只存服务端文件）：
  GET    /api/admin/status                 -> {setup_required:bool}
  POST   /api/admin/setup {password, confirm_password} -> {ok:true}（仅未设置时可用）
  POST   /api/admin/login {password}       -> {token}（12 小时有效；同一 IP 15 分钟内 5 次失败锁住）
  POST   /api/admin/logout                 -> {ok:true}
  GET    /api/admin/users                  -> {users:[{id,email,created_at,disabled,entries,last_active}]}
  POST   /api/admin/users/<id>/disable    -> {ok:true}（封禁并注销该用户全部登录）
  POST   /api/admin/users/<id>/enable     -> {ok:true}
  POST   /api/admin/users/<id>/reset-password {new_password} -> {ok:true}
  POST   /api/admin/users/<id>/delete     -> {ok:true}（删用户及全部日记/摘要/设置/记录）
"""
import calendar
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY_FILE = "/root/.config/amd/api_key"
RESEND_KEY_FILE = "/root/.config/resend/api_key"
RESEND_FROM = "noreply@bigcivet.com"
RESEND_API = "https://api.resend.com/emails"
CRON_SECRET_FILE = "/root/.config/muzhiming/cron_secret"
ADMIN_HASH_FILE = "/root/.config/muzhiming/admin_password_hash"
ADMIN_TOKEN_HOURS = 12
ADMIN_LOGIN_MAX_FAIL = 5
ADMIN_LOGIN_WINDOW_SECONDS = 900  # 15 分钟
# 管理员 token 只放内存（服务重启即失效，需重新登录），不进数据库。
_admin_tokens = {}  # token -> expires_at iso
_admin_tokens_lock = threading.Lock()
_admin_login_failures = {}  # ip -> [timestamps]
_admin_login_lock = threading.Lock()
_admin_setup_lock = threading.Lock()
CODE_TTL_MINUTES = 10
CODE_RESEND_SECONDS = 60
# 验证码发送限流：防有人拿接口刷验证码烧掉 Resend 额度。
# 只靠“同一邮箱 60 秒一次”不够——攻击者可换无数个邮箱刷。
# 这里再加两道：每个 IP 每小时最多 5 次，全局每小时最多 30 次。
_code_send_log = []  # [(timestamp, ip)]
_code_send_lock = threading.Lock()
IP_SEND_LIMIT = 5
GLOBAL_SEND_LIMIT = 30
SEND_WINDOW_SECONDS = 3600


def check_send_rate_limit(client_ip):
    """验证码发送限流。超限返回错误字符串，未超限返回 None 并记一次。"""
    now = time.time()
    with _code_send_lock:
        _code_send_log[:] = [(t, ip) for (t, ip) in _code_send_log
                             if now - t < SEND_WINDOW_SECONDS]
        ip_count = sum(1 for (t, ip) in _code_send_log if ip == client_ip)
        if ip_count >= IP_SEND_LIMIT:
            return "too many requests from this ip"
        if len(_code_send_log) >= GLOBAL_SEND_LIMIT:
            return "too many requests"
        _code_send_log.append((now, client_ip))
    return None


def get_client_ip(headers, handler):
    """取真实客户端 IP：优先 Cloudflare 的 CF-Connecting-IP（Cloudflare 会重写，
    无法伪造）；直连（不经 Cloudflare）时用 nginx 传的 X-Real-IP。"""
    ip = (headers.get("CF-Connecting-IP") or "").strip()
    if ip:
        return ip.split(",")[0].strip()
    ip = (headers.get("X-Real-IP") or "").strip()
    if ip:
        return ip.split(",")[0].strip()
    try:
        return handler.client_address[0]
    except Exception:
        return "unknown"
DB_PATH = "/var/lib/muzhiming/muzhiming.db"
API_URL = "https://developer.amd.com.cn/radeon/api/v1/chat/completions"
MODEL = "DeepSeek-V4-Flash"
MAX_BODY = 200_000
MAX_CONTEXT_CHARS = 8_000
SESSION_DAYS = 30
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DISPOSABLE_FILE = "/var/lib/muzhiming/disposable_domains.txt"
# 兜底：临时邮箱域名文件缺失时用的常见临时邮箱
DISPOSABLE_FALLBACK = {
    "10minutemail.com", "10minutemail.net", "guerrillamail.com",
    "guerrillamail.net", "guerrillamail.org", "tempmail.com",
    "temp-mail.org", "mailinator.com", "mailinator.net",
    "throwawaymail.com", "trashmail.com", "trash-mail.com",
    "yopmail.com", "yopmail.fr", "yopmail.net", "sharklasers.com",
    "getnada.com", "tempail.com", "dispostable.com", "maildrop.cc",
    "fakeinbox.com", "mailnesia.com", "mintemail.com", "mytemp.email",
    "tempinbox.com", "emailondeck.com", "mohmal.com", "temp-mail.io",
    "tmail.com", "33mail.com", "mailcatch.com", "jetable.org",
    "spamgourmet.com", "bugmenot.com", "deadaddress.com",
    "mailexpire.com", "mytrashmail.com", "temporarymail.com",
    "tempemail.com", "tempmailaddress.com", "guerrillamailblock.com",
}


def load_disposable_domains():
    try:
        with open(DISPOSABLE_FILE) as f:
            return {ln.strip().lower() for ln in f
                    if ln.strip() and not ln.startswith("#")}
    except Exception:
        return set(DISPOSABLE_FALLBACK)


DISPOSABLE_DOMAINS = load_disposable_domains()


def password_strength(password):
    """密码强度：0-6 分。弱 0-2，中 3-4，强 5-6。"""
    pw = password or ""
    score = 0
    if len(pw) >= 8:
        score += 1
    if len(pw) >= 12:
        score += 1
    if any(c.isupper() for c in pw):
        score += 1
    if any(c.islower() for c in pw):
        score += 1
    if any(c.isdigit() for c in pw):
        score += 1
    if any(not c.isalnum() for c in pw):
        score += 1
    if score <= 2:
        level = "weak"
    elif score <= 4:
        level = "medium"
    else:
        level = "strong"
    return score, level

STYLES = {
    "solemn": "庄重肃穆，像刻在石碑上的文字，克制、体面",
    "warm": "温情怀念，像家人轻声追忆，温暖、不煽情",
    "brief": "极简克制，50 字以内，只留最重要的一句",
}
STYLE_ALIASES = {"庄重": "solemn", "温情": "warm", "简洁": "brief"}

_db_lock = threading.Lock()
_summarize_lock = threading.Lock()


def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE,
        salt TEXT NOT NULL, password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL, expires_at TEXT NOT NULL)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS verification_codes(
        email TEXT PRIMARY KEY, code TEXT NOT NULL,
        expires_at TEXT NOT NULL, created_at TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS settings(
        user_id INTEGER PRIMARY KEY, name TEXT DEFAULT '',
        birth TEXT DEFAULT '', email TEXT DEFAULT '',
        recipient TEXT DEFAULT '', d1 INTEGER DEFAULT 30,
        d2 INTEGER DEFAULT 37, d3 INTEGER DEFAULT 44,
        updated_at TEXT DEFAULT '')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS reminder_state(
        user_id INTEGER PRIMARY KEY, last_active TEXT DEFAULT '',
        sent_stage INTEGER NOT NULL DEFAULT 0,
        finished INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT DEFAULT '')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sent_mails(
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        kind TEXT NOT NULL, stage INTEGER NOT NULL DEFAULT 0,
        to_email TEXT DEFAULT '', subject TEXT DEFAULT '',
        sent_at TEXT DEFAULT '', simulated INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS entries(
        id INTEGER PRIMARY KEY AUTOINCREMENT, date TEXT NOT NULL,
        title TEXT DEFAULT '', body TEXT DEFAULT '', mood TEXT DEFAULT '',
        created_at TEXT DEFAULT '', updated_at TEXT DEFAULT '')""")
    conn.execute("""CREATE TABLE IF NOT EXISTS summaries(
        period TEXT NOT NULL, key TEXT NOT NULL, content TEXT DEFAULT '',
        source_count INTEGER DEFAULT 0, updated_at TEXT DEFAULT '',
        PRIMARY KEY(period, key))""")
    # 迁移：entries 加 user_id
    cols = [r[1] for r in conn.execute("PRAGMA table_info(entries)")]
    if "user_id" not in cols:
        conn.execute("ALTER TABLE entries ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_entries_user ON entries(user_id, date)")
    # 迁移：summaries 主键改为 (user_id, period, key)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(summaries)")]
    if "user_id" not in cols:
        conn.execute("""CREATE TABLE summaries_new(
            user_id INTEGER NOT NULL DEFAULT 0, period TEXT NOT NULL,
            key TEXT NOT NULL, content TEXT DEFAULT '',
            source_count INTEGER DEFAULT 0, updated_at TEXT DEFAULT '',
            PRIMARY KEY(user_id, period, key))""")
        conn.execute("INSERT INTO summaries_new(user_id,period,key,content,source_count,updated_at)"
                     " SELECT 0,period,key,content,source_count,updated_at FROM summaries")
        conn.execute("DROP TABLE summaries")
        conn.execute("ALTER TABLE summaries_new RENAME TO summaries")
    # 迁移：users 加 disabled（管理员封禁）
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    if "disabled" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    return conn


CONN = db()


def now_iso():
    return datetime.now().isoformat(timespec="seconds")


def week_key(d):
    iso = d.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}"


def parse_date(s):
    try:
        return date.fromisoformat(str(s)[:10])
    except Exception:
        return None


# LLM 调用重试：429 限流、5xx 服务端错误、网络/超时属于 transient 失败，
# 自动重试消化掉；4xx（除 429）是请求或鉴权问题，重试也没用，直接失败。
_RETRYABLE_HTTP = {429, 500, 502, 503, 504}
_LLM_MAX_ATTEMPTS = 4  # 1 次首发 + 3 次重试


def _llm_error_retryable(e):
    if isinstance(e, urllib.error.HTTPError):
        return e.code in _RETRYABLE_HTTP
    if isinstance(e, urllib.error.URLError):
        return True
    if isinstance(e, (TimeoutError, ConnectionError)):
        return True
    return False


def call_llm(prompt, max_tokens=500):
    key = open(KEY_FILE).read().strip()
    body = json.dumps({
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": 0.8,
    }).encode()
    last_err = None
    for attempt in range(_LLM_MAX_ATTEMPTS):
        req = urllib.request.Request(API_URL, data=body, method="POST",
                                     headers={"Authorization": "Bearer " + key,
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                data = json.load(resp)
            return data["choices"][0]["message"]["content"].strip()
        except Exception as e:
            last_err = e
            if attempt == _LLM_MAX_ATTEMPTS - 1 or not _llm_error_retryable(e):
                raise
            time.sleep(2 ** attempt + random.uniform(0, 0.5))
    raise last_err


# ---------- 账号 ----------

def hash_password(password, salt_hex):
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                             bytes.fromhex(salt_hex), 600_000)
    return dk.hex()


def create_user(email, password):
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError("bad email")
    domain = email.rsplit("@", 1)[-1]
    if domain in DISPOSABLE_DOMAINS:
        raise ValueError("disposable email")
    if not password or len(password) < 8:
        raise ValueError("password too short")
    score, _ = password_strength(password)
    if score < 3:
        raise ValueError("password too weak")
    salt = secrets.token_hex(16)
    ph = hash_password(password, salt)
    with _db_lock:
        try:
            cur = CONN.execute(
                "INSERT INTO users(email,salt,password_hash,created_at)"
                " VALUES(?,?,?,?)", (email, salt, ph, now_iso()))
            CONN.commit()
        except sqlite3.IntegrityError:
            raise ValueError("email exists")
    return cur.lastrowid


def verify_user(email, password):
    email = (email or "").strip().lower()
    with _db_lock:
        row = CONN.execute(
            "SELECT id, salt, password_hash, disabled FROM users WHERE email=?",
            (email,)).fetchone()
    if row is None:
        return None
    if row["disabled"]:
        return None
    if not hmac.compare_digest(hash_password(password, row["salt"]),
                               row["password_hash"]):
        return None
    return row["id"]


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    exp = (datetime.now() + timedelta(days=SESSION_DAYS)).isoformat(timespec="seconds")
    with _db_lock:
        CONN.execute("INSERT INTO sessions(token,user_id,created_at,expires_at)"
                     " VALUES(?,?,?,?)", (token, user_id, now_iso(), exp))
        CONN.commit()
    return token


def auth_user(headers):
    auth = headers.get("Authorization") or ""
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    with _db_lock:
        row = CONN.execute(
            "SELECT s.user_id, s.expires_at, u.disabled FROM sessions s"
            " JOIN users u ON u.id = s.user_id WHERE s.token=?",
            (token,)).fetchone()
    if row is None:
        return None
    if row["disabled"]:
        return None
    if row["expires_at"] < now_iso():
        with _db_lock:
            CONN.execute("DELETE FROM sessions WHERE token=?", (token,))
            CONN.commit()
        return None
    # 滑动续期：每次有效访问延长 30 天
    exp = (datetime.now() + timedelta(days=SESSION_DAYS)).isoformat(timespec="seconds")
    with _db_lock:
        CONN.execute("UPDATE sessions SET expires_at=? WHERE token=?",
                     (exp, token))
        CONN.commit()
    return row["user_id"]


def delete_session(headers):
    auth = headers.get("Authorization") or ""
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
        if token:
            with _db_lock:
                CONN.execute("DELETE FROM sessions WHERE token=?", (token,))
                CONN.commit()


# ---------- 管理员 ----------

def admin_is_setup():
    return os.path.exists(ADMIN_HASH_FILE)


def _admin_write_hash(password):
    salt = secrets.token_hex(16)
    ph = hash_password(password, salt)
    fd = os.open(ADMIN_HASH_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("%s:%s" % (salt, ph)).encode())
    finally:
        os.close(fd)
    try:
        os.chmod(ADMIN_HASH_FILE, 0o600)
    except Exception:
        pass


def admin_verify(password):
    try:
        with open(ADMIN_HASH_FILE) as f:
            salt, ph = f.read().strip().split(":", 1)
    except Exception:
        return False
    return hmac.compare_digest(hash_password(password or "", salt), ph)


def _admin_token_create():
    token = secrets.token_urlsafe(32)
    exp = (datetime.now() + timedelta(hours=ADMIN_TOKEN_HOURS)).isoformat(timespec="seconds")
    with _admin_tokens_lock:
        _admin_tokens[token] = exp
        now = now_iso()
        for t in [t for t, e in _admin_tokens.items() if e < now]:
            del _admin_tokens[t]
    return token


def _admin_token_valid(headers):
    auth = headers.get("Authorization") or ""
    if not auth.startswith("Bearer "):
        return False
    token = auth[7:].strip()
    if not token:
        return False
    with _admin_tokens_lock:
        exp = _admin_tokens.get(token)
        if exp is None:
            return False
        if exp < now_iso():
            del _admin_tokens[token]
            return False
    return True


def _admin_token_revoke(headers):
    auth = headers.get("Authorization") or ""
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
        with _admin_tokens_lock:
            _admin_tokens.pop(token, None)


def _admin_login_allowed(client_ip):
    now = time.time()
    with _admin_login_lock:
        ts = [t for t in _admin_login_failures.get(client_ip, [])
              if now - t < ADMIN_LOGIN_WINDOW_SECONDS]
        _admin_login_failures[client_ip] = ts
        return len(ts) < ADMIN_LOGIN_MAX_FAIL


def _admin_login_failed(client_ip):
    with _admin_login_lock:
        _admin_login_failures.setdefault(client_ip, []).append(time.time())


def admin_list_users():
    with _db_lock:
        rows = CONN.execute(
            "SELECT u.id, u.email, u.created_at, u.disabled,"
            " (SELECT COUNT(*) FROM entries e WHERE e.user_id=u.id) AS entries,"
            " COALESCE((SELECT last_active FROM reminder_state r"
            " WHERE r.user_id=u.id), '') AS last_active"
            " FROM users u ORDER BY u.id").fetchall()
    return [dict(r) for r in rows]


def admin_set_disabled(user_id, disabled):
    with _db_lock:
        cur = CONN.execute("UPDATE users SET disabled=? WHERE id=?",
                           (1 if disabled else 0, user_id))
        if cur.rowcount == 0:
            raise ValueError("user not found")
        if disabled:
            CONN.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        CONN.commit()
    return True


def admin_reset_user_password(user_id, new_password):
    with _db_lock:
        row = CONN.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
    if row is None:
        raise ValueError("user not found")
    reset_password(row["email"], new_password)
    return True


def admin_delete_user(user_id):
    with _db_lock:
        row = CONN.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
        if row is None:
            raise ValueError("user not found")
        email = row["email"]
        CONN.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM verification_codes WHERE email=?", (email,))
        CONN.execute("DELETE FROM settings WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM reminder_state WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM sent_mails WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM entries WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM summaries WHERE user_id=?", (user_id,))
        CONN.execute("DELETE FROM users WHERE id=?", (user_id,))
        CONN.commit()
    return True


# ---------- 邮箱验证码 ----------

def send_verification_email(to_email, code):
    key = open(RESEND_KEY_FILE).read().strip()
    body = json.dumps({
        "from": RESEND_FROM,
        "to": [to_email],
        "subject": "墓志铭注册验证码",
        "text": "你的墓志铭注册验证码是 %s，10 分钟内有效，请勿告诉他人。" % code,
    }).encode()
    req = urllib.request.Request(RESEND_API, data=body, method="POST",
                                 headers={"Authorization": "Bearer " + key,
                                          "Content-Type": "application/json",
                                          "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()  # Resend 成功返回 200 JSON {"id": ...}
    return True


def request_verification_code(email):
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError("bad email")
    domain = email.rsplit("@", 1)[-1]
    if domain in DISPOSABLE_DOMAINS:
        raise ValueError("disposable email")
    now = datetime.now()
    with _db_lock:
        row = CONN.execute(
            "SELECT created_at FROM verification_codes WHERE email=?",
            (email,)).fetchone()
    if row is not None:
        last = datetime.fromisoformat(row["created_at"])
        if (now - last).total_seconds() < CODE_RESEND_SECONDS:
            raise ValueError("too soon")
    code = "%06d" % secrets.randbelow(1000000)
    exp = (now + timedelta(minutes=CODE_TTL_MINUTES)).isoformat(timespec="seconds")
    with _db_lock:
        CONN.execute(
            "INSERT INTO verification_codes(email,code,expires_at,created_at,attempts)"
            " VALUES(?,?,?,?,0) ON CONFLICT(email) DO UPDATE SET"
            " code=excluded.code, expires_at=excluded.expires_at,"
            " created_at=excluded.created_at, attempts=0",
            (email, code, exp, now_iso()))
        CONN.commit()
    send_verification_email(email, code)
    return True


def change_password(user_id, current_password, new_password, current_token=None):
    """登录状态下改密码：先验旧密码，再更新 salt 与密码哈希，并注销该用户除当前 session 外的全部登录。"""
    if not new_password or len(new_password) < 8:
        raise ValueError("password too short")
    score, _ = password_strength(new_password)
    if score < 3:
        raise ValueError("password too weak")
    with _db_lock:
        row = CONN.execute(
            "SELECT salt, password_hash FROM users WHERE id=?",
            (user_id,)).fetchone()
    if row is None:
        raise ValueError("user not found")
    if not hmac.compare_digest(hash_password(current_password or "", row["salt"]),
                               row["password_hash"]):
        raise ValueError("wrong current password")
    salt = secrets.token_hex(16)
    ph = hash_password(new_password, salt)
    with _db_lock:
        CONN.execute(
            "UPDATE users SET salt=?, password_hash=? WHERE id=?",
            (salt, ph, user_id))
        if current_token:
            CONN.execute(
                "DELETE FROM sessions WHERE user_id=? AND token!=?",
                (user_id, current_token))
        else:
            CONN.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        CONN.commit()
    return True


def reset_password(email, new_password):
    """重置密码：更新 salt 与密码哈希，并注销该用户全部登录 session。"""
    email = (email or "").strip().lower()
    if not new_password or len(new_password) < 8:
        raise ValueError("password too short")
    score, _ = password_strength(new_password)
    if score < 3:
        raise ValueError("password too weak")
    salt = secrets.token_hex(16)
    ph = hash_password(new_password, salt)
    with _db_lock:
        cur = CONN.execute(
            "UPDATE users SET salt=?, password_hash=? WHERE email=?",
            (salt, ph, email))
        if cur.rowcount == 0:
            raise ValueError("email not registered")
        CONN.execute(
            "DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE email=?)",
            (email,))
        CONN.commit()
    return True


def verify_code(email, code):
    email = (email or "").strip().lower()
    code = (code or "").strip()
    if not code:
        return False
    with _db_lock:
        row = CONN.execute(
            "SELECT code, expires_at, attempts FROM verification_codes"
            " WHERE email=?", (email,)).fetchone()
    if row is None:
        return False
    if row["attempts"] >= 5 or row["expires_at"] < now_iso():
        with _db_lock:
            CONN.execute("DELETE FROM verification_codes WHERE email=?", (email,))
            CONN.commit()
        return False
    if not hmac.compare_digest(row["code"], code):
        with _db_lock:
            CONN.execute("UPDATE verification_codes SET attempts=attempts+1"
                         " WHERE email=?", (email,))
            CONN.commit()
        return False
    with _db_lock:
        CONN.execute("DELETE FROM verification_codes WHERE email=?", (email,))
        CONN.commit()
    return True


# ---------- 托付设置与提醒邮件 ----------

def send_mail(to_email, subject, text):
    """经 Resend 发一封真实邮件。成功返回 True。
    Resend 报错时把它的 message 原文带出来（不要只剩 HTTPError），
    方便前端显示真实原因。"""
    key = open(RESEND_KEY_FILE).read().strip()
    body = json.dumps({
        "from": RESEND_FROM,
        "to": [to_email],
        "subject": subject,
        "text": text,
    }).encode()
    req = urllib.request.Request(RESEND_API, data=body, method="POST",
                                 headers={"Authorization": "Bearer " + key,
                                          "Content-Type": "application/json",
                                          "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()  # Resend 成功返回 200 JSON {"id": ...}
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read().decode(errors="replace"))
            msg = detail.get("message") or ""
        except Exception:
            msg = ""
        raise ValueError("resend %d: %s" % (e.code, msg or e.reason))
    return True


def get_settings(user_id):
    with _db_lock:
        row = CONN.execute(
            "SELECT name, birth, email, recipient, d1, d2, d3 FROM settings"
            " WHERE user_id=?", (user_id,)).fetchone()
    if row is None:
        return {"name": "", "birth": "", "email": "",
                "recipient": "", "d1": 30, "d2": 37, "d3": 44}
    return {"name": row["name"] or "", "birth": row["birth"] or "",
            "email": row["email"] or "", "recipient": row["recipient"] or "",
            "d1": row["d1"] or 30, "d2": row["d2"] or 37, "d3": row["d3"] or 44}


def save_settings(user_id, data):
    s = get_settings(user_id)
    for k in ("name", "birth", "email", "recipient"):
        if isinstance(data.get(k), str):
            s[k] = data[k].strip()
    for k in ("d1", "d2", "d3"):
        try:
            v = int(data.get(k))
            if 1 <= v <= 365:
                s[k] = v
        except Exception:
            pass
    if s["d1"] > s["d2"]:
        s["d2"] = s["d1"]
    if s["d2"] > s["d3"]:
        s["d3"] = s["d2"]
    with _db_lock:
        CONN.execute(
            "INSERT INTO settings(user_id,name,birth,email,recipient,d1,d2,d3,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET"
            " name=excluded.name, birth=excluded.birth, email=excluded.email,"
            " recipient=excluded.recipient, d1=excluded.d1, d2=excluded.d2,"
            " d3=excluded.d3, updated_at=excluded.updated_at",
            (user_id, s["name"], s["birth"], s["email"], s["recipient"],
             s["d1"], s["d2"], s["d3"], now_iso()))
        CONN.commit()
    return s


def touch_activity(user_id, activity_date=None):
    """用户活跃（写日记/登录）：更新最后活跃日；若正处提醒流程则清零重来。"""
    day = activity_date or date.today().isoformat()
    with _db_lock:
        row = CONN.execute(
            "SELECT last_active, sent_stage, finished FROM reminder_state"
            " WHERE user_id=?", (user_id,)).fetchone()
        if row is None:
            CONN.execute(
                "INSERT INTO reminder_state(user_id,last_active,sent_stage,finished,updated_at)"
                " VALUES(?,?,0,0,?)", (user_id, day, now_iso()))
        else:
            reset = 1 if (row["sent_stage"] or 0) > 0 or (row["finished"] or 0) else 0
            CONN.execute(
                "UPDATE reminder_state SET last_active=?,"
                " sent_stage=CASE WHEN ? THEN 0 ELSE sent_stage END,"
                " finished=CASE WHEN ? THEN 0 ELSE finished END,"
                " updated_at=? WHERE user_id=?",
                (day, reset, reset, now_iso(), user_id))
        CONN.commit()


def log_sent_mail(user_id, kind, stage, to_email, subject, simulated):
    with _db_lock:
        CONN.execute(
            "INSERT INTO sent_mails(user_id,kind,stage,to_email,subject,sent_at,simulated)"
            " VALUES(?,?,?,?,?,?,?)",
            (user_id, kind, stage, to_email, subject, now_iso(),
             1 if simulated else 0))
        CONN.commit()


def reminder_content(stage, settings, days, sim_date):
    """提醒信文案，与前端模拟邮箱里的措辞一致。返回 (to, subject, body)。"""
    s = settings
    to = s["email"]
    if stage == 1:
        return (to, "好久不见，你还好吗？",
                "你好。\n\n你已经 %d 天没有打开「墓志铭」，也没有写新日记了。\n"
                "如果一切安好，请直接回复这封邮件，写什么都可以——哪怕只是一个字，计时就会重新开始。\n\n"
                "若到第 %d 天仍没有回音，我们会再写一封信来确认。\n\n—— 墓志铭 · %s"
                % (days, s["d2"], sim_date))
    if stage == 2:
        return (to, "第二次确认：请回个话",
                "你好。\n\n这是第二次提醒：你已 %d 天没有使用「墓志铭」。上一封信没有收到回复，我们有些担心。\n"
                "请回复任意内容报个平安，一切流程都会立刻停下。\n\n"
                "若到第 %d 天仍无回音，我们将做最后一次确认。\n\n—— 墓志铭 · %s"
                % (days, s["d3"], sim_date))
    return (to, "最后确认：若再无回复，将按约定寄出墓志铭",
            "你好。\n\n这是最后一次确认：你已 %d 天没有使用「墓志铭」，前两封信也都没有回复。\n\n"
            "按你生前的约定，若仍无回音，系统将根据你的日记自动生成墓志铭，并发送至你预定的邮箱%s。\n"
            "现在回复这封邮件，一切都还来得及。\n\n—— 墓志铭 · %s"
            % (days, ("（" + s["recipient"] + "）") if s["recipient"] else "", sim_date))


def final_content(settings, epitaph_text, sim_date):
    """墓志铭寄出信文案，与前端模拟邮箱里的措辞一致。返回 (to, subject, body)。"""
    s = settings
    name = s["name"] or "未留姓名"
    body_text = epitaph_text or "（其生前未留下日记，无法生成墓志铭正文。）"
    return (s["recipient"], name + " 的一生",
            "这封信由「墓志铭」按约定自动发出。\n收信人是 %s 生前预定的联系人。\n\n"
            "在长达 %d 天的时间里，我们先后发出三封提醒信，均未收到回复。按约定，现将其生前日记提炼成的墓志铭寄出：\n\n"
            "————————\n%s\n————————\n\n其全部日记原文仍按约定封存，不随此信寄出。\n\n—— 墓志铭 · %s"
            % (name, s["d3"], body_text, sim_date))


def make_epitaph_text(user_id, name, style):
    """按 /api/epitaph 的取材逻辑生成墓志铭正文。无材料时返回 (None, based_on)。
    直接用已有的摘要 + 重要日记原文取材（build_context_from_db 已含日记兜底）；
    无摘要时只用日记原文，不触发摘要补生成——摘要由定时任务自动生成。"""
    context, based_on = build_context_from_db(user_id)
    if not context.strip():
        return None, based_on
    text = call_llm(epitaph_prompt(name or "", style or "solemn", context))
    return text, based_on


def send_reminder_now(user_id, stage, sim_date, simulated):
    """发一封提醒信（真实邮件）。sim_date 为信里落款的日期字符串。"""
    s = get_settings(user_id)
    if not s["email"] or not EMAIL_RE.match(s["email"]):
        raise ValueError("no reminder email")
    stage = int(stage)
    if stage not in (1, 2, 3):
        raise ValueError("bad stage")
    days = {1: s["d1"], 2: s["d2"], 3: s["d3"]}[stage]
    to, subject, body = reminder_content(stage, s, days, sim_date)
    send_mail(to, subject, body)
    log_sent_mail(user_id, "reminder", stage, to, subject, simulated)
    return {"to": to, "subject": subject, "stage": stage}


def send_final_now(user_id, sim_date, simulated):
    """生成墓志铭并寄给预定收件人（真实邮件）。无日记时仍寄出，附说明。"""
    s = get_settings(user_id)
    if not s["recipient"] or not EMAIL_RE.match(s["recipient"]):
        raise ValueError("no recipient")
    try:
        text, _ = make_epitaph_text(user_id, s["name"], "solemn")
    except Exception:
        text = None
    to, subject, body = final_content(s, text, sim_date)
    send_mail(to, subject, body)
    log_sent_mail(user_id, "final", 0, to, subject, simulated)
    return {"to": to, "subject": subject, "epitaph": text}


def check_user_reminders(user_id, today):
    """真实每日检查：按最后活跃日与托付设置，发到期的提醒/墓志铭。返回已发列表。"""
    s = get_settings(user_id)
    with _db_lock:
        row = CONN.execute(
            "SELECT last_active, sent_stage, finished FROM reminder_state"
            " WHERE user_id=?", (user_id,)).fetchone()
    if row is None or not row["last_active"]:
        return []
    last = parse_date(row["last_active"])
    if last is None:
        return []
    days = (today - last).days
    if days < 0:
        return []
    stage = row["sent_stage"] or 0
    finished = row["finished"] or 0
    sent = []
    today_str = today.isoformat()
    if finished:
        return []
    for st, threshold in ((1, s["d1"]), (2, s["d2"]), (3, s["d3"])):
        if days >= threshold and stage < st:
            try:
                sent.append(send_reminder_now(user_id, st, today_str, False))
            except ValueError:
                return sent
            stage = st
            with _db_lock:
                CONN.execute("UPDATE reminder_state SET sent_stage=?, updated_at=?"
                             " WHERE user_id=?", (stage, now_iso(), user_id))
                CONN.commit()
    if days > s["d3"] and stage >= 3:
        try:
            sent.append(send_final_now(user_id, today_str, False))
        except ValueError:
            return sent
        with _db_lock:
            CONN.execute("UPDATE reminder_state SET finished=1, updated_at=?"
                         " WHERE user_id=?", (now_iso(), user_id))
            CONN.commit()
    return sent


# ---------- 摘要 ----------

def summarize_week(key, entries):
    text = "\n".join(
        f"{e['date']} {e['title']}（心情：{e['mood']}）：{e['body']}" for e in entries)
    prompt = (
        f"请把下面这一周的日记压缩成一段 300 字左右的周记。只保留：发生过的关键事件、出现过的重要人物、情绪的明显变化，"
        "以及一两句最值得记住的原话（原样引用）。不要编造日记里没有的事；平淡重复的日子一句话带过。\n"
        f"这一周是 {key}，共 {len(entries)} 篇日记：\n" + text)
    return call_llm(prompt, max_tokens=800)


def summarize_month(key, week_summaries, entries):
    parts = [f"[{s['key']}] {s['content']}" for s in week_summaries]
    if not parts:
        parts = [f"{e['date']} {e['title']}：{e['body']}" for e in entries]
    prompt = (
        f"请把下面这一个月的周记（或日记）压缩成一段 500 字左右的月记。只保留：这个月最重要的几件事、重要人物的变化、"
        "情绪与生活的转向，以及一两句最值得记住的原话。不要编造没有的事。\n"
        f"这一个月是 {key}：\n" + "\n".join(parts))
    return call_llm(prompt, max_tokens=1000)


def summarize_year(key, month_summaries):
    parts = [f"[{s['key']}] {s['content']}" for s in month_summaries]
    prompt = (
        f"请把下面这一年的月记压缩成一段 1000 字左右的年记。只保留：这一年最重要的事、人生阶段的变化、重要的人，"
        "以及一两句最值得记住的原话。不要编造没有的事。\n"
        f"这一年是 {key}：\n" + "\n".join(parts))
    return call_llm(prompt, max_tokens=1500)


def store_summary(user_id, period, key, content, source_count):
    with _db_lock:
        CONN.execute(
            "INSERT INTO summaries(user_id,period,key,content,source_count,updated_at)"
            " VALUES(?,?,?,?,?,?) ON CONFLICT(user_id,period,key) DO UPDATE SET"
            " content=excluded.content, source_count=excluded.source_count,"
            " updated_at=excluded.updated_at",
            (user_id, period, key, content, source_count, now_iso()))
        CONN.commit()
    return {"period": period, "key": key, "content": content,
            "source_count": source_count, "updated_at": now_iso()}


def do_summarize(user_id, period, key):
    """生成一条摘要并存库。返回摘要 dict。"""
    with _db_lock:
        entries = [dict(r) for r in CONN.execute(
            "SELECT * FROM entries WHERE user_id=? ORDER BY date, id", (user_id,))]
        summaries = [dict(r) for r in CONN.execute(
            "SELECT * FROM summaries WHERE user_id=? ORDER BY key", (user_id,))]
    if period == "week":
        week_entries = [e for e in entries
                        if (d := parse_date(e["date"])) and week_key(d) == key]
        if not week_entries:
            raise ValueError("no entries for " + key)
        content = summarize_week(key, week_entries)
        return store_summary(user_id, "week", key, content, len(week_entries))
    if period == "month":
        weeks = [s for s in summaries
                 if s["period"] == "week" and s["key"].startswith(key)]
        month_entries = [e for e in entries
                         if str(e["date"])[:7] == key]
        if not weeks and not month_entries:
            raise ValueError("no entries for " + key)
        content = summarize_month(key, weeks, month_entries)
        return store_summary(user_id, "month", key, content,
                             len(weeks) or len(month_entries))
    if period == "year":
        months = [s for s in summaries
                  if s["period"] == "month" and s["key"].startswith(key)]
        if not months:
            raise ValueError("no month summaries for " + key)
        content = summarize_year(key, months)
        return store_summary(user_id, "year", key, content, len(months))
    raise ValueError("bad period")


def period_ended(period, key, today):
    """该周期是否已结束（最后一天 < today）。未结束的周期不生成摘要，
    避免周中/月中生成一份不完整的摘要后就不再补。"""
    try:
        if period == "week":
            y, w = key.split("-W")
            sunday = date.fromisocalendar(int(y), int(w), 7)
            return sunday < today
        if period == "month":
            y, m = key.split("-")
            last = calendar.monthrange(int(y), int(m))[1]
            return date(int(y), int(m), last) < today
        if period == "year":
            return date(int(key), 12, 31) < today
    except Exception:
        return True
    return True


def do_summarize_auto(user_id):
    done = []
    today = date.today()
    with _db_lock:
        entries = [dict(r) for r in CONN.execute(
            "SELECT * FROM entries WHERE user_id=? ORDER BY date, id", (user_id,))]
        have = {(r["period"], r["key"]) for r in CONN.execute(
            "SELECT period, key FROM summaries WHERE user_id=?", (user_id,))}
    weeks = sorted({week_key(d) for e in entries
                    if (d := parse_date(e["date"]))})
    for k in weeks:
        if ("week", k) not in have and period_ended("week", k, today):
            done.append(do_summarize(user_id, "week", k))
            have.add(("week", k))
    months = sorted({str(e["date"])[:7] for e in entries if e["date"]})
    for k in months:
        if ("month", k) not in have and period_ended("month", k, today):
            try:
                done.append(do_summarize(user_id, "month", k))
                have.add(("month", k))
            except ValueError:
                pass
    years = sorted({str(e["date"])[:4] for e in entries if e["date"]})
    for k in years:
        if ("year", k) not in have and period_ended("year", k, today):
            try:
                done.append(do_summarize(user_id, "year", k))
                have.add(("year", k))
            except ValueError:
                pass
    return done


def run_scheduled_summarize():
    """定时任务：给所有用户补齐缺失的摘要（周记/月记/年记）。
    每周、每月固定时间由服务器定时器调用。用户顺序随机打乱，每人之间随机
    停 0-120 秒，错开时间，避免同一时刻集中调模型。单个用户失败不阻断其他用户。"""
    with _db_lock:
        user_ids = [r[0] for r in CONN.execute("SELECT id FROM users")]
    random.shuffle(user_ids)
    checked = 0
    generated = []
    for uid in user_ids:
        checked += 1
        if checked > 1:
            time.sleep(random.uniform(0, 120))
        try:
            with _summarize_lock:
                done = do_summarize_auto(uid)
            for d in done:
                generated.append({"user_id": uid, "period": d["period"],
                                  "key": d["key"]})
        except Exception:
            continue
    return {"checked": checked, "generated": generated}


# ---------- 生成：从摘要取材 ----------

STRONG_MOODS = {"难过", "兴奋", "愤怒", "感动", "害怕", "紧张", "幸福", "失落"}


def build_context_from_db(user_id):
    """年记 > 月记 > 周记，补最重要的原日记。返回 (context, based_on)。"""
    with _db_lock:
        summaries = [dict(r) for r in CONN.execute(
            "SELECT * FROM summaries WHERE user_id=? ORDER BY period, key", (user_id,))]
        entries = [dict(r) for r in CONN.execute(
            "SELECT * FROM entries WHERE user_id=? ORDER BY date, id", (user_id,))]
    used_summaries = []
    parts = []
    for period, label in (("year", "年记"), ("month", "月记"), ("week", "周记")):
        for s in summaries:
            if s["period"] == period:
                parts.append(f"[{label} {s['key']}] {s['content']}")
                used_summaries.append(s)
    context = "\n".join(parts)
    # 重要日记：正文越长、心情越强烈越重要；只补摘要里没覆盖到的量
    def score(e):
        return len(e["body"] or "") + (200 if e["mood"] in STRONG_MOODS else 0)
    top = sorted(entries, key=score, reverse=True)[:10]
    entry_parts = []
    for e in top:
        if len(context) > MAX_CONTEXT_CHARS:
            break
        entry_parts.append(
            f"{e['date']} {e['title']}（心情：{e['mood']}）：{e['body']}")
    if entry_parts:
        context += "\n\n以下是最重要的几篇日记原文：\n" + "\n".join(entry_parts)
    context = context[:MAX_CONTEXT_CHARS]
    based_on = {"summaries": len(used_summaries),
                "entries": len(entry_parts),
                "years": len([s for s in used_summaries if s["period"] == "year"]),
                "months": len([s for s in used_summaries if s["period"] == "month"])}
    return context, based_on


def epitaph_prompt(name, style, context):
    style_text = STYLES.get(STYLE_ALIASES.get(style, style), STYLES["solemn"])
    return (
        "你是一位墓志铭作者。请根据下面的生平材料（年记、月记、周记与重要日记原文）"
        "为逝者写一段墓志铭。\n"
        f"逝者姓名：{name or '未留姓名'}\n"
        f"风格要求：{style_text}。\n"
        "硬规则：\n"
        "1. 只能用材料里明确写过的事、人、日期来写，绝不编造材料里没有的人名、地名、日期、职业与事件；\n"
        "2. 材料很少或很空时，宁可写得短、写得含蓄，也不要编造一生；\n"
        "3. 只输出墓志铭正文，不要解释、不要加标题、不要加引号；\n"
        "4. 庄重与温情风格 80-150 字，简洁风格 50 字以内。\n"
        "生平材料如下：\n" + context
    )


def review_prompt(name, context):
    return (
        "你是一位传记作者。请根据下面的生平材料（年记、月记、周记与重要日记原文）"
        "为逝者写一篇《人生回顾》。\n"
        f"逝者姓名：{name or '未留姓名'}\n"
        "要求：\n"
        "1. 写得很长、尽量详细：按时间顺序展开一生，重要阶段各成章节（可用小标题），把材料里写过的事、遇到的人、做过的选择、心情的变化都写进去；\n"
        "2. 不只是记事，还要评价人生：总结他/她是一个怎样的人，什么最看重，走了哪些弯路，留下了什么，得失如何，语气真诚、不套话、不煽情；\n"
        "3. 硬规则：只能用材料里明确写过的事、人、日期来写，绝不编造材料里没有的人名、地名、日期、职业与事件；材料很少或很空时，宁可写得短、写得含蓄、直接说明材料留下的太少，也不要编造一生；空白处不要用“或许”“我们可以想象”去填充；\n"
        "4. 只输出回顾正文（可带小标题），不要解释、不要加引号；篇幅目标 1500-3000 字，材料多时可更长。\n"
        "生平材料如下：\n" + context
    )


def diaries_to_context(diaries):
    lines = []
    for d in diaries:
        text = d.get('text') or d.get('body') or d.get('content') or ''
        lines.append(f"{d.get('date','')} {d.get('title','')}（心情：{d.get('mood','')}）：{text}")
    return "\n".join(lines)[:MAX_CONTEXT_CHARS]


# ---------- HTTP ----------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        payload = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            return None
        try:
            return json.loads(self.rfile.read(length))
        except Exception:
            return None

    def _require_auth(self):
        user_id = auth_user(self.headers)
        if user_id is None:
            self._send(401, {"error": "unauthorized"})
            return None
        return user_id

    def _require_admin(self):
        if not _admin_token_valid(self.headers):
            self._send(401, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self):
        if self.path in ("/health", "/api/health"):
            self._send(200, {"ok": True, "model": MODEL})
        elif self.path == "/api/me":
            user_id = self._require_auth()
            if user_id is None:
                return
            with _db_lock:
                row = CONN.execute("SELECT id, email FROM users WHERE id=?",
                                   (user_id,)).fetchone()
            if row is None:
                self._send(401, {"error": "unauthorized"})
            else:
                self._send(200, {"user": {"id": row["id"], "email": row["email"]}})
        elif self.path == "/api/entries":
            user_id = self._require_auth()
            if user_id is None:
                return
            with _db_lock:
                rows = [dict(r) for r in CONN.execute(
                    "SELECT * FROM entries WHERE user_id=? ORDER BY date, id",
                    (user_id,))]
            self._send(200, {"entries": rows})
        elif self.path == "/api/summaries":
            user_id = self._require_auth()
            if user_id is None:
                return
            with _db_lock:
                rows = [dict(r) for r in CONN.execute(
                    "SELECT * FROM summaries WHERE user_id=? ORDER BY period, key",
                    (user_id,))]
            self._send(200, {"summaries": rows})
        elif self.path == "/api/settings":
            user_id = self._require_auth()
            if user_id is None:
                return
            self._send(200, {"settings": get_settings(user_id)})
        elif self.path == "/api/admin/status":
            self._send(200, {"setup_required": not admin_is_setup()})
        elif self.path == "/api/admin/users":
            if not self._require_admin():
                return
            self._send(200, {"users": admin_list_users()})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/api/send-code":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            rl = check_send_rate_limit(get_client_ip(self.headers, self))
            if rl is not None:
                self._send(429, {"error": "too many requests"})
                return
            try:
                request_verification_code(req.get("email"))
            except ValueError as e:
                msg = str(e)
                if msg == "bad email":
                    self._send(400, {"error": "bad email"})
                elif msg == "disposable email":
                    self._send(400, {"error": "disposable email"})
                elif msg == "too soon":
                    self._send(429, {"error": "too soon"})
                else:
                    self._send(502, {"error": "send failed: %s" % msg})
                return
            except Exception as e:
                self._send(502, {"error": "send failed: %s" % type(e).__name__})
                return
            self._send(200, {"ok": True})
        elif self.path == "/api/register":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            if req.get("confirm_password") is not None and req.get("confirm_password") != req.get("password"):
                self._send(400, {"error": "passwords do not match"})
                return
            if not verify_code(req.get("email"), req.get("code")):
                self._send(400, {"error": "bad code"})
                return
            try:
                user_id = create_user(req.get("email"), req.get("password"))
            except ValueError as e:
                msg = str(e)
                if msg == "email exists":
                    self._send(409, {"error": "email exists"})
                elif msg == "bad email":
                    self._send(400, {"error": "bad email"})
                elif msg == "disposable email":
                    self._send(400, {"error": "disposable email"})
                elif msg == "password too weak":
                    self._send(400, {"error": "password too weak"})
                else:
                    self._send(400, {"error": "password too short"})
                return
            token = create_session(user_id)
            email = (req.get("email") or "").strip().lower()
            self._send(201, {"user": {"id": user_id, "email": email}, "token": token})
        elif self.path == "/api/forgot-password":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            email = (req.get("email") or "").strip().lower()
            if not EMAIL_RE.match(email):
                self._send(400, {"error": "bad email"})
                return
            with _db_lock:
                row = CONN.execute("SELECT id FROM users WHERE email=?",
                                   (email,)).fetchone()
            if row is None:
                self._send(400, {"error": "email not registered"})
                return
            rl = check_send_rate_limit(get_client_ip(self.headers, self))
            if rl is not None:
                self._send(429, {"error": "too many requests"})
                return
            try:
                request_verification_code(email)
            except ValueError as e:
                msg = str(e)
                if msg == "disposable email":
                    self._send(400, {"error": "disposable email"})
                elif msg == "too soon":
                    self._send(429, {"error": "too soon"})
                else:
                    self._send(502, {"error": "send failed: %s" % msg})
                return
            except Exception:
                self._send(502, {"error": "send failed"})
                return
            self._send(200, {"ok": True})
        elif self.path == "/api/reset-password":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            if req.get("confirm_password") is not None and req.get("confirm_password") != req.get("new_password"):
                self._send(400, {"error": "passwords do not match"})
                return
            if not verify_code(req.get("email"), req.get("code")):
                self._send(400, {"error": "bad code"})
                return
            try:
                reset_password(req.get("email"), req.get("new_password"))
            except ValueError as e:
                msg = str(e)
                if msg == "email not registered":
                    self._send(400, {"error": "email not registered"})
                elif msg == "password too weak":
                    self._send(400, {"error": "password too weak"})
                else:
                    self._send(400, {"error": "password too short"})
                return
            self._send(200, {"ok": True})
        elif self.path == "/api/change-password":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            if req.get("confirm_password") is not None and req.get("confirm_password") != req.get("new_password"):
                self._send(400, {"error": "passwords do not match"})
                return
            auth = self.headers.get("Authorization") or ""
            current_token = auth[7:].strip() if auth.startswith("Bearer ") else None
            try:
                change_password(user_id, req.get("current_password"),
                                req.get("new_password"), current_token)
            except ValueError as e:
                msg = str(e)
                if msg == "wrong current password":
                    self._send(400, {"error": "wrong current password"})
                elif msg == "password too weak":
                    self._send(400, {"error": "password too weak"})
                elif msg == "user not found":
                    self._send(401, {"error": "unauthorized"})
                else:
                    self._send(400, {"error": "password too short"})
                return
            self._send(200, {"ok": True})
        elif self.path == "/api/login":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            user_id = verify_user(req.get("email"), req.get("password"))
            if user_id is None:
                self._send(401, {"error": "invalid email or password"})
                return
            token = create_session(user_id)
            touch_activity(user_id)
            email = (req.get("email") or "").strip().lower()
            self._send(200, {"user": {"id": user_id, "email": email}, "token": token})
        elif self.path == "/api/logout":
            delete_session(self.headers)
            self._send(200, {"ok": True})
        elif self.path == "/api/entries":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None or not req.get("date"):
                self._send(400, {"error": "date required"})
                return
            with _db_lock:
                cur = CONN.execute(
                    "INSERT INTO entries(user_id,date,title,body,mood,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (user_id, req["date"], req.get("title", ""), req.get("body", ""),
                     req.get("mood", ""), now_iso(), now_iso()))
                CONN.commit()
                row = dict(CONN.execute(
                    "SELECT * FROM entries WHERE id=?", (cur.lastrowid,)).fetchone())
            touch_activity(user_id, str(req["date"])[:10])
            self._send(200, {"entry": row})
        elif self.path == "/api/summarize":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json() or {}
            period = str(req.get("period") or "auto")
            try:
                with _summarize_lock:
                    if period == "auto":
                        done = do_summarize_auto(user_id)
                    else:
                        done = [do_summarize(user_id, period, str(req.get("key") or ""))]
                self._send(200, {"done": done})
            except Exception as e:
                self._send(502, {"error": "summarize failed: %s" % e})
        elif self.path == "/api/summarize/run-scheduled":
            try:
                secret = open(CRON_SECRET_FILE).read().strip()
            except Exception:
                self._send(503, {"error": "cron not configured"})
                return
            if (self.headers.get("X-Cron-Secret") or "") != secret:
                self._send(403, {"error": "forbidden"})
                return
            self._send(200, run_scheduled_summarize())
        elif self.path == "/api/epitaph":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            kind = str(req.get("kind") or "epitaph")
            is_review = kind in ("review", "人生回顾", "life_review", "回顾")
            diaries = req.get("diaries") or []
            try:
                if diaries:
                    context = diaries_to_context(diaries)
                    based_on = {"summaries": 0, "entries": len(diaries)}
                else:
                    context, based_on = build_context_from_db(user_id)
                if not context.strip():
                    self._send(400, {"error": "no diaries or summaries yet"})
                    return
                if is_review:
                    text = call_llm(review_prompt(str(req.get("name") or ""), context),
                                    max_tokens=4000)
                else:
                    text = call_llm(epitaph_prompt(str(req.get("name") or ""),
                                                    str(req.get("style") or "solemn"),
                                                    context))
            except Exception as e:
                self._send(502, {"error": "llm failed: %s" % type(e).__name__})
                return
            self._send(200, {"epitaph": text, "model": MODEL,
                             "kind": "review" if is_review else "epitaph",
                             "based_on": based_on})
        elif self.path == "/api/reminders/send":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            kind = str(req.get("kind") or "")
            sim_date = str(req.get("now") or "")[:10] or date.today().isoformat()
            simulated = bool(req.get("now"))
            try:
                if kind == "reminder":
                    sent = send_reminder_now(user_id, req.get("stage"), sim_date, simulated)
                elif kind == "final":
                    sent = send_final_now(user_id, sim_date, simulated)
                else:
                    self._send(400, {"error": "bad kind"})
                    return
            except ValueError as e:
                self._send(400, {"error": str(e)})
                return
            except Exception as e:
                self._send(502, {"error": "send failed: %s" % type(e).__name__})
                return
            self._send(200, {"ok": True, "sent": sent})
        elif self.path == "/api/reminders/run-daily":
            try:
                secret = open(CRON_SECRET_FILE).read().strip()
            except Exception:
                self._send(503, {"error": "cron not configured"})
                return
            if (self.headers.get("X-Cron-Secret") or "") != secret:
                self._send(403, {"error": "forbidden"})
                return
            today = date.today()
            with _db_lock:
                user_ids = [r[0] for r in CONN.execute(
                    "SELECT id FROM users")]
            checked = 0
            all_sent = []
            for uid in user_ids:
                checked += 1
                try:
                    for item in check_user_reminders(uid, today):
                        all_sent.append({"user_id": uid, **item})
                except Exception:
                    continue
            self._send(200, {"checked": checked, "sent": all_sent})
        elif self.path == "/api/admin/setup":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            with _admin_setup_lock:
                if admin_is_setup():
                    self._send(400, {"error": "already setup"})
                    return
                pw = req.get("password") or ""
                if pw != (req.get("confirm_password") or ""):
                    self._send(400, {"error": "passwords do not match"})
                    return
                if len(pw) < 8:
                    self._send(400, {"error": "password too short"})
                    return
                score, _ = password_strength(pw)
                if score < 3:
                    self._send(400, {"error": "password too weak"})
                    return
                try:
                    _admin_write_hash(pw)
                except Exception as e:
                    self._send(502, {"error": "setup failed: %s" % type(e).__name__})
                    return
            self._send(200, {"ok": True})
        elif self.path == "/api/admin/login":
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            ip = get_client_ip(self.headers, self)
            if not _admin_login_allowed(ip):
                self._send(429, {"error": "too many requests"})
                return
            if not admin_is_setup() or not admin_verify(req.get("password") or ""):
                _admin_login_failed(ip)
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, {"token": _admin_token_create()})
        elif self.path == "/api/admin/logout":
            _admin_token_revoke(self.headers)
            self._send(200, {"ok": True})
        elif self.path.startswith("/api/admin/users/"):
            if not self._require_admin():
                return
            parts = self.path.strip("/").split("/")
            # parts: ["api", "admin", "users", "<id>", "<action>"]
            if len(parts) != 5 or parts[0] != "api" or parts[1] != "admin" or parts[2] != "users":
                self._send(404, {"error": "not found"})
                return
            try:
                uid = int(parts[3])
            except ValueError:
                self._send(400, {"error": "bad user id"})
                return
            action = parts[4]
            if action == "disable":
                try:
                    admin_set_disabled(uid, True)
                except ValueError:
                    self._send(404, {"error": "user not found"})
                    return
                self._send(200, {"ok": True})
            elif action == "enable":
                try:
                    admin_set_disabled(uid, False)
                except ValueError:
                    self._send(404, {"error": "user not found"})
                    return
                self._send(200, {"ok": True})
            elif action == "reset-password":
                req = self._read_json()
                if req is None:
                    self._send(400, {"error": "bad json"})
                    return
                try:
                    admin_reset_user_password(uid, req.get("new_password") or "")
                except ValueError as e:
                    msg = str(e)
                    if msg == "user not found":
                        self._send(404, {"error": "user not found"})
                    else:
                        self._send(400, {"error": msg})
                    return
                self._send(200, {"ok": True})
            elif action == "delete":
                try:
                    admin_delete_user(uid)
                except ValueError:
                    self._send(404, {"error": "user not found"})
                    return
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})
        else:
            self._send(404, {"error": "not found"})

    def do_PUT(self):
        parts = self.path.strip("/").split("/")
        if self.path == "/api/settings":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            self._send(200, {"settings": save_settings(user_id, req)})
        elif len(parts) == 3 and parts[0] == "api" and parts[1] == "entries":
            user_id = self._require_auth()
            if user_id is None:
                return
            req = self._read_json()
            if req is None:
                self._send(400, {"error": "bad json"})
                return
            with _db_lock:
                CONN.execute(
                    "UPDATE entries SET date=?, title=?, body=?, mood=?,"
                    " updated_at=? WHERE id=? AND user_id=?",
                    (req.get("date", ""), req.get("title", ""), req.get("body", ""),
                     req.get("mood", ""), now_iso(), parts[2], user_id))
                CONN.commit()
                row = CONN.execute(
                    "SELECT * FROM entries WHERE id=? AND user_id=?",
                    (parts[2], user_id)).fetchone()
            if row is None:
                self._send(404, {"error": "not found"})
            else:
                touch_activity(user_id, str(req.get("date") or "")[:10] or None)
                self._send(200, {"entry": dict(row)})
        else:
            self._send(404, {"error": "not found"})

    def do_DELETE(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "api" and parts[1] == "entries":
            user_id = self._require_auth()
            if user_id is None:
                return
            with _db_lock:
                CONN.execute("DELETE FROM entries WHERE id=? AND user_id=?",
                             (parts[2], user_id))
                CONN.commit()
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
