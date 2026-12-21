"""SAH — minimal Telegram Bot API wrapper for one-way alert delivery.

Not interactive (no polling/buttons) — this hub only ever sends. Config lives in
data/config.json (gitignored): {"bot_token": "...", "chat_ids": [123456]}.
"""
import json
import os
import threading
import time
import requests

CONFIG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "config.json")

SEVERITY_EMOJI = {"info": "ℹ️", "warning": "⚠️", "critical": "🔴"}

# [SAH-1] retry-with-backoff for a failed Telegram send. In-memory only (like digest.py's
# buffer) — acceptable since the alert itself is always recorded on the dashboard regardless
# of whether delivery ever succeeds; this only affects whether/when the Telegram message
# eventually goes out. Delays: 30s, 60s, 2min, 5min (~8.5 min total before giving up).
RETRY_DELAYS = [30, 60, 120, 300]

_retry_lock = threading.Lock()
_retry_queue = []  # list of {"text": str, "attempts": int, "next_at": float}
_retry_thread_started = False


def _load_config():
    if not os.path.exists(CONFIG_PATH):
        return {}
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def ensure_default_config():
    """Create a placeholder config.json on first run if missing, so setup is obvious."""
    if os.path.exists(CONFIG_PATH):
        return
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        json.dump({"bot_token": "", "chat_ids": []}, f, indent=2)


def is_configured():
    cfg = _load_config()
    return bool(cfg.get("bot_token")) and bool(cfg.get("chat_ids"))


def format_message(tool_name, severity, message, link=None, count=1):
    emoji = SEVERITY_EMOJI.get(severity, "")
    text = f"{emoji} [{tool_name}] {severity.upper()}\n{message}"
    if count > 1:
        text += f"\n(repeated {count}x)"
    if link:
        text += f"\n{link}"
    return text


def _attempt_send(text):
    """One attempt to deliver text to every configured chat_id. Returns True if at least
    one chat_id succeeded. Shared by the initial synchronous send and the background retry loop."""
    cfg = _load_config()
    token = cfg.get("bot_token")
    chat_ids = cfg.get("chat_ids") or []
    if not token or not chat_ids:
        print(f"[telegram_bot] WARNING: not configured (data/config.json) — alert not sent: {text}")
        return False

    ok = False
    for chat_id in chat_ids:
        try:
            resp = requests.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": text},
                timeout=10,
            )
            if resp.ok:
                ok = True
            else:
                print(f"[telegram_bot] send failed for chat_id={chat_id}: {resp.status_code} {resp.text}")
        except requests.RequestException as e:
            print(f"[telegram_bot] send error for chat_id={chat_id}: {e}")
    return ok


def send_telegram_text(text):
    """Low-level send to all configured chat_ids. Returns True if the first attempt
    succeeded. A failed first attempt is queued for background retry with backoff
    (RETRY_DELAYS) rather than silently dropped — the caller still gets an immediate
    True/False and is never blocked waiting on retries."""
    if _attempt_send(text):
        return True
    with _retry_lock:
        _retry_queue.append({"text": text, "attempts": 0, "next_at": time.time() + RETRY_DELAYS[0]})
    print(f"[telegram_bot] initial send failed, queued for retry in {RETRY_DELAYS[0]}s")
    return False


def _retry_loop():
    while True:
        time.sleep(10)
        now = time.time()
        with _retry_lock:
            due = [item for item in _retry_queue if item["next_at"] <= now]
        for item in due:
            if _attempt_send(item["text"]):
                with _retry_lock:
                    if item in _retry_queue:
                        _retry_queue.remove(item)
                continue
            item["attempts"] += 1
            if item["attempts"] >= len(RETRY_DELAYS):
                print(f"[telegram_bot] giving up after {item['attempts']} retries: {item['text'][:80]}")
                with _retry_lock:
                    if item in _retry_queue:
                        _retry_queue.remove(item)
            else:
                item["next_at"] = now + RETRY_DELAYS[item["attempts"]]


def start_retry_thread():
    global _retry_thread_started
    if _retry_thread_started:
        return
    _retry_thread_started = True
    t = threading.Thread(target=_retry_loop, daemon=True, name="sah-telegram-retry")
    t.start()


def send_alert(tool_name, severity, message, link=None, count=1):
    return send_telegram_text(format_message(tool_name, severity, message, link, count))


def send_test():
    return send_telegram_text("🧪 Smart Alerting Hub — test message. Pipeline is working.")
