"""
Учебный бэкенд-сервер (FastAPI) для собственного игрового клиента-песочницы.

Запуск локально:
    uvicorn server:app --host 0.0.0.0 --port 8000 --reload

Запуск на Render (Start Command):
    uvicorn server:app --host 0.0.0.0 --port $PORT

Переменные окружения (все необязательные, кроме ADMIN_PASSWORD для админки):
    ADMIN_PASSWORD   пароль админ-панели /admin (логин: admin). Пусто = панель выключена
    ADMIN_USERNAMES  ники через запятую, которые получают права админа при
                     регистрации (по умолчанию Longgkwami)
    DB_PATH          путь к файлу базы SQLite (по умолчанию ./data/sandbox.db)
    PUBLIC_BASE_URL  публичный адрес сервера (по умолчанию https://lon.hs.vc)
    ANON_FALLBACK    1 = запросы без cookie считаются последним вошедшим игроком
                     (только для отладки, небезопасно)
    PROXY_HOPS       сколько прокси стоит перед сервером (для определения IP)
    RATE_LIMIT_PER_MIN  лимит запросов с одного IP в минуту (по умолчанию 1200)
    CHECK_ORIGIN     0 = отключить проверку заголовка Origin у POST-запросов
    NEW_USER_ROBUX   стартовый баланс новых игроков (по умолчанию 1000)
    GAME_HOST, GAME_PORT  адрес игрового сервера для Join.ashx
"""

import asyncio
import base64
import hashlib
import html
import json
import logging
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
import zlib
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
)

# ---------------------------------------------------------------------------
# Настройки
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).parent

# Папка с игровыми файлами (ассетами) рядом с server.py
ASSETS_DIR = BASE_DIR / "assets"
ASSETS_DIR.mkdir(exist_ok=True)

# Файл базы данных. На Render без постоянного диска он пропадёт при редеплое:
# подключите Disk и укажите DB_PATH, например /var/data/sandbox.db
DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "data" / "sandbox.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

# Параметры игрового сервера, которые отдаются клиенту в Join.ashx
GAME_HOST = os.getenv("GAME_HOST", "127.0.0.1")
GAME_PORT = int(os.getenv("GAME_PORT", "53640"))

# Публичный адрес этого сервера для абсолютных ссылок. Если переменная
# пустая, адрес берётся из заголовка Host запроса.
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://lon.hs.vc").rstrip("/")

# Админ-панель: пароль обязателен, без него /admin отключена
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

# Ники, которые получают права администратора при регистрации
ADMIN_USERNAMES = {
    n.strip().lower()
    for n in os.getenv("ADMIN_USERNAMES", "Longgkwami").split(",")
    if n.strip()
}

# Отладка: считать запросы без cookie последним вошедшим игроком
ANON_FALLBACK = os.getenv("ANON_FALLBACK", "0") == "1"

# Защита
PROXY_HOPS = int(os.getenv("PROXY_HOPS", "1"))
RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MIN", "1200"))
CHECK_ORIGIN = os.getenv("CHECK_ORIGIN", "1") != "0"
MAX_BODY_BYTES = 1_000_000

# Деньги
NEW_USER_ROBUX = int(os.getenv("NEW_USER_ROBUX", "1000"))
ADMIN_ROBUX = 999999999

# Тестовый CSRF-токен, который сервер добавляет в каждый ответ
CSRF_TOKEN = "test_csrf_token"

# Префикс значения cookie .ROBLOSECURITY (после него идёт случайный токен сессии)
COOKIE_PREFIX = (
    "_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-"
    "as-you-and-to-steal-your-ROBUX-and-items.|_"
)

# Заголовки, значения которых нельзя печатать в логи хостинга
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
log = logging.getLogger("sandbox-server")

app = FastAPI(title="Sandbox Game Backend")

# ---------------------------------------------------------------------------
# Защита: лимиты запросов, определение IP, проверка Origin
# ---------------------------------------------------------------------------

# Ведро = список меток времени запросов по ключу (IP, ник и т. д.)
rate_buckets = defaultdict(deque)
_last_cleanup = [time.monotonic()]


def bucket_count(key: str, window: float) -> int:
    """Сколько событий было по ключу за последние window секунд."""
    now = time.monotonic()
    q = rate_buckets[key]
    while q and q[0] <= now - window:
        q.popleft()
    return len(q)


def bucket_add(key: str) -> None:
    rate_buckets[key].append(time.monotonic())


def rate_allow(key: str, limit: int, window: float) -> bool:
    """Записывает событие и возвращает False, если лимит уже исчерпан."""
    if bucket_count(key, window) >= limit:
        return False
    bucket_add(key)
    return True


def cleanup_buckets() -> None:
    """Раз в пять минут выбрасывает старые ключи, чтобы память не росла."""
    now = time.monotonic()
    if now - _last_cleanup[0] < 300:
        return
    _last_cleanup[0] = now
    for key in list(rate_buckets):
        q = rate_buckets[key]
        if not q or q[-1] < now - 3600:
            del rate_buckets[key]


def client_ip(request: Request) -> str:
    """IP клиента с учётом прокси (берём адрес, записанный ближайшим прокси)."""
    xff = request.headers.get("x-forwarded-for", "")
    parts = [p.strip() for p in xff.split(",") if p.strip()]
    if parts and PROXY_HOPS > 0:
        return parts[max(0, len(parts) - PROXY_HOPS)]
    return request.client.host if request.client else "?"


def origin_ok(request: Request) -> bool:
    """
    Защита от подделки запросов с чужих сайтов: если браузер прислал
    заголовок Origin, он должен совпадать с адресом нашего сервера.
    Нативное приложение Origin не шлёт, его это не затрагивает.
    """
    if not CHECK_ORIGIN:
        return True
    origin = request.headers.get("origin")
    if not origin:
        return True
    allowed = {request.headers.get("host", ""), urlparse(PUBLIC_BASE_URL).netloc}
    return urlparse(origin).netloc in allowed


@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Логирует запрос, применяет лимиты и добавляет служебные заголовки."""
    started = time.perf_counter()
    ip = client_ip(request)
    cleanup_buckets()

    # Скрываем значения чувствительных заголовков
    headers = {
        k: ("***скрыто***" if k.lower() in SENSITIVE_HEADERS else v)
        for k, v in request.headers.items()
    }

    log.info("→ %s %s", request.method, request.url)
    log.info("   Host: %s | Клиент: %s", request.headers.get("host"), ip)
    log.info("   Query: %s", dict(request.query_params))
    log.info("   Headers: %s", json.dumps(headers, ensure_ascii=False))

    try:
        length = int(request.headers.get("content-length", "0"))
    except ValueError:
        length = 0

    if length > MAX_BODY_BYTES:
        response = JSONResponse({"error": "Payload too large"}, status_code=413)
    elif not rate_allow(f"ip:{ip}", RATE_LIMIT_PER_MIN, 60):
        log.warning("Лимит запросов превышен: %s", ip)
        response = JSONResponse(
            {"error": "Too many requests"},
            status_code=429,
            headers={"Retry-After": "30"},
        )
    elif request.method in UNSAFE_METHODS and not origin_ok(request):
        log.warning("Заблокирован чужой Origin: %s", request.headers.get("origin"))
        response = JSONResponse({"error": "Cross-origin request blocked"}, status_code=403)
    else:
        response = await call_next(request)

    # CSRF-заглушка: отдаём токен в каждом ответе, чтобы клиент 2021 года
    # никогда не застревал на проверке (первый POST -> 403 -> повтор с токеном).
    response.headers["x-csrf-token"] = CSRF_TOKEN
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"

    elapsed_ms = (time.perf_counter() - started) * 1000
    log.info("← %s %s -> %s (%.1f мс)", request.method, request.url.path,
             response.status_code, elapsed_ms)
    return response


# ---------------------------------------------------------------------------
# Общие вспомогательные функции
# ---------------------------------------------------------------------------

def to_int(value) -> Optional[int]:
    """Безопасно приводит значение к int, иначе None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


async def read_body(request: Request) -> dict:
    """
    Безопасно читает тело запроса: пустое, JSON или form-urlencoded.
    Возвращает словарь. Тело (там может быть пароль) НЕ пишется в логи.
    """
    try:
        raw = await request.body()
        text = raw.decode("utf-8", errors="ignore").strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else {}
        except ValueError:
            # Не JSON — пробуем как form-urlencoded
            return {k: v[0] for k, v in parse_qs(text).items() if v}
    except Exception:
        return {}


def parse_ids(request: Request, *names: str) -> list:
    """
    Достаёт числовые id из query-параметров с указанными именами.
    Понимает повторяющиеся параметры (?ids=1&ids=2), списки через запятую
    (?ids=1,2) и суффикс [] (ids[]=1). Дубликаты убираются, порядок сохраняется.
    """
    wanted = {n.lower() for n in names}
    result = []
    for key, value in request.query_params.multi_items():
        if key.lower().replace("[]", "") not in wanted:
            continue
        for part in value.split(","):
            part = part.strip()
            if part.isdigit() and int(part) not in result:
                result.append(int(part))
    return result


def public_base(request: Request) -> str:
    """Публичный адрес сервера для абсолютных ссылок (иконки и т. п.)."""
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    host = request.headers.get("host", "localhost")
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme
    return f"{scheme}://{host}"


def unauthorized() -> JSONResponse:
    return JSONResponse(
        {"errors": [{"code": 0, "message": "Authorization has been denied for this request."}]},
        status_code=401,
    )


def error_response(code: int, message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"errors": [{"code": code, "message": message}]}, status_code=status)


# ---------------------------------------------------------------------------
# База данных (SQLite)
# ---------------------------------------------------------------------------

_db = sqlite3.connect(str(DB_PATH), check_same_thread=False)
_db.row_factory = sqlite3.Row
_db_lock = threading.Lock()


def db_exec(sql: str, params=()):
    with _db_lock:
        cur = _db.execute(sql, params)
        _db.commit()
        return cur


def db_one(sql: str, params=()):
    with _db_lock:
        return _db.execute(sql, params).fetchone()


def db_all(sql: str, params=()):
    with _db_lock:
        return _db.execute(sql, params).fetchall()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    banned INTEGER NOT NULL DEFAULT 0,
    robux INTEGER NOT NULL DEFAULT 0,
    avatar_json TEXT NOT NULL,
    inventory_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS friends (
    user_id INTEGER NOT NULL,
    friend_id INTEGER NOT NULL,
    PRIMARY KEY (user_id, friend_id)
);
CREATE TABLE IF NOT EXISTS friend_requests (
    from_id INTEGER NOT NULL,
    to_id INTEGER NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (from_id, to_id)
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    created_at REAL NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS games (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    player_count INTEGER NOT NULL DEFAULT 0,
    up_votes INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS catalog_items (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    asset_type INTEGER NOT NULL,
    price INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT ''
);
"""

# Стартовые игры: (id, название, описание, игроков, лайков)
SEED_GAMES = [
    (1818, "Classic Crossroads", "Классическая карта-перекрёсток.", 12, 150),
    (1819, "DreamBlox Obby", "Полоса препятствий DreamBlox.", 5, 95),
]

# Стартовые вещи: (id, название, assetType, описание). Всё бесплатно.
SEED_ITEMS = [
    # Аксессуары (Hat)
    (1001, "Admin Crown", 8, "Корона администратора."),
    (1002, "Dominus Empyreus", 8, "Легендарный головной убор."),
    (1003, "Valkyrie Helm", 8, "Шлем валькирии."),
    (1004, "Classic Cap", 8, "Простая кепка."),
    (1005, "Top Hat", 8, "Классический цилиндр."),
    (1006, "Cowboy Hat", 8, "Ковбойская шляпа."),
    # Рубашки
    (2001, "Basic Blue Shirt", 11, "Простая синяя рубашка."),
    (2002, "Red Hoodie", 11, "Красная толстовка."),
    (2003, "Green Jacket", 11, "Зелёная куртка."),
    # Штаны
    (2101, "Basic Jeans", 12, "Обычные джинсы."),
    (2102, "Black Pants", 12, "Чёрные штаны."),
    (2103, "Khaki Shorts", 12, "Шорты цвета хаки."),
    # Футболки
    (2201, "DreamBlox Tee", 2, "Фирменная футболка DreamBlox."),
    (2202, "Smile Tee", 2, "Футболка со смайлом."),
    # Лица
    (3001, "Smile", 18, "Классическая улыбка."),
    (3002, "Cool Face", 18, "Крутое лицо."),
    (3003, "Surprised", 18, "Удивлённое лицо."),
    # Части тела
    (4001, "Classic Head", 17, "Классическая голова."),
    (4002, "Round Head", 17, "Круглая голова."),
    (4101, "Classic Torso", 27, "Классический торс."),
    (4102, "Broad Torso", 27, "Широкий торс."),
    (4201, "Classic Right Arm", 28, "Классическая правая рука."),
    (4202, "Classic Left Arm", 29, "Классическая левая рука."),
    (4301, "Classic Left Leg", 30, "Классическая левая нога."),
    (4302, "Classic Right Leg", 31, "Классическая правая нога."),
]


def init_db() -> None:
    """Создаёт таблицы, наполняет игры и каталог, чистит старые сессии."""
    with _db_lock:
        _db.executescript(SCHEMA)
        _db.commit()
    if not db_one("SELECT 1 FROM games LIMIT 1"):
        with _db_lock:
            _db.executemany(
                "INSERT INTO games (id, name, description, player_count, up_votes) "
                "VALUES (?, ?, ?, ?, ?)",
                SEED_GAMES,
            )
            _db.commit()
    if not db_one("SELECT 1 FROM catalog_items LIMIT 1"):
        with _db_lock:
            _db.executemany(
                "INSERT INTO catalog_items (id, name, asset_type, price, description) "
                "VALUES (?, ?, ?, 0, ?)",
                SEED_ITEMS,
            )
            _db.commit()
    db_exec("DELETE FROM sessions WHERE created_at < ?", (time.time() - 366 * 86400,))


# ---------------------------------------------------------------------------
# Пароли и сессии
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """Хэш пароля через scrypt со случайной солью (пароль нигде не хранится)."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, digest_hex = stored.split("$")
        digest = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt_hex),
            n=2 ** 14, r=8, p=1, dklen=32,
        )
        return secrets.compare_digest(digest.hex(), digest_hex)
    except Exception:
        return False


# Хэш-пустышка: проверяем пароль и для несуществующих ников, чтобы по
# времени ответа нельзя было угадать, какие ники зарегистрированы
DUMMY_HASH = hash_password("dummy-password-for-timing")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(user_id: int) -> str:
    """Создаёт сессию и возвращает значение cookie .ROBLOSECURITY."""
    token = secrets.token_urlsafe(32)
    db_exec(
        "INSERT INTO sessions (token_hash, user_id, created_at) VALUES (?, ?, ?)",
        (_token_hash(token), user_id, time.time()),
    )
    return COOKIE_PREFIX + token


def drop_session(cookie_value: str) -> None:
    token = cookie_value[len(COOKIE_PREFIX):] if cookie_value.startswith(COOKIE_PREFIX) else cookie_value
    db_exec("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


# ---------------------------------------------------------------------------
# Пользователи, аватар, инвентарь
# ---------------------------------------------------------------------------

def default_avatar() -> dict:
    """Классический R6-аватар с расцветкой по умолчанию."""
    return {
        "playerAvatarType": "R6",
        "bodyColors": {
            "headColorId": 24,
            "torsoColorId": 23,
            "rightArmColorId": 24,
            "leftArmColorId": 24,
            "rightLegColorId": 119,
            "leftLegColorId": 119,
        },
        "scales": {
            "height": 1.0, "width": 1.0, "head": 1.0, "depth": 1.0,
            "proportion": 0.0, "bodyType": 0.0,
        },
        "assets": [],
    }


def row_to_user(row) -> dict:
    avatar = default_avatar()
    try:
        saved = json.loads(row["avatar_json"])
        for key in ("bodyColors", "scales"):
            if isinstance(saved.get(key), dict):
                avatar[key].update(saved[key])
        if saved.get("playerAvatarType") in ("R6", "R15"):
            avatar["playerAvatarType"] = saved["playerAvatarType"]
        if isinstance(saved.get("assets"), list):
            avatar["assets"] = [i for i in (to_int(x) for x in saved["assets"]) if i is not None]
    except (ValueError, TypeError, AttributeError):
        pass
    try:
        inventory = [i for i in (to_int(x) for x in json.loads(row["inventory_json"])) if i is not None]
    except (ValueError, TypeError):
        inventory = []
    return {
        "id": row["id"],
        "name": row["name"],
        "is_admin": bool(row["is_admin"]),
        "banned": bool(row["banned"]),
        "robux": row["robux"],
        "avatar": avatar,
        "inventory": inventory,
        "created_at": row["created_at"],
    }


def get_user_by_id(user_id) -> Optional[dict]:
    uid = to_int(user_id)
    if uid is None:
        return None
    row = db_one("SELECT * FROM users WHERE id = ?", (uid,))
    return row_to_user(row) if row else None


def get_user_by_name(name: str) -> Optional[dict]:
    row = db_one("SELECT * FROM users WHERE name = ?", (name,))
    return row_to_user(row) if row else None


def save_avatar(user: dict) -> None:
    db_exec("UPDATE users SET avatar_json = ? WHERE id = ?",
            (json.dumps(user["avatar"]), user["id"]))


def save_inventory(user: dict) -> None:
    db_exec("UPDATE users SET inventory_json = ? WHERE id = ?",
            (json.dumps(user["inventory"]), user["id"]))


# Когда игрок последний раз присылал запросы (для статуса «онлайн»)
last_seen = {}
# Последний вошедший игрок (используется только при ANON_FALLBACK=1)
last_login = {"id": None}


def get_user(request: Request) -> Optional[dict]:
    """Определяет игрока по cookie .ROBLOSECURITY. Нет сессии — None."""
    user = None
    raw = request.cookies.get(".ROBLOSECURITY")
    if raw:
        token = raw[len(COOKIE_PREFIX):] if raw.startswith(COOKIE_PREFIX) else raw
        row = db_one("SELECT user_id FROM sessions WHERE token_hash = ?", (_token_hash(token),))
        if row:
            user = get_user_by_id(row["user_id"])
    if user is None and ANON_FALLBACK and last_login["id"]:
        user = get_user_by_id(last_login["id"])
    if user and user["banned"]:
        return None
    if user:
        last_seen[user["id"]] = time.time()
    return user


def is_online(user_id: int) -> bool:
    return time.time() - last_seen.get(user_id, 0) < 120


def balance_of(user: dict) -> int:
    return ADMIN_ROBUX if user["is_admin"] else user["robux"]


def creator_info():
    """Создатель игр и вещей: первый администратор или «DreamBlox»."""
    row = db_one("SELECT id, name FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1")
    return (row["id"], row["name"]) if row else (1, "DreamBlox")


# ---------------------------------------------------------------------------
# Игры и каталог (хранятся в базе, редактируются в админ-панели)
# ---------------------------------------------------------------------------

def game_row(r) -> dict:
    return {"id": r["id"], "name": r["name"], "description": r["description"],
            "playerCount": r["player_count"], "upVotes": r["up_votes"]}


def all_games() -> list:
    return [game_row(r) for r in db_all("SELECT * FROM games ORDER BY id")]


def game_entry(place_id: int) -> dict:
    """Данные игры; для неизвестного id возвращаем заглушку, чтобы Play работал."""
    row = db_one("SELECT * FROM games WHERE id = ?", (place_id,))
    if row:
        return game_row(row)
    return {"id": place_id, "name": f"Place {place_id}", "description": "",
            "playerCount": 0, "upVotes": 0}


def item_row(r) -> dict:
    return {"id": r["id"], "name": r["name"], "assetType": r["asset_type"],
            "price": r["price"], "description": r["description"]}


def all_items() -> list:
    return [item_row(r) for r in db_all("SELECT * FROM catalog_items ORDER BY id")]


def find_item(item_id: int) -> Optional[dict]:
    row = db_one("SELECT * FROM catalog_items WHERE id = ?", (item_id,))
    return item_row(row) if row else None


def catalog_item(item_id: int) -> dict:
    """Товар из каталога; для неизвестного id возвращаем заглушку."""
    return find_item(item_id) or {
        "id": item_id, "name": f"Item {item_id}", "assetType": 8,
        "price": 0, "description": "",
    }


# Типы ассетов (числа как в каталоге 2021 года)
ASSET_TYPE_NAMES = {
    2: "T-Shirt", 8: "Hat", 11: "Shirt", 12: "Pants", 17: "Head", 18: "Face",
    27: "Torso", 28: "RightArm", 29: "LeftArm", 30: "LeftLeg", 31: "RightLeg",
}

# Русские подписи типов (для веб-витрины)
ASSET_TYPE_RU = {
    2: "Футболка", 8: "Аксессуар", 11: "Рубашка", 12: "Штаны", 17: "Голова",
    18: "Лицо", 27: "Торс", 28: "Правая рука", 29: "Левая рука",
    30: "Левая нога", 31: "Правая нога",
}

# Категории витрины: аксессуары, одежда, части тела
ASSET_CATEGORIES = {
    8: "accessories",
    2: "clothing", 11: "clothing", 12: "clothing",
    17: "body", 18: "body", 27: "body", 28: "body", 29: "body",
    30: "body", 31: "body",
}

# Типы, где можно носить только одну вещь (новая заменяет старую)
SINGLE_SLOT_TYPES = [2, 11, 12, 17, 18, 27, 28, 29, 30, 31]


# Запускаем инициализацию базы при старте сервера
init_db()


# ---------------------------------------------------------------------------
# 1. Настройки клиента (Feature Flags)
# ---------------------------------------------------------------------------

def build_settings() -> dict:
    """Базовый набор флагов. Добавляйте свои по мере необходимости."""
    return {
        "applicationSettings": {
            "FFlagVoiceChatEnabled": "True",
            "FFlagDebugVoiceChatEnable": "True",
        }
    }


@app.get("/v2/settings/application/PCDesktopClient")
async def settings_pc():
    return build_settings()


@app.get("/v2/settings/application/AndroidApp")
async def settings_android():
    return build_settings()


# ---------------------------------------------------------------------------
# 2. Параметры подключения к игровой сессии
# ---------------------------------------------------------------------------

@app.get("/Game/Join.ashx")
@app.post("/Game/Join.ashx")
@app.get("/game/join.ashx")   # на случай, если клиент шлёт путь в нижнем регистре
@app.post("/game/join.ashx")
async def game_join(request: Request):
    """Возвращает конфиг подключения. placeId берём из query или из тела."""
    user = get_user(request)
    place_id = request.query_params.get("placeId")

    # Для POST пробуем достать placeId из JSON-тела
    if place_id is None and request.method == "POST":
        try:
            body = await request.json()
            place_id = body.get("placeId")
        except Exception:
            pass  # тела нет или это не JSON — не страшно

    # Приводим к числу, если возможно
    try:
        place_id = int(place_id) if place_id is not None else 0
    except (TypeError, ValueError):
        pass

    user_id = user["id"] if user else 1
    return {
        "MachineAddress": GAME_HOST,
        "ServerPort": GAME_PORT,
        "UserName": user["name"] if user else "Player1",
        "UserId": user_id,
        "PlaceId": place_id,
        "ClientTicket": "test_ticket",
        "CharacterAppearance": (
            f"{public_base(request)}/Asset/CharacterFetch.ashx?userId={user_id}"
        ),
    }


# ---------------------------------------------------------------------------
# 3. Загрузка игровых файлов (ассетов)
# ---------------------------------------------------------------------------

def find_asset_file(asset_id: str) -> Optional[Path]:
    """
    Ищет ./assets/<id>; если точного имени нет, берёт файл с тем же именем
    и любым расширением (12345.rbxm для id=12345). Защищено от ../
    """
    safe_name = Path(asset_id).name
    if not safe_name:
        return None
    file_path = (ASSETS_DIR / safe_name).resolve()
    if file_path.is_file() and ASSETS_DIR.resolve() in file_path.parents:
        return file_path
    for candidate in sorted(ASSETS_DIR.iterdir()):
        if candidate.is_file() and candidate.stem == safe_name:
            return candidate.resolve()
    return None


@app.get("/v1/asset/")
@app.get("/v1/asset")
@app.get("/asset/")
@app.get("/asset")
@app.get("/Asset/")
@app.get("/Asset")
async def get_asset(id: str = ""):
    """Отдаёт файл ./assets/<id> или 404, если его нет."""
    file_path = find_asset_file(id)
    if file_path is None:
        log.warning("Ассет не найден: %s", id)
        return JSONResponse({"error": "Asset not found", "id": id}, status_code=404)
    # Клиент определяет формат по содержимому, поэтому тип всегда бинарный
    return FileResponse(file_path, media_type="application/octet-stream")


# ---------------------------------------------------------------------------
# 4. Настройки голосового чата
# ---------------------------------------------------------------------------

@app.get("/v1/settings")
async def voice_settings():
    return {"isVoiceEnabled": True}


# ---------------------------------------------------------------------------
# 5. Стартовые запросы мобильного клиента (Splash Screen)
# ---------------------------------------------------------------------------

# 5.1. Телеметрия/аналитика: просто подтверждаем получение
@app.get("/mobile/pbe")
@app.post("/mobile/pbe")
async def mobile_pbe():
    return {"status": "ok"}


# 5.2. Проверка версии приложения: "None" = обновление не требуется
@app.get("/v1/app-version")
@app.get("/mobileapi/check-app-version")
async def check_app_version():
    return {"data": {"UpgradeAction": "None"}}


# 5.3. Инициализация устройства
@app.get("/device/initialize")
@app.post("/device/initialize")
async def device_initialize():
    return {
        "browserTrackerId": 123456789,
        "appDeviceIdentifier": "android-device-1",
    }


# 5.4. Переводы и локализация интерфейса
@app.get("/v1/translations")
async def translations():
    return {"data": {}}


@app.get("/v1/translations/supported-locales")
async def supported_locales():
    return {
        "data": [
            {"locale": "en_us", "name": "English (US)"},
            {"locale": "ru_ru", "name": "Русский"},
        ]
    }


# 5.5. Клиентские политики (Universal App Configuration / GUAC)
@app.get("/universal-app-configuration/v1/behaviors/{behavior_name}/content")
async def uac_behavior_content(behavior_name: str):
    log.info("Запрошена политика (behavior): %s", behavior_name)
    return {}


# 5.6. Список поддерживаемых локалей
@app.get("/v1/locales/user-localization-locus-supported-locales")
@app.get("/v1/locales/supported-locales")
async def locales_supported():
    def locale(lid, code, name, native, lang_id, lang_code):
        return {
            "locale": {
                "id": lid,
                "locale": code,
                "name": name,
                "nativeName": native,
                "language": {
                    "id": lang_id,
                    "name": name,
                    "nativeName": native,
                    "languageCode": lang_code,
                },
            },
            "isEnabledForFullExperience": True,
            "isEnabledForSignupAndLogin": True,
            "isEnabledForInGameUgc": True,
        }

    return {
        "data": [
            locale(1, "en_us", "English", "English", 41, "en"),
            locale(2, "ru_ru", "Russian", "Русский", 42, "ru"),
        ]
    }


# ---------------------------------------------------------------------------
# 6. Счётчики аналитики
# ---------------------------------------------------------------------------

@app.get("/v1.1/Counters/Increment/")
@app.post("/v1.1/Counters/Increment/")
@app.get("/v1.1/Counters/Increment")
@app.post("/v1.1/Counters/Increment")
async def counters_increment():
    return {"status": "ok"}


# ---------------------------------------------------------------------------
# 7. Регистрация, вход и проверка полей
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,20}$")


def username_error(name: str):
    """Возвращает (код, сообщение) при ошибке или None, если ник подходит."""
    if not USERNAME_RE.match(name):
        return (4, "Username must be 3-20 characters: letters, digits, underscore")
    if get_user_by_name(name):
        return (1, "Username is already in use")
    return None


def password_error(password: str):
    if len(password) < 8:
        return (1, "Password must be at least 8 characters")
    if len(password) > 128:
        return (1, "Password is too long")
    return None


async def extract_field(request: Request, *names: str) -> str:
    """Ищет значение поля в query или в теле запроса (JSON / форма)."""
    wanted = set(names)
    for key, value in request.query_params.items():
        if key.lower() in wanted:
            return value
    body = await read_body(request)
    for key, value in body.items():
        if str(key).lower() in wanted and isinstance(value, (str, int)):
            return str(value)
    return ""


# 7.1. Проверка ника при вводе (если поле не пришло, считаем ник допустимым)
@app.get("/v1/usernames/validate")
@app.post("/v1/usernames/validate")
@app.get("/UserCheck/checkifinvalidusernameforsignup")
@app.post("/UserCheck/checkifinvalidusernameforsignup")
@app.get("/v1/users/validate-username")
@app.post("/v1/users/validate-username")
async def validate_username(request: Request):
    name = (await extract_field(request, "username", "name", "cvalue")).strip()
    err = username_error(name) if name else None
    if err:
        return {"code": err[0], "message": err[1]}
    return {"code": 0, "message": "Username is valid"}


# 7.2. Проверка пароля при вводе
@app.get("/v2/passwords/validate")
@app.post("/v2/passwords/validate")
@app.get("/v1/passwords/validate")
@app.post("/v1/passwords/validate")
async def validate_password(request: Request):
    password = await extract_field(request, "password")
    err = password_error(password) if password else None
    if err:
        return {"code": err[0], "message": err[1]}
    return {"code": 0, "message": "Password is valid"}


# 7.3. Проверки полей на экране регистрации 2021 года (плоский JSON)
def signup_field_result(err) -> dict:
    code = err[0] if err else 0
    message = err[1] if err else ""
    valid = err is None
    return {
        "IsValid": valid, "ErrorCode": code, "ErrorMessage": message,
        "isValid": valid, "errorCode": code, "errorMessage": message,
    }


@app.get("/signup/is-username-valid")
@app.post("/signup/is-username-valid")
async def signup_username_valid(request: Request):
    name = (await extract_field(request, "username", "name", "cvalue")).strip()
    return signup_field_result(username_error(name) if name else None)


@app.get("/signup/is-password-valid")
@app.post("/signup/is-password-valid")
async def signup_password_valid(request: Request):
    password = await extract_field(request, "password")
    return signup_field_result(password_error(password) if password else None)


def auth_response(user: dict, cookie_value: str) -> JSONResponse:
    """Ответ на успешный вход/регистрацию + сессионная cookie."""
    response = JSONResponse(
        {
            "userId": user["id"],
            "user": {"id": user["id"], "name": user["name"], "displayName": user["name"]},
            "isBanned": False,
            "starterPlaceId": 1818,
        }
    )
    # secure=True + samesite="none" работают только по HTTPS (на Render он включён)
    response.set_cookie(
        key=".ROBLOSECURITY",
        value=cookie_value,
        max_age=31536000,
        path="/",
        httponly=True,
        secure=True,
        samesite="none",
    )
    return response


# 7.4. Регистрация
@app.post("/signup/v1")
@app.post("/v2/signup")
@app.post("/v1/signup")
async def signup(request: Request):
    ip = client_ip(request)
    if bucket_count(f"signup:{ip}", 3600) >= 10:
        return error_response(5, "Too many accounts created. Try again later.", 429)

    body = await read_body(request)
    name = str(body.get("username") or body.get("cvalue") or "").strip()
    password = str(body.get("password") or "")
    err = username_error(name) or password_error(password)
    if err:
        return error_response(err[0], err[1])

    pw_hash = await asyncio.to_thread(hash_password, password)
    free_items = [it["id"] for it in all_items() if it["price"] == 0]
    is_admin = name.lower() in ADMIN_USERNAMES
    try:
        cur = db_exec(
            "INSERT INTO users (name, pw_hash, is_admin, robux, avatar_json, "
            "inventory_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name, pw_hash, int(is_admin), NEW_USER_ROBUX,
             json.dumps(default_avatar()), json.dumps(free_items), time.time()),
        )
    except sqlite3.IntegrityError:
        return error_response(1, "Username is already in use")

    bucket_add(f"signup:{ip}")
    user = get_user_by_id(cur.lastrowid)
    last_login["id"] = user["id"]
    log.info("Регистрация: %s (id=%s, admin=%s)", user["name"], user["id"], is_admin)
    return auth_response(user, create_session(user["id"]))


# 7.5. Вход
@app.post("/v2/login")
@app.post("/v1/login")
async def login(request: Request):
    ip = client_ip(request)
    body = await read_body(request)
    name = str(body.get("username") or body.get("cvalue") or "").strip()[:50]
    password = str(body.get("password") or "")

    # Защита от подбора пароля: не больше 10 неудач за 5 минут на IP и на ник
    ip_key = f"loginfail:ip:{ip}"
    name_key = f"loginfail:name:{name.lower()}"
    if bucket_count(ip_key, 300) >= 10 or bucket_count(name_key, 300) >= 10:
        return error_response(6, "Too many attempts. Please wait a few minutes.", 429)

    row = db_one("SELECT * FROM users WHERE name = ?", (name,))
    stored = row["pw_hash"] if row else DUMMY_HASH
    ok = await asyncio.to_thread(verify_password, password, stored)
    if not row or not ok:
        bucket_add(ip_key)
        bucket_add(name_key)
        return error_response(1, "Incorrect username or password. Please try again.", 403)

    user = row_to_user(row)
    if user["banned"]:
        return error_response(4, "Account has been locked.", 403)

    last_login["id"] = user["id"]
    log.info("Вход: %s (id=%s)", user["name"], user["id"])
    return auth_response(user, create_session(user["id"]))


# 7.6. Выход
@app.post("/v2/logout")
@app.post("/v1/logout")
async def logout(request: Request):
    raw = request.cookies.get(".ROBLOSECURITY")
    if raw:
        drop_session(raw)
    response = JSONResponse({})
    response.delete_cookie(".ROBLOSECURITY", path="/")
    return response


# ---------------------------------------------------------------------------
# 8. Профиль, баланс и проверки сессии
# ---------------------------------------------------------------------------

def unread_count(user_id: int) -> int:
    row = db_one("SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND is_read = 0",
                 (user_id,))
    return row["n"] if row else 0


@app.get("/v1/users/authenticated")
async def authenticated_user(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {"id": user["id"], "name": user["name"], "displayName": user["name"]}


@app.get("/mobileapi/userinfo")
async def mobile_userinfo(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {
        "UserID": user["id"],
        "UserName": user["name"],
        "RobuxBalance": balance_of(user),
        "TicketsBalance": 0,
        "IsAnyBuildersClubMember": False,
        "ThumbnailUrl": "",
    }


@app.get("/my/account/json")
async def my_account_json(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {
        "UserId": user["id"],
        "Name": user["name"],
        "DisplayName": user["name"],
        "IsEmailVerified": True,
        "AgeBracket": 0,
        "UserAbove13": True,
        # Доп. поля на случай, если клиент их читает
        "UserID": user["id"],
        "UserName": user["name"],
        "RobuxBalance": balance_of(user),
        "TicketsBalance": 0,
        "IsAnyBuildersClubMember": False,
        "ThumbnailUrl": "",
    }


@app.get("/users/account-info")
@app.get("/v1/users/account-info")
async def users_account_info(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {
        "UserId": user["id"],
        "Username": user["name"],
        "DisplayName": user["name"],
        "HasPasswordSet": True,
        "Email": None,
        "AgeBracket": 0,
        # Роли получают только администраторы
        "Roles": ["Soothsayer", "Administrator"] if user["is_admin"] else [],
        "MembershipType": 4 if user["is_admin"] else 0,
        "RobuxBalance": balance_of(user),
        "NotificationCount": unread_count(user["id"]),
        "EmailNotificationEnabled": False,
        "PasswordNotificationEnabled": False,
    }


@app.get("/users/{user_id}/canmanage/{asset_id}")
async def can_manage_asset(user_id: str, asset_id: str):
    """Администратор может управлять любым ассетом."""
    target = get_user_by_id(user_id)
    return {"Success": True, "CanManage": bool(target and target["is_admin"])}


# Баланс авторизованного пользователя (без id в пути)
@app.get("/v1/user/currency")
async def my_currency(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {"robux": balance_of(user)}


# Баланс по id: свой или (для админа) любой
@app.get("/v1/users/{user_id}/currency")
@app.get("/economy/v1/users/{user_id}/currency")
async def user_currency(user_id: str, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    if to_int(user_id) != user["id"] and not user["is_admin"]:
        return error_response(0, "Forbidden", 403)
    target = get_user_by_id(user_id)
    return {"robux": balance_of(target) if target else 0}


# Присутствие (онлайн-статус) пользователей
@app.post("/v1/presence/users")
@app.get("/v1/presence/users")
async def presence_users(request: Request):
    body = await read_body(request)
    raw_ids = body.get("userIds", [])
    ids = []
    if isinstance(raw_ids, list):
        ids = [i for i in (to_int(x) for x in raw_ids) if i is not None][:200]
    presences = []
    for uid in ids:
        if not db_one("SELECT 1 FROM users WHERE id = ?", (uid,)):
            continue
        online = is_online(uid)
        presences.append(
            {
                "userPresenceType": 1 if online else 0,
                "lastLocation": "Online" if online else "Offline",
                "placeId": None,
                "rootPlaceId": None,
                "gameId": None,
                "universeId": None,
                "userId": uid,
                "lastOnline": iso(last_seen.get(uid, 0)),
            }
        )
    return {"userPresences": presences}


# Проверки сессии сразу после входа: всегда 200
@app.get("/v1/account/pin")
async def account_pin():
    return {"isEnabled": False, "unlockedUntil": None}


@app.get("/v1/user/screens/contact-upsell")
async def contact_upsell():
    return {"screenType": "None"}


@app.get("/v1/birthdate")
async def birthdate():
    return {"birthMonth": 1, "birthDay": 14, "birthYear": 2006}


@app.get("/v1/gender")
async def gender():
    return {"gender": 2}


@app.get("/v1/description")
async def description():
    return {"description": "Welcome to DreamBlox!"}


# ---------------------------------------------------------------------------
# 9. Витрина игр и активная кнопка Play
# ---------------------------------------------------------------------------

def popular_sort() -> dict:
    """Единственная категория витрины: «Популярные»."""
    return {
        "token": "popular_sort_token",
        "name": "Popular",
        "displayName": "Популярные",
        "gameSetTypeId": 23,
        "gameSetTargetId": 1,
        "timeOptionsAvailable": False,
        "genreOptionsAvailable": False,
        "numberOfRows": 1,
        "numberOfGames": len(all_games()),
        "isDefaultSort": True,
        "contextUniverseId": None,
        "contextCountryRegionId": 0,
        "tokenExpiryInSeconds": 3600,
    }


def game_list_item(place_id: int) -> dict:
    """Карточка игры для списков витрины."""
    g = game_entry(place_id)
    creator_id, creator_name = creator_info()
    return {
        "creatorId": creator_id,
        "creatorName": creator_name,
        "creatorType": "User",
        "creatorHasVerifiedBadge": False,
        "totalUpVotes": g["upVotes"],
        "totalDownVotes": 0,
        "universeId": place_id,
        "name": g["name"],
        "placeId": place_id,
        "playerCount": g["playerCount"],
        "imageToken": f"T_{place_id}",
        "isSponsored": False,
        "nativeAdData": "",
        "price": None,
        "analyticsIdentifier": None,
        "gameDescription": g["description"],
        "genre": "All",
        "minimumAge": 0,
    }


def place_details(place_id: int) -> dict:
    """Детали плейса: всегда доступен для запуска (isPlayable = true)."""
    g = game_entry(place_id)
    creator_id, creator_name = creator_info()
    return {
        "placeId": place_id,
        "name": g["name"],
        "description": g["description"],
        "sourceName": g["name"],
        "sourceDescription": g["description"],
        "builder": creator_name,
        "builderId": creator_id,
        "hasVerifiedBadge": False,
        "isPlayable": True,
        "reasonProhibited": "None",
        "universeId": place_id,
        "universeRootPlaceId": place_id,
        "price": 0,
        "imageToken": f"T_{place_id}",
    }


def universe_details(universe_id: int) -> dict:
    """Детали вселенной для GET /v1/games?universeIds=..."""
    g = game_entry(universe_id)
    creator_id, creator_name = creator_info()
    return {
        "id": universe_id,
        "rootPlaceId": universe_id,
        "name": g["name"],
        "description": g["description"],
        "creator": {
            "id": creator_id,
            "name": creator_name,
            "type": "User",
            "hasVerifiedBadge": False,
        },
        "price": 0,
        "playing": g["playerCount"],
        "visits": 1000,
        "maxPlayers": 50,
        "created": "2021-01-01T00:00:00Z",
        "updated": "2021-01-01T00:00:00Z",
        "genre": "All",
        "isAllGenre": True,
        "favoritedCount": 0,
        "isPlayable": True,
        "reasonProhibited": "None",
    }


@app.get("/v1/games/sorts")
async def games_sorts():
    return {
        "sorts": [popular_sort()],
        "timeFilters": [],
        "genreFilters": [],
        "gameFilters": [],
        "games": [game_list_item(g["id"]) for g in all_games()],
    }


@app.get("/v1/games/list")
@app.get("/games/list-json")
async def games_list():
    return {
        "games": [game_list_item(g["id"]) for g in all_games()],
        "sorts": [popular_sort()],
        "suggestedKeyword": None,
        "correctedKeyword": None,
        "filteringKeyword": None,
    }


@app.get("/v1/games/multiget-place-details")
async def multiget_place_details(request: Request):
    ids = parse_ids(request, "placeIds") or [g["id"] for g in all_games()]
    return [place_details(i) for i in ids]


@app.get("/v1/games")
async def games_details(request: Request):
    ids = parse_ids(request, "universeIds", "placeIds") or [g["id"] for g in all_games()]
    return {"data": [universe_details(i) for i in ids]}


@app.get("/v1/games/recommendations/game/{universe_id}")
async def game_recommendations(universe_id: str):
    return {
        "games": [game_list_item(g["id"]) for g in all_games()],
        "nextPageToken": None,
    }


@app.get("/omni-recommendations")
@app.post("/omni-recommendations")
async def omni_recommendations():
    games = all_games()
    return {
        "requestId": "test-request-id",
        "sorts": [
            {
                "topicId": 1,
                "topic": "Популярные",
                "treatmentType": "Carousel",
                "recommendationList": [
                    {"contentType": "Game", "contentId": g["id"]} for g in games
                ],
            }
        ],
        "contentMetadata": {
            "Game": {
                str(g["id"]): {
                    "rootPlaceId": g["id"],
                    "name": g["name"],
                    "playerCount": g["playerCount"],
                    "totalUpVotes": g["upVotes"],
                    "totalDownVotes": 0,
                    "minimumAge": 0,
                }
                for g in games
            }
        },
        "nextPageToken": None,
    }


# ---------------------------------------------------------------------------
# 10. Иконки (Thumbnails) и генератор PNG
# ---------------------------------------------------------------------------

@app.get("/v1/games/icons")
@app.get("/v1/games/multiget/thumbnails")
@app.get("/v1/users/avatar-headshot")
@app.get("/v1/users/avatar")
@app.get("/v1/assets/thumbnails")
async def thumbnails(request: Request):
    """Для любых targetIds / universeIds / userIds / assetIds отдаёт ссылки на иконки."""
    ids = parse_ids(request, "targetIds", "universeIds", "userIds", "assetIds")
    base = public_base(request)
    return {
        "data": [
            {
                "targetId": i,
                "state": "Completed",
                "imageUrl": f"{base}/game-icon/{i}.png",
            }
            for i in ids
        ]
    }


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    """Один блок PNG: длина + тип + данные + CRC."""
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    )


@lru_cache(maxsize=256)
def make_png(seed: int, size: int = 128) -> bytes:
    """
    Генерирует цветной квадратный PNG (диагональный градиент), цвет зависит
    от seed. Только встроенные zlib и struct, без сторонних библиотек.
    """
    base = (
        (seed * 67 + 40) % 180 + 40,
        (seed * 131 + 90) % 180 + 40,
        (seed * 197 + 140) % 180 + 40,
    )
    rows = bytearray()
    for y in range(size):
        rows.append(0)  # фильтр строки: None
        for x in range(size):
            k = 1.0 - 0.45 * (x + y) / (2 * size)  # затемнение к углу
            rows += bytes((int(base[0] * k), int(base[1] * k), int(base[2] * k)))

    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)  # 8 бит, RGB
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", header)
        + _png_chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + _png_chunk(b"IEND", b"")
    )


@app.get("/game-icon/{target_id}.png")
async def game_icon(target_id: str):
    seed = int(target_id) if target_id.isdigit() else zlib.crc32(target_id.encode())
    return Response(
        content=make_png(seed),
        media_type="image/png",
        headers={"Cache-Control": "public, max-age=86400"},
    )


# ---------------------------------------------------------------------------
# 11. Каталог, покупки, инвентарь
# ---------------------------------------------------------------------------

def catalog_entry(it: dict) -> dict:
    """Полная карточка товара для экранов каталога."""
    creator_id, creator_name = creator_info()
    return {
        "id": it["id"],
        "itemType": "Asset",
        "assetType": it["assetType"],
        "name": it["name"],
        "description": it["description"],
        "productId": it["id"],
        "price": it["price"],
        "creatorTargetId": creator_id,
        "creatorName": creator_name,
        "creatorType": "User",
        "hasVerifiedBadge": False,
        "favoriteCount": 0,
        "purchaseCount": 0,
        "itemStatus": [],
        "itemRestrictions": [],
    }


@app.get("/v1/search/items")
@app.get("/v1/search/items/details")
async def search_items():
    return {
        "keyword": None,
        "previousPageCursor": None,
        "nextPageCursor": None,
        "data": [catalog_entry(it) for it in all_items()],
    }


# Подробности по списку товаров (POST: {"items": [{"itemType": "Asset", "id": 1001}]})
@app.post("/v1/catalog/items/details")
async def catalog_items_details(request: Request):
    body = await read_body(request)
    wanted = []
    items = body.get("items", [])
    if isinstance(items, list):
        for entry in items:
            try:
                wanted.append(int(entry.get("id")))
            except (AttributeError, TypeError, ValueError):
                continue
    if not wanted:
        wanted = [it["id"] for it in all_items()]
    return {"data": [catalog_entry(catalog_item(i)) for i in wanted]}


@app.get("/catalog/json")
async def catalog_json():
    creator_id, creator_name = creator_info()
    return [
        {
            "AssetId": it["id"],
            "ProductId": it["id"],
            "Name": it["name"],
            "Description": it["description"],
            "AssetTypeId": it["assetType"],
            "Price": it["price"],
            "PriceInRobux": it["price"],
            "Creator": creator_name,
            "CreatorTargetId": creator_id,
            "IsForSale": True,
            "IsNew": False,
            "Sales": 0,
            "FavoritedCount": 0,
        }
        for it in all_items()
    ]


# Покупка: бесплатное добавляется сразу, платное списывает Robux
@app.post("/v1/purchases/products/{product_id}")
async def purchase_product(product_id: int, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()

    def result(ok: bool, reason: str) -> dict:
        return {"purchased": ok, "reason": reason, "productId": product_id}

    item = find_item(product_id)
    if not item:
        return result(False, "ItemNotFound")
    if product_id in user["inventory"]:
        return result(False, "AlreadyOwned")
    if item["price"] > 0 and not user["is_admin"]:
        if user["robux"] < item["price"]:
            return result(False, "InsufficientFunds")
        db_exec("UPDATE users SET robux = robux - ? WHERE id = ?", (item["price"], user["id"]))

    user["inventory"].append(product_id)
    save_inventory(user)
    log.info("Покупка: %s купил %s", user["name"], product_id)
    return result(True, "Success")


# Инвентарь пользователя
@app.get("/v1/users/{user_id}/inventory")
async def user_inventory_list(user_id: str):
    target = get_user_by_id(user_id)
    if not target:
        return error_response(3, "The user is invalid or does not exist.", 404)
    data = []
    for item_id in target["inventory"]:
        it = catalog_item(item_id)
        data.append(
            {
                "id": item_id,
                "assetId": item_id,
                "name": it["name"],
                "assetType": it["assetType"],
                "assetTypeId": it["assetType"],
                "created": "2021-01-01T00:00:00Z",
            }
        )
    return {"previousPageCursor": None, "nextPageCursor": None, "data": data}


# ---------------------------------------------------------------------------
# 12. Аватар: надетое, цвета тела, тип, пропорции
# ---------------------------------------------------------------------------

def avatar_payload(user: dict) -> dict:
    av = user["avatar"]
    assets = []
    for item_id in av["assets"]:
        it = catalog_item(item_id)
        assets.append(
            {
                "id": item_id,
                "name": it["name"],
                "assetType": {
                    "id": it["assetType"],
                    "name": ASSET_TYPE_NAMES.get(it["assetType"], "Asset"),
                },
            }
        )
    return {
        "scales": dict(av["scales"]),
        "playerAvatarType": av["playerAvatarType"],
        "bodyColors": dict(av["bodyColors"]),
        "assets": assets,
        "defaultShirtApplied": False,
        "defaultPantsApplied": False,
        "emotes": [],
    }


@app.get("/v1/avatar")
async def my_avatar(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return avatar_payload(user)


@app.get("/v1/users/{user_id}/avatar")
async def user_avatar(user_id: str):
    target = get_user_by_id(user_id)
    if not target:
        return error_response(3, "The user is invalid or does not exist.", 404)
    return avatar_payload(target)


@app.get("/v1/users/{user_id}/currently-wearing")
async def currently_wearing(user_id: str):
    target = get_user_by_id(user_id)
    return {"assetIds": list(target["avatar"]["assets"]) if target else []}


# Надеть вещи (список assetIds целиком заменяет текущий)
@app.post("/v1/avatar/set-wearing-assets")
async def set_wearing_assets(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    body = await read_body(request)
    raw_ids = body.get("assetIds", [])
    ids = []
    inventory_changed = False
    if isinstance(raw_ids, list):
        for value in raw_ids:
            i = to_int(value)
            if i is None or i in ids:
                continue
            if i in user["inventory"]:
                ids.append(i)
                continue
            # Бесплатную вещь из каталога выдаём автоматически
            item = find_item(i)
            if item and item["price"] == 0:
                user["inventory"].append(i)
                inventory_changed = True
                ids.append(i)
    user["avatar"]["assets"] = ids
    save_avatar(user)
    if inventory_changed:
        save_inventory(user)
    log.info("Надето у %s: %s", user["name"], ids)
    return {"success": True}


# Цвета тела (цвет кожи): принимаем любые из шести ключей
@app.post("/v1/avatar/set-body-colors")
async def set_body_colors(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    body = await read_body(request)
    # Цвета могут прийти на верхнем уровне или внутри объекта "bodyColors"
    if isinstance(body.get("bodyColors"), dict):
        body = body["bodyColors"]
    for key in user["avatar"]["bodyColors"]:
        value = to_int(body.get(key))
        if value is not None:
            user["avatar"]["bodyColors"][key] = value
    save_avatar(user)
    return {"success": True}


# Тип аватара: R6 или R15
@app.post("/v1/avatar/set-player-avatar-type")
async def set_player_avatar_type(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    body = await read_body(request)
    value = str(body.get("playerAvatarType", "")).upper()
    if value in ("R6", "R15"):
        user["avatar"]["playerAvatarType"] = value
        save_avatar(user)
        return {"success": True}
    return {"success": False}


# Пропорции тела
@app.post("/v1/avatar/set-scales")
async def set_scales(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    body = await read_body(request)
    for key in user["avatar"]["scales"]:
        try:
            user["avatar"]["scales"][key] = float(body[key])
        except (KeyError, TypeError, ValueError):
            continue
    save_avatar(user)
    return {"success": True}


@app.post("/v1/avatar/redraw-thumbnail")
async def redraw_thumbnail():
    return {"success": True}


# ---------------------------------------------------------------------------
# 13. Правила редактора аватара и внешний вид персонажа в 3D-игре
# ---------------------------------------------------------------------------

# Стандартные цвета BrickColor: (id, название, hex)
BRICK_COLORS = [
    (1, "White", "#F2F3F3"), (5, "Brick yellow", "#D7C59A"),
    (18, "Nougat", "#CC8E69"), (21, "Bright red", "#C4281C"),
    (23, "Bright blue", "#0D69AC"), (24, "Bright yellow", "#F5CD30"),
    (26, "Black", "#1B2A35"), (28, "Dark green", "#287F47"),
    (37, "Bright green", "#4B974B"), (102, "Medium blue", "#6E99CA"),
    (105, "Br. yellowish orange", "#E29B40"), (106, "Bright orange", "#DA8541"),
    (119, "Br. yellowish green", "#A4BD47"), (125, "Light orange", "#EAB892"),
    (194, "Medium stone grey", "#A3A2A5"), (199, "Dark stone grey", "#635F62"),
    (217, "Brown", "#7C5C46"), (226, "Cool yellow", "#FDEA8D"),
]

# Базовая (укороченная) палитра для первого экрана выбора цвета
BASIC_BRICK_COLOR_IDS = [1, 5, 18, 125, 217, 26, 194, 21, 23, 24, 28, 105]


def brick_color_entries(ids=None) -> list:
    return [
        {"brickColorId": cid, "hexColor": hex_value, "name": name}
        for cid, name, hex_value in BRICK_COLORS
        if ids is None or cid in ids
    ]


@app.get("/v1/avatar-rules")
async def avatar_rules():
    return {
        "playerAvatarTypes": ["R6", "R15"],
        "scales": {
            "height": {"min": 0.9, "max": 1.05, "increment": 0.01},
            "width": {"min": 0.7, "max": 1.0, "increment": 0.01},
            "head": {"min": 0.95, "max": 1.0, "increment": 0.01},
            "proportion": {"min": 0.0, "max": 1.0, "increment": 0.01},
            "bodyType": {"min": 0.0, "max": 1.0, "increment": 0.01},
        },
        "wearableAssetTypes": [
            {"maxNumber": 3, "id": 8, "name": "Hat"},
            {"maxNumber": 1, "id": 2, "name": "T-Shirt"},
            {"maxNumber": 1, "id": 11, "name": "Shirt"},
            {"maxNumber": 1, "id": 12, "name": "Pants"},
            {"maxNumber": 1, "id": 18, "name": "Face"},
            {"maxNumber": 1, "id": 17, "name": "Head"},
            {"maxNumber": 1, "id": 27, "name": "Torso"},
            {"maxNumber": 1, "id": 28, "name": "Right Arm"},
            {"maxNumber": 1, "id": 29, "name": "Left Arm"},
            {"maxNumber": 1, "id": 30, "name": "Left Leg"},
            {"maxNumber": 1, "id": 31, "name": "Right Leg"},
        ],
        "bodyColorsPalette": brick_color_entries(),
        "basicBodyColorsPalette": brick_color_entries(BASIC_BRICK_COLOR_IDS),
        "minimumDeltaEBodyColorDifference": 11.4,
        "proportionsAndBodyTypeEnabledForUser": True,
        "defaultClothingAssetLists": {
            "defaultShirtAssetIds": [],
            "defaultPantsAssetIds": [],
        },
        "bundlesEnabledForUser": False,
        "emotesEnabledForUser": False,
    }


# Что загружать для внешнего вида персонажа: цвета тела + надетые вещи,
# для которых в папке assets/ есть файл (отсутствующие пропускаем)
@app.get("/Asset/CharacterFetch.ashx")
@app.get("/asset/characterfetch.ashx")
async def character_fetch(request: Request):
    raw_id = request.query_params.get("userId")
    target = get_user_by_id(raw_id)
    user_id = target["id"] if target else (to_int(raw_id) or 1)
    base = public_base(request)
    parts = [f"{base}/Asset/BodyColors.ashx?userId={user_id}"]
    if target:
        for item_id in target["avatar"]["assets"]:
            if find_asset_file(str(item_id)):
                parts.append(f"{base}/asset/?id={item_id}")
    return Response(content=";".join(parts), media_type="text/plain")


# Цвета тела в формате Roblox XML (для RCCService / Studio)
@app.get("/Asset/BodyColors.ashx")
@app.get("/asset/bodycolors.ashx")
async def body_colors_xml(request: Request):
    target = get_user_by_id(request.query_params.get("userId"))
    c = target["avatar"]["bodyColors"] if target else default_avatar()["bodyColors"]
    xml = (
        '<roblox xmlns:xmime="http://www.w3.org/2005/05/xmlmime" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        'xsi:noNamespaceSchemaLocation="http://www.roblox.com/roblox.xsd" '
        'version="4">'
        '<External>null</External><External>nil</External>'
        '<Item class="BodyColors" referent="RBX0"><Properties>'
        f'<int name="HeadColor">{c["headColorId"]}</int>'
        f'<int name="LeftArmColor">{c["leftArmColorId"]}</int>'
        f'<int name="LeftLegColor">{c["leftLegColorId"]}</int>'
        '<string name="Name">Body Colors</string>'
        f'<int name="RightArmColor">{c["rightArmColorId"]}</int>'
        f'<int name="RightLegColor">{c["rightLegColorId"]}</int>'
        f'<int name="TorsoColor">{c["torsoColorId"]}</int>'
        '<bool name="archivable">true</bool>'
        '</Properties></Item></roblox>'
    )
    return Response(content=xml, media_type="application/xml")


# ---------------------------------------------------------------------------
# 14. Друзья, поиск игроков и уведомления
# ---------------------------------------------------------------------------

def public_user(row) -> dict:
    return {
        "id": row["id"],
        "name": row["name"],
        "displayName": row["name"],
        "hasVerifiedBadge": False,
        "isOnline": is_online(row["id"]),
    }


def friends_of(user_id: int) -> list:
    rows = db_all(
        "SELECT u.id, u.name FROM friends f JOIN users u ON u.id = f.friend_id "
        "WHERE f.user_id = ? ORDER BY u.name COLLATE NOCASE",
        (user_id,),
    )
    return [public_user(r) for r in rows]


def incoming_requests(user_id: int) -> list:
    rows = db_all(
        "SELECT u.id, u.name, fr.created_at FROM friend_requests fr "
        "JOIN users u ON u.id = fr.from_id WHERE fr.to_id = ? ORDER BY fr.created_at DESC",
        (user_id,),
    )
    result = []
    for r in rows:
        entry = public_user(r)
        entry["friendRequest"] = {"sentAt": iso(r["created_at"]), "senderId": r["id"]}
        result.append(entry)
    return result


def are_friends(a: int, b: int) -> bool:
    return bool(db_one("SELECT 1 FROM friends WHERE user_id = ? AND friend_id = ?", (a, b)))


def notify(user_id: int, text: str) -> None:
    db_exec(
        "INSERT INTO notifications (user_id, text, created_at) VALUES (?, ?, ?)",
        (user_id, text[:300], time.time()),
    )


def make_friends(a: int, b: int) -> None:
    with _db_lock:
        _db.execute(
            "DELETE FROM friend_requests WHERE (from_id = ? AND to_id = ?) "
            "OR (from_id = ? AND to_id = ?)",
            (a, b, b, a),
        )
        _db.execute("INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)", (a, b))
        _db.execute("INSERT OR IGNORE INTO friends (user_id, friend_id) VALUES (?, ?)", (b, a))
        _db.commit()


@app.get("/v1/users/{user_id}/friends")
async def user_friends(user_id: str):
    uid = to_int(user_id)
    return {"data": friends_of(uid) if uid else []}


@app.get("/v1/users/{user_id}/friends/count")
async def user_friends_count(user_id: str):
    uid = to_int(user_id)
    return {"count": len(friends_of(uid)) if uid else 0}


@app.get("/v1/my/friends/count")
async def my_friends_count(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {"count": len(friends_of(user["id"]))}


@app.get("/v1/user/friend-requests/count")
async def friend_requests_count(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {"count": len(incoming_requests(user["id"]))}


@app.get("/v1/my/friends/requests")
async def my_friend_requests(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {
        "previousPageCursor": None,
        "nextPageCursor": None,
        "data": incoming_requests(user["id"]),
    }


@app.post("/v1/users/{target_id}/request-friendship")
async def request_friendship(target_id: str, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    if not rate_allow(f"freq:{user['id']}", 30, 3600):
        return error_response(5, "Too many friend requests. Try again later.", 429)
    target = get_user_by_id(target_id)
    if not target or target["id"] == user["id"]:
        return error_response(1, "The target user is invalid or does not exist.")
    if are_friends(user["id"], target["id"]):
        return {"success": True}
    # Встречная заявка уже есть — сразу становимся друзьями
    if db_one("SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?",
              (target["id"], user["id"])):
        make_friends(user["id"], target["id"])
        notify(target["id"], f"{user['name']} принял(а) вашу заявку в друзья")
    else:
        db_exec(
            "INSERT OR IGNORE INTO friend_requests (from_id, to_id, created_at) VALUES (?, ?, ?)",
            (user["id"], target["id"], time.time()),
        )
        notify(target["id"], f"{user['name']} хочет добавить вас в друзья")
    return {"success": True}


@app.post("/v1/users/{target_id}/accept-friend-request")
async def accept_friend_request(target_id: str, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    tid = to_int(target_id)
    if tid is None or not db_one(
        "SELECT 1 FROM friend_requests WHERE from_id = ? AND to_id = ?", (tid, user["id"])
    ):
        return error_response(2, "The friend request does not exist.")
    make_friends(user["id"], tid)
    notify(tid, f"{user['name']} принял(а) вашу заявку в друзья")
    return {"success": True}


@app.post("/v1/users/{target_id}/decline-friend-request")
async def decline_friend_request(target_id: str, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    tid = to_int(target_id)
    if tid is not None:
        db_exec("DELETE FROM friend_requests WHERE from_id = ? AND to_id = ?", (tid, user["id"]))
    return {"success": True}


@app.post("/v1/users/{target_id}/unfriend")
async def unfriend(target_id: str, request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    tid = to_int(target_id)
    if tid is not None:
        db_exec(
            "DELETE FROM friends WHERE (user_id = ? AND friend_id = ?) "
            "OR (user_id = ? AND friend_id = ?)",
            (user["id"], tid, tid, user["id"]),
        )
    return {"success": True}


# Поиск игроков по нику (только для авторизованных)
@app.get("/v1/users/search")
async def users_search(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    keyword = request.query_params.get("keyword", "").strip()[:20]
    if not keyword:
        return {"previousPageCursor": None, "nextPageCursor": None, "data": []}
    escaped = keyword.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = db_all(
        "SELECT id, name FROM users WHERE name LIKE ? ESCAPE '\\' AND id != ? "
        "AND banned = 0 ORDER BY name COLLATE NOCASE LIMIT 20",
        (f"%{escaped}%", user["id"]),
    )
    return {
        "previousPageCursor": None,
        "nextPageCursor": None,
        "data": [public_user(r) for r in rows],
    }


# Публичная карточка игрока (после статичных /v1/users/... маршрутов)
@app.get("/v1/users/{user_id}")
async def user_info(user_id: str):
    target = get_user_by_id(user_id)
    if not target:
        return error_response(3, "The user is invalid or does not exist.", 404)
    return {
        "description": "",
        "created": iso(target["created_at"]),
        "isBanned": target["banned"],
        "externalAppDisplayName": None,
        "hasVerifiedBadge": False,
        "id": target["id"],
        "name": target["name"],
        "displayName": target["name"],
    }


@app.get("/v2/stream-notifications/unread-count")
async def stream_unread_count(request: Request):
    user = get_user(request)
    if not user:
        return unauthorized()
    return {"unreadNotifications": unread_count(user["id"]), "statusMessage": "Ok"}


# ---------------------------------------------------------------------------
# 15. Встроенные веб-страницы для вкладок WebView
# ---------------------------------------------------------------------------

PAGE_CSS = """
:root { color-scheme: light dark; --bg: #f4f5f7; --fg: #1b1d21; --card: #ffffff;
        --muted: #6b7280; --accent: #2563eb; --danger: #dc2626; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #15171a; --fg: #eceef1; --card: #1f2227; --muted: #9aa1ab;
          --accent: #4f8cff; --danger: #f87171; }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 16px; background: var(--bg); color: var(--fg);
       font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
h1 { font-size: 20px; margin: 0 0 16px; }
h2 { font-size: 15px; margin: 16px 0 8px; color: var(--muted); font-weight: 600; }
.empty { color: var(--muted); text-align: center; padding: 48px 16px; font-size: 16px; }
.grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; }
.card { background: var(--card); border-radius: 12px; padding: 12px; text-align: center; }
.card img { width: 100%; aspect-ratio: 1 / 1; border-radius: 8px; object-fit: cover; }
.name { font-weight: 600; margin: 8px 0 2px; font-size: 14px; }
.price { color: var(--muted); font-size: 13px; margin-bottom: 8px; }
button { width: 100%; padding: 10px; border: 0; border-radius: 8px;
         background: var(--accent); color: #fff; font-size: 15px; font-weight: 600; }
button.small { width: auto; padding: 6px 12px; font-size: 13px; margin-left: 6px; }
button.danger { background: var(--danger); }
.panel { background: var(--card); border-radius: 12px; padding: 16px; margin-bottom: 12px; }
.big { font-size: 28px; font-weight: 700; margin: 4px 0; word-break: break-word; }
.muted { color: var(--muted); font-size: 14px; line-height: 1.5; }
.row { display: flex; justify-content: space-between; align-items: center; gap: 12px;
       padding: 10px 0; border-bottom: 1px solid rgba(128, 128, 128, 0.25); }
.row:last-child { border-bottom: 0; }
.row span:first-child { color: var(--muted); }
.row span:last-child { font-weight: 600; text-align: right; }
ol { padding-left: 20px; margin: 0; line-height: 1.6; }
li { margin-bottom: 8px; }
input[type=text], input[type=number], input[type=password] {
  width: 100%; padding: 10px; margin: 4px 0 10px; border-radius: 8px; font-size: 15px;
  border: 1px solid rgba(128, 128, 128, 0.5); background: var(--bg); color: var(--fg); }
label { display: block; font-size: 13px; color: var(--muted); }
label.check { display: flex; gap: 8px; align-items: center; margin-bottom: 10px; color: var(--fg); }
.btns { display: flex; gap: 8px; }
"""


def render_page(title: str, body: str, script: str = "", extra_css: str = "") -> HTMLResponse:
    """Оборачивает содержимое в мобильную HTML-страницу."""
    script_tag = f"<script>{script}</script>" if script else ""
    page = (
        '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{PAGE_CSS}{extra_css}</style>"
        f"</head><body>{body}{script_tag}</body></html>"
    )
    return HTMLResponse(page)


def login_needed(title: str) -> HTMLResponse:
    return render_page(
        title,
        f"<h1>{html.escape(title)}</h1><div class='empty'>Войдите в аккаунт, чтобы продолжить</div>",
    )


# --- Друзья ---------------------------------------------------------------

FRIENDS_JS = """
function call(url) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}"
  });
}
document.addEventListener("click", function (e) {
  var b = e.target.closest("button[data-act]");
  if (!b) { return; }
  b.disabled = true;
  call("/v1/users/" + b.dataset.id + "/" + b.dataset.act).then(function () {
    location.reload();
  });
});
document.getElementById("find").addEventListener("click", function () {
  var q = document.getElementById("q").value.trim();
  var box = document.getElementById("results");
  box.textContent = "";
  if (!q) { return; }
  fetch("/v1/users/search?keyword=" + encodeURIComponent(q))
    .then(function (r) { return r.json(); })
    .then(function (d) {
      var list = d.data || [];
      if (!list.length) { box.textContent = "Никого не найдено"; return; }
      list.forEach(function (u) {
        var row = document.createElement("div");
        row.className = "row";
        var name = document.createElement("span");
        name.textContent = u.name;
        var cell = document.createElement("span");
        var btn = document.createElement("button");
        btn.className = "small";
        btn.textContent = "Добавить";
        btn.dataset.act = "request-friendship";
        btn.dataset.id = u.id;
        cell.appendChild(btn);
        row.appendChild(name);
        row.appendChild(cell);
        box.appendChild(row);
      });
    });
});
"""


def person_row(p: dict, buttons: str) -> str:
    dot = "🟢" if p["isOnline"] else "⚪"
    return (
        f"<div class='row'><span>{dot} {html.escape(p['name'])}</span>"
        f"<span>{buttons}</span></div>"
    )


def act_button(act: str, label: str, uid: int, cls: str = "small") -> str:
    return f"<button class='{cls}' data-act='{act}' data-id='{uid}'>{label}</button>"


@app.get("/users/friends")
async def page_friends(request: Request):
    user = get_user(request)
    if not user:
        return login_needed("Друзья DreamBlox")

    requests_html = "".join(
        person_row(
            p,
            act_button("accept-friend-request", "Принять", p["id"])
            + act_button("decline-friend-request", "Отклонить", p["id"], "small danger"),
        )
        for p in incoming_requests(user["id"])
    )
    friends_html = "".join(
        person_row(p, act_button("unfriend", "Убрать", p["id"], "small danger"))
        for p in friends_of(user["id"])
    )

    body = "<h1>Друзья DreamBlox</h1>"
    if requests_html:
        body += f"<h2>Заявки в друзья</h2><div class='panel'>{requests_html}</div>"
    body += "<h2>Мои друзья</h2>"
    body += (
        f"<div class='panel'>{friends_html}</div>"
        if friends_html
        else "<div class='panel muted'>Список друзей пока пуст</div>"
    )
    body += (
        "<h2>Найти игрока</h2><div class='panel'>"
        "<input id='q' type='text' placeholder='Ник игрока' maxlength='20'>"
        "<button id='find'>Искать</button><div id='results' class='muted'></div></div>"
    )
    return render_page("Друзья DreamBlox", body, FRIENDS_JS)


# --- Уведомления ----------------------------------------------------------

@app.get("/notificationstream/embedded")
async def page_notifications(request: Request):
    user = get_user(request)
    if not user:
        return login_needed("Уведомления DreamBlox")

    rows = db_all(
        "SELECT text, created_at FROM notifications WHERE user_id = ? "
        "ORDER BY id DESC LIMIT 50",
        (user["id"],),
    )
    # Открытие страницы = все уведомления прочитаны
    db_exec("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user["id"],))

    body = "<h1>Уведомления DreamBlox</h1>"
    if rows:
        body += "".join(
            f"<div class='panel'>{html.escape(r['text'])}"
            f"<div class='muted'>{iso(r['created_at'])}</div></div>"
            for r in rows
        )
    else:
        body += "<div class='empty'>Новых уведомлений нет</div>"
    return render_page("Уведомления DreamBlox", body)


# --- Каталог --------------------------------------------------------------

# Цвета тела для витрины: (id цвета, hex)
BODY_COLOR_PALETTE = [
    (1, "#F2F3F3"), (5, "#D7C59A"), (18, "#CC8E69"), (125, "#EAB892"),
    (217, "#7C5C46"), (26, "#1B2A35"), (194, "#A3A2A5"), (21, "#C4281C"),
    (23, "#0D69AC"), (24, "#F5CD30"), (28, "#287F47"), (105, "#E29B40"),
]

CATALOG_CATEGORIES = [
    ("all", "Все"), ("accessories", "Аксессуары"),
    ("clothing", "Одежда"), ("body", "Тело"),
]

CATALOG_CSS = """
.row-scroll { display: flex; gap: 8px; overflow-x: auto; padding-bottom: 4px; }
.chip { width: auto; padding: 8px 14px; background: var(--card); color: var(--fg);
        font-size: 14px; white-space: nowrap; }
.chip.active { background: var(--accent); color: #fff; }
.swatch { width: 36px; height: 36px; padding: 0; border-radius: 50%;
          flex: 0 0 auto; border: 2px solid rgba(128, 128, 128, 0.4); }
.swatch.selected { outline: 3px solid var(--accent); outline-offset: 2px; }
.grid { margin-top: 12px; }
"""

# JS витрины: надеть/снять, фильтр по категориям, выбор цвета тела
CATALOG_JS = """
var worn = __WORN__;
var single = __SINGLE__;
var wearBtns = Array.prototype.slice.call(document.querySelectorAll("button.wear"));
var typeOf = {};
wearBtns.forEach(function (b) { typeOf[b.dataset.id] = Number(b.dataset.type); });

function post(url, data) {
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data)
  }).catch(function () {});
}

function refresh() {
  wearBtns.forEach(function (b) {
    b.textContent = worn.indexOf(Number(b.dataset.id)) >= 0 ? "Снять" : "Надеть";
  });
}

wearBtns.forEach(function (b) {
  b.addEventListener("click", function () {
    var id = Number(b.dataset.id);
    var type = Number(b.dataset.type);
    var i = worn.indexOf(id);
    if (i >= 0) {
      worn.splice(i, 1);
    } else {
      if (single.indexOf(type) >= 0) {
        worn = worn.filter(function (w) { return typeOf[w] !== type; });
      }
      worn.push(id);
    }
    refresh();
    post("/v1/avatar/set-wearing-assets", { assetIds: worn });
  });
});

document.querySelectorAll(".chip").forEach(function (chip) {
  chip.addEventListener("click", function () {
    document.querySelectorAll(".chip").forEach(function (c) { c.classList.remove("active"); });
    chip.classList.add("active");
    var cat = chip.dataset.cat;
    document.querySelectorAll(".card").forEach(function (card) {
      card.style.display = (cat === "all" || card.dataset.cat === cat) ? "" : "none";
    });
  });
});

document.querySelectorAll(".swatch").forEach(function (s) {
  s.addEventListener("click", function () {
    document.querySelectorAll(".swatch").forEach(function (x) { x.classList.remove("selected"); });
    s.classList.add("selected");
    var c = Number(s.dataset.color);
    post("/v1/avatar/set-body-colors", {
      headColorId: c, torsoColorId: c, rightArmColorId: c,
      leftArmColorId: c, rightLegColorId: c, leftLegColorId: c
    });
  });
});

refresh();
"""


@app.get("/catalog")
async def page_catalog(request: Request):
    user = get_user(request)
    if not user:
        return login_needed("Каталог DreamBlox")

    current_color = user["avatar"]["bodyColors"]["headColorId"]
    worn_ids = user["avatar"]["assets"]

    chips = "".join(
        f"<button class='chip{' active' if key == 'all' else ''}' "
        f"data-cat='{key}'>{title}</button>"
        for key, title in CATALOG_CATEGORIES
    )

    swatches = []
    for color_id, hex_value in BODY_COLOR_PALETTE:
        selected = " selected" if color_id == current_color else ""
        swatches.append(
            f"<button class='swatch{selected}' data-color='{color_id}' "
            f"style='background:{hex_value}' aria-label='Цвет {color_id}'></button>"
        )

    cards = []
    for it in all_items():
        asset_type = it["assetType"]
        category = ASSET_CATEGORIES.get(asset_type, "accessories")
        type_title = ASSET_TYPE_RU.get(asset_type, "Вещь")
        price = "Бесплатно" if it["price"] == 0 else f"{it['price']} R$"
        cards.append(
            f"<div class='card' data-cat='{category}'>"
            f"<img src='/game-icon/{it['id']}.png' alt=''>"
            f"<div class='name'>{html.escape(it['name'])}</div>"
            f"<div class='price'>{type_title} · {price}</div>"
            f"<button class='wear' data-id='{it['id']}' "
            f"data-type='{asset_type}'>Надеть</button>"
            "</div>"
        )

    body = (
        "<h1>Каталог DreamBlox</h1>"
        "<h2>Цвет тела</h2>"
        f"<div class='row-scroll'>{''.join(swatches)}</div>"
        "<h2>Категории</h2>"
        f"<div class='row-scroll'>{chips}</div>"
        f"<div class='grid'>{''.join(cards)}</div>"
    )
    script = (
        CATALOG_JS.replace("__WORN__", json.dumps(worn_ids))
        .replace("__SINGLE__", json.dumps(SINGLE_SLOT_TYPES))
    )
    return render_page("Каталог DreamBlox", body, script, CATALOG_CSS)


# --- Баланс, условия, аккаунт ---------------------------------------------

# JS страницы баланса: кнопка увеличивает отображаемое число (только на экране)
ROBUX_JS = """
var balance = __BALANCE__;
var out = document.getElementById("balance");
document.getElementById("topup").addEventListener("click", function () {
  balance += 1000;
  out.textContent = balance.toLocaleString("en-US");
});
"""


@app.get("/upgrades/robux")
async def page_robux(request: Request):
    user = get_user(request)
    if not user:
        return login_needed("Баланс DreamBlox")
    balance = balance_of(user)
    status = "Режим разработчика / Администратор" if user["is_admin"] else "Игрок DreamBlox"
    body = (
        "<h1>Баланс DreamBlox</h1>"
        "<div class='panel'>"
        f"<div class='big'><span id='balance'>{balance:,}</span> Robux</div>"
        f"<div class='muted'>{status}</div>"
        "</div>"
        "<button id='topup'>Пополнить +1000</button>"
    )
    return render_page("Баланс DreamBlox", body, ROBUX_JS.replace("__BALANCE__", str(balance)))


@app.get("/info/terms")
async def page_terms():
    body = (
        "<h1>Условия использования DreamBlox</h1>"
        "<div class='panel'><ol>"
        "<li>DreamBlox — учебный проект и песочница, а не коммерческий сервис.</li>"
        "<li>Проект не связан с какими-либо официальными платформами и не "
        "претендует на их бренды.</li>"
        "<li>Относитесь к другим игрокам с уважением: без оскорблений и травли.</li>"
        "<li>Не используйте проект для мошенничества и не вводите здесь "
        "настоящие пароли от других сервисов.</li>"
        "<li>Данные аккаунтов и балансы тестовые и могут быть сброшены в любой момент.</li>"
        "<li>Сервис работает «как есть», без гарантий доступности.</li>"
        "</ol></div>"
    )
    return render_page("Условия использования DreamBlox", body)


@app.get("/my/account")
async def page_account(request: Request):
    user = get_user(request)
    if not user:
        return login_needed("Настройки аккаунта")
    status = "Администратор DreamBlox" if user["is_admin"] else "Игрок DreamBlox"
    body = (
        "<h1>Настройки аккаунта</h1>"
        "<div class='panel'>"
        f"<div class='row'><span>Ник</span><span>{html.escape(user['name'])}</span></div>"
        f"<div class='row'><span>ID</span><span>{user['id']}</span></div>"
        f"<div class='row'><span>Статус</span><span>{status}</span></div>"
        "</div>"
    )
    return render_page("Настройки аккаунта", body)


# ---------------------------------------------------------------------------
# 16. Админ-панель (/admin). Доступ по паролю из ADMIN_PASSWORD, логин: admin
# ---------------------------------------------------------------------------

def admin_denied(request: Request) -> Optional[Response]:
    """Возвращает ответ-отказ или None, если запрос от администратора."""
    if not ADMIN_PASSWORD:
        return HTMLResponse(
            "<h3>Админ-панель выключена</h3>"
            "<p>Задайте переменную окружения ADMIN_PASSWORD и перезапустите сервер.</p>",
            status_code=503,
        )
    fail_key = f"adminfail:{client_ip(request)}"
    if bucket_count(fail_key, 600) >= 10:
        return Response("Too many attempts", status_code=429)

    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(header[6:]).decode("utf-8")
        except Exception:
            decoded = ":"
        username, _, password = decoded.partition(":")
        if (
            secrets.compare_digest(username.encode(), b"admin")
            and secrets.compare_digest(password.encode(), ADMIN_PASSWORD.encode())
        ):
            return None
        bucket_add(fail_key)  # считаем только неверные пароли
    return Response(
        "Unauthorized",
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="DreamBlox Admin"'},
    )


def field(label: str, name: str, value="", kind: str = "text", extra: str = "") -> str:
    return (
        f"<label>{label}<input type='{kind}' name='{name}' "
        f"value='{html.escape(str(value))}' {extra}></label>"
    )


@app.get("/admin")
async def admin_dashboard(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied

    # Пользователи
    users_html = ""
    for u in db_all("SELECT * FROM users ORDER BY id"):
        users_html += (
            "<form class='panel' method='post' action='/admin/users/update'>"
            f"<input type='hidden' name='id' value='{u['id']}'>"
            f"<b>#{u['id']} {html.escape(u['name'])}</b>"
            + field("Robux", "robux", u["robux"], "number")
            + field("Новый пароль (необязательно)", "password", "", "password",
                    "autocomplete='new-password'")
            + f"<label class='check'><input type='checkbox' name='admin' value='1'"
            f"{' checked' if u['is_admin'] else ''}> Администратор</label>"
            f"<label class='check'><input type='checkbox' name='banned' value='1'"
            f"{' checked' if u['banned'] else ''}> Заблокирован</label>"
            "<button>Сохранить</button></form>"
        )

    # Игры
    games_html = ""
    for g in all_games():
        games_html += (
            "<form class='panel' method='post' action='/admin/games/save'>"
            f"<input type='hidden' name='id' value='{g['id']}'>"
            f"<b>Игра #{g['id']}</b>"
            + field("Название", "name", g["name"])
            + field("Описание", "description", g["description"])
            + field("Игроков онлайн", "player_count", g["playerCount"], "number")
            + field("Лайков", "up_votes", g["upVotes"], "number")
            + "<div class='btns'><button>Сохранить</button>"
            "<button class='danger' formaction='/admin/games/delete'>Удалить</button></div></form>"
        )
    games_html += (
        "<form class='panel' method='post' action='/admin/games/save'><b>Новая игра</b>"
        + field("ID плейса", "id", "", "number")
        + field("Название", "name")
        + field("Описание", "description")
        + field("Игроков онлайн", "player_count", 0, "number")
        + field("Лайков", "up_votes", 0, "number")
        + "<button>Добавить</button></form>"
    )

    # Каталог
    items_html = ""
    for it in all_items():
        items_html += (
            "<form class='panel' method='post' action='/admin/items/save'>"
            f"<input type='hidden' name='id' value='{it['id']}'>"
            f"<b>Вещь #{it['id']}</b>"
            + field("Название", "name", it["name"])
            + field("Тип ассета (8 шляпа, 11 рубашка, 12 штаны...)", "asset_type",
                    it["assetType"], "number")
            + field("Цена в Robux", "price", it["price"], "number")
            + field("Описание", "description", it["description"])
            + "<div class='btns'><button>Сохранить</button>"
            "<button class='danger' formaction='/admin/items/delete'>Удалить</button></div></form>"
        )
    items_html += (
        "<form class='panel' method='post' action='/admin/items/save'><b>Новая вещь</b>"
        + field("ID ассета (имя файла в assets/)", "id", "", "number")
        + field("Название", "name")
        + field("Тип ассета", "asset_type", 8, "number")
        + field("Цена в Robux", "price", 0, "number")
        + field("Описание", "description")
        + "<button>Добавить</button></form>"
    )

    body = (
        "<h1>Админ-панель DreamBlox</h1>"
        "<h2>Уведомление всем игрокам</h2>"
        "<form class='panel' method='post' action='/admin/broadcast'>"
        + field("Текст", "text", "", "text", "maxlength='300'")
        + "<button>Отправить</button></form>"
        f"<h2>Игроки</h2>{users_html}"
        f"<h2>Игры</h2>{games_html}"
        f"<h2>Каталог</h2>{items_html}"
    )
    return render_page("Админ-панель", body)


def admin_done() -> RedirectResponse:
    return RedirectResponse("/admin", status_code=303)


@app.post("/admin/users/update")
async def admin_users_update(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    uid = to_int(body.get("id"))
    if uid is None or not db_one("SELECT 1 FROM users WHERE id = ?", (uid,)):
        return JSONResponse({"error": "Игрок не найден"}, status_code=404)

    robux = max(0, to_int(body.get("robux")) or 0)
    is_admin = 1 if body.get("admin") else 0
    banned = 1 if body.get("banned") else 0
    db_exec("UPDATE users SET robux = ?, is_admin = ?, banned = ? WHERE id = ?",
            (robux, is_admin, banned, uid))

    new_password = str(body.get("password") or "")
    if new_password:
        err = password_error(new_password)
        if err:
            return JSONResponse({"error": err[1]}, status_code=400)
        pw_hash = await asyncio.to_thread(hash_password, new_password)
        db_exec("UPDATE users SET pw_hash = ? WHERE id = ?", (pw_hash, uid))
    # Блокировка или смена пароля завершают все сессии игрока
    if banned or new_password:
        db_exec("DELETE FROM sessions WHERE user_id = ?", (uid,))
    log.info("Админ изменил игрока %s", uid)
    return admin_done()


@app.post("/admin/games/save")
async def admin_games_save(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    gid = to_int(body.get("id"))
    name = str(body.get("name") or "").strip()[:80]
    if gid is None or gid <= 0 or not name:
        return JSONResponse({"error": "Нужны положительный ID и название"}, status_code=400)
    db_exec(
        "INSERT INTO games (id, name, description, player_count, up_votes) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
        "name = excluded.name, description = excluded.description, "
        "player_count = excluded.player_count, up_votes = excluded.up_votes",
        (gid, name, str(body.get("description") or "")[:300],
         max(0, to_int(body.get("player_count")) or 0),
         max(0, to_int(body.get("up_votes")) or 0)),
    )
    return admin_done()


@app.post("/admin/games/delete")
async def admin_games_delete(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    gid = to_int(body.get("id"))
    if gid is not None:
        db_exec("DELETE FROM games WHERE id = ?", (gid,))
    return admin_done()


@app.post("/admin/items/save")
async def admin_items_save(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    iid = to_int(body.get("id"))
    name = str(body.get("name") or "").strip()[:80]
    if iid is None or iid <= 0 or not name:
        return JSONResponse({"error": "Нужны положительный ID и название"}, status_code=400)
    db_exec(
        "INSERT INTO catalog_items (id, name, asset_type, price, description) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
        "name = excluded.name, asset_type = excluded.asset_type, "
        "price = excluded.price, description = excluded.description",
        (iid, name, to_int(body.get("asset_type")) or 8,
         max(0, to_int(body.get("price")) or 0), str(body.get("description") or "")[:300]),
    )
    return admin_done()


@app.post("/admin/items/delete")
async def admin_items_delete(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    iid = to_int(body.get("id"))
    if iid is not None:
        db_exec("DELETE FROM catalog_items WHERE id = ?", (iid,))
    return admin_done()


@app.post("/admin/broadcast")
async def admin_broadcast(request: Request):
    denied = admin_denied(request)
    if denied:
        return denied
    body = await read_body(request)
    text = str(body.get("text") or "").strip()[:300]
    if text:
        db_exec(
            "INSERT INTO notifications (user_id, text, created_at) "
            "SELECT id, ?, ? FROM users",
            (text, time.time()),
        )
    return admin_done()


# ---------------------------------------------------------------------------
# Служебные маршруты
# ---------------------------------------------------------------------------

@app.api_route("/", methods=["GET", "HEAD", "POST"])
async def root():
    """Проверка живости (Render использует её как health check)."""
    return {"status": "ok"}


@app.api_route(
    "/{full_path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"],
)
async def catch_all(full_path: str):
    """
    Любой неизвестный адрес. Запрос уже залогирован middleware,
    так что в логах видно, куда ещё ломится клиент.
    """
    log.warning("Нет обработчика для /%s", full_path)
    return JSONResponse({"error": "Not implemented", "path": f"/{full_path}"},
                        status_code=404)


# ---------------------------------------------------------------------------
# Запуск через `python server.py`
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn

    uvicorn.run("server:app", host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
