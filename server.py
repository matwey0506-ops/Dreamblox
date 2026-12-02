"""
Учебный бэкенд-сервер (FastAPI) для собственного игрового клиента-песочницы.

Запуск локально:
    uvicorn server:app --host 0.0.0.0 --port 8000 --reload

Запуск на Render (Start Command):
    uvicorn server:app --host 0.0.0.0 --port $PORT
"""

import html
import json
import logging
import os
import struct
import time
import zlib
from functools import lru_cache
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

# ---------------------------------------------------------------------------
# Настройки
# ---------------------------------------------------------------------------

# Папка с игровыми файлами (ассетами) рядом с server.py
ASSETS_DIR = Path(__file__).parent / "assets"
ASSETS_DIR.mkdir(exist_ok=True)  # создаём, если её ещё нет

# Параметры игрового сервера, которые отдаются клиенту в Join.ashx.
# Можно переопределить через переменные окружения на хостинге.
GAME_HOST = os.getenv("GAME_HOST", "127.0.0.1")
GAME_PORT = int(os.getenv("GAME_PORT", "53640"))

# Публичный адрес этого сервера для ссылок на иконки (например,
# https://lon.hs.vc). Если переменная пустая, берётся из заголовка Host.
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "https://lon.hs.vc").rstrip("/")

# Имя пользователя по умолчанию, пока никто не вошёл
DEFAULT_NAME = "Longgkwami"

# Баланс Robux, одинаковый во всех ответах
ROBUX_BALANCE = 999999999

# Тестовый CSRF-токен, который сервер добавляет в каждый ответ
CSRF_TOKEN = "test_csrf_token"

# Тестовое значение сессионной cookie .ROBLOSECURITY (не настоящий токен:
# это просто строка-заглушка длинного реалистичного вида)
SESSION_COOKIE_VALUE = (
    "_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-"
    "as-you-and-to-steal-your-ROBUX-and-items.|_1234567890ABCDEF"
)

# Заголовки, значения которых нельзя печатать в логи хостинга
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}

# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
log = logging.getLogger("sandbox-server")

app = FastAPI(title="Sandbox Game Backend")


@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Подробно логирует каждый входящий запрос и статус ответа."""
    started = time.perf_counter()

    # Скрываем значения чувствительных заголовков
    headers = {
        k: ("***скрыто***" if k.lower() in SENSITIVE_HEADERS else v)
        for k, v in request.headers.items()
    }

    log.info("→ %s %s", request.method, request.url)
    log.info("   Host: %s | Клиент: %s", request.headers.get("host"),
             request.client.host if request.client else "?")
    log.info("   Query: %s", dict(request.query_params))
    log.info("   Headers: %s", json.dumps(headers, ensure_ascii=False))

    response = await call_next(request)

    # CSRF-заглушка: отдаём токен в каждом ответе, чтобы клиент 2021 года
    # никогда не застревал на проверке (первый POST -> 403 -> повтор с токеном).
    response.headers["x-csrf-token"] = CSRF_TOKEN

    elapsed_ms = (time.perf_counter() - started) * 1000
    log.info("← %s %s -> %s (%.1f мс)", request.method, request.url.path,
             response.status_code, elapsed_ms)
    return response


# ---------------------------------------------------------------------------
# Общее состояние и вспомогательные функции
# ---------------------------------------------------------------------------

# Имя последнего пользователя, который вошёл или зарегистрировался.
# Хранится в памяти процесса (после перезапуска сервера сбрасывается).
current_user = {"name": None}


def current_name() -> str:
    """Имя вошедшего игрока (из памяти) или имя по умолчанию."""
    return current_user["name"] or DEFAULT_NAME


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


# ---------------------------------------------------------------------------
# 1. Проверка авторизации
# ---------------------------------------------------------------------------

@app.get("/v1/users/authenticated")
async def authenticated_user():
    """«Авторизует» игрока: последнее введённое имя или имя по умолчанию."""
    name = current_name()
    return {"id": 1, "name": name, "displayName": name}


# ---------------------------------------------------------------------------
# 2. Настройки клиента (Feature Flags)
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
# 3. Параметры подключения к игровой сессии
# ---------------------------------------------------------------------------

@app.get("/Game/Join.ashx")
@app.post("/Game/Join.ashx")
@app.get("/game/join.ashx")   # на случай, если клиент шлёт путь в нижнем регистре
@app.post("/game/join.ashx")
async def game_join(request: Request):
    """Возвращает конфиг подключения. placeId берём из query или из тела."""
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

    return {
        "MachineAddress": GAME_HOST,
        "ServerPort": GAME_PORT,
        "UserName": "Player1",
        "UserId": 1,
        "PlaceId": place_id,
        "ClientTicket": "test_ticket",
        "CharacterAppearance": (
            f"{public_base(request)}/Asset/CharacterFetch.ashx?userId=1"
        ),
    }


# ---------------------------------------------------------------------------
# 4. Загрузка игровых файлов (ассетов)
# ---------------------------------------------------------------------------

@app.get("/v1/asset/")
@app.get("/v1/asset")
async def get_asset(id: str):
    """Отдаёт файл ./assets/<id> или 404, если его нет."""
    # Защита от path traversal (например, id=../../etc/passwd):
    # оставляем только имя файла и проверяем, что путь внутри ASSETS_DIR
    safe_name = Path(id).name
    file_path = (ASSETS_DIR / safe_name).resolve()

    # Если файла с точным именем нет, ищем файл с тем же именем и любым
    # расширением (например, 12345.rbxm для id=12345)
    if safe_name and not file_path.is_file():
        for candidate in sorted(ASSETS_DIR.iterdir()):
            if candidate.is_file() and candidate.stem == safe_name:
                file_path = candidate.resolve()
                break

    if (
        not safe_name
        or ASSETS_DIR.resolve() not in file_path.parents
        or not file_path.is_file()
    ):
        log.warning("Ассет не найден: %s", id)
        return JSONResponse({"error": "Asset not found", "id": id}, status_code=404)

    # Клиент определяет формат по содержимому, поэтому тип всегда бинарный
    return FileResponse(file_path, media_type="application/octet-stream")


# ---------------------------------------------------------------------------
# 5. Настройки голосового чата
# ---------------------------------------------------------------------------

@app.get("/v1/settings")
async def voice_settings():
    return {"isVoiceEnabled": True}


# ---------------------------------------------------------------------------
# 6. Стартовые запросы мобильного клиента (Splash Screen)
# ---------------------------------------------------------------------------

# 6.1. Телеметрия/аналитика: просто подтверждаем получение
@app.get("/mobile/pbe")
@app.post("/mobile/pbe")
async def mobile_pbe():
    return {"status": "ok"}


# 6.2. Проверка версии приложения: "None" = обновление не требуется
@app.get("/v1/app-version")
@app.get("/mobileapi/check-app-version")
async def check_app_version():
    return {"data": {"UpgradeAction": "None"}}


# 6.3. Инициализация устройства
@app.get("/device/initialize")
@app.post("/device/initialize")
async def device_initialize():
    return {
        "browserTrackerId": 123456789,
        "appDeviceIdentifier": "android-device-1",
    }


# 6.4. Переводы и локализация интерфейса.
# Если клиент ожидает другую структуру ответа, это будет видно в логах —
# тогда поправьте формат здесь.
@app.get("/v1/translations")
async def translations():
    # Пустой словарь локализации без ошибки 404
    return {"data": {}}


@app.get("/v1/translations/supported-locales")
async def supported_locales():
    return {
        "data": [
            {"locale": "en_us", "name": "English (US)"},
            {"locale": "ru_ru", "name": "Русский"},
        ]
    }


# 6.5. Клиентские политики (Universal App Configuration / GUAC):
# для любого behavior_name возвращаем пустой валидный JSON-объект
@app.get("/universal-app-configuration/v1/behaviors/{behavior_name}/content")
async def uac_behavior_content(behavior_name: str):
    log.info("Запрошена политика (behavior): %s", behavior_name)
    return {}


# ---------------------------------------------------------------------------
# 7. Регистрация, вход, валидация полей и счётчики
# ---------------------------------------------------------------------------

# 7.1. Проверка имени пользователя (валидация при вводе)
@app.get("/v1/usernames/validate")
@app.post("/v1/usernames/validate")
@app.get("/UserCheck/checkifinvalidusernameforsignup")
@app.post("/UserCheck/checkifinvalidusernameforsignup")
@app.get("/v1/users/validate-username")
@app.post("/v1/users/validate-username")
async def validate_username():
    return {"code": 0, "message": "Username is valid"}


# 7.2. Проверка надёжности пароля (валидация при вводе)
@app.get("/v2/passwords/validate")
@app.post("/v2/passwords/validate")
@app.get("/v1/passwords/validate")
@app.post("/v1/passwords/validate")
async def validate_password():
    return {"code": 0, "message": "Password is valid"}


# 7.3. Счётчики аналитики: просто отвечаем 200 OK
@app.get("/v1.1/Counters/Increment/")
@app.post("/v1.1/Counters/Increment/")
@app.get("/v1.1/Counters/Increment")
@app.post("/v1.1/Counters/Increment")
async def counters_increment():
    return {"status": "ok"}


# 7.4. Регистрация и вход. Это учебная заглушка: пароль не проверяется
# и не сохраняется, любой логин считается успешным.
@app.post("/signup/v1")
@app.post("/v2/signup")
@app.post("/v1/signup")
@app.post("/v2/login")
@app.post("/v1/login")
async def signup_or_login(request: Request):
    # Принимаем любые поля (username, cvalue, password, ctype и т. д.)
    body = await read_body(request)

    # Имя берём из username или cvalue, иначе остаётся прежнее / по умолчанию
    raw_name = body.get("username") or body.get("cvalue") or current_name()
    name = str(raw_name).strip()[:50] or DEFAULT_NAME

    # Запоминаем имя, чтобы остальные маршруты вернули того же пользователя
    current_user["name"] = name
    log.info("Вход/регистрация: пользователь %s", name)

    # Для регистрации и входа отдаём сразу все поля, которые могут
    # ожидать разные версии клиента
    payload = {
        "userId": 1,
        "user": {"id": 1, "name": name, "displayName": name},
        "isBanned": False,
        "starterPlaceId": 1818,
    }
    response = JSONResponse(payload)
    # Тестовая сессионная cookie на год. secure=True + samesite="none"
    # работают только по HTTPS (на Render он включён).
    response.set_cookie(
        key=".ROBLOSECURITY",
        value=SESSION_COOKIE_VALUE,
        max_age=31536000,
        path="/",
        httponly=True,
        secure=True,
        samesite="none",
    )
    return response


# ---------------------------------------------------------------------------
# 8. Локализация и профиль
# ---------------------------------------------------------------------------

# 8.1. Список поддерживаемых локалей
@app.get("/v1/locales/user-localization-locus-supported-locales")
@app.get("/v1/locales/supported-locales")
async def locales_supported():
    return {
        "data": [
            {
                "locale": {
                    "id": 1,
                    "locale": "en_us",
                    "name": "English",
                    "nativeName": "English",
                    "language": {
                        "id": 41,
                        "name": "English",
                        "nativeName": "English",
                        "languageCode": "en",
                    },
                },
                "isEnabledForFullExperience": True,
                "isEnabledForSignupAndLogin": True,
                "isEnabledForInGameUgc": True,
            },
            {
                "locale": {
                    "id": 2,
                    "locale": "ru_ru",
                    "name": "Russian",
                    "nativeName": "Русский",
                    "language": {
                        "id": 42,
                        "name": "Russian",
                        "nativeName": "Русский",
                        "languageCode": "ru",
                    },
                },
                "isEnabledForFullExperience": True,
                "isEnabledForSignupAndLogin": True,
                "isEnabledForInGameUgc": True,
            },
        ]
    }


# 8.2. Профиль пользователя
@app.get("/mobileapi/userinfo")
async def mobile_userinfo():
    return {
        "UserID": 1,
        "UserName": current_name(),
        "RobuxBalance": ROBUX_BALANCE,
        "TicketsBalance": 0,
        "IsAnyBuildersClubMember": False,
        "ThumbnailUrl": "",
    }


@app.get("/my/account/json")
async def my_account_json():
    name = current_name()
    return {
        "UserId": 1,
        "Name": name,
        "DisplayName": name,
        "IsEmailVerified": True,
        "AgeBracket": 0,
        "UserAbove13": True,
        # Доп. поля на случай, если клиент их читает
        "UserID": 1,
        "UserName": name,
        "RobuxBalance": ROBUX_BALANCE,
        "TicketsBalance": 0,
        "IsAnyBuildersClubMember": False,
        "ThumbnailUrl": "",
    }


# 8.3. Баланс валюты
@app.get("/v1/users/1/currency")
@app.get("/economy/v1/users/1/currency")
async def user_currency():
    return {"robux": ROBUX_BALANCE}


# 8.4. Присутствие (онлайн-статус) пользователей
@app.post("/v1/presence/users")
@app.get("/v1/presence/users")
async def presence_users():
    return {"userPresences": []}


# ---------------------------------------------------------------------------
# 9. Валидация полей на экране регистрации (клиент 2021 года)
# ---------------------------------------------------------------------------

@app.get("/signup/is-username-valid")
@app.post("/signup/is-username-valid")
@app.get("/signup/is-password-valid")
@app.post("/signup/is-password-valid")
async def signup_field_valid():
    # Плоский JSON без обёртки "data", ключи в обоих регистрах
    return {
        "IsValid": True,
        "ErrorCode": 0,
        "ErrorMessage": "",
        "isValid": True,
        "errorCode": 0,
        "errorMessage": "",
    }


# ---------------------------------------------------------------------------
# 10. Проверки сессии сразу после входа/регистрации.
# Все отвечают 200 даже без cookie: в тестовом режиме игрок всегда авторизован.
# ---------------------------------------------------------------------------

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
# 11. Профиль администратора и права управления
# ---------------------------------------------------------------------------

@app.get("/users/account-info")
@app.get("/v1/users/account-info")
async def users_account_info():
    name = current_name()
    return {
        "UserId": 1,
        "Username": name,
        "DisplayName": name,
        "HasPasswordSet": True,
        "Email": None,
        "AgeBracket": 0,
        # Тестовые «админские» роли для пользователя с id = 1
        "Roles": ["Soothsayer", "Administrator"],
        "MembershipType": 4,
        "RobuxBalance": ROBUX_BALANCE,
        "NotificationCount": 0,
        "EmailNotificationEnabled": False,
        "PasswordNotificationEnabled": False,
    }


@app.get("/users/{user_id}/canmanage/{asset_id}")
async def can_manage_asset(user_id: str, asset_id: str):
    """Пользователь с id = 1 может управлять любым ассетом."""
    if user_id == "1":
        return {"Success": True, "CanManage": True}
    return {"Success": True, "CanManage": False}


# ---------------------------------------------------------------------------
# 12. Витрина игр и активная кнопка Play
# ---------------------------------------------------------------------------

# Каталог игр (плейсов). universeId совпадает с placeId для простоты.
GAMES = {
    1818: {
        "name": "Classic Crossroads",
        "description": "Классическая карта-перекрёсток.",
        "playerCount": 12,
        "upVotes": 150,
    },
    1819: {
        "name": "DreamBlox Obby",
        "description": "Полоса препятствий DreamBlox.",
        "playerCount": 5,
        "upVotes": 95,
    },
}


def game_entry(place_id: int) -> dict:
    """Данные игры; для неизвестного id возвращаем заглушку, чтобы Play работал."""
    return GAMES.get(place_id) or {
        "name": f"Place {place_id}",
        "description": "",
        "playerCount": 0,
        "upVotes": 0,
    }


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
        "numberOfGames": len(GAMES),
        "isDefaultSort": True,
        "contextUniverseId": None,
        "contextCountryRegionId": 0,
        "tokenExpiryInSeconds": 3600,
    }


def game_list_item(place_id: int) -> dict:
    """Карточка игры для списков витрины."""
    g = game_entry(place_id)
    return {
        "creatorId": 1,
        "creatorName": current_name(),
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
    return {
        "placeId": place_id,
        "name": g["name"],
        "description": g["description"],
        "sourceName": g["name"],
        "sourceDescription": g["description"],
        "builder": current_name(),
        "builderId": 1,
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
    return {
        "id": universe_id,
        "rootPlaceId": universe_id,
        "name": g["name"],
        "description": g["description"],
        "creator": {
            "id": 1,
            "name": current_name(),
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


# 12.1. Категории витрины
@app.get("/v1/games/sorts")
async def games_sorts():
    return {
        "sorts": [popular_sort()],
        "timeFilters": [],
        "genreFilters": [],
        "gameFilters": [],
        # Список игр на случай, если старый клиент ищет его в этом же ответе
        "games": [game_list_item(i) for i in GAMES],
    }


# 12.2. Список игр
@app.get("/v1/games/list")
@app.get("/games/list-json")
async def games_list():
    return {
        "games": [game_list_item(i) for i in GAMES],
        "sorts": [popular_sort()],
        "suggestedKeyword": None,
        "correctedKeyword": None,
        "filteringKeyword": None,
    }


# 12.3. Детали плейсов (по placeIds)
@app.get("/v1/games/multiget-place-details")
async def multiget_place_details(request: Request):
    ids = parse_ids(request, "placeIds") or list(GAMES)
    return [place_details(i) for i in ids]


# 12.4. Детали игр (по universeIds или placeIds)
@app.get("/v1/games")
async def games_details(request: Request):
    ids = parse_ids(request, "universeIds", "placeIds") or list(GAMES)
    return {"data": [universe_details(i) for i in ids]}


# 12.5. Рекомендации
@app.get("/v1/games/recommendations/game/{universe_id}")
async def game_recommendations(universe_id: str):
    return {
        "games": [game_list_item(i) for i in GAMES],
        "nextPageToken": None,
    }


@app.get("/omni-recommendations")
@app.post("/omni-recommendations")
async def omni_recommendations():
    return {
        "requestId": "test-request-id",
        "sorts": [
            {
                "topicId": 1,
                "topic": "Популярные",
                "treatmentType": "Carousel",
                "recommendationList": [
                    {"contentType": "Game", "contentId": i} for i in GAMES
                ],
            }
        ],
        "contentMetadata": {
            "Game": {
                str(i): {
                    "rootPlaceId": i,
                    "name": game_entry(i)["name"],
                    "playerCount": game_entry(i)["playerCount"],
                    "totalUpVotes": game_entry(i)["upVotes"],
                    "totalDownVotes": 0,
                    "minimumAge": 0,
                }
                for i in GAMES
            }
        },
        "nextPageToken": None,
    }


# ---------------------------------------------------------------------------
# 13. Иконки (Thumbnails) и генератор PNG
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
# 14. Каталог аксессуаров, покупка и редактор аватара
# ---------------------------------------------------------------------------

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

# Стартовый набор: (id, название, assetType, описание). Всё бесплатно.
_ITEM_DEFS = [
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

CATALOG_ITEMS = [
    {"id": i, "name": n, "assetType": t, "price": 0, "description": d}
    for i, n, t, d in _ITEM_DEFS
]

# Инвентарь пользователя (все стартовые вещи бесплатны и уже в нём)
# и список надетых вещей (в памяти процесса)
user_inventory = [it["id"] for it in CATALOG_ITEMS]
wearing_assets = []


def catalog_item(item_id: int) -> dict:
    """Товар из каталога; для неизвестного id возвращаем заглушку."""
    for item in CATALOG_ITEMS:
        if item["id"] == item_id:
            return item
    return {"id": item_id, "name": f"Item {item_id}", "assetType": 8,
            "price": 0, "description": ""}


# 14.1. Поиск по каталогу (новый формат)
@app.get("/v1/search/items")
async def search_items():
    name = current_name()
    return {
        "keyword": None,
        "previousPageCursor": None,
        "nextPageCursor": None,
        "data": [
            {
                "id": it["id"],
                "itemType": "Asset",
                "assetType": it["assetType"],
                "name": it["name"],
                "description": it["description"],
                "productId": it["id"],
                "price": it["price"],
                "creatorTargetId": 1,
                "creatorName": name,
                "creatorType": "User",
                "hasVerifiedBadge": False,
                "favoriteCount": 0,
                "purchaseCount": 0,
                "itemStatus": [],
                "itemRestrictions": [],
            }
            for it in CATALOG_ITEMS
        ],
    }


# 14.2. Каталог (старый формат)
@app.get("/catalog/json")
async def catalog_json():
    name = current_name()
    return [
        {
            "AssetId": it["id"],
            "ProductId": it["id"],
            "Name": it["name"],
            "Description": it["description"],
            "AssetTypeId": it["assetType"],
            "Price": it["price"],
            "PriceInRobux": it["price"],
            "Creator": name,
            "CreatorTargetId": 1,
            "IsForSale": True,
            "IsNew": False,
            "Sales": 0,
            "FavoritedCount": 0,
        }
        for it in CATALOG_ITEMS
    ]


# 14.3. Покупка: добавляем товар в инвентарь
@app.post("/v1/purchases/products/{product_id}")
async def purchase_product(product_id: int):
    if product_id not in user_inventory:
        user_inventory.append(product_id)
    log.info("Покупка: товар %s, инвентарь: %s", product_id, user_inventory)
    return {"purchased": True, "reason": "Success", "productId": product_id}


# 14.4. Инвентарь пользователя
@app.get("/v1/users/{user_id}/inventory")
async def user_inventory_list(user_id: str):
    data = []
    for item_id in user_inventory:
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


# 14.5. Надеть вещи (список assetIds целиком заменяет текущий)
@app.post("/v1/avatar/set-wearing-assets")
async def set_wearing_assets(request: Request):
    body = await read_body(request)
    raw_ids = body.get("assetIds", [])
    ids = []
    if isinstance(raw_ids, list):
        for value in raw_ids:
            try:
                ids.append(int(value))
            except (TypeError, ValueError):
                continue
    wearing_assets[:] = ids
    log.info("Надето: %s", wearing_assets)
    return {"success": True}


# Текущее состояние аватара (в памяти процесса).
# "assets" — тот же список, что и wearing_assets (надетые вещи).
player_avatar = {
    "playerAvatarType": "R6",
    # Классическая расцветка: игрок может менять её в редакторе аватара
    "bodyColors": {
        "headColorId": 24,
        "torsoColorId": 23,
        "rightArmColorId": 24,
        "leftArmColorId": 24,
        "rightLegColorId": 119,
        "leftLegColorId": 119,
    },
    "scales": {
        "height": 1.0,
        "width": 1.0,
        "head": 1.0,
        "depth": 1.0,
        "proportion": 0.0,
        "bodyType": 0.0,
    },
    "assets": wearing_assets,
}


# 14.6. Аватар
@app.get("/v1/avatar")
@app.get("/v1/users/{user_id}/avatar")
async def avatar(user_id: str = "1"):
    assets = []
    for item_id in wearing_assets:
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
        "scales": dict(player_avatar["scales"]),
        "playerAvatarType": player_avatar["playerAvatarType"],
        "bodyColors": dict(player_avatar["bodyColors"]),
        "assets": assets,
        "defaultShirtApplied": False,
        "defaultPantsApplied": False,
        "emotes": [],
    }


# 14.7. Цвета тела (цвет кожи): принимаем любые из шести ключей
@app.post("/v1/avatar/set-body-colors")
async def set_body_colors(request: Request):
    body = await read_body(request)
    # Цвета могут прийти на верхнем уровне или внутри объекта "bodyColors"
    if isinstance(body.get("bodyColors"), dict):
        body = body["bodyColors"]
    for key in player_avatar["bodyColors"]:
        try:
            player_avatar["bodyColors"][key] = int(body[key])
        except (KeyError, TypeError, ValueError):
            continue
    return {"success": True}


# 14.8. Тип аватара: R6 или R15
@app.post("/v1/avatar/set-player-avatar-type")
async def set_player_avatar_type(request: Request):
    body = await read_body(request)
    value = str(body.get("playerAvatarType", "")).upper()
    if value in ("R6", "R15"):
        player_avatar["playerAvatarType"] = value
        return {"success": True}
    return {"success": False}


# 14.9. Пропорции тела
@app.post("/v1/avatar/set-scales")
async def set_scales(request: Request):
    body = await read_body(request)
    for key in player_avatar["scales"]:
        try:
            player_avatar["scales"][key] = float(body[key])
        except (KeyError, TypeError, ValueError):
            continue
    return {"success": True}


# 14.10. Перерисовка миниатюры и список надетого
@app.post("/v1/avatar/redraw-thumbnail")
async def redraw_thumbnail():
    return {"success": True}


@app.get("/v1/users/{user_id}/currently-wearing")
async def currently_wearing(user_id: str):
    return {"assetIds": list(wearing_assets)}


# ---------------------------------------------------------------------------
# 15. Встроенные веб-страницы для вкладок WebView
# ---------------------------------------------------------------------------

PAGE_CSS = """
:root { color-scheme: light dark; --bg: #f4f5f7; --fg: #1b1d21; --card: #ffffff;
        --muted: #6b7280; --accent: #2563eb; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #15171a; --fg: #eceef1; --card: #1f2227; --muted: #9aa1ab; --accent: #4f8cff; }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 16px; background: var(--bg); color: var(--fg);
       font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
h1 { font-size: 20px; margin: 0 0 16px; }
.empty { color: var(--muted); text-align: center; padding: 48px 16px; font-size: 16px; }
.grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; }
.card { background: var(--card); border-radius: 12px; padding: 12px; text-align: center; }
.card img { width: 100%; aspect-ratio: 1 / 1; border-radius: 8px; object-fit: cover; }
.name { font-weight: 600; margin: 8px 0 2px; font-size: 14px; }
.price { color: var(--muted); font-size: 13px; margin-bottom: 8px; }
button { width: 100%; padding: 10px; border: 0; border-radius: 8px;
         background: var(--accent); color: #fff; font-size: 15px; font-weight: 600; }
"""


def html_page(title: str, body: str, script: str = "") -> HTMLResponse:
    """Оборачивает содержимое в мобильную HTML-страницу."""
    script_tag = f"<script>{script}</script>" if script else ""
    page = (
        '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{PAGE_CSS}</style></head>"
        f"<body>{body}{script_tag}</body></html>"
    )
    return HTMLResponse(page)


@app.get("/users/friends")
async def page_friends():
    return html_page(
        "Друзья DreamBlox",
        "<h1>Друзья DreamBlox</h1><div class='empty'>Список друзей пока пуст</div>",
    )


@app.get("/notificationstream/embedded")
async def page_notifications():
    return html_page(
        "Уведомления DreamBlox",
        "<h1>Уведомления DreamBlox</h1><div class='empty'>Новых уведомлений нет</div>",
    )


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
h2 { font-size: 15px; margin: 16px 0 8px; color: var(--muted); font-weight: 600; }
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
async def page_catalog():
    current_color = player_avatar["bodyColors"]["headColorId"]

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
    for it in CATALOG_ITEMS:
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
        CATALOG_JS.replace("__WORN__", json.dumps(wearing_assets))
        .replace("__SINGLE__", json.dumps(SINGLE_SLOT_TYPES))
    )
    page = (
        '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Каталог DreamBlox</title><style>{PAGE_CSS}{CATALOG_CSS}</style>"
        f"</head><body>{body}<script>{script}</script></body></html>"
    )
    return HTMLResponse(page)


# Дополнительные стили для страниц баланса, условий и аккаунта
EXTRA_CSS = """
.panel { background: var(--card); border-radius: 12px; padding: 16px; margin-bottom: 12px; }
.big { font-size: 28px; font-weight: 700; margin: 4px 0; word-break: break-word; }
.muted { color: var(--muted); font-size: 14px; line-height: 1.5; }
.row { display: flex; justify-content: space-between; gap: 12px; padding: 12px 0;
       border-bottom: 1px solid rgba(128, 128, 128, 0.25); }
.row:last-child { border-bottom: 0; }
.row span:first-child { color: var(--muted); }
.row span:last-child { font-weight: 600; text-align: right; }
ol { padding-left: 20px; margin: 0; line-height: 1.6; }
li { margin-bottom: 8px; }
"""


def styled_page(title: str, body: str, script: str = "") -> HTMLResponse:
    """Мобильная страница с базовыми и дополнительными стилями."""
    script_tag = f"<script>{script}</script>" if script else ""
    page = (
        '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title>"
        f"<style>{PAGE_CSS}{EXTRA_CSS}</style></head>"
        f"<body>{body}{script_tag}</body></html>"
    )
    return HTMLResponse(page)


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
async def page_robux():
    body = (
        "<h1>Баланс DreamBlox</h1>"
        "<div class='panel'>"
        f"<div class='big'><span id='balance'>{ROBUX_BALANCE:,}</span> Robux</div>"
        "<div class='muted'>Режим разработчика / Администратор</div>"
        "</div>"
        "<button id='topup'>Пополнить +1000</button>"
    )
    script = ROBUX_JS.replace("__BALANCE__", str(ROBUX_BALANCE))
    return styled_page("Баланс DreamBlox", body, script)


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
    return styled_page("Условия использования DreamBlox", body)


@app.get("/my/account")
async def page_account():
    name = html.escape(current_name())
    body = (
        "<h1>Настройки аккаунта</h1>"
        "<div class='panel'>"
        f"<div class='row'><span>Ник</span><span>{name}</span></div>"
        "<div class='row'><span>ID</span><span>1</span></div>"
        "<div class='row'><span>Статус</span><span>Администратор DreamBlox</span></div>"
        "</div>"
    )
    return styled_page("Настройки аккаунта", body)


# ---------------------------------------------------------------------------
# 16. Нативный магазин приложения (экран Shop): баланс и детали товаров
# ---------------------------------------------------------------------------

def catalog_entry(it: dict) -> dict:
    """Полная карточка товара для экранов каталога."""
    return {
        "id": it["id"],
        "itemType": "Asset",
        "assetType": it["assetType"],
        "name": it["name"],
        "description": it["description"],
        "productId": it["id"],
        "price": it["price"],
        "creatorTargetId": 1,
        "creatorName": current_name(),
        "creatorType": "User",
        "hasVerifiedBadge": False,
        "favoriteCount": 0,
        "purchaseCount": 0,
        "itemStatus": [],
        "itemRestrictions": [],
    }


# Баланс авторизованного пользователя (без id в пути)
@app.get("/v1/user/currency")
async def my_currency():
    return {"robux": ROBUX_BALANCE}


# Список товаров сразу с подробностями (GET)
@app.get("/v1/search/items/details")
async def search_items_details():
    return {
        "keyword": None,
        "previousPageCursor": None,
        "nextPageCursor": None,
        "data": [catalog_entry(it) for it in CATALOG_ITEMS],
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
        wanted = [it["id"] for it in CATALOG_ITEMS]
    return {"data": [catalog_entry(catalog_item(i)) for i in wanted]}


# ---------------------------------------------------------------------------
# 17. Правила редактора аватара и внешний вид персонажа в 3D-игре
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


# Что загружать для внешнего вида персонажа: ссылка на цвета тела
@app.get("/Asset/CharacterFetch.ashx")
@app.get("/asset/characterfetch.ashx")
async def character_fetch(request: Request):
    url = f"{public_base(request)}/Asset/BodyColors.ashx?userId=1"
    return Response(content=url, media_type="text/plain")


# Цвета тела в формате Roblox XML (для RCCService / Studio)
@app.get("/Asset/BodyColors.ashx")
@app.get("/asset/bodycolors.ashx")
async def body_colors_xml():
    c = player_avatar["bodyColors"]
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
