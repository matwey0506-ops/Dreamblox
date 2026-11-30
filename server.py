"""
Учебный бэкенд-сервер (FastAPI) для собственного игрового клиента-песочницы.

Запуск локально:
    uvicorn server:app --host 0.0.0.0 --port 8000 --reload

Запуск на Render (Start Command):
    uvicorn server:app --host 0.0.0.0 --port $PORT
"""

import json
import logging
import os
import time
from pathlib import Path
from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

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
# 1. Проверка авторизации
# ---------------------------------------------------------------------------

# Имя последнего пользователя, который вошёл или зарегистрировался.
# Хранится в памяти процесса (после перезапуска сервера сбрасывается).
current_user = {"name": None}


@app.get("/v1/users/authenticated")
async def authenticated_user():
    """«Авторизует» тестового игрока: последнее введённое имя или Player1."""
    name = current_user["name"]
    if name:
        return {"id": 1, "name": name, "displayName": name}
    return {"id": 1, "name": "Player1", "displayName": "Player 1"}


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

    if (
        not safe_name
        or ASSETS_DIR.resolve() not in file_path.parents
        or not file_path.is_file()
    ):
        log.warning("Ассет не найден: %s", id)
        return JSONResponse({"error": "Asset not found", "id": id}, status_code=404)

    return FileResponse(file_path)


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
    # Тело запроса читаем безопасно: оно может быть пустым, JSON или
    # form-urlencoded (username=...&password=...). Принимаем любые поля.
    # Тело (там пароль) намеренно НЕ пишется в логи.
    body = {}
    try:
        raw = await request.body()
        text = raw.decode("utf-8", errors="ignore").strip()
        if text:
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    body = parsed
            except ValueError:
                # Не JSON — пробуем как form-urlencoded
                body = {k: v[0] for k, v in parse_qs(text).items() if v}
    except Exception:
        body = {}

    # Имя берём из username или cvalue, иначе Player1
    raw_name = body.get("username") or body.get("cvalue") or "Player1"
    name = str(raw_name).strip()[:50] or "Player1"

    # Запоминаем имя, чтобы /v1/users/authenticated вернул того же пользователя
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
# 8. Локализация, профиль и начальные данные главного меню
# ---------------------------------------------------------------------------

def current_name() -> str:
    """Имя вошедшего игрока (из памяти) или Player1 по умолчанию."""
    return current_user["name"] or "Player1"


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
        "RobuxBalance": 1000,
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
        # Доп. поля из прежней версии, на случай если клиент их читает
        "UserID": 1,
        "UserName": name,
        "RobuxBalance": 1000,
        "TicketsBalance": 0,
        "IsAnyBuildersClubMember": False,
        "ThumbnailUrl": "",
    }


# 8.3. Данные главного меню: пустые, но валидные списки
@app.get("/v1/games/sorts")
@app.get("/games/list-json")
async def games_sorts():
    return {"sorts": [], "games": []}


# 8.4. Баланс валюты
@app.get("/v1/users/1/currency")
@app.get("/economy/v1/users/1/currency")
async def user_currency():
    return {"robux": 1000}


# 8.5. Присутствие (онлайн-статус) пользователей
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
# 11. Полный профиль игрока и права управления
# ---------------------------------------------------------------------------

@app.get("/users/account-info")
@app.get("/v1/users/account-info")
async def users_account_info():
    name = current_name()  # имя текущего игрока из памяти или Player1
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
        "RobuxBalance": 999999999,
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
