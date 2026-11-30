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

    elapsed_ms = (time.perf_counter() - started) * 1000
    log.info("← %s %s -> %s (%.1f мс)", request.method, request.url.path,
             response.status_code, elapsed_ms)
    return response


# ---------------------------------------------------------------------------
# 1. Проверка авторизации
# ---------------------------------------------------------------------------

@app.get("/v1/users/authenticated")
async def authenticated_user():
    """Всегда «авторизует» тестового игрока."""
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
# Служебные маршруты
# ---------------------------------------------------------------------------

@app.get("/")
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
