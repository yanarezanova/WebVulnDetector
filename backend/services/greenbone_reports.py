"""Access completed Greenbone reports using the caller's Greenbone account."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from fastapi import HTTPException


WORKER = Path(__file__).with_name("greenbone_read_worker.py")
ERRORS = {
    "auth": (401, "Greenbone отклонил логин или пароль."),
    "too_large": (413, "Ответ Greenbone превышает предел в 5 МиБ."),
    "unavailable_report": (404, "Отчёт не найден или недоступен этой учётной записи Greenbone."),
    "not_finished": (409, "Проверка OpenVAS ещё не завершена."),
    "format": (502, "Greenbone вернул неподдерживаемый формат отчёта."),
    "list_error": (502, "Greenbone не предоставил результаты запроса."),
    "unavailable_task": (404, "Задание недоступно этой учётной записи Greenbone."),
}


def read_greenbone(
    username: str, password: str, report_id: str | None = None, *,
    list_tasks: bool = False, task_id: str | None = None,
    fetch_result: bool = False, last_report_id: str | None = None,
) -> dict:
    if not username.strip() or not password or len(username) > 254 or len(password) > 1024:
        raise HTTPException(422, "Укажите логин и пароль Greenbone.")
    socket_path = os.environ.get("GREENBONE_GMP_SOCKET")
    if socket_path:
        if not Path(socket_path).is_socket():
            raise HTTPException(503, "Локальный сокет Greenbone недоступен.")
        command = [sys.executable, str(WORKER)]
    else:
        configured = os.environ.get("GREENBONE_COMPOSE_DIR")
        project = WORKER.resolve().parent.parent.parent
        stand = Path(configured) if configured else project.parent.parent / "Стенд Greenbone"
        docker = shutil.which("docker")
        if not docker or not (stand / "compose.yaml").is_file():
            raise HTTPException(503, "Локальное подключение Greenbone не настроено на сервере.")
        command = [docker, "compose", "--project-directory", str(stand.resolve()), "run", "--rm",
                   "--no-deps", "--pull", "never", "-T", "--entrypoint", "python3", "gvm-tools",
                   "-c", WORKER.read_text(encoding="utf-8")]
    request = {
        "username": username, "password": password, "report_id": report_id,
        "list_tasks": list_tasks, "task_id": task_id, "fetch_result": fetch_result,
        "last_report_id": last_report_id,
    }
    try:
        result = subprocess.run(
            command, input=json.dumps(request),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=35, check=True,
        )
        data = json.loads(result.stdout)
        if not isinstance(data, dict):
            raise ValueError("Invalid Greenbone response")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise HTTPException(502, "Не удалось связаться с локальным Greenbone.") from error
    if "error" in data:
        status, message = ERRORS.get(data["error"], (502, "Локальный Greenbone не ответил."))
        raise HTTPException(status, message)
    return data
