"""Вычисление Warden data4-ответа оффлайн через qemu-харнесс (B-full движок).

result = Instance.Get(nonce=token, arg=data4) = gateway(data4, token) в libunity,
прогоняется в нашем пропатченном qemu-aarch64 + bionic-sysroot под WSL.

Поток: пишем (data4, token) в /root/cap/warden_arg|warden_nonce (в WSL),
запускаем loader_b под qemu (warden-режим), читаем /root/cap/warden_out.

Девайс-оракул (живая игра) — запасной путь, здесь не реализован.
"""
import os
import subprocess
import tempfile

# --- настройки окружения WSL (можно переопределить через settings.json) ---
WSL_DISTRO = "Ubuntu"
WSL_USER = "root"
RUN_SCRIPT = "/root/run_warden.sh"   # durable копия (не в scratchpad)
CAP_DIR = "/root/cap"


class WardenComputeError(RuntimeError):
    pass


def _wsl(args, timeout=300, check=True):
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    cmd = ["wsl.exe", "-d", WSL_DISTRO, "-u", WSL_USER, "--"] + args
    p = subprocess.run(cmd, capture_output=True, env=env, timeout=timeout)
    if check and p.returncode != 0:
        raise WardenComputeError(
            f"wsl {' '.join(args[:3])}… rc={p.returncode}: "
            f"{(p.stderr or b'').decode('utf-8','replace')[:300]}")
    return p


def _push_input(name: str, text: str):
    """Записать строку в /root/cap/<name> через временный файл на C: и cp в WSL."""
    with tempfile.NamedTemporaryFile("w", suffix=f".{name}", delete=False,
                                     encoding="utf-8", newline="") as f:
        f.write(text)
        win_path = f.name
    try:
        # /mnt/c путь к временному файлу
        drive = win_path[0].lower()
        rest = win_path[2:].replace("\\", "/")
        mnt = f"/mnt/{drive}{rest}"
        _wsl(["cp", mnt, f"{CAP_DIR}/{name}"])
    finally:
        try:
            os.remove(win_path)
        except OSError:
            pass


def qemu_compute_result(data4: str, token: str, *, timeout: float = 300.0,
                        run_script: str = RUN_SCRIPT, log=None) -> str:
    """Посчитать warden data4-ответ оффлайн. Возвращает result (строка base64).

    Бросает WardenComputeError при сбое (пустой вывод / не запустился qemu)."""
    if log:
        log(f"[warden/qemu] вход: data4={len(data4)} симв., token={len(token)} симв.")
    _wsl(["mkdir", "-p", CAP_DIR])
    _push_input("warden_arg", data4)
    _push_input("warden_nonce", token)
    # убрать прошлый вывод
    _wsl(["rm", "-f", f"{CAP_DIR}/warden_out"], check=False)
    _wsl(["bash", run_script], timeout=timeout)
    p = _wsl(["cat", f"{CAP_DIR}/warden_out"], check=False)
    out = (p.stdout or b"").decode("utf-8", "replace").strip()
    if not out:
        raise WardenComputeError("qemu не выдал warden_out (пустой результат)")
    if log:
        log(f"[warden/qemu] result={len(out)} симв.: {out[:32]}…")
    return out


def make_compute(settings: dict | None = None, log=None):
    """Фабрика compute_result(data4, token) для передачи в login_vk(warden_compute=...).
    settings может переопределить WSL_DISTRO/WSL_USER/RUN_SCRIPT."""
    global WSL_DISTRO, WSL_USER
    rs = RUN_SCRIPT
    if settings:
        WSL_DISTRO = settings.get("WARDEN_WSL_DISTRO", WSL_DISTRO)
        WSL_USER = settings.get("WARDEN_WSL_USER", WSL_USER)
        rs = settings.get("WARDEN_RUN_SCRIPT", RUN_SCRIPT)

    def compute_result(data4: str, token: str) -> str:
        return qemu_compute_result(data4, token, run_script=rs, log=log)

    return compute_result
