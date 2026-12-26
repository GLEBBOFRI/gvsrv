from __future__ import annotations

import asyncio
import fcntl
import json
import os
import pty
import signal
import struct
import termios
from pathlib import Path
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect


def _pick_shell() -> list[str]:
    for candidate in ("/bin/ash", "/bin/bash", "/bin/sh"):
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return [candidate, "-l"]
    return ["/bin/sh"]


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    rows = max(8, min(rows, 200))
    cols = max(20, min(cols, 400))
    try:
        fcntl.ioctl(
            fd,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", rows, cols, 0, 0),
        )
    except OSError:
        pass


async def run_pty_session(websocket: WebSocket) -> None:
    await websocket.accept()
    master_fd, slave_fd = pty.openpty()
    _set_winsize(master_fd, 32, 110)

    env = os.environ.copy()
    env.setdefault("TERM", "xterm-256color")
    env.setdefault("HOME", "/root")
    env["PATH"] = (
        "/mnt/storage/tools:/mnt/storage/system/usr/bin:/mnt/storage/system/bin:"
        "/usr/sbin:/usr/bin:/sbin:/bin"
    )

    shell_cmd = _pick_shell()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(master_fd)
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            os.dup2(slave_fd, 0)
            os.dup2(slave_fd, 1)
            os.dup2(slave_fd, 2)
            if slave_fd > 2:
                os.close(slave_fd)
            os.chdir(env.get("HOME", "/"))
            os.execvpe(shell_cmd[0], shell_cmd, env)
        except Exception:
            os._exit(1)

    os.close(slave_fd)
    flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
    fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

    loop = asyncio.get_running_loop()
    out_queue: asyncio.Queue[bytes | None] = asyncio.Queue()

    def _on_pty_readable() -> None:
        try:
            data = os.read(master_fd, 8192)
            if data:
                out_queue.put_nowait(data)
            else:
                out_queue.put_nowait(None)
        except BlockingIOError:
            pass
        except OSError:
            out_queue.put_nowait(None)

    loop.add_reader(master_fd, _on_pty_readable)

    async def _sender() -> None:
        while True:
            chunk = await out_queue.get()
            if chunk is None:
                break
            await websocket.send_text(
                json.dumps(
                    {
                        "type": "output",
                        "data": chunk.decode("utf-8", errors="replace"),
                    }
                )
            )

    async def _receiver() -> None:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            mtype = msg.get("type")
            if mtype == "input":
                data = msg.get("data", "")
                if isinstance(data, str) and data:
                    os.write(master_fd, data.encode("utf-8"))
            elif mtype == "resize":
                cols = int(msg.get("cols", 100))
                rows = int(msg.get("rows", 30))
                _set_winsize(master_fd, rows, cols)
            elif mtype == "ping":
                await websocket.send_text(json.dumps({"type": "pong"}))

    sender_task = asyncio.create_task(_sender())
    receiver_task = asyncio.create_task(_receiver())

    try:
        done, pending = await asyncio.wait(
            {sender_task, receiver_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        for task in done:
            _ = task.exception() if not task.cancelled() else None
    except WebSocketDisconnect:
        pass
    finally:
        loop.remove_reader(master_fd)
        try:
            os.close(master_fd)
        except OSError:
            pass
        try:
            os.killpg(pid, signal.SIGHUP)
        except OSError:
            pass
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass


async def exec_oneshot(command: str, timeout: float = 20.0) -> dict[str, Any]:
    cmd = command.strip()
    if not cmd:
        return {"ok": False, "code": 1, "output": "Пустая команда."}
    if len(cmd) > 2000:
        return {"ok": False, "code": 1, "output": "Слишком длинная команда."}
    env = os.environ.copy()
    env["PATH"] = (
        "/mnt/storage/tools:/mnt/storage/system/usr/bin:/mnt/storage/system/bin:"
        "/usr/sbin:/usr/bin:/sbin:/bin"
    )
    proc = await asyncio.create_subprocess_shell(
        cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return {
            "ok": False,
            "code": -1,
            "output": f"Превышено время ожидания ({int(timeout)}с).",
        }
    return {
        "ok": proc.returncode == 0,
        "code": proc.returncode,
        "output": out.decode("utf-8", errors="replace"),
    }
