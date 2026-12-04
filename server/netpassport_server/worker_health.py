import os
from pathlib import Path
from time import time

MAX_HEARTBEAT_AGE = 20


def heartbeat_path() -> Path | None:
    value = os.environ.get("NETPASSPORT_WORKER_HEARTBEAT")
    return Path(value) if value else None


def healthy(path: Path, now: float) -> bool:
    try:
        return 0 <= now - path.stat().st_mtime < MAX_HEARTBEAT_AGE
    except FileNotFoundError:
        return False


if __name__ == "__main__":
    path = heartbeat_path()
    raise SystemExit(0 if path is not None and healthy(path, time()) else 1)
