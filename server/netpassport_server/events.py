import json
import logging
from datetime import UTC, datetime

logger = logging.getLogger("netpassport_server")


def log_event(level: int, event: str, **fields: str | int) -> None:
    logger.log(
        level,
        json.dumps(
            {
                "time": datetime.now(UTC).isoformat(),
                "level": logging.getLevelName(level),
                "event": event,
                **fields,
            },
            separators=(",", ":"),
        ),
    )
