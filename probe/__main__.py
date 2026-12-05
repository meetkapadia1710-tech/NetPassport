import asyncio
import os
import sys

from probe.config import load_config
from probe.service import run


def main() -> None:
    try:
        asyncio.run(run(load_config(os.environ), os.environ))
    except (OSError, ValueError) as error:
        print(f"Probe startup failed: {error}", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
