import asyncio
import os

from probe.config import load_config
from probe.service import run


def main() -> None:
    asyncio.run(run(load_config(os.environ)))


if __name__ == "__main__":
    main()
