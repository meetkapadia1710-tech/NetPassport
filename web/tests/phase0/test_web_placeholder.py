from pathlib import Path

import pytest


@pytest.mark.unit
def test_web_placeholder() -> None:
    assert Path(__file__).resolve().parents[2].name == "web"
