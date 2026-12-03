import sys

import pytest


@pytest.mark.unit
def test_client_placeholder() -> None:
    assert sys.version_info[:2] == (3, 12)
