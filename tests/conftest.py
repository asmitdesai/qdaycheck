from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixture_root():
    def _get(name: str) -> str:
        return str(FIXTURES / name / "root")

    return _get
