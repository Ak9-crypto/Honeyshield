import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shield import Shield, ShieldConfig          # noqa: E402
from shield.store import Store                    # noqa: E402


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def shield(clock):
    cfg = ShieldConfig(db_path=":memory:", admin_token="testtoken")
    return Shield(cfg, Store(":memory:"), clock)
