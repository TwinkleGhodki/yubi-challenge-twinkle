import pytest

from voiceaudit.engine import Engine


@pytest.fixture(scope="session")
def engine():
    return Engine()
