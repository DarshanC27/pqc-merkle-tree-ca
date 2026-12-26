import pytest

from tests.world import World


@pytest.fixture
def w():
    return World()
