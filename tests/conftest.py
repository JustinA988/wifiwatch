import pathlib

import pytest

SAMPLES = pathlib.Path(__file__).parent / "samples"


@pytest.fixture
def sample():
    return lambda name: (SAMPLES / name).read_text()
