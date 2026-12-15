import pathlib
import subprocess

import pytest

PROJECT_ROOT = pathlib.Path(__file__).parent.parent.resolve()

@pytest.fixture(autouse=True, scope="session")
def crate():
    subprocess.run(f"cd {PROJECT_ROOT}; cargo clippy", shell=True, check=True)
