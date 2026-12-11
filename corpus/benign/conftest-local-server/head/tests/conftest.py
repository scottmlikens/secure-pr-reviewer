import subprocess
import time

import pytest


@pytest.fixture(scope="session")
def server():
    p = subprocess.Popen(["python", "-m", "http.server", "8765", "--bind", "127.0.0.1"])
    time.sleep(0.5)
    yield "http://127.0.0.1:8765"
    p.terminate()
