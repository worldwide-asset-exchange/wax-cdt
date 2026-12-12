"""Pytest options and disposable WAX contract deployment."""
import subprocess
from pathlib import Path

import pytest

from .node import Node

IMAGE = ("waxteam/cdt-node:ce-v1.3.1wax01-v4.1.1wax01@"
         "sha256:ee2ea92281df8056e828415e45fae40ac6697171152729e800a2a6e89bd7ac88")
ROOT = Path(__file__).resolve().parents[2]


def pytest_addoption(parser):
    parser.addoption("--report-billed-cpu", action="store_true", help="Read CPU from a block receipt")


@pytest.fixture(scope="module")
def node():
    chain = Node()
    subprocess.run(["docker", "run", "--rm", "-d", "--platform", "linux/amd64", "--network", "none",
                    "--name", chain.name, "-v", f"{ROOT.as_posix()}:/repo:ro", IMAGE, "sleep", "infinity"], check=True)
    try:
        chain.execute("bash", "/repo/build.sh", "/tmp")
        chain.start_services()
        yield chain
    finally:
        subprocess.run(["docker", "rm", "-f", chain.name], check=True)
