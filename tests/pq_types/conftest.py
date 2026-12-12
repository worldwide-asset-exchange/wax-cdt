"""Pytest fixtures for the native helper and the two WAX contracts."""
import subprocess
import sys
from pathlib import Path

import pytest

from .node import Node

IMAGE = ("waxteam/cdt-node:ce-v1.3.1wax01-v4.1.1wax01@"
         "sha256:ee2ea92281df8056e828415e45fae40ac6697171152729e800a2a6e89bd7ac88")
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def node():
    chain = Node()
    subprocess.run(["docker", "run", "--rm", "-d", "--platform", "linux/amd64", "--network", "none",
                    "--name", chain.name, "-v", f"{ROOT.as_posix()}:/repo:ro", IMAGE, "sleep", "infinity"], check=True)
    try:
        chain.execute("sh", "/repo/tests/pq_types/build.sh")
        chain.start_services()
        yield chain
    finally:
        primary_error = sys.exc_info()[1]
        try:
            subprocess.run(["docker", "rm", "-f", chain.name], check=True)
        except (OSError, subprocess.CalledProcessError) as cleanup_error:
            if primary_error is None:
                raise
            print(f"Container cleanup also failed for {chain.name}: {cleanup_error}", file=sys.stderr)
