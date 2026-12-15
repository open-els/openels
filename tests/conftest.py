from __future__ import annotations

import os
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    timeout: int = 600,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        env=merged_env,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"--- STDOUT ---\n{proc.stdout}\n"
            f"--- STDERR ---\n{proc.stderr}"
        )
    return proc


@dataclass
class DockerCleanup:
    containers: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)

    def unique(self, prefix: str) -> str:
        return f"openels-test-{prefix}-{uuid.uuid4().hex[:8]}"

    def track_container(self, name: str) -> str:
        self.containers.append(name)
        return name

    def track_volume(self, name: str) -> str:
        self.volumes.append(name)
        return name

    def track_network(self, name: str) -> str:
        self.networks.append(name)
        return name

    def track_image(self, tag: str) -> str:
        self.images.append(tag)
        return tag

    def cleanup(self) -> None:
        for c in reversed(self.containers):
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        for v in reversed(self.volumes):
            subprocess.run(["docker", "volume", "rm", "-f", v], capture_output=True)
        for n in reversed(self.networks):
            subprocess.run(["docker", "network", "rm", n], capture_output=True)
        for img in reversed(self.images):
            subprocess.run(["docker", "rmi", "-f", img], capture_output=True)


@pytest.fixture
def docker_cleanup() -> DockerCleanup:
    tracker = DockerCleanup()
    try:
        yield tracker
    finally:
        tracker.cleanup()


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def mysql80_image() -> str:
    override = os.environ.get("OPENELS_MYSQL80_IMAGE")
    if override:
        return override
    tag = "openels-test/mysql-compat:8.0"
    run_cmd(
        ["docker", "build", "-t", tag, "."],
        cwd=REPO_ROOT / "images" / "mysql" / "8.0",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def runtime_php81_cli_image() -> str:
    override = os.environ.get("OPENELS_PHP81_CLI_IMAGE")
    if override:
        return override
    tag = "openels-test/els-for-php:8.1-cli"
    run_cmd(
        ["docker", "build", "-f", "8.1/cli/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images" / "runtime-php",
        timeout=1200,
    )
    return tag


@pytest.fixture(scope="session")
def runtime_php81_fpm_image() -> str:
    override = os.environ.get("OPENELS_PHP81_FPM_IMAGE")
    if override:
        return override
    tag = "openels-test/els-for-php:8.1-fpm"
    run_cmd(
        ["docker", "build", "-f", "8.1/fpm/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images" / "runtime-php",
        timeout=1200,
    )
    return tag
