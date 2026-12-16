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
def php_image_resolver():
    """Return a cached resolver get_image(series, variant) honoring CI env overrides."""
    built: dict[tuple[str, str], str] = {}

    def _get(series: str, variant: str) -> str:
        key = (series, variant)
        if key in built:
            return built[key]
        # Primary env var convention: OPENELS_PHP_7_4_CLI_IMAGE, OPENELS_PHP_8_1_APACHE_IMAGE, etc.
        env_key = f"OPENELS_PHP_{series.replace('.', '_')}_{variant.upper()}_IMAGE"
        legacy_key = f"OPENELS_PHP{series.replace('.', '')}_{variant.upper()}_IMAGE"
        override = os.environ.get(env_key) or os.environ.get(legacy_key)
        if override:
            built[key] = override
            return override
        tag = f"openels-test/els-for-php:{series}-{variant}"
        run_cmd(
            ["docker", "build", "-f", f"{series}/{variant}/Dockerfile", "-t", tag, "."],
            cwd=REPO_ROOT / "images" / "runtime-php",
            timeout=1200,
        )
        built[key] = tag
        return tag

    return _get


@pytest.fixture(scope="session")
def nginx124_image() -> str:
    override = os.environ.get("OPENELS_NGINX124_IMAGE")
    if override:
        return override
    tag = "openels-test/nginx-compat:1.24"
    run_cmd(
        ["docker", "build", "-f", "nginx/1.24/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def redis70_image() -> str:
    override = os.environ.get("OPENELS_REDIS70_IMAGE")
    if override:
        return override
    tag = "openels-test/redis-compat:7.0"
    run_cmd(
        ["docker", "build", "-f", "redis/7.0/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag


@pytest.fixture(scope="session")
def postgres13_image() -> str:
    override = os.environ.get("OPENELS_POSTGRES13_IMAGE")
    if override:
        return override
    tag = "openels-test/postgres-compat:13"
    run_cmd(
        ["docker", "build", "-f", "postgres/13/Dockerfile", "-t", tag, "."],
        cwd=REPO_ROOT / "images",
        timeout=900,
    )
    return tag
