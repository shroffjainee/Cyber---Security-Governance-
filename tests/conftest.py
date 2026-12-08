"""Shared pytest fixtures. All data here is SYNTHETIC."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

import pytest

from collector.common import CommandResult, Context
from core.config import load_asset_policy, load_risk_model
from policy_engine.opa_runner import OPARunner, find_opa
from storage.database import Database


@pytest.fixture
def params() -> dict:
    return load_asset_policy()["policy_params"]


@pytest.fixture
def model() -> dict:
    return load_risk_model()


@pytest.fixture
def db() -> Database:
    d = Database(":memory:")
    d.init_schema()
    yield d
    d.close()


@pytest.fixture(scope="session")
def opa() -> OPARunner:
    if not find_opa():
        pytest.skip("opa binary not installed (set RDF_OPA_PATH or put opa on PATH)")
    return OPARunner()


def make_runner(responses: dict[tuple[str, ...], CommandResult | tuple[int, str]]) -> Callable:
    """Fake command runner: maps exact argv tuples to results; anything else is 'not_found'."""
    def run(args: list[str], timeout: float) -> CommandResult:
        r = responses.get(tuple(args))
        if r is None:
            return CommandResult(tuple(args), None, error="not_found")
        if isinstance(r, CommandResult):
            return r
        rc, out = r
        return CommandResult(tuple(args), rc, out, "")
    return run


@pytest.fixture
def fs(tmp_path: Path):
    """Write files into a fake root: fs({'etc/ssh/sshd_config': '...'}) -> root path."""
    def write(files: dict[str, str]) -> str:
        for rel, content in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
        return str(tmp_path)
    return write


@pytest.fixture
def ctx_factory(params):
    def build(root: str, responses: dict | None = None) -> Context:
        return Context(root=root, runner=make_runner(responses or {}), policy_params=params)
    return build


os.environ.setdefault("RDF_TESTING", "1")
