"""M1b-13: network-egress evidence for the self-host review pack. IT-EGRESS-*.

Each test runs ``egress_probe.py`` in a fresh interpreter, so the audit-hook guard sees imports
and background threads as well as the calls under test.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

PROBE = Path(__file__).parent / "egress_probe.py"
# Opt-in tracing in the developer's shell must not leak into the "nothing leaves" run.
_TRACING = ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2", "LANGSMITH_API_KEY", "LANGCHAIN_API_KEY")


def probe(scenario: str, tmp: Path, *, mem0_telemetry: bool = False) -> dict[str, Any]:
    env = {k: v for k, v in os.environ.items() if k not in _TRACING}
    env["MEM0_DIR"] = str(tmp / "mem0-home")
    env.pop("MEM0_TELEMETRY", None)
    if not mem0_telemetry:
        env["MEM0_TELEMETRY"] = "False"
    out = subprocess.run(  # noqa: S603 (fixed argv: this interpreter and the probe)
        [sys.executable, "-I", str(PROBE), scenario, str(tmp)],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert out.returncode == 0, out.stderr[-2000:]
    result: dict[str, Any] = json.loads(out.stdout.strip().splitlines()[-1])
    return result


def test_it_egress_none_sdk_adapters_and_cli(tmp_path: Path) -> None:
    """Core, both adapters, the raw API and the CLI: no network, DNS or subprocess at all."""
    r = probe("sdk", tmp_path)
    assert r["events"] == []
    drivers = {k: v for k, v in r["checks"].items() if k != "cli"}
    assert sorted(drivers) == ["langgraph", "mem0", "mem0-infer", "raw-dict"]
    for check in drivers.values():
        assert check == {"quarantined": 1, "read_verified": True}
    assert set(r["checks"]["cli"].values()) == {0}


def test_it_egress_guard_catches_seeded_attempts(tmp_path: Path) -> None:
    """Swallowed errors and background threads are still recorded; non-loopback bind too."""
    r = probe("seeded", tmp_path)
    assert [e[0] for e in r["events"]] == [
        "socket.getaddrinfo",
        "urllib.Request",
        "subprocess.Popen",
        "socket.bind",
    ]


def test_it_egress_mem0_telemetry_default_reaches_out(tmp_path: Path) -> None:
    """Pins the upstream behaviour the pack warns about (mem0ai 2.2.1, telemetry left on)."""
    r = probe("mem0-telemetry-on", tmp_path, mem0_telemetry=True)
    assert r["checks"] == {"telemetry_enabled": True}
    details = [e[1] for e in r["events"]]
    assert any(d.startswith("https://raw.githubusercontent.com/mem0ai/") for d in details)
