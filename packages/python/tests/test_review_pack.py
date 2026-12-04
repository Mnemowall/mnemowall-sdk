"""M1b-13: the self-host review pack must not drift from the package. UT-PACK-*."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACK = (ROOT / "docs" / "self-host-security.md").read_text(encoding="utf-8")
PROJECT = tomllib.loads((ROOT / "packages" / "python" / "pyproject.toml").read_text("utf-8"))[
    "project"
]


def test_ut_pack_001_every_direct_pin_is_listed() -> None:
    pins = list(PROJECT["dependencies"])
    for group in PROJECT["optional-dependencies"].values():
        pins += group
    assert pins
    for pin in pins:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+==[^ ;]+", pin), pin
        assert f"`{pin}`" in PACK, f"{pin} is missing from docs/self-host-security.md"


def test_ut_pack_002_every_extra_has_a_row_and_an_sbom_profile() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    profiles = re.search(r"^SBOM_PROFILES := (.+)$", makefile, re.M)
    assert profiles is not None
    extras = set(PROJECT["optional-dependencies"])
    assert set(profiles.group(1).split()) == {"core", *extras}
    for extra in extras:
        assert f"| `mnemowall[{extra}]` |" in PACK


def test_ut_pack_003_cited_tests_exist() -> None:
    egress = (Path(__file__).parent / "test_egress.py").read_text(encoding="utf-8")
    for test_id in re.findall(r"`(IT-EGRESS-[A-Z0-9-]+)`", PACK):
        name = "test_" + test_id.lower().replace("-", "_")
        assert f"def {name}" in egress, test_id
