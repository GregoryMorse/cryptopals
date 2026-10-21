"""Reproduce CVE-2017-8932 before and after the official Go 1.8.2 patch.

Run with ``--download`` once to fetch the pinned 1.8.1/1.8.2 Windows amd64
toolchains into ignored ``outputs/research/go-p256``. Later runs are offline.
The historical Go fixture deliberately uses the releases' own P-256 code.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path
from urllib.request import urlopen
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
RESEARCH = ROOT / "outputs/research/go-p256"
GO_SOURCE = ROOT / "scripts/paris256_go_vectors.go"
RELEASES = {
    "1.8.1": "bb6f0fbef8b80c382455af8699bfbb7fe89256d4baf06d927feaeceb7342e4ee",
    "1.8.2": "9bfa4d497caee1b7ec8720acdea2fa8af8d51b525ddc7e4648a63a3138a6a8e3",
}
EXPECTED = {
    "1.8.1": {
        330: (
            "e24cd3907bcca452ec783ef01c633484575a104087f82ebc97fa5934f7d46a8b",
            "a459136b392e2882d2523e061b1aeee7f1869bf1a790c3d847d76be03038405d",
            "false",
        ),
        331: (
            "8c06e790a675a8d41abc0e4e36096050b174ecce47516082eee3a16a94b98544",
            "1e810eef42c426d3704b69b7c61c128451f26adbac2b3642d81ea54c1fc2005b",
            "false",
        ),
    },
    "1.8.2": {
        330: (
            "4d4de80f1534850d261075997e3049321a0864082d24a917863366c0724f5ae3",
            "a22d2b7f7818a3563e0f7a76c9bf0921ac55e06e2e4d11795b233824b1db8cc0",
            "true",
        ),
        331: (
            "831c3f6b5f762d2f461901577af41354ac5f228c2591f84f8a6e51e2e3f17991",
            "93f90934cd0ef2c698cc471c60a93524e87ab31ca2412252337f364513e43684",
            "true",
        ),
    },
}


def release_tool(version: str, download: bool) -> Path:
    archive = RESEARCH / f"go{version}.windows-amd64.zip"
    toolchain = RESEARCH / f"go{version}-toolchain"
    go = toolchain / "go/bin/go.exe"
    RESEARCH.mkdir(parents=True, exist_ok=True)
    if not archive.exists():
        if not download:
            raise FileNotFoundError(f"{archive} is missing; run with --download")
        temporary = archive.with_suffix(".zip.partial")
        with (
            urlopen(
                f"https://go.dev/dl/go{version}.windows-amd64.zip", timeout=60
            ) as source,
            temporary.open("wb") as target,
        ):
            while block := source.read(1024 * 1024):
                target.write(block)
        temporary.replace(archive)
    digest = hashlib.sha256()
    with archive.open("rb") as source:
        while block := source.read(1024 * 1024):
            digest.update(block)
    if digest.hexdigest() != RELEASES[version]:
        raise ValueError(
            f"Unexpected Go {version} release SHA-256: {digest.hexdigest()}"
        )
    if not go.exists():
        target = toolchain.resolve()
        if not target.is_relative_to(ROOT.resolve()):
            raise ValueError("Historical toolchain target escaped the repository")
        with ZipFile(archive) as zipped:
            for member in zipped.infolist():
                if not (target / member.filename).resolve().is_relative_to(target):
                    raise ValueError(f"Unsafe archive path: {member.filename}")
            zipped.extractall(target)
    return go


def verify_version(version: str, go: Path) -> None:
    environment = os.environ.copy()
    environment["GOROOT"] = str(go.parent.parent)
    environment["GOPATH"] = str(RESEARCH)
    reported = subprocess.run(
        [str(go), "version"],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.strip()
    if reported != f"go version go{version} windows/amd64":
        raise ValueError(f"Wrong historical Go toolchain: {reported}")
    output = subprocess.run(
        [str(go), "run", str(GO_SOURCE)],
        cwd=ROOT,
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    ).stdout
    actual: dict[int, dict[str, str]] = {}
    for line in output.splitlines():
        case, value_part = line.split(" ", 1)
        field, value = value_part.split("=", 1)
        number = int(case.removeprefix("case="))
        actual.setdefault(number, {})[field] = value
    if actual.keys() != EXPECTED[version].keys():
        raise ValueError(f"Unexpected Go {version} cases: {actual.keys()}")
    for number, (x, y, on_curve) in EXPECTED[version].items():
        observed = actual[number]
        if (
            observed["x"] != x
            or observed["y"] != y
            or observed["on_curve"] != on_curve
        ):
            raise ValueError(f"Go {version} case {number} changed: {observed}")
        if version == "1.8.2":
            correct = observed["expected"] == x
        else:
            correct = observed["expected"] != x
        if not correct:
            raise ValueError(f"Go {version} case {number}: unexpected reference match")
    print(f"Go {version}: cases 330 and 331 match the pinned historical coordinates")


def main() -> None:
    if sys.platform != "win32":
        raise SystemExit("This audit uses the pinned Windows amd64 Go binaries")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true")
    options = parser.parse_args()
    for version in RELEASES:
        verify_version(version, release_tool(version, options.download))


if __name__ == "__main__":
    main()
