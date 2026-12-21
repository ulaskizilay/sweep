#!/usr/bin/env python3
"""Check a release tag against the Cargo manifest and stable package metadata."""
import argparse
import re
import tomllib
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--manifest", type=Path, default=Path("Cargo.toml"))
    args = parser.parse_args()
    if not re.fullmatch(r"V[0-9]+\.[0-9]+\.[0-9]+", args.tag):
        parser.error(f"expected a stable Vx.y.z tag, got {args.tag!r}")

    version = args.tag[1:]
    workspace = tomllib.loads(args.manifest.read_text())["workspace"]["package"]
    recipe_dir = Path("packaging/sweep-cli")
    for filename, pattern in (
        ("PKGBUILD", r"^pkgver=(.+)$"),
        (".SRCINFO", r"^\s*pkgver\s*=\s*(\S+)\s*$"),
    ):
        values = re.findall(pattern, (recipe_dir / filename).read_text(), re.M)
        if values != [version]:
            parser.error(f"{filename} pkgver is {values!r}, expected {version}")
    if workspace["version"] != version:
        parser.error(f"Cargo version is {workspace['version']}, expected {version}")
    print(version)


if __name__ == "__main__":
    main()
