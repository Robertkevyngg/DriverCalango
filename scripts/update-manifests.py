#!/usr/bin/env python3
"""Atualiza versão e SHA-256 dos manifestos winget, Scoop e AUR a partir de dist/SHA256SUMS."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def parse_sha256sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest, name = parts[0].strip(), parts[1].strip().lstrip("*")
        if len(digest) == 64:
            sums[name] = digest.lower()
    return sums


def update_scoop(path: Path, version: str, sums: dict[str, str]) -> None:
    data = json.loads(path.read_text(encoding="utf-8"))
    data["version"] = version
    for arch_key, triple in (
        ("64bit", "x86_64-pc-windows-msvc"),
        ("arm64", "aarch64-pc-windows-msvc"),
    ):
        asset = f"drivercalango-{version}-{triple}.zip"
        entry = data["architecture"][arch_key]
        entry["url"] = (
            f"https://github.com/Robertkevyngg/DriverCalango/releases/download/v{version}/{asset}"
        )
        if asset in sums:
            entry["hash"] = sums[asset]
    path.write_text(json.dumps(data, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")


def update_aur(path: Path, version: str, sums: dict[str, str]) -> None:
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"(?m)^pkgver=.*$", f"pkgver={version}", text)
    x64 = sums.get(f"drivercalango-{version}-x86_64-unknown-linux-gnu.tar.gz")
    arm = sums.get(f"drivercalango-{version}-aarch64-unknown-linux-gnu.tar.gz")
    if x64:
        text = re.sub(r"(?m)^sha256sums_x86_64=.*$", f"sha256sums_x86_64=('{x64}')", text)
    if arm:
        text = re.sub(r"(?m)^sha256sums_aarch64=.*$", f"sha256sums_aarch64=('{arm}')", text)
    path.write_text(text, encoding="utf-8")


def update_winget(winget_dir: Path, version: str, sums: dict[str, str]) -> None:
    for yaml_path in sorted(winget_dir.glob("*.yaml")):
        text = yaml_path.read_text(encoding="utf-8")
        text = re.sub(r"(?m)^PackageVersion:\s*.*$", f"PackageVersion: {version}", text)
        text = re.sub(
            r"(?m)^ReleaseNotesUrl:\s*.*$",
            f"ReleaseNotesUrl: https://github.com/Robertkevyngg/DriverCalango/releases/tag/v{version}",
            text,
        )
        if yaml_path.name.endswith(".installer.yaml"):
            for triple in ("x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"):
                asset = f"drivercalango-{version}-{triple}.msi"
                url = f"https://github.com/Robertkevyngg/DriverCalango/releases/download/v{version}/{asset}"
                text = re.sub(
                    rf"(?m)^(\s*InstallerUrl:\s*)https://[^\s]*-{re.escape(triple)}\.msi$",
                    rf"\1{url}",
                    text,
                )
                if asset in sums:
                    sha_upper = sums[asset].upper()
                    text = re.sub(
                        rf"(InstallerUrl:\s*{re.escape(url)}\n\s*InstallerSha256:\s*)[0-9A-Fa-f]+",
                        rf"\g<1>{sha_upper}",
                        text,
                    )
        yaml_path.write_text(text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Versão sem o prefixo v (ex.: 0.3.0)")
    parser.add_argument("--sums", type=Path, help="Caminho para o arquivo SHA256SUMS")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Raiz do repositório",
    )
    args = parser.parse_args()
    version = args.version.lstrip("v")
    sums = parse_sha256sums(args.sums) if args.sums and args.sums.is_file() else {}
    update_scoop(args.root / "packaging/scoop/drivercalango.json", version, sums)
    update_aur(args.root / "packaging/aur/PKGBUILD", version, sums)
    update_winget(args.root / "packaging/winget", version, sums)
    print(f"Manifestos atualizados para v{version} ({len(sums)} hash(es) aplicados).")


if __name__ == "__main__":
    main()
