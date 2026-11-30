#!/usr/bin/env python3
"""Atualiza versão e SHA-256 dos manifestos winget, Scoop e AUR a partir de dist/SHA256SUMS."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def parse_sha256sums(path: Path, strict: bool) -> dict[str, str]:
    sums: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            if strict:
                raise SystemExit(f"{path}:{lineno}: linha malformada em SHA256SUMS: {raw!r}")
            continue
        digest, name = parts[0].strip(), parts[1].strip().lstrip("*")
        if not HEX64_RE.match(digest):
            if strict:
                raise SystemExit(f"{path}:{lineno}: digest SHA-256 inválido: {digest!r}")
            continue
        sums[name] = digest.lower()
    if strict and not sums:
        raise SystemExit(f"{path}: nenhum hash SHA-256 encontrado")
    return sums


def sub_required(pattern: str, repl: str, text: str, label: str, strict: bool) -> str:
    new_text, count = re.subn(pattern, repl, text)
    if count == 0 and strict:
        raise SystemExit(f"falha ao atualizar {label}: padrão não encontrado ({pattern!r})")
    return new_text


def require_hash(sums: dict[str, str], asset: str, strict: bool) -> str | None:
    digest = sums.get(asset)
    if digest is None and strict:
        raise SystemExit(f"SHA-256 ausente em SHA256SUMS para {asset}")
    return digest


def update_scoop(path: Path, version: str, sums: dict[str, str], strict: bool) -> None:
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
        digest = require_hash(sums, asset, strict)
        if digest is not None:
            entry["hash"] = digest
    path.write_text(json.dumps(data, indent=4, ensure_ascii=False) + "\n", encoding="utf-8")


def update_aur(path: Path, version: str, sums: dict[str, str], strict: bool) -> None:
    text = path.read_text(encoding="utf-8")
    text = sub_required(r"(?m)^pkgver=.*$", f"pkgver={version}", text, "PKGBUILD pkgver", strict)
    text = sub_required(r"(?m)^pkgrel=.*$", "pkgrel=1", text, "PKGBUILD pkgrel", strict)
    x64 = require_hash(sums, f"drivercalango-{version}-x86_64-unknown-linux-gnu.tar.gz", strict)
    arm = require_hash(sums, f"drivercalango-{version}-aarch64-unknown-linux-gnu.tar.gz", strict)
    if x64 is not None:
        text = sub_required(
            r"(?m)^sha256sums_x86_64=.*$",
            f"sha256sums_x86_64=('{x64}')",
            text,
            "PKGBUILD sha256sums_x86_64",
            strict,
        )
    if arm is not None:
        text = sub_required(
            r"(?m)^sha256sums_aarch64=.*$",
            f"sha256sums_aarch64=('{arm}')",
            text,
            "PKGBUILD sha256sums_aarch64",
            strict,
        )
    path.write_text(text, encoding="utf-8")


def update_winget_installer_blocks(
    text: str, version: str, sums: dict[str, str], strict: bool
) -> str:
    """Atualiza cada bloco `- Architecture: <arch>` independente da ordem das chaves."""
    arch_to_triple = {
        "x64": "x86_64-pc-windows-msvc",
        "arm64": "aarch64-pc-windows-msvc",
    }
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    seen_arches: set[str] = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^(\s*)-\s+Architecture:\s*(\S+)\s*$", line)
        if not m or m.group(2) not in arch_to_triple:
            out.append(line)
            i += 1
            continue
        indent = m.group(1)
        arch = m.group(2)
        seen_arches.add(arch)
        triple = arch_to_triple[arch]
        asset = f"drivercalango-{version}-{triple}.msi"
        url = f"https://github.com/Robertkevyngg/DriverCalango/releases/download/v{version}/{asset}"
        digest = require_hash(sums, asset, strict)

        # Coleta o bloco até o próximo item da lista ou chave no mesmo/menor nível de indentação.
        block = [line]
        i += 1
        while i < len(lines):
            nxt = lines[i]
            if nxt.strip() == "" or nxt.startswith(indent + "  "):
                block.append(nxt)
                i += 1
            else:
                break

        url_updated = False
        sha_updated = False
        for idx, bline in enumerate(block):
            if re.match(r"^\s+InstallerUrl:\s*", bline):
                prefix = re.match(r"^(\s+InstallerUrl:\s*)", bline).group(1)
                eol = "\r\n" if bline.endswith("\r\n") else "\n"
                block[idx] = f"{prefix}{url}{eol}"
                url_updated = True
            elif digest is not None and re.match(r"^\s+InstallerSha256:\s*", bline):
                prefix = re.match(r"^(\s+InstallerSha256:\s*)", bline).group(1)
                eol = "\r\n" if bline.endswith("\r\n") else "\n"
                block[idx] = f"{prefix}{digest.upper()}{eol}"
                sha_updated = True

        if strict and not url_updated:
            raise SystemExit(f"winget installer ({arch}): InstallerUrl não encontrado")
        if strict and digest is not None and not sha_updated:
            raise SystemExit(f"winget installer ({arch}): InstallerSha256 não encontrado")
        out.extend(block)

    if strict:
        missing = sorted(set(arch_to_triple) - seen_arches)
        if missing:
            raise SystemExit(f"winget installer: arquitetura(s) ausente(s): {', '.join(missing)}")
    return "".join(out)


def update_winget(winget_dir: Path, version: str, sums: dict[str, str], strict: bool) -> None:
    yaml_files = sorted(winget_dir.glob("*.yaml"))
    if strict and not yaml_files:
        raise SystemExit(f"nenhum manifesto YAML encontrado em {winget_dir}")
    for yaml_path in yaml_files:
        text = yaml_path.read_text(encoding="utf-8")
        text = sub_required(
            r"(?m)^PackageVersion:\s*.*$",
            f"PackageVersion: {version}",
            text,
            f"{yaml_path.name} PackageVersion",
            strict,
        )
        if "ReleaseNotesUrl:" in text:
            text = sub_required(
                r"(?m)^ReleaseNotesUrl:\s*.*$",
                f"ReleaseNotesUrl: https://github.com/Robertkevyngg/DriverCalango/releases/tag/v{version}",
                text,
                f"{yaml_path.name} ReleaseNotesUrl",
                strict,
            )
        if yaml_path.name.endswith(".installer.yaml"):
            text = update_winget_installer_blocks(text, version, sums, strict)
        yaml_path.write_text(text, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Versão sem o prefixo v (ex.: 0.4.0)")
    parser.add_argument("--sums", type=Path, help="Caminho para o arquivo SHA256SUMS")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Falha se SHA256SUMS estiver ausente/incompleto ou se qualquer campo não casar",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Raiz do repositório",
    )
    args = parser.parse_args()
    version = args.version.lstrip("v")
    if not SEMVER_RE.match(version):
        raise SystemExit(f"versão inválida: {args.version!r}")

    if args.sums is not None:
        if not args.sums.is_file():
            raise SystemExit(f"arquivo SHA256SUMS não encontrado: {args.sums}")
        sums = parse_sha256sums(args.sums, args.strict)
    elif args.strict:
        raise SystemExit("--strict exige --sums apontando para dist/SHA256SUMS")
    else:
        sums = {}

    update_scoop(args.root / "packaging/scoop/drivercalango.json", version, sums, args.strict)
    update_aur(args.root / "packaging/aur/PKGBUILD", version, sums, args.strict)
    update_winget(args.root / "packaging/winget", version, sums, args.strict)
    print(f"Manifestos atualizados para v{version} ({len(sums)} hash(es) aplicados).")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        print(f"erro: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
