#!/usr/bin/env python3
"""Atualiza versão, SHA-256 e ProductCode MSI dos manifestos winget, Scoop e AUR."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
GUID_RE = re.compile(
    r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$"
)


def normalize_guid(raw: str, flag: str) -> str:
    value = raw.strip().strip("'\"")
    if not value.startswith("{"):
        value = "{" + value
    if not value.endswith("}"):
        value = value + "}"
    value = value.upper()
    if not GUID_RE.match(value):
        raise SystemExit(f"{flag}: GUID inválido: {raw!r}")
    return value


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
    text: str,
    version: str,
    sums: dict[str, str],
    product_codes: dict[str, str],
    strict: bool,
) -> str:
    """Atualiza cada item de `Installers:` independente da ordem das chaves no bloco."""
    arch_to_triple = {
        "x64": "x86_64-pc-windows-msvc",
        "arm64": "aarch64-pc-windows-msvc",
    }
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    seen_arches: set[str] = set()
    in_installers = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r"^Installers:[ \t]*$", line):
            in_installers = True
            out.append(line)
            i += 1
            continue
        if in_installers and re.match(r"^[A-Za-z]", line):
            in_installers = False
        if not in_installers:
            out.append(line)
            i += 1
            continue

        item_match = re.match(r"^([ \t]*)-\s+", line)
        if not item_match:
            out.append(line)
            i += 1
            continue

        indent = item_match.group(1)
        block = [line]
        i += 1
        while i < len(lines):
            nxt = lines[i]
            if nxt.strip() == "" or nxt.startswith(indent + "  "):
                block.append(nxt)
                i += 1
            else:
                break

        arch: str | None = None
        for bline in block:
            m = re.match(r"^[ \t]*(?:-[ \t]+)?Architecture:[ \t]*(\S+)[ \t]*$", bline)
            if m:
                arch = m.group(1)
                break
        if arch not in arch_to_triple:
            out.extend(block)
            continue

        seen_arches.add(arch)
        triple = arch_to_triple[arch]
        asset = f"drivercalango-{version}-{triple}.msi"
        url = f"https://github.com/Robertkevyngg/DriverCalango/releases/download/v{version}/{asset}"
        digest = require_hash(sums, asset, strict)
        product_code = product_codes.get(arch)

        url_updated = False
        sha_updated = False
        code_updated = False
        for idx, bline in enumerate(block):
            eol = "\r\n" if bline.endswith("\r\n") else "\n"
            m_url = re.match(r"^([ \t]*(?:-[ \t]+)?InstallerUrl:[ \t]*)", bline)
            if m_url:
                block[idx] = f"{m_url.group(1)}{url}{eol}"
                url_updated = True
                continue
            m_sha = re.match(r"^([ \t]*(?:-[ \t]+)?InstallerSha256:[ \t]*)", bline)
            if digest is not None and m_sha:
                block[idx] = f'{m_sha.group(1)}"{digest.upper()}"{eol}'
                sha_updated = True
                continue
            m_code = re.match(r"^([ \t]*(?:-[ \t]+)?ProductCode:[ \t]*)", bline)
            if product_code is not None and m_code:
                block[idx] = f"{m_code.group(1)}'{product_code}'{eol}"
                code_updated = True
                continue

        if strict and not url_updated:
            raise SystemExit(f"winget installer ({arch}): InstallerUrl não encontrado")
        if strict and digest is not None and not sha_updated:
            raise SystemExit(f"winget installer ({arch}): InstallerSha256 não encontrado")
        if strict and product_code is not None and not code_updated:
            raise SystemExit(f"winget installer ({arch}): ProductCode não encontrado")
        out.extend(block)

    if strict:
        missing = sorted(set(arch_to_triple) - seen_arches)
        if missing:
            raise SystemExit(f"winget installer: arquitetura(s) ausente(s): {', '.join(missing)}")
    return "".join(out)


def update_winget(
    winget_dir: Path,
    version: str,
    sums: dict[str, str],
    product_codes: dict[str, str],
    strict: bool,
) -> None:
    yaml_files = sorted(winget_dir.glob("*.yaml"))
    if strict and not yaml_files:
        raise SystemExit(f"nenhum manifesto YAML encontrado em {winget_dir}")
    installer_updated = 0
    for yaml_path in yaml_files:
        text = yaml_path.read_text(encoding="utf-8")
        text = sub_required(
            r"(?m)^PackageVersion:[ \t]*.*$",
            f"PackageVersion: {version}",
            text,
            f"{yaml_path.name} PackageVersion",
            strict,
        )
        if "ReleaseNotesUrl:" in text:
            text = sub_required(
                r"(?m)^ReleaseNotesUrl:[ \t]*.*$",
                f"ReleaseNotesUrl: https://github.com/Robertkevyngg/DriverCalango/releases/tag/v{version}",
                text,
                f"{yaml_path.name} ReleaseNotesUrl",
                strict,
            )
        if yaml_path.name.endswith(".installer.yaml"):
            text = update_winget_installer_blocks(text, version, sums, product_codes, strict)
            installer_updated += 1
        yaml_path.write_text(text, encoding="utf-8")
    if strict and installer_updated == 0:
        raise SystemExit(f"nenhum manifesto *.installer.yaml encontrado em {winget_dir}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Versão sem o prefixo v (ex.: 0.5.0)")
    parser.add_argument("--sums", type=Path, help="Caminho para o arquivo SHA256SUMS")
    parser.add_argument(
        "--product-code-x64",
        help="GUID ProductCode extraído do MSI x64 (ex.: {12345678-...})",
    )
    parser.add_argument(
        "--product-code-arm64",
        help="GUID ProductCode extraído do MSI ARM64 (ex.: {12345678-...})",
    )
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
    version = args.version.removeprefix("v")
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

    product_codes: dict[str, str] = {}
    if args.product_code_x64 is not None:
        product_codes["x64"] = normalize_guid(args.product_code_x64, "--product-code-x64")
    if args.product_code_arm64 is not None:
        product_codes["arm64"] = normalize_guid(args.product_code_arm64, "--product-code-arm64")
    if args.strict and not {"x64", "arm64"}.issubset(product_codes):
        raise SystemExit("--strict exige --product-code-x64 e --product-code-arm64 válidos")

    update_scoop(args.root / "packaging/scoop/drivercalango.json", version, sums, args.strict)
    update_aur(args.root / "packaging/aur/PKGBUILD", version, sums, args.strict)
    update_winget(args.root / "packaging/winget", version, sums, product_codes, args.strict)
    print(
        f"Manifestos atualizados para v{version} ({len(sums)} hash(es), {len(product_codes)} ProductCode(s))."
    )


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        print(f"erro: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
