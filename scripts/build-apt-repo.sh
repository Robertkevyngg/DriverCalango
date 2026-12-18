#!/usr/bin/env bash
# Monta um repositório APT assinado a partir dos .deb da release, para que
# `sudo apt update && sudo apt upgrade` traga as versões novas do DriverCalango.
#
# Uso: build-apt-repo.sh <pasta-com-os-.deb> <pasta-de-saída>
# Requer: apt-ftparchive (apt-utils), gpg, e a chave privada em APT_GPG_PRIVATE_KEY
# (armor). Sem a chave, falha: um repositório sem assinatura o apt recusaria.
set -euo pipefail

SRC="${1:?pasta com os .deb}"
OUT="${2:?pasta de saída}"
SUITE=stable
COMPONENT=main
ARCHES=(amd64 arm64)

: "${APT_GPG_PRIVATE_KEY:?APT_GPG_PRIVATE_KEY não configurado}"

rm -rf "$OUT"
mkdir -p "$OUT/pool/$COMPONENT"
shopt -s nullglob
debs=("$SRC"/*.deb)
if [ "${#debs[@]}" -eq 0 ]; then
  echo "nenhum .deb em $SRC" >&2
  exit 1
fi
cp -- "${debs[@]}" "$OUT/pool/$COMPONENT/"

cd "$OUT"
for arch in "${ARCHES[@]}"; do
  dir="dists/$SUITE/$COMPONENT/binary-$arch"
  mkdir -p "$dir"
  apt-ftparchive --arch "$arch" packages "pool/$COMPONENT" > "$dir/Packages"
  gzip -9nk "$dir/Packages"
done

apt-ftparchive \
  -o "APT::FTPArchive::Release::Origin=DriverCalango" \
  -o "APT::FTPArchive::Release::Label=DriverCalango" \
  -o "APT::FTPArchive::Release::Suite=$SUITE" \
  -o "APT::FTPArchive::Release::Codename=$SUITE" \
  -o "APT::FTPArchive::Release::Components=$COMPONENT" \
  -o "APT::FTPArchive::Release::Architectures=${ARCHES[*]}" \
  release "dists/$SUITE" > "dists/$SUITE/Release"

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT
printf '%s\n' "$APT_GPG_PRIVATE_KEY" | gpg --batch --import
KEYID="$(gpg --batch --list-secret-keys --with-colons | awk -F: '/^sec/{print $5; exit}')"

gpg --batch --yes --pinentry-mode loopback --local-user "$KEYID" \
  --clearsign -o "dists/$SUITE/InRelease" "dists/$SUITE/Release"
gpg --batch --yes --pinentry-mode loopback --local-user "$KEYID" \
  -abs -o "dists/$SUITE/Release.gpg" "dists/$SUITE/Release"

# Chave pública (binária) para /etc/apt/keyrings e conferência da assinatura.
gpg --batch --export "$KEYID" > drivercalango.gpg
gpg --batch --armor --export "$KEYID" > drivercalango.asc
gpgv --keyring "$PWD/drivercalango.gpg" "dists/$SUITE/InRelease"

cat > drivercalango.sources <<EOF
Types: deb
URIs: https://robertkevyngg.github.io/DriverCalango
Suites: $SUITE
Components: $COMPONENT
Signed-By: /etc/apt/keyrings/drivercalango.gpg
EOF

cat > index.html <<'EOF'
<!doctype html><meta charset="utf-8"><title>DriverCalango APT</title>
<h1>Repositório APT do DriverCalango</h1>
<pre>
sudo install -d -m 0755 /etc/apt/keyrings
sudo wget -O /etc/apt/keyrings/drivercalango.gpg https://robertkevyngg.github.io/DriverCalango/drivercalango.gpg
sudo wget -O /etc/apt/sources.list.d/drivercalango.sources https://robertkevyngg.github.io/DriverCalango/drivercalango.sources
sudo apt update &amp;&amp; sudo apt install drivercalango
</pre>
EOF
touch .nojekyll
echo "repositório APT pronto em $OUT (chave $KEYID)"
