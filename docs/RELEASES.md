# Releases e autoatualização

## O que cada release publica

| Arquivo | Para quem |
|---|---|
| `drivercalango-<versão>-x86_64-pc-windows-msvc.msi` | Windows x64: instala em `Program Files`, atalho no Menu Iniciar, `calango` no PATH e completion PowerShell |
| `drivercalango-<versão>-x86_64-pc-windows-msvc-gui.exe` | Windows x64: executável único da interface gráfica (clique duplo e use, sem instalar) |
| `drivercalango-<versão>-x86_64-pc-windows-msvc.zip` | Windows x64 portátil (GUI + CLI + completion PowerShell, sem instalar) |
| `drivercalango-<versão>-aarch64-pc-windows-msvc.msi` | Windows ARM64 (Snapdragon/ARM): instalador MSI nativo |
| `drivercalango-<versão>-aarch64-pc-windows-msvc-gui.exe` | Windows ARM64: executável único da interface gráfica |
| `drivercalango-<versão>-aarch64-pc-windows-msvc.zip` | Windows ARM64 portátil (GUI + CLI + completion PowerShell) |
| `drivercalango_<versão>_amd64.deb` | Debian, Ubuntu, Mint, Pop!_OS… (x86_64, glibc 2.35+) |
| `drivercalango_<versão>_arm64.deb` | Debian, Ubuntu, Raspberry Pi OS… (ARM64 nativo em `ubuntu-22.04-arm`, glibc 2.35+) |
| `drivercalango-<versão>-1.x86_64.rpm` | Fedora, RHEL, openSUSE… (x86_64) |
| `drivercalango-<versão>-1.aarch64.rpm` | Fedora, RHEL, openSUSE… (ARM64 nativo) |
| `drivercalango-<versão>-x86_64.AppImage` | Qualquer Linux x86_64 (portátil, runtime fixado com SHA-256, fallback `libxkbcommon-x11`, clique duplo ou `--cli`) |
| `drivercalango-<versão>-x86_64-unknown-linux-gnu.tar.gz` | Qualquer Linux x86_64 (portátil, inclui completions bash/zsh/fish) |
| `drivercalango-<versão>-aarch64-unknown-linux-gnu.tar.gz` | Qualquer Linux ARM64 (portátil, inclui completions bash/zsh/fish) |
| `drivercalango-<versão>-package-manifests.tar.gz` | Manifestos atualizados (winget com `ProductCode`, Scoop, AUR) com os SHA-256 da release |
| `SHA256SUMS` | SHA-256 de todos os arquivos acima |
| `SHA256SUMS.minisig` | Assinatura [minisign](https://jedisct1.github.io/minisign/) da lista |

Os pacotes contêm os dois programas: `calango` (linha de comando) e `calango-gui` (janela).

## Manifestos para gerenciadores de pacotes

O repositório mantém manifestos prontos para distribuição comunitária (atualize versão e hashes a
partir do `SHA256SUMS` de cada release):

- **winget:** [`packaging/winget/`](../packaging/winget/) (esquema 1.9.0, com instaladores x64 e ARM64)
- **Scoop:** [`packaging/scoop/drivercalango.json`](../packaging/scoop/drivercalango.json) (64bit e ARM64, com `autoupdate`)
- **AUR (Arch Linux):** [`packaging/aur/PKGBUILD`](../packaging/aur/PKGBUILD) (`drivercalango-bin`, x86_64 e aarch64)

## Configurar a assinatura (uma vez)

### 1. Autoatualização (minisign)

A autoatualização **só instala** uma versão cuja lista `SHA256SUMS` esteja assinada pela chave
cuja parte pública está embutida no binário. Sem chave configurada, os builds apenas avisam que
há versão nova e mostram o link.

1. Gere o par de chaves (sem senha: o CI assina sem interação):

   ```bash
   minisign -G -W -p drivercalango.pub -s drivercalango.key
   ```

2. No GitHub: **Settings → Secrets and variables → Actions**
   - aba *Secrets*: `MINISIGN_SECRET_KEY` = conteúdo inteiro de `drivercalango.key`;
   - aba *Variables*: `MINISIGN_PUBLIC_KEY` = a **segunda linha** de `drivercalango.pub`
     (a que começa com `RW`).
3. Guarde `drivercalango.key` fora do repositório (gerenciador de senhas). Quem tem essa chave
   pode publicar atualizações que os DriverCalango instalados aceitam.

Trocar a chave exige publicar uma versão assinada pela chave antiga que já embuta a nova.

### 2. Binários Windows (SignPath Foundation / Authenticode)

No Windows 11, executáveis sem assinatura digital Authenticode confiável são bloqueados pelo
**Controle Inteligente de Aplicativos (Smart App Control)** e exibem alerta do **SmartScreen**.
O workflow [release.yml](../.github/workflows/release.yml) integra o
[SignPath.io](https://signpath.io/) para assinar em uma única solicitação o `.exe` avulso, os
`.exe` dentro do `.zip` e o instalador `.msi` (incluindo os binários embutidos via *deep signing*).

1. Solicite uma conta gratuita open-source na [SignPath Foundation](https://signpath.org/)
   informando este repositório e a política de assinatura abaixo.
2. No painel do SignPath:
   - instale o **SignPath GitHub App** no repositório;
   - crie o projeto (slug padrão: `drivercalango`);
   - crie a *Artifact Configuration* `windows-release` importando
     [`packaging/windows/signpath-artifact-configuration.xml`](../packaging/windows/signpath-artifact-configuration.xml);
   - configure as políticas `release-signing` (para tags `v*`) e, opcionalmente, `test-signing`
     (para builds de teste em branches).
3. No GitHub: **Settings → Secrets and variables → Actions**
   - aba *Secrets*: `SIGNPATH_API_TOKEN` = token de API do usuário CI no SignPath;
   - aba *Variables*: `SIGNPATH_ORGANIZATION_ID` = ID da sua organização no SignPath;
   - aba *Variables* (opcionais, só se mudar os slugs padrão):
     `SIGNPATH_PROJECT_SLUG` (`drivercalango`),
     `SIGNPATH_ARTIFACT_CONFIG_SLUG` (`windows-release`),
     `SIGNPATH_RELEASE_POLICY_SLUG` (`release-signing`),
     `SIGNPATH_TEST_POLICY_SLUG` (`test-signing`).

Sem `SIGNPATH_API_TOKEN` / `SIGNPATH_ORGANIZATION_ID`, o workflow continua funcionando e apenas
emite um aviso indicando que os binários Windows foram gerados sem assinatura Authenticode.

### 3. Repositório APT (`sudo apt upgrade`)

O job `apt-repo` do workflow de release publica um repositório APT assinado no
GitHub Pages (`https://robertkevyngg.github.io/DriverCalango`) com os `.deb` amd64 e arm64
da última versão estável. Para ativar (uma vez):

1. Gere uma chave só para o repositório (sem senha, pois o CI assina sozinho):
   `gpg --batch --passphrase '' --quick-gen-key "DriverCalango APT" ed25519 sign 5y`
2. Exporte a chave privada e salve como segredo `APT_GPG_PRIVATE_KEY`
   (Settings → Secrets and variables → Actions):
   `gpg --armor --export-secret-keys "DriverCalango APT"`. Guarde também uma cópia
   offline; se ela mudar, todo mundo precisa baixar a chave pública de novo.
3. Em Settings → Pages, em **Source**, escolha **GitHub Actions**.

Sem o segredo, o job é pulado com aviso. Para o usuário, a configuração é feita uma vez:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo wget -O /etc/apt/keyrings/drivercalango.gpg https://robertkevyngg.github.io/DriverCalango/drivercalango.gpg
sudo wget -O /etc/apt/sources.list.d/drivercalango.sources https://robertkevyngg.github.io/DriverCalango/drivercalango.sources
sudo apt update && sudo apt install drivercalango
```

Depois disso, `sudo apt update && sudo apt upgrade` traz cada versão nova.

## Política de assinatura de código (Code Signing Policy)

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by
[SignPath Foundation](https://signpath.org/).

- **Papéis da equipe:**
  - *Committers / Reviewers / Approvers:* mantenedores do repositório
    [`Robertkevyngg/DriverCalango`](https://github.com/Robertkevyngg/DriverCalango)
    ([`@Robertkevyngg`](https://github.com/Robertkevyngg)).
- **Proveniência dos builds:** todos os binários assinados são compilados exclusivamente em
  runners hospedados pelo GitHub (`windows-latest`) a partir do código-fonte público deste
  repositório via `.github/workflows/release.yml`.
- **Privacidade:** o DriverCalango não coleta telemetria, dados pessoais nem métricas de uso;
  a única comunicação de rede feita pelo próprio app é a consulta/download de atualizações em
  `github.com` (`calango-updater`) e, quando acionado pelo usuário, os canais oficiais do
  sistema operacional.

## Publicar uma versão

1. Atualize `version` em `Cargo.toml` (`[workspace.package]`), adicione a entrada em
   `packaging/linux/io.github.robertkevyngg.drivercalango.metainfo.xml`, rode
   `python3 scripts/update-manifests.py --version <versão>` e faça o commit.
2. Crie e envie a tag (pré-releases com `-`, como `v0.5.0-rc.1`, são marcadas automaticamente como
   *prerelease* no GitHub e ignoradas pelo `calango-updater`):

   ```bash
   git tag v0.5.0
   ```

   ```bash
   git push origin v0.5.0
   ```

3. O workflow **Release** compila nativamente em `ubuntu-22.04` (x86_64), `ubuntu-22.04-arm`
   (ARM64) e `windows-latest` (x64 + ARM64), testa `.deb`, `.AppImage` e `.msi`, extrai os GUIDs
   `ProductCode` para o manifesto WinGet, gera `SHA256SUMS`, assina com minisign (e SignPath no
   Windows, se configurado) e publica a release com as notas geradas pelo GitHub.

Pushes de branch que mexem em `packaging/`, no atualizador ou no próprio workflow rodam tudo,
menos a publicação — os pacotes ficam como artefatos da execução.

## Como a autoatualização decide

- Consulta só `api.github.com/repos/robertkevyngg/DriverCalango/releases/latest` (com suporte opcional a `CALANGO_GITHUB_TOKEN` para repositórios privados ou aumento de rate limit).
- Ignora rascunhos e pré-releases; só aceita versão **maior** que a instalada (nunca faz
  downgrade nem reinstala a mesma versão).
- Verifica a assinatura de `SHA256SUMS` (conferindo a tag no `trusted comment` em fronteiras de
  token) e, depois do download, o SHA-256 do pacote.
- Instalação portátil (`.zip`/`.tar.gz`): troca os binários no lugar (identificados explicitamente por `BinaryKind::{Cli, Gui}`).
- Windows instalado pelo `.msi`: abre o `.msi` novo no `msiexec` (que pede o UAC).
- Linux instalado por `.deb`/`.rpm` (binário em `/usr/bin`), `.AppImage` (FUSE somente-leitura) ou
  Windows instalado via Scoop: **não** se sobrescreve — a atualização vem pelo gerenciador ou
  download direto; o DriverCalango só avisa e oferece o link da release.

Uso: `calango self-update --check`, `calango self-update` (pergunta antes) ou o aviso na janela.
