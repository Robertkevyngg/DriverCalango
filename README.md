# DriverCalango

Detecção, backup e atualização de **drivers, firmware e aplicativos** para **Windows 10/11 e
Linux**, em Rust. Open-source, sem bloatware, sem telemetria: só canais oficiais (Windows
Update, LVFS/fwupd, repositórios da distro — APT, DNF, Pacman e Zypper —, Snap, Flatpak,
Homebrew, winget/Microsoft Store, Chocolatey e Scoop), **backup obrigatório antes de qualquer
mudança**, rollback e `--dry-run` que mostra exatamente os comandos que rodariam.

Arquitetura em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · releases e assinatura em
[docs/RELEASES.md](docs/RELEASES.md).

## Baixar e instalar

Na página de [Releases](https://github.com/robertkevyngg/DriverCalango/releases):

- **Windows:** `drivercalango-<versão>-x86_64-pc-windows-msvc.msi` (instalador),
  `drivercalango-<versão>-x86_64-pc-windows-msvc-gui.exe` (executável avulso só da janela, sem
  instalar) ou o `.zip` portátil (GUI + CLI).
- **Ubuntu/Debian:** `drivercalango_<versão>_amd64.deb` · **Fedora/openSUSE:** o `.rpm` ·
  outros: o `.tar.gz`.

Confira a integridade com o `SHA256SUMS` (assinado com minisign). Depois de instalado, o
próprio DriverCalango avisa quando sai versão nova e se atualiza com a assinatura conferida
(`calango self-update`).

> **Assinatura de código no Windows:** Free code signing provided by [SignPath.io](https://signpath.io/),
> certificate by [SignPath Foundation](https://signpath.org/) — veja a política e a configuração
> em [docs/RELEASES.md](docs/RELEASES.md).

## Interface gráfica

Abra **DriverCalango** no menu (ou `calango-gui`). Ele lê os dispositivos sem pedir senha;
em **Atualizações**, marque o que quer atualizar (com filtros, lista de ignorados e painel de
detalhes) e clique em **Revisar e atualizar**: a janela mostra exatamente o que será feito
(backup primeiro) e só então pede a senha de administrador — uma única vez. Em **Backups**,
cada backup pode ser conferido, restaurado ou apagado. Em **Configurações**, você escolhe o
tema (**Vice Sunset** ou **Clássico**), idioma (**Português / English**), política de retenção
de backups e, no Linux, pode criar o atalho no menu do sistema com um clique.

## Linha de comando

```bash
calango scan                                 # dispositivos, drivers, firmware (sem privilégios)
calango find-driver                          # links oficiais de download para dispositivos sem driver
calango refresh                              # atualiza índices de pacotes (apt/dnf/zypper) e fwupd/LVFS
calango updates                              # drivers/firmware e aplicativos com atualização
calango updates --apps-only                  # só aplicativos (distro, Snap, Flatpak, Brew, winget, Choco, Scoop)
calango check --notify                       # verificação rápida com notificação de desktop (ideal p/ cron/systemd)
calango update --all --dry-run               # o plano completo, comando a comando, sem alterar nada
calango update --all --keep-backups 5        # aplica: backup + atualização + retenção personalizada
calango update --candidate pkg:linux-firmware
calango backups                              # lista os backups (sem privilégios)
calango backups --delete-old --dry-run       # apaga backups antigos (mantém o mais recente)
calango rollback <ID> --dry-run              # volta ao estado de um backup
calango self-update --check                  # há versão nova do DriverCalango?
calango doctor                               # ferramentas, privilégios e pastas
calango doctor --collect-fixtures ./saidas   # saídas reais dos comandos, para relatar um problema
```

Qualquer comando aceita `--json`; `--yes` confirma sem perguntar (obrigatório fora de um
terminal). Windows: `--inf-dir <pasta>` aceita pacotes `.inf`, `.zip` ou `.cab` baixados do site
do fabricante (extraídos com segurança e validados com `Test-FileCatalog` + assinatura WHQL da
Microsoft) e `--vendor-tools` oferece a ferramenta oficial de drivers da NVIDIA/Intel via winget.

Exit codes: `0` ok · `1` erro · `2` uso inválido · `3` sucesso parcial · `4` cancelado ·
`5` elevação negada.

## Segurança, em resumo

- O scan e a interface rodam **sem privilégios**; só um processo "worker", iniciado sob
  demanda (UAC, pkexec ou sudo), altera o sistema — e ele revalida e recompila o plano.
- Nenhum comando passa por shell; programas de uma lista fechada, por caminho absoluto.
- Backups numa pasta que só administrador/root escreve, com SHA-256 de cada arquivo.
- Drivers `.inf` locais são copiados para essa pasta e verificados **na cópia** antes de
  instalar. Atualizações do próprio app exigem assinatura minisign.
- Logs e trilha de auditoria (JSON Lines) em `~/.local/state/drivercalango` ou
  `%LOCALAPPDATA%\DriverCalango`; a auditoria do worker fica em pasta protegida.

## Estrutura

| Crate | Conteúdo |
|---|---|
| `crates/core` (`calango-core`) | Modelos, backends Windows/Linux, execução segura, planos, worker elevado, backups, auditoria |
| `crates/cli` (`calango`) | Linha de comando |
| `crates/gui` (`calango-gui`) | Interface gráfica (egui/eframe, wgpu com fallback por software) |
| `crates/updater` (`calango-updater`) | Autoatualização assinada (único código que acessa a rede) |

## Desenvolvimento

Requer Rust 1.95 ou mais novo (o repositório fixa a toolchain em `rust-toolchain.toml`).

```bash
cargo test --workspace                                   # a lógica do Windows também roda no Linux
cargo clippy --workspace --all-targets -- -D warnings
cargo run -p calango-gui                                 # Linux: precisa de libxkbcommon-x11
```

## Licença

MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
