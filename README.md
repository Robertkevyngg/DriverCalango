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

- **Windows (x64 e ARM64):** `drivercalango-<versão>-<arch>-pc-windows-msvc.msi` (instalador,
  inclui completion PowerShell), `drivercalango-<versão>-<arch>-pc-windows-msvc-gui.exe`
  (executável avulso só da janela, sem instalar) ou o `.zip` portátil (GUI + CLI + completion
  PowerShell). Manifestos prontos para **winget** e **Scoop** em `packaging/winget/` e
  `packaging/scoop/`.
- **Linux (x86_64 e ARM64):** `drivercalango_<versão>_{amd64,arm64}.deb` (Debian/Ubuntu/Mint) ·
  `drivercalango-<versão>-1.{x86_64,aarch64}.rpm` (Fedora/openSUSE) ·
  `drivercalango-<versão>-x86_64.AppImage` (AppImage portável com `libxkbcommon-x11` embutida
  como fallback — clique duplo ou `--cli`) · `.tar.gz` portátil (inclui completions
  bash/zsh/fish) · `packaging/aur/PKGBUILD` (Arch/AUR).

Confira a integridade com o `SHA256SUMS` (assinado com minisign). Depois de instalado, o
próprio DriverCalango avisa quando sai versão nova e se atualiza com a assinatura conferida
(`calango self-update`; para repositórios privados, defina `CALANGO_GITHUB_TOKEN`).

> **Assinatura de código no Windows:** Free code signing provided by [SignPath.io](https://signpath.io/),
> certificate by [SignPath Foundation](https://signpath.org/) — veja a política e a configuração
> em [docs/RELEASES.md](docs/RELEASES.md).

## Interface gráfica

Abra **DriverCalango** no menu (ou `calango-gui`, que aceita `--start-minimized` e `--tab <aba>`). Ele lê os dispositivos sem pedir senha;
em **Visão geral**, você confere energia (tomada/bateria no Windows e Linux), espaço livre em disco e em `/boot`, Secure Boot & MOK,
sistema imutável, reinício pendente, **diagnóstico proativo de saúde** (GPU com driver genérico, erros de dispositivo, DKMS quebrado, pouco espaço), alerta automático de **regressão pós-atualização** (com
rollback em 1 clique), **reparo automático de módulos DKMS** no Linux, exporta relatórios
`.md`, `.html`, **perfis de referência ("Meu PC")** em `.json` e **pacotes de suporte anonimizados** (`.zip`), e compara quaisquer dois scans arquivados (**antes → depois**). Em
**Atualizações**, marque o que quer atualizar (com filtros, lista de ignorados e **travas de versão/pin** sincronizadas com
a CLI — com aviso automático quando surge versão mais nova —, painel de detalhes e tabelas virtualizadas) — você também pode **arrastar e soltar** um
**Kit de Formatação** (Windows e Linux) ou arquivos `.inf`/`.zip`/`.cab` (Windows) direto na
janela — e clique em **Revisar e atualizar**: a janela exibe o **Checklist de pré-voo** (disco, `/boot`, bateria, BitLocker, Secure Boot/MOK e reinício), mostra exatamente o que será feito (com
validade ao vivo do plano e backup primeiro) e só então pede a senha de administrador uma única
vez, exibindo a saída dos comandos ao vivo no **Registro**. Em **Backups**, faça **verificação SHA-256 em lote** com barra de espaço usado vs limite de retenção, execute **rollback seletivo** (escolhendo quais itens restaurar e se deseja travar a versão), **exporte como Kit de Formatação**, **restaure a partir de um Kit** ou limpe com segurança pacotes antigos do **Windows Driver Store** ou **kernels antigos e órfãos no Linux** (preservando sempre o kernel em execução e o fallback mais recente). Em **Histórico**, pesquise, filtre por resultado, exporte em **CSV/JSON** e restaure backups diretamente. Em **Configurações**, gerencie os 4 temas (**Vice Sunset**,
**Leonida Midnight**, **Miami Daylight** claro ou **Clássico** — todos com contraste WCAG AA e
foco de teclado), escala (**90%–130%**), idioma (**Português / English**), **versões travadas (Pin / Hold no SO)**, **monitoramento silencioso em segundo plano** (com alertas apenas para eventos críticos e opção de minimizar ao fechar), retenção de backups e **verificação automática nativa**
(Agendador de Tarefas no Windows / `systemd --user` no Linux).

## Linha de comando

```bash
calango scan                                 # dispositivos, drivers, firmware (sem privilégios)
calango scan --html ./relatorio.html         # gera relatório HTML autocontido com diagnósticos
calango diff                                 # compara o scan anterior com o estado atual (somente leitura)
calango diff --list                          # lista os últimos 30 scans arquivados automaticamente
calango diff --from <ID1> --to <ID2>         # compara quaisquer dois scans salvos (ou com o atual)
calango diff --saved --fail-on-regression    # compara previous-scan vs last-scan (exit 3 em regressão)
calango find-driver                          # links oficiais de download para dispositivos sem driver
calango refresh                              # atualiza índices de pacotes (apt/dnf/zypper) e fwupd/LVFS
calango updates                              # drivers/firmware e aplicativos com atualização (inclui leitura de ostree/transactional-update)
calango updates --apps-only                  # só aplicativos (distro, Snap, Flatpak, Brew, winget, Choco, Scoop)
calango ignore                               # lista/adiciona/remove IDs ignorados (sincronizado com a GUI)
calango pin add pkg:nvidia-driver-560 --os-hold --dry-run  # trava versão no DriverCalango e no APT/DNF/Zypper
calango profile export meu-pc.json           # exporta perfil de referência ("Meu PC")
calango profile diff meu-pc.json             # compara a máquina atual contra o perfil salvo
calango profile apply meu-pc.json --dry-run  # instala pacotes/apps ausentes do perfil com backup obrigatório
calango check --notify --critical-only       # verificação rápida notificando só alertas críticos/firmware
calango schedule enable --interval weekly    # agendamento nativo (schtasks / systemd --user), sem daemon
calango update --all --dry-run               # checklist de pré-voo + plano completo, comando a comando
calango update --all --keep-backups 5        # aplica: backup + atualização + retenção personalizada
calango update --candidate pkg:linux-firmware
calango repair-dkms --dry-run                # Linux: recompila módulos DKMS ausentes no kernel atual
calango backup --all --export D:\KitDrivers  # backup + exportação portátil (Kit de Formatação)
calango backups                              # lista os backups (sem privilégios)
calango backups --verify-all                 # confere o SHA-256 de todos os backups e resume espaço usado
calango backups --export <ID> --to ./kit     # exporta backup existente como Kit de Formatação
calango restore-kit ./kit --dry-run          # verifica SHA-256 e restaura drivers (Windows) ou pacotes/Snap/Flatpak (Linux)
calango backups --delete-old --dry-run       # apaga backups antigos (mantém o mais recente)
calango cleanup --dry-run                    # Windows: Driver Store · Linux: kernels antigos (preserva atual + fallback)
calango cleanup --orphans --dry-run          # Linux: limpa apt autoremove + revisões desabilitadas de Snaps (c/ backup)
calango rollback <ID> --target <ALVO> --pin --dry-run  # rollback seletivo por item com trava pós-restauração
calango history --search nvidia --outcome completed --export-csv hist.csv  # busca, filtro e CSV
calango completions bash                     # gera autocompletar para bash, zsh, fish ou powershell
calango self-update --check                  # há versão nova do DriverCalango?
calango doctor                               # ferramentas, disco, /boot, energia, Secure Boot/MOK, BitLocker e pastas
calango doctor --support-bundle suporte.zip  # gera pacote .zip anonimizado de diagnóstico e logs
calango doctor --collect-fixtures ./saidas   # saídas reais dos comandos, para relatar um problema
```

Qualquer comando aceita `--json`; `--yes` confirma sem perguntar (obrigatório fora de um
terminal). Windows: `--inf-dir <pasta>` aceita pacotes `.inf`, `.zip` ou `.cab` baixados do site
do fabricante (extraídos com segurança e validados com `Test-FileCatalog` + assinatura WHQL da
Microsoft), `--vendor-tools` oferece ferramentas oficiais de GPU e fabricante (NVIDIA, Intel, AMD,
Dell, Lenovo e HP via winget), e atualizações de firmware são bloqueadas na bateria por padrão
(sobrescrevível com `--allow-firmware-on-battery`).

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
