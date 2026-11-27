# DriverCalango

Detecção, backup e atualização de drivers e firmware para **Windows 10/11 e Linux**, em Rust.
Open-source, sem bloatware, sem telemetria: só canais oficiais (Windows Update, LVFS/fwupd,
repositórios da distro), backup obrigatório antes de qualquer mudança e `--dry-run` que mostra
exatamente os comandos que seriam executados.

> **Status:** Etapa 2 de 4 — detecção real e simulação completa. Nada altera o sistema ainda:
> a aplicação real (worker elevado, backup, verificação de assinatura) chega na Etapa 3.
> Arquitetura em [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Uso

```bash
cargo run -p calango-cli -- scan                         # dispositivos, drivers, firmware (sem privilégios)
cargo run -p calango-cli -- updates                      # atualizações nas fontes oficiais
cargo run -p calango-cli -- update --all --dry-run       # plano: backup + instalação, comando a comando
cargo run -p calango-cli -- update --candidate pkg:linux-firmware --dry-run
cargo run -p calango-cli -- backup --all --dry-run
cargo run -p calango-cli -- doctor                       # ferramentas, privilégios e pastas
```

Qualquer comando aceita `--json`. Logs e trilha de auditoria (JSON Lines) ficam na pasta de
estado do usuário (`~/.local/state/drivercalango` ou `%LOCALAPPDATA%\DriverCalango`).

## Estrutura

| Crate | Conteúdo |
|---|---|
| `crates/core` (`calango-core`) | Modelos, backends Windows/Linux, execução segura de comandos, planos, backup, auditoria |
| `crates/cli` (`calango`) | Linha de comando |
| `crates/gui` (`calango-gui`) | Interface gráfica (egui) — Etapa 4 |

## Desenvolvimento

Requer Rust 1.95 ou mais novo.

```bash
cargo test                                               # core + cli (a lógica do Windows também roda no Linux)
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p calango-gui                               # GUI (wgpu/winit), fora dos default-members
```

## Licença

MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
