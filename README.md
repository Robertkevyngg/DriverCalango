# DriverCalango

Detecção, backup e atualização de drivers e firmware para **Windows 10/11 e Linux**, em Rust.
Open-source, sem bloatware, sem telemetria: só canais oficiais (Windows Update, LVFS/fwupd,
repositórios da distro), backup obrigatório antes de qualquer mudança e `--dry-run` que mostra
exatamente o que seria executado.

> **Status:** Etapa 1 de 4 — arquitetura e contratos do núcleo. Ainda não há funcionalidade
> para o usuário final. Veja [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Estrutura

| Crate | Conteúdo |
|---|---|
| `crates/core` (`calango-core`) | Modelos, abstração de plataforma, execução segura de comandos, backup, verificação, auditoria |
| `crates/cli` (`calango`) | Linha de comando: scan, dry-run, backup, atualização, rollback |
| `crates/gui` (`calango-gui`) | Interface gráfica (egui), sempre sem privilégios |

## Desenvolvimento

Requer Rust 1.95 ou mais novo.

```bash
cargo test                       # core + cli
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p calango-gui       # GUI (wgpu/winit), fora dos default-members
```
