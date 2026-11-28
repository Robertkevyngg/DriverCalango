# Releases e autoatualização

## O que cada release publica

| Arquivo | Para quem |
|---|---|
| `drivercalango-<versão>-x86_64-pc-windows-msvc.msi` | Windows: instala em `Program Files`, atalho no Menu Iniciar, `calango` no PATH |
| `drivercalango-<versão>-x86_64-pc-windows-msvc-gui.exe` | Windows: executável único da interface gráfica (clique duplo e use, sem instalar) |
| `drivercalango-<versão>-x86_64-pc-windows-msvc.zip` | Windows portátil (GUI + CLI, sem instalar) |
| `drivercalango_<versão>_amd64.deb` | Debian, Ubuntu, Mint, Pop!_OS… |
| `drivercalango-<versão>-1.x86_64.rpm` | Fedora, RHEL, openSUSE… |
| `drivercalango-<versão>-x86_64-unknown-linux-gnu.tar.gz` | Qualquer Linux (portátil) |
| `SHA256SUMS` | SHA-256 de todos os arquivos acima |
| `SHA256SUMS.minisig` | Assinatura [minisign](https://jedisct1.github.io/minisign/) da lista |

Os pacotes contêm os dois programas: `calango` (linha de comando) e `calango-gui` (janela).

## Configurar a assinatura (uma vez)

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

## Publicar uma versão

1. Atualize `version` em `Cargo.toml` (`[workspace.package]`) e faça o commit.
2. Crie e envie a tag:

   ```bash
   git tag v0.2.0
   ```

   ```bash
   git push origin v0.2.0
   ```

3. O workflow **Release** compila nos dois sistemas, testa a instalação do `.deb` e do `.msi`,
   gera `SHA256SUMS`, assina e publica a release com as notas geradas pelo GitHub.

Pushes de branch que mexem em `packaging/`, no atualizador ou no próprio workflow rodam tudo,
menos a publicação — os pacotes ficam como artefatos da execução.

## Como a autoatualização decide

- Consulta só `api.github.com/repos/robertkevyngg/DriverCalango/releases/latest`.
- Ignora rascunhos e pré-releases; só aceita versão **maior** que a instalada (nunca faz
  downgrade nem reinstala a mesma versão).
- Verifica a assinatura de `SHA256SUMS` e, depois do download, o SHA-256 do pacote.
- Instalação portátil (`.zip`/`.tar.gz`): troca os binários no lugar.
- Windows instalado pelo `.msi`: abre o `.msi` novo no `msiexec` (que pede o UAC).
- Linux instalado por `.deb`/`.rpm` (binário em `/usr/bin`): **não** se sobrescreve — a
  atualização vem pelo gerenciador de pacotes; o DriverCalango só avisa.

Uso: `calango self-update --check`, `calango self-update` (pergunta antes) ou o aviso na janela.
