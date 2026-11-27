# DriverCalango — Arquitetura

> **Status:** Etapa 1 concluída (arquitetura, `Cargo.toml` e contratos do `core`).
> Aguardando aprovação para iniciar a Etapa 2.

Atualizador de drivers e firmware para **Windows 10/11 e Linux**, em Rust, open-source e sem
bloatware. O fluxo lembra o Driver Booster / Snappy Driver Installer; a filosofia, não.

---

## 1. Princípios

1. **Orquestrador tipado, não reimplementação.** O Rust não chama Win32/COM nem interpreta
   formatos binários: executa as ferramentas oficiais (PowerShell/CIM, `pnputil`, Windows
   Update Agent, `fwupdmgr`, `apt`/`dnf`/`pacman`) e converte as saídas — JSON sempre que
   existe — em tipos.
2. **Só canais oficiais.** Windows Update, uma pasta local de `.inf` escolhida pelo usuário,
   LVFS (fwupd) e os repositórios da distro. Sem "banco de drivers" próprio, sem cliente HTTP
   (quem baixa e verifica são WUA/fwupd/apt), sem telemetria, sem serviço residente.
3. **Privilégio mínimo.** O scan roda como usuário comum. A elevação acontece **uma vez por
   plano**, num processo separado (o *worker*), só para backup + instalação. A GUI nunca roda
   elevada.
4. **O que você vê é o que roda.** `--dry-run` e execução real usam a mesma função que
   transforma ações tipadas em comandos.
5. **Backup antes de qualquer mudança**, numa pasta onde só administradores/root escrevem.
6. **Testável em qualquer SO.** A lógica de Windows e de Linux compila nas duas plataformas;
   só a escolha do backend nativo usa `#[cfg(target_os)]`.

## 2. Visão geral

```text
┌──────────── calango (CLI) ────────────┐      ┌──────────── calango-gui (egui) ────────────┐
│ clap → Engine                          │      │ thread da UI ⇄ canais ⇄ runtime tokio       │
└───────────────────┬────────────────────┘      └─────────────────────┬──────────────────────┘
                    └───────────────────────┬─────────────────────────┘
                                 calango-core  (sem privilégios)
  Engine::scan()          ─► PlatformBackend ─► CommandRunner ─► powershell.exe, lspci, fwupdmgr…
  Engine::find_updates()  ─► [UpdateSource]        (só comandos ReadOnly + User)
  Engine::plan_update()   ─► ExecutionPlan  (ações tipadas e validadas; nenhum comando)
  Engine::preview()       ─► compile() → comandos exatos ◄──────────── --dry-run termina aqui
  Engine::apply()         ─► Elevator (UAC | pkexec | sudo) — um único pedido por plano
                                   │
                                   ▼
               calango __worker  (elevado, sem UI)
               desserializa = valida → confere máquina/boot/validade → compile() (a MESMA função)
               → Preparar → Backup → Verificar → Aplicar → relatório + auditoria
```

## 3. Workspace

```text
DriverCalango/
├── Cargo.toml          # workspace: dependências, lints e perfis centralizados
├── clippy.toml
├── docs/ARCHITECTURE.md
└── crates/
    ├── core/           # pacote calango-core (biblioteca)
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── model.rs       # sistema, inventário, drivers, firmware, candidatos
    │   │   ├── platform.rs    # PlatformBackend, UpdateSource
    │   │   │   ├── windows/   # (Etapa 2) scripts .ps1 embutidos + parsers + compile()
    │   │   │   └── linux/     # (Etapa 2) sysfs, lspci, fwupd, apt/dnf/pacman + compile()
    │   │   ├── exec.rs        # Tool, CommandSpec, CommandRunner, Elevator
    │   │   ├── plan.rs        # ExecutionPlan, PrivilegedAction, Step, ExecutionReport
    │   │   ├── validate.rs    # newtypes validados (fronteira de privilégio)
    │   │   ├── integrity.rs   # Verified<T>, SignatureVerifier
    │   │   ├── backup.rs      # BackupManifest, BackupStore
    │   │   ├── audit.rs       # AuditSink (JSON Lines)
    │   │   ├── progress.rs    # OpContext, ProgressSink
    │   │   └── error.rs
    │   └── tests/fixtures/    # (Etapa 2) saídas reais de PowerShell, lspci, fwupdmgr…
    ├── cli/            # pacote calango-cli, binário `calango`
    └── gui/            # pacote calango-gui, binário `calango-gui`
```

- O diretório é `crates/core`, mas o pacote se chama `calango-core`: um pacote `core`
  colidiria com a crate `core` da biblioteca padrão.
- `default-members` = core + cli: `cargo test` não compila wgpu/winit. GUI: `cargo run -p calango-gui`.
- `unsafe_code = "forbid"` no workspace inteiro: **zero `unsafe`**, inclusive na elevação do
  Windows (feita via PowerShell, §6.5).
- Edition 2024, resolver 3, **MSRV 1.95** (imposto pelo eframe 0.37). Verificado com Rust 1.97:
  `cargo check`/`clippy -D warnings`/`test` limpos no workspace inteiro, GUI incluída.

### 3.1 Crates escolhidas

| Crate | Versão | Onde | Por quê |
|---|---|---|---|
| `serde`, `serde_json` | 1.0.229, 1.0.154 | core | Modelos; JSON do PowerShell e do fwupd; planos, manifestos, auditoria |
| `thiserror` | 2.0.21 | core | Erros tipados (`CoreError`, `ExecError`, `IntegrityError`, `ValidationError`) |
| `anyhow` | 1.0.105 | cli, gui | Erro na borda dos binários |
| `tokio` | 1.54.1 | todos | `tokio::process` (timeout, `kill_on_drop`), scan em paralelo; o core não usa o runtime multi-thread |
| `tokio-util` | 0.7.20 | core | `CancellationToken` |
| `async-trait` | 0.1.92 | core | Traits async usadas como `Arc<dyn Trait>` (real / dry-run / mock). Testado: Rust 1.97 ainda não aceita `async fn` em trait `dyn` |
| `tracing`, `tracing-subscriber`, `tracing-appender` | 0.1.44, 0.3.23, 0.2.5 | core | Logs estruturados; arquivo JSON rotativo diário, escrita não-bloqueante |
| `directories` | 6.0.0 | core | Pastas de dados/estado/cache do usuário por SO |
| `jiff` | 1.0.3 | core | `Timestamp` UTC (planos, auditoria) e `civil::Date` (data de driver, que não tem fuso). Preferido ao `chrono`: API mais correta, já estável (1.0) |
| `uuid` (v7) | 1.29.3 | core | IDs de scan/plano ordenáveis por tempo; também o `UpdateID` (GUID) do Windows Update |
| `sha2`, `hex` | 0.11.2, 0.4.3 | core | SHA-256 de backups e pacotes |
| `base64` | 0.23.1 | core | `powershell.exe -EncodedCommand` |
| `clap` (derive) | 4.6.10 | cli | Subcomandos, `--dry-run`, `--json` |
| `comfy-table` | 8.0.1 | cli | Tabelas no terminal |
| `eframe`, `egui_extras` | 0.37.0 | gui | GUI nativa (§11) |
| `insta` | 1.49.0 | testes | Snapshots dos parsers e da saída do dry-run |
| `tempfile`, `pretty_assertions` | 3.27.0, 1.4.1 | testes | Diretórios temporários (backup); diffs legíveis |

Deixadas de fora de propósito: `windows`/`windows-sys` (exigiriam `unsafe`), `reqwest` (não
baixamos nada), `regex` (validação por alfabeto restrito é mais fácil de auditar), `which`
(programas por caminho absoluto fixo, nunca pelo `PATH`), renderer `glow` (§11).

## 4. Contratos do core

Código completo em `crates/core/src/`. Resumo:

```rust
// exec.rs — único caminho para executar programas
#[async_trait]
pub trait CommandRunner: Send + Sync + Debug {
    async fn run(&self, spec: &CommandSpec, ctx: &OpContext) -> Result<CommandOutput, ExecError>;
}
#[async_trait]
pub trait Elevator: Send + Sync + Debug {
    fn method(&self) -> ElevationMethod; // AlreadyElevated | Uac | Pkexec | Sudo
    async fn run_worker(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<ExecutionReport>;
}

// platform.rs — tudo que muda entre Windows e Linux
#[async_trait]
pub trait PlatformBackend: Send + Sync + Debug {
    fn platform(&self) -> Platform;
    async fn probe(&self, ctx: &OpContext) -> Capabilities;
    async fn system_info(&self, ctx: &OpContext) -> Result<SystemInfo>;
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome>;
    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>>;
    fn plan_backup(&self, report: &ScanReport, targets: &[UpdateCandidate]) -> Result<Vec<PrivilegedAction>>;
    fn plan_rollback(&self, manifest: &Verified<BackupManifest>) -> Result<Vec<PrivilegedAction>>;
    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>>; // pura: dry-run == execução
}
#[async_trait]
pub trait UpdateSource: Send + Sync + Debug {
    fn kind(&self) -> SourceKind;   // WindowsUpdate | LocalInfRepository | Fwupd | DistroPackages | UbuntuDrivers
    fn trust(&self) -> TrustModel;  // DelegatedToTool { verifier } | VerifiedByCalango
    async fn availability(&self, ctx: &OpContext) -> Availability;
    async fn find_updates(&self, inventory: &Inventory, ctx: &OpContext) -> Result<Vec<UpdateCandidate>>;
    fn plan_install(&self, candidate: &UpdateCandidate) -> Result<Vec<PrivilegedAction>>;
}

// backup.rs / integrity.rs / audit.rs / progress.rs
pub trait BackupStore: Send + Sync + Debug {
    fn list(&self) -> Result<Vec<BackupSummary>>;
    fn load(&self, id: &BackupId) -> Result<BackupManifest>;
    fn verify(&self, id: &BackupId) -> Result<Verified<BackupManifest>>; // rollback só aceita Verified
    fn begin(&self, plan: &PlanId) -> Result<BackupSlot>;
    fn commit(&self, slot: BackupSlot, manifest: &BackupManifest) -> Result<BackupId>;
    fn prune(&self, policy: &RetentionPolicy) -> Result<Vec<BackupId>>;
    // + root()
}
#[async_trait]
pub trait SignatureVerifier: Send + Sync + Debug {
    async fn verify_signature(&self, path: &SafePath, policy: SignaturePolicy, ctx: &OpContext)
        -> Result<Verified<SafePath>>;
}
pub trait AuditSink: Send + Sync + Debug { fn record(&self, record: &AuditRecord) -> Result<()>; }
pub trait ProgressSink: Send + Sync + Debug { fn emit(&self, event: ProgressEvent); } // não bloqueia
```

E a fachada que CLI e GUI usam (struct, Etapa 2):

```rust
pub struct Engine { backend, runner, elevator, backups, audit, policy /* Arc<dyn …> */ }
impl Engine {
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanReport>;
    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<Vec<UpdateCandidate>>;
    fn plan_update(&self, report: &ScanReport, selected: &[UpdateCandidate]) -> Result<ExecutionPlan>;
    fn plan_rollback(&self, backup: &BackupId) -> Result<ExecutionPlan>;
    fn preview(&self, plan: &ExecutionPlan) -> Result<PlanPreview>;        // --dry-run
    async fn apply(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<ExecutionReport>;
}
```

Três decisões de tipo que sustentam a segurança:

| Mecanismo | Garantia |
|---|---|
| `CommandSpec` é `Serialize` mas **não** `Deserialize`; `Tool` é um enum fechado | Nenhum comando entra no binário vindo de fora — nem de um plano adulterado |
| `PrivilegedAction` só com newtypes validados no `Deserialize` (`OemInf`, `PackageName`, `SafePath`, `FwupdDeviceId`, `Sha256Digest`…), `deny_unknown_fields` | Plano adulterado **nem desserializa** (já testado em `plan::tests`) |
| `Verified<T>` sem construtor público; `plan_rollback` e as funções de instalação (Etapa 3) exigem `Verified<_>` | Restaurar backup ou instalar pacote não verificado **não compila** |

## 5. Modelo de dados (Windows × Linux)

| Campo | Windows | Linux |
|---|---|---|
| `Device.id` | InstanceId PnP (`PCI\VEN_10DE&DEV_2484&…`) | `pci/0000:01:00.0`, `usb/1-4` |
| `hardware_ids` / `compatible_ids` | `HardwareID[]` / `CompatibleID[]` (`Win32_PnPEntity`) | `modalias` |
| `vendor`, `product` | `VEN_xxxx`/`DEV_yyyy` + nomes do WMI | `vendor`/`device` do sysfs + nomes do `lspci -vmm -nn` |
| `status` | `ConfigManagerErrorCode` (numérico) | existe o symlink `driver`? |
| `driver` | `Win32_PnPSignedDriver`: `DriverVersion`, `DriverDate`, `InfName`, `DriverProviderName`, `Signer` | módulo (symlink `driver`), `/sys/module/<m>/version`, `modinfo`, pacote dono do `.ko` |
| firmware | chega pelo Windows Update como driver da classe `Firmware` (cápsula UEFI) | `fwupdmgr get-devices --json` |

`model.rs` guarda o que foi **lido** (strings). Ao virar ação privilegiada, cada valor é
convertido para o newtype validado correspondente — e a conversão pode falhar.

## 6. Windows

### 6.1 Como o PowerShell é executado

```text
%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe
    -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <base64(UTF-16LE)>
```

- Sempre o **Windows PowerShell 5.1**, por caminho absoluto: está em todo Windows 10/11, e
  `Checkpoint-Computer` não existe no PowerShell 7.
- Scripts `.ps1` embutidos no binário (`include_str!`), pequenos e só ASCII (um teste garante
  que o comando codificado cabe no limite de 32.767 caracteres da linha de comando). Sem
  arquivo `.ps1` em disco, a política de execução (inclusive via GPO) não bloqueia os scripts.
- **Dados nunca são interpolados no script**: entram como JSON em `DRIVERCALANGO_PARAMS` e o
  script faz `ConvertFrom-Json` (e revalida, ex.: `[guid]::Parse`).
- Cabeçalho comum de todo script:

  ```powershell
  $ErrorActionPreference = 'Stop'
  $ProgressPreference    = 'SilentlyContinue'                      # senão o progresso vira CLIXML no stderr
  [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) # senão sai em CP850 no Windows pt-BR
  $p = $env:DRIVERCALANGO_PARAMS | ConvertFrom-Json
  ```
- Saída sempre num envelope: `{"schema":1,"ok":true,"data":{…},"errors":[{"origin":…,"message":…}]}`,
  com campos projetados explicitamente (`Select-Object` + strings/ISO), enums convertidos com
  `.ToString()` e `ConvertTo-Json -Depth 6 -Compress`. Do lado do Rust, desserialização
  tolerante (`#[serde(default)]`, aceita objeto ou lista).

### 6.2 Detecção (sem privilégios)

Um único script de inventário (uma inicialização de PowerShell) retorna:

- `Win32_PnPEntity` — `PNPDeviceID`, `Name`, `PNPClass`, `ClassGuid`, `Manufacturer`,
  `HardwareID`, `CompatibleID`, `ConfigManagerErrorCode`, `Present`. (É o que o `Get-PnpDevice`
  usa por baixo; consultar o CIM direto evita carregar mais um módulo.)
- `Win32_PnPSignedDriver` — `DeviceID`, `DriverVersion`, `DriverDate`, `DriverProviderName`,
  `InfName`, `IsSigned`, `Signer`.
- `Win32_OperatingSystem` e se o processo está elevado.

A junção `PNPDeviceID ↔ DeviceID` é feita **no Rust** (testável), não no PowerShell.

### 6.3 Fontes de atualização

| Fonte | Busca (sem admin) | Instalação (worker) | Confiança |
|---|---|---|---|
| **Windows Update** | `Microsoft.Update.Session` → `Search("IsInstalled=0 and Type='Driver' and IsHidden=0")`; casa `DriverHardwareID` com os HardwareIDs; `InstallationBehavior.RebootBehavior` → `RebootRequirement` | o script busca por `UpdateID`, baixa (`CreateUpdateDownloader`) e instala (`CreateUpdateInstaller`) | delegada ao WUA |
| **Pasta local de `.inf`** | parser de INF (texto, com suporte a UTF-16): `[Version]` (`DriverVer`, `CatalogFile`) e seções de modelos × HardwareIDs | `pnputil /add-driver <inf> /install` | Authenticode do `.cat` + SHA-256, no worker |
| Catálogo remoto | — não haverá raspagem do site do Microsoft Update Catalog (sem API oficial, frágil); o WUA cobre o mesmo conteúdo oficialmente | | |

Em máquinas corporativas, a busca padrão respeita o WSUS configurado (que pode não ter
drivers): a fonte reporta `Availability::Degraded`. Consultar o Windows Update diretamente
será opção explícita.

### 6.4 Backup e rollback

Antes de instalar, sempre, dentro do worker:

1. `icacls` cria `%ProgramData%\DriverCalango\` com ACL **por SID** (`*S-1-5-32-544`
   Administradores e `*S-1-5-18` SYSTEM com controle total, `*S-1-5-32-545` Usuários só
   leitura) — nomes como "Administradores" são localizados.
2. **Ponto de Restauração:** `Checkpoint-Computer -RestorePointType DEVICE_DRIVER_INSTALL`.
   O Windows cria no máximo um a cada 24 h e, nesse caso, só emite um aviso: comparamos o
   número de sequência antes/depois e gravamos o resultado real no manifesto
   (`Created`/`SkippedFrequencyLimit`/`Disabled`/`Failed`). Por padrão, sem ponto novo o plano
   para e pede consentimento explícito.
3. **Export:** `pnputil /export-driver oemNN.inf <backup>\drivers\oemNN.inf\` + SHA-256 de cada
   arquivo. Drivers inbox não são exportados (o próprio Windows os restaura).

Rollback: verifica o backup (`Verified<BackupManifest>`), `pnputil /delete-driver <novo> /uninstall`
e `pnputil /add-driver <exportado> /install`. O ponto de restauração é a rede de segurança se o
sistema não iniciar. Aviso ao usuário: o Windows Update pode voltar a oferecer o driver novo.

### 6.5 Elevação sem `unsafe`

O worker é o próprio binário, relançado por PowerShell:
`Start-Process -FilePath <exe> -ArgumentList <args> -Verb RunAs -WindowStyle Hidden -Wait -PassThru`.
Os argumentos já vêm escapados pelo Rust (regras do `CommandLineToArgvW`); UAC recusado
gera o erro Win32 1223 → `CoreError::ElevationDenied`. Como o processo elevado não recebe
stdin/stdout nem variáveis de ambiente, eventos e relatório voltam por
`%ProgramData%\DriverCalango\runs\<plano>\` (§8). Alternativa futura, se necessária:
`ShellExecuteExW` via `windows-sys`, isolado num módulo próprio.

### 6.6 Armadilhas conhecidas (e como o design as evita)

| Armadilha | Tratamento |
|---|---|
| Texto localizado (`pnputil`, mensagens, nomes de classe) | Nunca parsear texto: só JSON e códigos numéricos; exit code do `pnputil` (0, 3010 = reiniciar) |
| `ConvertTo-Json` do 5.1: datas `"\/Date(…)\/"`, profundidade padrão 2, lista de 1 item vira objeto, enum vira número | Projeção explícita, `-Depth`, envelope, `.ToString()`; Rust tolerante |
| `DriverDate` convertida para hora local pode "voltar um dia" em fuso negativo (Brasil) | `ToUniversalTime().ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)` (também evita calendários não gregorianos) |
| GUI piscando uma janela de console a cada comando | Todo processo filho com `CREATE_NO_WINDOW` |
| Processo 32-bit tem `System32` redirecionado (WOW64) e não acha o `pnputil` | Só binários 64-bit (x86_64, e aarch64 no futuro) |
| Antivírus/EDR podem sinalizar `powershell -EncodedCommand` | Documentado; alternativa futura: `.ps1` assinados via `-File` |
| Executável trocado por malware antes do UAC | Release assinado (Authenticode) e instalado em `Program Files`; o UAC mostra o editor |

## 7. Linux

### 7.1 Detecção (sem privilégios)

| O quê | Fonte primária | Complemento |
|---|---|---|
| PCI | `/sys/bus/pci/devices/*/` (`vendor`, `device`, `subsystem_*`, `class`, `modalias`, symlink `driver`) | nomes via `lspci -vmm -nn -k -D` |
| USB | `/sys/bus/usb/devices/*/` (`idVendor`, `idProduct`, `manufacturer`, `product`); o driver fica na **interface** (`1-4:1.0/driver`) | `lsusb` só se faltar nome |
| Módulos | `/proc/modules`, `/sys/module/<m>/{version,srcversion}` | `modinfo` só para módulos vinculados a dispositivos (`signer`, `filename`, `intree`) |
| Sistema | `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`), `/proc/sys/kernel/osrelease` | — |
| Firmware | `fwupdmgr get-devices --json` | — |
| DKMS | `dkms status` | — |

Ler o sysfs não executa nada e não depende de pacote instalado; os comandos externos só
enriquecem. O backend recebe as raízes (`/sys`, `/proc`, `/etc`) por parâmetro e o leitor de
sysfs é uma trait — nos testes, ele vem de fixtures em JSON (symlinks do sysfs não sobrevivem a
um checkout no Windows).

### 7.2 Firmware (fwupd/LVFS)

- Busca: `fwupdmgr get-updates --json` — **exit code 2 = nada a fazer** (`EXIT_NOTHING_TO_DO`
  no código do fwupd), 3 = não encontrado. Metadados antigos → `Degraded` (sugere `fwupdmgr refresh`).
- Instalação: `fwupdmgr update <device-id> --assume-yes --no-reboot-check`; o fwupd verifica a
  assinatura do LVFS. **Nunca** geramos `--force`, `--no-safety-check` (checagens de bateria/AC)
  nem `--no-metadata-check`. Gravação de firmware é passo não cancelável.
- "Backup" de firmware é só a versão: não existe cópia do firmware. O rollback
  (`fwupdmgr downgrade`) depende de o LVFS ainda publicar a versão anterior e de o dispositivo
  aceitar downgrade — a UI diz isso antes de instalar. Firmware de sistema (UEFI/BIOS) é
  `RiskLevel::High`: fica fora de "atualizar tudo" e exige seleção explícita.

### 7.3 Pacotes da distro

Gerenciador escolhido por `ID`/`ID_LIKE` do `os-release` + presença do binário.

| | apt (Debian/Ubuntu) | dnf (Fedora/RHEL) | pacman (Arch) |
|---|---|---|---|
| Snapshot | `dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' <pkgs>` | `rpm -q --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n' <pkgs>` | `pacman -Q <pkgs>` |
| Há atualização? (sem root) | `apt-get -s install --only-upgrade <pkgs>` | `dnf check-update <pkgs>` (exit **100** = há atualizações) | `checkupdates` (pacman-contrib, não toca no banco do sistema) |
| Atualizar | `apt-get install -y --only-upgrade <pkgs>` | `dnf upgrade -y <pkgs>` | só `pacman -Syu`, com confirmação: o Arch **não suporta atualização parcial** (`-Sy <pkg>` nunca é gerado) |
| Rollback | `apt-get install -y --allow-downgrades <pkg>=<versão>` | `dnf downgrade` / `dnf history undo <id>` | `pacman -U` do cache `/var/cache/pacman/pkg/` (verifica assinatura) |

Mais: `ubuntu-drivers list`/`install <driver>` (drivers proprietários recomendados),
`linux-firmware`, NVIDIA (`ubuntu-drivers` no Ubuntu; RPM Fusion/akmods no Fedora;
`nvidia`/`nvidia-open`/`nvidia-dkms` no Arch) e `dkms autoinstall -k <kernel>`. O mapeamento
fabricante → pacote por distro fica num arquivo de regras declarativo, versionado e fácil de
contribuir. `--allow-downgrades` só aparece em ações de rollback; `--allow-unauthenticated`,
`--nogpgcheck` e afins nunca.

O rollback de pacote só funciona se a versão antiga ainda existir (repositório ou cache): o
snapshot registra isso e o dry-run do rollback avisa quando não há como voltar.

### 7.4 Elevação

- Sessão gráfica: `pkexec /usr/bin/calango __worker` (agente polkit). Terminal: `sudo -- …`.
- Plano pelo stdin; eventos e relatório pelo stdout (JSON Lines). `pkexec` reseta o ambiente e
  exige caminho absoluto: o worker não depende de variáveis de ambiente.
- Em builds de release, o worker recusa rodar se o próprio executável puder ser alterado por
  um usuário comum (instalação esperada em `/usr/bin`).

### 7.5 Armadilhas conhecidas

| Armadilha | Tratamento |
|---|---|
| Saída localizada (`lspci`, `apt`, `dkms`) | `LC_ALL=C` em todo comando cuja saída texto é interpretada |
| `dkms status` mudou de formato (`nvidia, 550.90.07, …` → `nvidia/550.90.07, …`) | Parser aceita os dois; fixtures de ambos |
| Exit codes "não-zero de sucesso" (`dnf check-update` 100, `fwupdmgr` 2) | `CommandSpec::exit_codes` → `ExitMeaning` por comando |
| Secure Boot + módulos DKMS/proprietários precisam de assinatura MOK | `modinfo -F signer` no inventário; detectar Secure Boot (`mokutil --sb-state`) e avisar antes de instalar (Etapa 3) |
| `PATH` do usuário com um `apt-get` falso | Programas só de `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` |

## 8. Plano, dry-run e execução

### 8.1 Invariantes (verificadas pelo planner **e** de novo pelo worker)

- Fases em ordem: `Prepare → Backup → Verify → Apply`.
- Nenhum `Apply` sem `Backup` do mesmo alvo. Backup não tem flag para pular.
- `Verify` roda no worker **imediatamente antes** de instalar (sem TOCTOU entre quem verifica
  e quem instala).
- O plano expira em minutos e vale só para a máquina e o boot em que foi criado
  (`HostFingerprint`).
- `RiskLevel::High` nunca entra em `--all`.
- O worker lê o plano como entrada não confiável: desserializar já valida; depois confere
  validade, máquina e ordem; e então **recompila** cada ação. Caminhos são canonicalizados e
  precisam estar dentro de raízes permitidas.

### 8.2 Garantias do `--dry-run`

1. Usa o mesmo `compile()` da execução real: mostra exatamente os comandos, argumentos e
   variáveis que rodariam.
2. O runner de dry-run só executa `Effect::ReadOnly` + `Privilege::User`; qualquer outro comando
   é bloqueado no próprio executor (defesa em profundidade contra um bug no planner).
3. Nunca inicia o worker nem pede elevação.
4. Quando o gerenciador tem simulação sem root (`apt-get -s`), ela é executada e mostrada —
   inclusive dependências que seriam alteradas.

### 8.3 Exemplo (ilustrativo)

```text
$ calango update --device "PCI\VEN_10DE&DEV_2484&SUBSYS_…" --dry-run
Plano 0193a3f2-…   SIMULAÇÃO — nada será alterado
Elevação necessária: UAC (um único pedido)

 1  preparar  Pasta protegida C:\ProgramData\DriverCalango
              icacls.exe C:\ProgramData\DriverCalango /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F
                         *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX
 2  preparar  Ponto de restauração "DriverCalango: 1 driver" (DEVICE_DRIVER_INSTALL)
              powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <restore-point.ps1>
              DRIVERCALANGO_PARAMS={"label":"DriverCalango: 1 driver"}
 3  backup    Exportar oem42.inf (NVIDIA 31.0.15.5222, 2024-03-10)
              pnputil.exe /export-driver oem42.inf C:\ProgramData\DriverCalango\backups\20261127T153012Z-0193a3f2\drivers\oem42.inf
 4  aplicar   "NVIDIA - Display - 32.0.15.6094" via Windows Update (assinatura verificada pelo WUA)
              powershell.exe … -EncodedCommand <wu-install.ps1>
              DRIVERCALANGO_PARAMS={"updateId":"5f3c…","revision":201}
Reinício: provável
```

```text
$ calango update --all --dry-run
Plano 0193a3f5-…   SIMULAÇÃO — nada será alterado
Elevação necessária: sudo (um único pedido)

 1  preparar  /var/lib/drivercalango (root, 0700)
 2  backup    Snapshot de versões → /var/lib/drivercalango/backups/20261127T153344Z-0193a3f5/state.json
              dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\n' linux-firmware nvidia-driver-550
 3  aplicar   Atualizar 2 pacotes (assinaturas verificadas pelo apt)
              apt-get install -y --only-upgrade linux-firmware nvidia-driver-550
              ↳ simulação do apt, executada agora sem root:
                Inst linux-firmware [20240318.git3b128b60-0ubuntu2.3] (20240318.git3b128b60-0ubuntu2.5 …)
 4  aplicar   Firmware "Receptor USB" 1.2.3 → 1.2.4 (LVFS; assinatura verificada pelo fwupd)
              fwupdmgr update 362301da643102b9f38477387e2193e57abaa590 --assume-yes --no-reboot-check
Fora de --all (risco alto, use --device): "System Firmware" 1.18.0 → 1.21.1
```

## 9. Segurança — modelo de ameaças

| Ameaça | Mitigação |
|---|---|
| Driver/firmware malicioso ou adulterado | Só canais oficiais; WUA/fwupd/gerenciadores verificam assinaturas e nunca geramos flags que desliguem isso; `.inf` local exige Authenticode válido (opcional: só WHQL) + SHA-256, verificados no worker |
| Malware sem privilégio pegando carona na elevação | Plano só com ações tipadas validadas (sem comandos); worker recompila; plano expira e é preso à máquina/boot; worker não escreve em caminhos do usuário; backups em pasta só-admin |
| Injeção | Sem shell; programas de lista fechada por caminho absoluto; newtypes bloqueiam *argument injection* (um "pacote" `-oDPkg::Pre-Invoke::=<cmd>` executaria `<cmd>` como root); parâmetros do PowerShell via JSON, nunca interpolados |
| Backup corrompido ou trocado | Pasta só-admin, SHA-256 por arquivo, commit atômico, verificação obrigatória antes do rollback |
| Interrupção no meio da gravação de firmware | Passo não cancelável; checagens de segurança do fwupd sempre ativas |
| Privacidade | Sem telemetria; números de série e hostname mascarados em logs e fixtures |

Fora do escopo: proteger contra malware que já é administrador/root.

## 10. Logs, auditoria e pastas

- **Logs de diagnóstico** (`tracing`): legíveis no stderr (nível via `--log-level`/`RUST_LOG`)
  e JSON em arquivo rotativo diário.
- **Auditoria** (`AuditSink`, JSON Lines): uma linha por evento — plano criado, elevação pedida e
  concedida, cada comando (programa, argumentos, exit code, duração, trechos de stdout/stderr +
  SHA-256 da saída completa), verificações, backups, resultado. `fsync` a cada registro no worker.

| | Windows | Linux |
|---|---|---|
| Relatórios de scan, planos, config | `%APPDATA%\DriverCalango\{data,config}` | `~/.local/share/drivercalango`, `~/.config/drivercalango` |
| Logs do usuário | `%LOCALAPPDATA%\DriverCalango\data\logs` | `~/.local/state/drivercalango/logs` |
| Cache (ex.: resultado do Windows Update) | `%LOCALAPPDATA%\DriverCalango\cache` | `~/.cache/drivercalango` |
| Backups (worker) | `%ProgramData%\DriverCalango\backups` | `/var/lib/drivercalango/backups` |
| Auditoria do worker | `%ProgramData%\DriverCalango\audit` | `/var/log/drivercalango` |
| Troca com o worker | `%ProgramData%\DriverCalango\runs\<plano>` | stdin/stdout |

Pastas do usuário via `directories::ProjectDirs::from("", "", "DriverCalango")`.

## 11. GUI (Etapa 4)

**eframe/egui 0.37** (no lugar do iced):
- modo imediato: o estado da tela é uma struct comum; tabelas grandes
  (`egui_extras::TableBuilder`) e log ao vivo são triviais;
- integração simples com trabalho em background (abaixo); acessibilidade via AccessKit;
- API mais estável entre versões que a do iced.

```text
thread da UI (egui)                         runtime tokio (multi-thread, criado no início)
  AppState ── UiCommand ──► mpsc ──────────► tarefas: scan, busca, apply (via Elevator)
  try_recv() a cada frame ◄── UiEvent ◄─────  ProgressSink → canal + ctx.request_repaint()
  botão Cancelar ─────────► CancellationToken
```

- **Renderer wgpu** (Direct3D 12/Vulkan). O usuário típico pode estar justamente sem driver de
  vídeo ("Microsoft Basic Display Adapter"), onde só existe OpenGL 1.1 — por isso o `glow` fica
  de fora e usamos `WgpuSetupCreateNew::native_adapter_selector` para cair no adaptador de
  software (WARP no Windows, llvmpipe/lavapipe no Linux) quando não há GPU utilizável. Teste
  numa VM sem driver de vídeo faz parte da Etapa 4; a CLI cobre qualquer caso restante.
- Windows: `#![windows_subsystem = "windows"]` e manifesto `asInvoker` + DPI-aware via
  `build.rs` (`embed-resource` ou `winresource`).
- Telas: Visão geral (sistema, avisos do scan) · Dispositivos · Atualizações (fonte, confiança,
  risco, reinício) · Backups (verificar/restaurar) · Registro (eventos ao vivo + auditoria).
  "Simular" mostra o mesmo preview do `--dry-run`; "Aplicar" usa o mesmo `Elevator` da CLI.

## 12. CLI (Etapa 2)

| Comando | Faz |
|---|---|
| `calango scan [--json] [--no-firmware] [--no-usb]` | Inventário sem privilégios |
| `calango updates [--source <fonte>]… [--json]` | Lista candidatos (fonte, versão atual → nova, risco, reinício) |
| `calango backup (--all \| --device <id>…) [--dry-run]` | Só o backup |
| `calango update (--all \| --device <id>… \| --candidate <id>…) [--dry-run] [--yes]` | Backup + verificação + instalação |
| `calango rollback <backup-id> [--dry-run] [--yes]` | Restaura um backup verificado |
| `calango backups [--json]` | Lista backups |
| `calango doctor` | Ferramentas disponíveis, privilégios, Proteção do Sistema, daemon do fwupd, WSUS |
| `calango __worker` | Oculto: worker elevado, iniciado só pelo próprio app |

Saída em tabela ou `--json`. Exit codes: `0` sucesso · `1` erro · `2` uso inválido ·
`3` sucesso parcial · `4` elevação negada ou cancelado. Reinício pendente vem no relatório.

## 13. Testes

| Camada | Como | Roda em |
|---|---|---|
| Parsers | Funções puras sobre fixtures reais em `tests/fixtures/{windows,linux}/` (PowerShell em pt-BR e en-US; Ubuntu, Fedora, Arch; `dkms status` nos dois formatos) + snapshots `insta` | qualquer SO |
| Backends | `WindowsBackend`/`LinuxBackend` sobre `FakeRunner` (responde por `CommandKey`, grava chamadas) e sysfs falso | qualquer SO |
| `compile()` | Snapshot dos comandos gerados para cada `PrivilegedAction` | qualquer SO |
| Segurança | Planos adulterados rejeitados (já existe em `plan::tests`); dry-run de ponta a ponta com um runner que falha o teste se receber comando `Mutating` | qualquer SO |
| Backup | `tempfile`: commit atômico; `verify` detecta arquivo alterado | qualquer SO |
| Integração real | Scan de verdade, só leitura | CI: `ubuntu-latest` e `windows-latest` |

Na Etapa 2 entra `calango doctor --collect-fixtures`, que grava as saídas brutas desta máquina
(anonimizadas) para usuários contribuírem com fixtures de hardware/distros que não temos.

## 14. Roadmap e decisões

- **Etapa 2 — core + CLI:** `ProcessRunner`, `DryRunRunner`, `FakeRunner`; backends com
  detecção real; busca nas fontes (sem instalar); `Engine` (scan/updates/plan/preview);
  `compile()` de todas as ações; CLI com `--dry-run` completo; testes com fixtures.
- **Etapa 3 — backup, verificação, atualização:** worker elevado e `Elevator`s (UAC, pkexec,
  sudo, direto); `BackupStore`; ponto de restauração; export/snapshots; Authenticode e
  SHA-256 (`Verified<T>`); aplicação real; rollback; auditoria.
- **Etapa 4 — GUI + CI:** app eframe; GitHub Actions com matriz Ubuntu/Windows (fmt, clippy,
  testes), binários `.exe` e Linux como artefatos, `cargo-deny`, release por tag.

Decisões em aberto (padrão adotado entre parênteses):

1. Licença: GPL-3.0-or-later (impede fork fechado; é a do Snappy Driver Installer) ou
   MIT/Apache-2.0 (padrão do ecossistema Rust)? *(sem padrão — `license` fica vazio até decidir)*
2. GUI: egui *(padrão)* ou iced?
3. Pasta local de `.inf` (exige o parser de INF) entra na Etapa 3 *(padrão)* ou fica para depois?
4. Sem ponto de restauração novo (limite de 24 h ou desativado): parar e pedir confirmação
   *(padrão)* ou seguir com aviso?
5. Idioma de interface e comentários: pt-BR *(padrão)* com i18n depois, ou inglês?
6. Gerenciadores na v1: apt, dnf e pacman *(padrão)*; zypper depois.
