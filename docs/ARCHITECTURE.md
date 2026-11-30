# DriverCalango — Arquitetura

> **Status (v0.5.0):** Implementação completa em produção (Etapas 1–5 + hardening v0.4.0/v0.5.0)
> — detecção, busca (drivers, firmware **e aplicativos**), backup obrigatório com SHA-256, Kit de
> Formatação com restauração offline (Windows WHQL) e online (Linux pacotes/Snap/Flatpak),
> execução via worker elevado com streaming ao vivo, rollback, reparo DKMS, GUI acessível
> (4 temas WCAG AA, pt-BR/en-US, tabelas virtualizadas), pacotes de instalação e autoatualização
> assinada com minisign. O que foi testado de verdade está em §13. Publicação de releases e
> assinatura: [RELEASES.md](RELEASES.md).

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
   (quem baixa e verifica são WUA/fwupd/apt), sem telemetria, sem serviço residente. Única
   exceção planejada: a checagem da atualização do próprio app, assinada e opcional (§15).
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
    ├── core/                    # pacote calango-core (biblioteca)
    │   ├── src/
    │   │   ├── engine.rs        # fachada: scan, busca, seleção, planos, preview do dry-run
    │   │   ├── model.rs         # sistema, inventário, drivers, firmware, candidatos
    │   │   ├── platform/
    │   │   │   ├── mod.rs       # PlatformBackend, UpdateSource, native_backend()
    │   │   │   ├── windows/     # scripts .ps1 embutidos, inventário, Windows Update, compile()
    │   │   │   └── linux/       # sysfs, lspci, modinfo, dkms, fwupd, apt/dnf/pacman,
    │   │   │                    # ubuntu-drivers, regras em driver_packages.json, compile()
    │   │   ├── exec/            # Tool, CommandSpec, ProcessRunner, DryRunRunner,
    │   │   │                    # AuditingRunner, SystemToolLocator, Elevator
    │   │   ├── plan.rs          # ExecutionPlan (+ validate), PrivilegedAction, Step
    │   │   ├── validate.rs      # newtypes validados (fronteira de privilégio)
    │   │   ├── integrity.rs     # Verified<T>, SignatureVerifier
    │   │   ├── backup.rs        # BackupManifest, BackupStore
    │   │   ├── audit.rs         # AuditSink, JsonlAuditSink
    │   │   ├── paths.rs         # pastas do usuário (directories) e pastas protegidas
    │   │   ├── logging.rs       # tracing (stderr + JSON rotativo)
    │   │   ├── progress.rs      # OpContext, ProgressSink
    │   │   └── testing.rs       # FakeRunner, FixedToolLocator… (testes / feature `testing`)
    │   └── tests/fixtures/      # saídas de PowerShell, lspci, modinfo, dkms, fwupd, apt…
    ├── cli/                     # pacote calango-cli, binário `calango`
    └── gui/                     # pacote calango-gui, binário `calango-gui` (Etapa 4)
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
| `clap` (derive), `clap_complete` | 4.6.10, 4.6 | cli | Subcomandos, `--dry-run`, `--json`, completions (bash/zsh/fish/PowerShell) |
| `comfy-table` | 8.0.1 | cli | Tabelas no terminal |
| `eframe`, `egui_extras` | 0.37.0 | gui | GUI nativa com tabelas virtualizadas e AccessKit (§11) |
| `rfd`, `sys-locale` | 0.18.0, 0.3.2 | gui | Seletor nativo de pastas (XDG Desktop Portal / Win32) e detecção de idioma do SO |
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

// platform/mod.rs — tudo que muda entre Windows e Linux
#[async_trait]
pub trait PlatformBackend: Send + Sync + Debug {
    fn platform(&self) -> Platform;
    async fn probe(&self, ctx: &OpContext) -> Result<ProbeOutcome>;          // doctor
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanOutcome>;
    fn update_sources(&self) -> Vec<Arc<dyn UpdateSource>>;
    fn plan_backup(&self, report: &ScanReport, targets: &[UpdateTarget], slot: &BackupSlotName)
        -> Result<Vec<PrivilegedAction>>;                                      // termina em CommitBackup
    fn plan_rollback(&self, report: &ScanReport, manifest: &Verified<BackupManifest>)
        -> Result<Vec<PrivilegedAction>>;                                      // só o que mudou
    fn compile(&self, action: &PrivilegedAction) -> Result<Vec<Step>>;        // pura: dry-run == execução
    async fn simulate(&self, action: &PrivilegedAction, ctx: &OpContext)
        -> Result<Option<Simulation>> { Ok(None) }                            // ex.: apt-get -s
}
#[async_trait]
pub trait UpdateSource: Send + Sync + Debug {
    fn kind(&self) -> SourceKind;   // WindowsUpdate | LocalInfRepository | Fwupd | DistroPackages | UbuntuDrivers
    fn trust(&self) -> TrustModel;  // DelegatedToTool { verifier } | VerifiedByCalango
    fn availability(&self, report: &ScanReport) -> Availability;              // sem executar nada
    async fn find_updates(&self, report: &ScanReport, ctx: &OpContext) -> Result<SourceOutcome>;
    fn plan_install(&self, candidates: &[UpdateCandidate]) -> Result<Vec<PlannedInstall>>; // apt: 1 transação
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

E a fachada que CLI e GUI usam (`engine.rs`):

```rust
impl Engine {
    async fn scan(&self, options: &ScanOptions, ctx: &OpContext) -> Result<ScanReport>;
    async fn find_updates(&self, report: &ScanReport, only: &[SourceKind], ctx: &OpContext)
        -> UpdateSearch;                       // fontes em paralelo; erro de uma não derruba as outras
    fn select(candidates: &[UpdateCandidate], selection: &Selection) -> SelectionOutcome;
                                               // AllSafe deixa risco alto de fora
    fn plan_update(&self, report: &ScanReport, selected: &[UpdateCandidate]) -> Result<UpdatePlan>;
    fn plan_backup(&self, report: &ScanReport, targets: &[UpdateTarget]) -> Result<ExecutionPlan>;
    fn plan_rollback(&self, report: &ScanReport, backup: &Verified<BackupManifest>) -> Result<ExecutionPlan>;
    fn plan_restore_kit_linux(&self, report: &ScanReport, kit: &VerifiedKit) -> Result<ExecutionPlan>;
    fn plan_dkms_repair(&self, report: &ScanReport) -> Result<ExecutionPlan>;
    async fn preview(&self, plan: &ExecutionPlan, ctx: &OpContext) -> Result<PlanPreview>; // --dry-run
    async fn apply(&self, plan: &ExecutionPlan, elevator: &dyn Elevator, ctx: &OpContext) -> Result<ExecutionReport>;
}
```

Na CLI e na GUI, a cadeia de runners padrão é `ProcessRunner → AuditingRunner → DryRunRunner`: o
`DryRunRunner` fica sempre por fora nos fluxos não elevados, garantindo que nenhuma ação de
sistema escape para fora do worker elevado (enquanto `apply_user` executa atualizações de
aplicativos por usuário sem elevação).

Três decisões de tipo que sustentam a segurança:

| Mecanismo | Garantia |
|---|---|
| `CommandSpec` é `Serialize` mas **não** `Deserialize`; `Tool` é um enum fechado | Nenhum comando entra no binário vindo de fora — nem de um plano adulterado |
| `PrivilegedAction` só com newtypes validados no `Deserialize` (`OemInf`, `PackageName`, `SafePath`, `FwupdDeviceId`, `Sha256Digest`…), `deny_unknown_fields` | Plano adulterado **nem desserializa** (testado em `plan::tests`), inclusive rejeitando sufixo `-` do APT e separando listas de pacotes com `--` |
| `Verified<T>` sem construtor público; `plan_rollback` e as funções de instalação exigem `Verified<_>` | Restaurar backup ou instalar pacote não verificado **não compila** |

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
| **Pasta local de `.inf`** (`--inf-dir`) | parser de INF (UTF-16/UTF-8/ANSI, `[Strings]`, decorações `NTamd64`): `DriverVer`, `CatalogFile` e HardwareIDs; só INFs com catálogo; oferece o pacote mais novo que o driver instalado | o worker **copia a pasta do pacote** para `runs\packages\<sha>` (só administradores acessam), confere o SHA-256 do `.inf` e a assinatura do `.cat` **na cópia** e então `pnputil /add-driver <cópia> /install` | Authenticode do catálogo emitido pela Microsoft (WHQL/atestação) + SHA-256, no worker |
| **Aplicativos (winget)** | `winget upgrade --source winget` (tabela lida pelas posições das colunas: o cabeçalho é traduzido) | **sem elevação**: `winget upgrade --id <id> --exact --version <v> --silent` no processo do usuário (o instalador pede o UAC se precisar) | delegada ao winget (SHA-256 do instalador contra o manifesto) |
| **Ferramentas de GPU e fabricante** (`--vendor-tools`, desligada por padrão) | GPU NVIDIA/Intel/AMD e fabricante OEM (`Win32_ComputerSystem.Manufacturer`: Dell, Lenovo, HP) conferidos via `winget show --id … --exact` e ausentes em `winget list` | `winget install --id …` sem elevação | delegada ao winget e à ferramenta oficial |
| Catálogo remoto | — não haverá raspagem do site do Microsoft Update Catalog (sem API oficial, frágil); o WUA cobre o mesmo conteúdo oficialmente | | |
| APIs de download dos fabricantes | — não usadas: não são documentadas e mudam sem aviso; o caminho oficial é o WUA, a pasta local de `.inf` ou a ferramenta do próprio fabricante | | |

Em máquinas corporativas, a busca padrão respeita o WSUS configurado (que pode não ter
drivers): a fonte reporta `Availability::Degraded`. Consultar o Windows Update diretamente
será opção explícita.

### 6.4 Backup e rollback

Antes de qualquer plano, o worker executa passos **fixos** (mostrados no dry-run como item 0):
cria `%ProgramData%\DriverCalango\{backups,audit,runs}`, **recusa** se houver link/junção na
árvore (pasta criada antes por outro usuário para desviar o `icacls /T`) e aplica dono e ACL
**por SID** (`*S-1-5-32-544` Administradores e `*S-1-5-18` SYSTEM com controle total,
`*S-1-5-32-545` Usuários só leitura; `runs\packages` sem acesso para Usuários). Depois, no plano:

1. (feito pelos passos fixos acima)
2. **Ponto de Restauração:** `Checkpoint-Computer -RestorePointType DEVICE_DRIVER_INSTALL`.
   O Windows cria no máximo um a cada 24 h e, nesse caso, só emite um aviso: comparamos o
   número de sequência antes/depois e gravamos o resultado real no manifesto
   (`Created`/`SkippedFrequencyLimit`/`Disabled`/`Failed`). Por padrão, sem ponto novo o plano
   para e pede consentimento explícito.
3. **Export:** `pnputil /export-driver oemNN.inf <backup>\drivers\oemNN.inf\` + SHA-256 de cada
   arquivo; fornecedor, versão e data vêm do `.inf` exportado e o InstanceId do dispositivo vai
   para o manifesto. Drivers inbox não são exportados (o próprio Windows os restaura).

Rollback (`calango rollback <id>`): verifica o backup (`Verified<BackupManifest>`), faz **um
backup do estado atual** (o rollback também pode ser desfeito), `pnputil /add-driver
<exportado> /subdirs /install` e `pnputil /delete-driver <novo> /uninstall`. O ponto de
restauração é a rede de segurança se o sistema não iniciar. Aviso ao usuário: o Windows Update
pode voltar a oferecer o driver novo.

### 6.5 Elevação sem `unsafe`

O worker é o próprio binário (`calango.exe` ou `calango-gui.exe`), relançado pelo script
embutido `elevate.ps1`: `Start-Process -FilePath <exe> -ArgumentList '__worker --plan-file
"<plano>" --run-id <id>' -Verb RunAs -WindowStyle Hidden -Wait -PassThru`. UAC recusado gera o
erro Win32 1223 → `CoreError::ElevationDenied` (exit code 5 na CLI). O processo elevado não
recebe stdin/stdout nem variáveis de ambiente: o plano vai num arquivo da pasta do usuário
(lido sem seguir links, com limite de tamanho, sem ecoar conteúdo em erros) e eventos/relatório
voltam por `%ProgramData%\DriverCalango\runs\<plano>\{events.jsonl,report.json}`, que só
administradores escrevem. Cancelar = criar `<plano>.cancel` ao lado do plano: o worker termina
a ação em andamento e para. Já elevado (terminal de administrador), o worker é iniciado sem UAC.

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
- Instalação: `fwupdmgr install <device-id> <versão> --assume-yes --no-reboot-check` — com a
  **versão fixada**, a que o dry-run mostrou (se o LVFS publicar outra no meio do caminho, ela
  não entra de carona). O fwupd verifica a assinatura do LVFS. **Nunca** geramos `--force`,
  `--no-safety-check` (checagens de bateria/AC) nem `--no-metadata-check` em instalação (só na
  consulta, para evitar a pergunta interativa sobre metadados). Gravação de firmware é passo
  não cancelável.
- "Backup" de firmware é só a versão: não existe cópia do firmware. O rollback
  (`fwupdmgr downgrade`) depende de o LVFS ainda publicar a versão anterior e de o dispositivo
  aceitar downgrade — a UI diz isso antes de instalar. Firmware de sistema (UEFI/BIOS) é
  `RiskLevel::High`: fica fora de "atualizar tudo" e exige seleção explícita.

### 7.3 Pacotes da distro

Gerenciador escolhido por `ID`/`ID_LIKE` do `os-release` + presença do binário.

| | apt (Debian/Ubuntu) | dnf (Fedora/RHEL) | zypper (openSUSE) | pacman (Arch) |
|---|---|---|---|---|
| Quais pacotes | regras em `driver_packages.json` (kernel, `linux-firmware`/`firmware-*`, microcódigo, `nvidia-*`, `*-dkms`) | idem (`kernel*`, `*-firmware`, `akmod-*`) | idem (`kernel*`, `kernel-firmware*`, `nvidia*`) | idem (`linux*`, `*-ucode`, `nvidia*`) |
| Snapshot | `dpkg-query -W '-f=${binary:Package}\t${Version}\t${Architecture}\t${Status}\n' <pkgs>` (normaliza Multi-Arch `:amd64` preservando `:i386`) | `rpm -q --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}…' <pkgs>` | idem (`rpm -q`) | `pacman -Q <pkgs>` |
| Há atualização? (sem root) | `apt-get -s install --only-upgrade <pkgs>` | `dnf check-update <pkgs>` (exit **100** = há atualizações) | `zypper --non-interactive --xmlout list-updates` | `checkupdates` (pacman-contrib); sem ele, `pacman -Qu` com aviso |
| Atualizar | `apt-get install -y --only-upgrade -- <pkg>=<versão>` (**versão fixada**) | `dnf upgrade -y -- <pkg>-<versão>` | `zypper --non-interactive update -- <pkg>=<versão>` (exit 102/103 = reinício pendente) | só `pacman -Syu`, com aviso: o Arch **não suporta atualização parcial** |
| Rollback | `apt-get install -y --allow-downgrades -- <pkg>=<versão>` | `dnf downgrade -y -- <pkg>-<versão>` (com multi-kernel `install --oldpackage` quando aplicável) | `zypper --non-interactive install --oldpackage -- <pkg>=<versão>` | `pacman -U --noconfirm --` dos arquivos exatos de `/var/cache/pacman/pkg/` |
| Todos os pacotes (aplicativos) | `apt-get -s upgrade` | `dnf check-update` | `zypper --non-interactive --xmlout list-updates` | `checkupdates` |

Sistemas Linux imutáveis (Fedora Silverblue/Kinoite/Bazzite, openSUSE MicroOS/Aeon, SteamOS) são
detectados automaticamente e exibem visibilidade somente leitura de atualizações disponíveis via
`rpm-ostree upgrade --check` / `transactional-update status`, sem tentar mutar a raiz imutável.

Além dos pacotes de driver, a fonte **pacotes do sistema** lista todas as demais atualizações
(navegador, bibliotecas, ferramentas) e as aplica na **mesma transação** do gerenciador, com as
versões fixadas. **Snap**: `snap refresh --list` (sem root) → `snap refresh <snaps>` no worker;
backup = revisão atual, rollback = `snap revert --revision=<rev>`. **Flatpak**: `flatpak
remote-ls --updates` → instalação do sistema pelo worker (`flatpak update --system
--commit=<c> <ref>`), instalação do usuário **sem elevação**; backup = commit implantado,
rollback = `--commit=<antigo>`.

O Rust **nunca compara versões de pacote** (as regras do dpkg/rpm/pacman são complexas e
diferentes): quem diz se há atualização é o próprio gerenciador. O apt recebe ainda
`DEBIAN_FRONTEND=noninteractive` e `-o Dpkg::Options::=--force-confdef/--force-confold`
(mantém arquivos de configuração do usuário sem perguntar, como o `unattended-upgrades`).

Mais: `ubuntu-drivers list`/`install <driver>` (drivers proprietários recomendados),
`linux-firmware`, NVIDIA (`ubuntu-drivers` no Ubuntu; RPM Fusion/akmods no Fedora;
`nvidia`/`nvidia-open`/`nvidia-dkms` no Arch) e `dkms autoinstall -k <kernel>`. O mapeamento
fabricante → pacote por distro fica num arquivo de regras declarativo, versionado e fácil de
contribuir. `--allow-downgrades` só aparece em ações de rollback; `--allow-unauthenticated`,
`--nogpgcheck` e afins nunca.

O rollback de pacote só funciona se a versão antiga ainda existir (repositório ou cache): o
snapshot registra isso e o dry-run do rollback avisa quando não há como voltar.

### 7.4 Elevação

- GUI: `pkexec <exe> __worker --stdin` (agente polkit). CLI: `sudo -- <exe> __worker --stdin`
  (senha no terminal; em automação, regra `NOPASSWD`). Root: worker iniciado direto.
- Plano pelo stdin; eventos e relatório pelo stdout (JSON Lines). `pkexec` reseta o ambiente e
  exige caminho absoluto: o worker não depende de variáveis de ambiente. Recusa/cancelamento do
  polkit (126) ou senha errada no sudo → `ElevationDenied`.
- Pastas: `/var/lib/drivercalango`, `backups/` e `/var/log/drivercalango` 0755 (o usuário lista
  backups e consulta o histórico de auditoria sem root; `runs/` e `runs/packages/` ficam em 0700
  exclusivos do root). O worker só escreve dentro delas (conferido em cada passo de registro),
  nunca segue links e limpa diretórios temporários de staging ao final de cada plano.
- Em Windows elevado, o `ProcessRunner` isola `TEMP`/`TMP` para `%SystemRoot%\Temp` e força
  `SystemRoot`/`ProgramData`/`ChocolateyInstall` para caminhos confiáveis do sistema, prevenindo
  escalonamento via variáveis de ambiente do usuário que acionou o UAC.
- Validação WHQL (`verify_signature.ps1` + `is_trusted_whql_chain`): exige cadeia completa válida
  sem erros (`$chainError`), correspondência exata do certificado folha (`$norm -eq $targetLeaf`),
  raiz Microsoft Root Authority não vazia e rejeição explícita de `Microsoft Testing Root`.

### 7.5 Armadilhas conhecidas

| Armadilha | Tratamento |
|---|---|
| Saída localizada (`lspci`, `apt`, `dkms`) | `LC_ALL=C` em todo comando cuja saída texto é interpretada |
| `dkms status` mudou de formato (`nvidia, 550.90.07, …` → `nvidia/550.90.07, …`) | Parser aceita os dois; fixtures de ambos |
| Exit codes "não-zero de sucesso" (`dnf check-update` 100, `fwupdmgr` 2) | `CommandSpec::exit_codes` → `ExitMeaning` por comando |
| Secure Boot + módulos DKMS/proprietários precisam de assinatura MOK | `modinfo -F signer` no inventário; detecção de Secure Boot (`mokutil --sb-state` / sysfs EFI) com aviso antes de instalar/restaurar módulos DKMS |
| `PATH` do usuário com um `apt-get` falso | Programas só de `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` |

## 8. Plano, dry-run e execução

### 8.1 Invariantes (verificadas pelo planner **e** de novo pelo worker)

- Passos fixos de preparação da pasta protegida sempre antes do plano (não vêm do plano).
- Fases em ordem: `Prepare → Backup → Verify → Apply`; um único backup por plano (todas as
  ações de backup usam o mesmo `slot`, fechado por exatamente um `CommitBackup`).
- Nenhum `Apply` sem `Backup` do mesmo alvo. Backup não tem flag para pular.
- `Verify` roda no worker **imediatamente antes** de instalar (sem TOCTOU entre quem verifica
  e quem instala).
- O plano expira em minutos e vale só para a máquina e o boot em que foi criado
  (`HostFingerprint`).
- `RiskLevel::High` nunca entra em `--all`.
- O worker lê o plano como entrada não confiável: desserializar já valida; depois confere
  validade, máquina e boot (calculados por ele, nunca lidos do plano) e ordem; compila **todas**
  as ações antes de executar a primeira e então executa recompilando cada uma. Escritas só
  dentro das pastas protegidas; um plano por vez (`worker.lock`).
- Aplicativos por usuário (winget, Flatpak `--user`) não entram no plano elevado: vão num
  `UserPlan` executado no processo do usuário, depois do plano elevado, com as versões atuais
  gravadas antes em `app-snapshots/<plano>.json`.
- Falha numa ação `Prepare`/`Backup`/`Verify` interrompe o plano (nada é instalado sem backup
  verificado); falha numa instalação pula só as ações restantes do mesmo item.

### 8.2 Garantias do `--dry-run`

1. Usa o mesmo `compile()` da execução real: mostra exatamente os comandos, argumentos e
   variáveis que rodariam.
2. O runner de dry-run só executa `Effect::ReadOnly` + `Privilege::User`; qualquer outro comando
   é bloqueado no próprio executor (defesa em profundidade contra um bug no planner).
3. Nunca inicia o worker nem pede elevação.
4. Quando o gerenciador tem simulação sem root (`apt-get -s`), ela é executada e mostrada —
   inclusive dependências que seriam alteradas.

### 8.3 Exemplos

Saída **real** (Ubuntu 24.04, com uma versão antiga do `amd64-microcode` instalada de propósito;
a linha `Inst` vem do `apt-get -s` de verdade):

```text
$ calango update --all --dry-run
Plano 01a21d39-9fce-70be-a359-a3612f455e0c   SIMULAÇÃO — nada será alterado
Para aplicar: um único pedido de elevação (pkexec ou sudo) para o plano inteiro (Etapa 3).

  1  preparar  Preparar /var/lib/drivercalango e /var/log/drivercalango (root, 0700)
               • criar /var/lib/drivercalango
               • criar /var/lib/drivercalango/backups
               • criar /var/log/drivercalango
  2  backup    Registrar as versões atuais de 1 pacote(s)
               $ dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\t${Status}\n' amd64-microcode
               • gravar state.json no backup 20261127T133725Z-2f455e0c
  3  backup    Conferir (SHA-256) e publicar o backup 20261127T133725Z-2f455e0c
               • gravar manifest.json (SHA-256 de cada arquivo) e publicar o backup 20261127T133725Z-2f455e0c
  4  aplicar   Atualizar 1 pacote(s) com apt: amd64-microcode 3.20251202.1ubuntu0.24.04.1
               ↳ assinaturas dos repositórios verificadas pelo apt
               $ apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --only-upgrade amd64-microcode=3.20251202.1ubuntu0.24.04.1
                 DEBIAN_FRONTEND=noninteractive
               Simulação do apt, executada agora sem root:
                 1 upgraded, 0 newly installed, 0 to remove and 46 not upgraded.
                 Inst amd64-microcode [3.20231019.1ubuntu2] (3.20251202.1ubuntu0.24.04.1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
```

Windows — comandos que o `compile()` gera (conferidos por snapshot em
`platform/windows/snapshots/`; o `-EncodedCommand` aparece pelo nome do script):

```text
icacls.exe C:\ProgramData\DriverCalango /setowner *S-1-5-32-544 /T /C /Q
icacls.exe C:\ProgramData\DriverCalango /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /T /C /Q
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand <restore_point.ps1>
    DRIVERCALANGO_PARAMS={"label":"DriverCalango: antes de 1 alteração"}
pnputil.exe /export-driver oem42.inf C:\ProgramData\DriverCalango\backups\.staging\20261127T120000Z-0193a3f2\drivers\oem42.inf
powershell.exe … -EncodedCommand <wu_install.ps1>
    DRIVERCALANGO_PARAMS={"direct":false,"revision":201,"updateId":"5f3cb6a2-8d4e-4f61-9c0b-2e7a1d93c4b8"}
pnputil.exe /add-driver C:\…\backups\<backup>\drivers\oem42.inf\*.inf /subdirs /install    (rollback)
pnputil.exe /delete-driver oem57.inf /uninstall                                             (rollback)
```

## 9. Segurança — modelo de ameaças

| Ameaça | Mitigação |
|---|---|
| Driver/firmware malicioso ou adulterado | Só canais oficiais; WUA/fwupd/gerenciadores/snapd/Flatpak/winget verificam assinaturas ou hashes e nunca geramos flags que desliguem isso; `.inf` local exige catálogo assinado pela Microsoft (WHQL/atestação) + SHA-256, verificados pelo worker numa cópia em pasta só de administradores — trocar os arquivos originais depois da verificação não tem efeito |
| Worker enganado para copiar/expor arquivos protegidos | Cópias e leituras nunca seguem links (`O_NOFOLLOW`/`FILE_FLAG_OPEN_REPARSE_POINT` + conferência do que foi aberto); `runs\packages` sem leitura para Usuários; erros de plano nunca citam o conteúdo lido |
| Atualização do próprio DriverCalango adulterada | Lista `SHA256SUMS` assinada com minisign (chave pública embutida no build), SHA-256 do pacote, sem downgrade; sem chave embutida, nada é instalado |
| Malware sem privilégio pegando carona na elevação | Plano só com ações tipadas validadas (sem comandos); worker recompila; plano expira e é preso à máquina/boot; worker não escreve em caminhos do usuário; backups em pasta só-admin |
| Injeção | Sem shell; programas de lista fechada por caminho absoluto; newtypes bloqueiam *argument injection* (um "pacote" `-oDPkg::Pre-Invoke::=<cmd>` executaria `<cmd>` como root); parâmetros do PowerShell via JSON, nunca interpolados |
| Backup corrompido ou trocado | Pasta só-admin, SHA-256 por arquivo, commit atômico, verificação obrigatória antes do rollback |
| Interrupção no meio da gravação de firmware | Passo não cancelável; checagens de segurança do fwupd sempre ativas |
| Privacidade | Sem telemetria; números de série e hostname mascarados em logs e fixtures |

Fora do escopo: proteger contra malware que já é administrador/root.

## 10. Logs, auditoria e pastas

- **Logs de diagnóstico** (`tracing`): legíveis no stderr (nível via `-v`/`-vv`/`-q` ou `RUST_LOG`)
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

## 11. GUI

**eframe/egui 0.37**, binário `calango-gui`, sempre sem privilégios:

```text
thread da UI (egui)                         runtime tokio (2 threads, criado no início)
  App ── botão ─► Tasks::spawn ─────────────► scan, busca, plano, aplicar (Elevator), backups
  logic(): try_recv() ◄── Msg ◄─────────────  GuiProgress (ProgressSink) → canal + request_repaint
  botão Cancelar ─────────► CancellationToken
```

- Telas: **Visão geral** (sistema, energia, Secure Boot, imutabilidade, contagens, avisos,
  regressões pós-atualização com rollback em 1 clique, reparo DKMS, exportar `.md`/`.html`,
  comparar com scan anterior) · **Dispositivos** (tabela virtualizada + busca oficial por Hardware
  ID) · **Atualizações** (drivers/firmware e aplicativos em tabelas virtualizadas separadas, dock
  inferior fixo sempre visível, caixas de seleção, lista de ignorados sincronizada com a CLI via
  `toggle_ignored`, risco alto desmarcado por padrão; Drag & Drop de Kits de Formatação em Linux e
  Windows + `.inf`/`.zip`/`.cab` no Windows) · **Backups** (verificar, exportar Kit de Formatação,
  restaurar backup ou Kit em Linux e Windows, apagar, "fazer backup agora", limpeza segura do
  Windows Driver Store) · **Histórico** (trilha de auditoria JSONL virtualizada com rollback
  direto) · **Registro** (streaming ao vivo de stdout/stderr do worker com coloração semântica) ·
  **Configurações** (4 temas WCAG AA, escala 90%–130%, idioma pt-BR/en-US via `sys-locale`, apps,
  pasta de `.inf` via `rfd` nativo, ferramentas de fabricante, WSUS, ponto de restauração, firmware
  na bateria, retenção com salvamento debounced e agendamento nativo `schtasks`/`systemd --user`).
- "Revisar e atualizar" abre um modal com **exatamente** o plano (passos fixos, comandos,
  simulação do apt ou aviso de falha de simulação, contagem regressiva ao vivo da validade do
  plano) antes de qualquer elevação; "Aplicar" usa o mesmo `Elevator` da CLI (pkexec no Linux, UAC
  no Windows) e o próprio `calango-gui` vira o worker (`calango-gui __worker`).
- **Renderer wgpu** com `native_adapter_selector`: GPU de verdade primeiro; sem nenhuma (VM,
  servidor, "Microsoft Basic Display Adapter"), o rasterizador por software (WARP no Windows,
  llvmpipe/lavapipe no Linux).
- Preferências em `<config>/gui.json` (e ignorados compartilhados em `<config>/config.json`).
  Windows: `windows_subsystem = "windows"` em release (sem console). Linux: precisa de
  `libxkbcommon-x11` em tempo de execução (dependência do `.deb`/`.rpm` e fallback embutido no
  `.AppImage`).
- Aviso de versão nova no topo com botão "Instalar" e banner pós-atualização para reiniciar o
  aplicativo antes de novas elevações.

## 12. CLI

| Comando | Faz |
|---|---|
| `calango scan [--no-usb] [--no-firmware] [--no-modules] [--all-devices] [--html <arquivo>]` | Inventário sem privilégios; preserva `previous-scan.json`, salva `last-scan.json` e opcionalmente exporta HTML autocontido |
| `calango diff [--against <arquivo>] [--saved] [--fail-on-regression]` | Comparação somente leitura antes/depois entre dois scans (kernel/SO, drivers/INF, status, dispositivos, firmware, pacotes, DKMS e regressões; exit 3 com `--fail-on-regression`) |
| `calango repair-dkms [--dry-run] [--yes]` | Linux: recompila módulos DKMS ausentes para o kernel em execução (com backup obrigatório) |
| `calango restore-kit <pasta> [--dry-run] [--yes]` | Verifica o SHA-256 de um Kit de Formatação exportado e restaura drivers WHQL offline (Windows) ou pacotes da distro/Snaps/Flatpaks ausentes (Linux) |
| `calango completions <shell>` | Gera script de autocompletar para `bash`, `zsh`, `fish` ou `powershell` |
| `calango updates [--source …] [--drivers-only \| --apps-only] [--inf-dir <pasta>] [--vendor-tools] [--include-ignored]` | Situação de cada fonte + candidatos em duas tabelas: drivers/firmware e aplicativos |
| `calango ignore [ID...] [--remove \| --clear]` | Lista de atualizações ignoradas em `<config>/config.json`, sincronizada com a GUI |
| `calango schedule (status \| enable [--interval daily\|weekly] \| disable)` | Agendamento nativo (`schtasks` / `systemd --user`) para `calango check --notify`, sem daemon residente |
| `calango update (--all \| --candidate <id>… \| --target <alvo>…) [--dry-run] [--yes] [--allow-firmware-on-battery]` | Mostra o plano (backup + verificação + instalação, comandos exatos); sem `--dry-run`, confirma e aplica com streaming ao vivo |
| `calango backup (--all \| --target <alvo>…) [--export <pasta>] [--dry-run] [--yes]` | Só backup, com exportação opcional do Kit de Formatação |
| `calango backups [--verify <id>] [--export <id> --to <pasta>] [--delete <id> \| --delete-old]` | Lista, verifica SHA-256, exporta Kit de Formatação ou remove backups |
| `calango cleanup [--all-unused \| --package <oemNN.inf>] [--dry-run] [--yes]` | Windows: lista e remove pacotes obsoletos do Driver Store (com backup obrigatório, sem `/force`) |
| `calango history [--limit N] [--include-dry-run]` | Histórico agregado da trilha de auditoria JSONL (usuário + worker elevado) |
| `calango rollback <id> [--dry-run] [--yes] [--allow-firmware-on-battery]` | Volta ao backup, fazendo antes um backup do estado atual |
| `calango doctor` | Ferramentas encontradas, privilégio, distro/gerenciador, Proteção do Sistema, WSUS, energia, Secure Boot, pastas |
| `calango doctor --collect-fixtures <pasta>` | Scan + busca gravando a saída real de cada comando (sem MachineGuid/números de série), para anexar a um relato de problema |
| `calango self-update [--check] [--yes]` | Versão nova no GitHub; instala só com assinatura minisign válida |
| `calango __worker …` | Oculto: o worker elevado (iniciado pelo próprio DriverCalango) |

- Globais: `--json` (stdout só com JSON; progresso vai para o stderr), `-v`/`-vv`, `-q`.
- `--all` inclui aplicativos e deixa de fora o risco alto (firmware de sistema); some com
  `--candidate <id>`. `--drivers-only` deixa os aplicativos de fora.
- Sem terminal interativo, nada é aplicado sem `--yes`.
- Exit codes: `0` sucesso · `1` erro · `2` uso inválido · `3` sucesso parcial (alguma ação
  falhou) · `4` cancelado (Ctrl+C) · `5` elevação negada.

## 13. Testes

| Camada | Como | Roda em |
|---|---|---|
| Parsers | Funções puras sobre fixtures em `tests/fixtures/{windows,linux}/` — trechos copiados de saídas reais (`lspci` de uma VM, `apt-get -s`) e fixtures montadas a partir dos formatos documentados (envelope do PowerShell em pt-BR, JSON do fwupd, `dkms status`, `snap list`, Flatpak, tabela do winget em pt-BR, `.inf` em UTF-16) | qualquer SO |
| Backends | `LinuxBackend` sobre um laptop falso (`FakeFs` + `FakeRunner`); `WindowsBackend` sobre o envelope pt-BR | qualquer SO |
| `compile()` | Snapshots `insta` dos comandos de cada ação; flags que desligam verificação nunca aparecem | qualquer SO |
| Segurança | Planos adulterados rejeitados; `validate`; dry-run sem comando com efeito colateral; caminhos fora da pasta protegida recusados; links nunca seguidos; plano inválido não ecoa conteúdo; manifesto com `..` recusado | qualquer SO |
| Worker | `Executor` de ponta a ponta com `FakeRunner`: backup antes de instalar, falha parcial, backup que falha impede a instalação; protocolo do elevador com um worker falso | qualquer SO / Unix |
| Atualizador | Sem downgrade, links sem https ignorados, assinatura minisign (vetor oficial), SHA-256 da lista | qualquer SO |
| Integração real | `doctor`, `scan`, `updates`; worker real com `sudo` (backup + verificação) | CI: `ubuntu-latest` e `windows-latest` |

**Testado de verdade:**
- Ubuntu 24.04 (como root): backup real; atualização real de um pacote (`amd64-microcode`)
  pelo worker; rollback real para a versão anterior; listagem de 46 aplicativos com
  atualização; GUI no Xvfb (llvmpipe) buscando, revisando e aplicando; `.deb` instalado.
- CI `ubuntu-latest`: worker real pedido pelo **`sudo`** (usuário comum → root), backup e
  `backups --verify`.
- CI `windows-latest` (Windows Server 2025, já administrador): worker real via
  `Start-Process`; pasta protegida com `icacls` por SID; ponto de restauração recusado pelo
  Windows Server (registrado no manifesto, seguiu por `--allow-without-restore-point`);
  **exportação real de dois drivers de terceiros** com `pnputil` (fornecedor e versão lidos
  do `.inf` exportado); backup de 4,4 MiB publicado e listado sem privilégio.

**Não testado de verdade ainda:** o prompt do UAC num Windows com tela; `pkexec` com agente
gráfico; instalação real de driver/Windows Update num Windows; Snap e Flatpak reais (só
fixtures); winget real; a pasta local de `.inf` num Windows real.

## 14. Roadmap e decisões

- ~~**Etapa 1** — arquitetura e contratos.~~
- ~~**Etapa 2** — core + CLI com detecção real e `--dry-run` completo.~~
- ~~**Etapa 3** — worker elevado e `Elevator`s (UAC, pkexec, sudo, direto); `FsBackupStore`;
  ponto de restauração; Authenticode/WHQL e SHA-256; aplicação real; `backups`/`rollback`
  (inclusive Arch pelo cache); pasta local de `.inf`; **aplicativos** (pacotes do sistema, Snap,
  Flatpak, winget) e ferramenta oficial do fabricante da GPU (opcional).~~
- ~~**Etapa 4** — GUI eframe; pacotes `.msi`/`.zip`/`.deb`/`.rpm`/`.tar.gz` e workflow de
  release (§15).~~
- ~~**Etapa 5** — autoatualização assinada (§15).~~
- ~~**v0.4.0** — Zypper (openSUSE), i18n pt-BR/en-US, Secure Boot + MOK/DKMS, auto-reparo DKMS,
  detecção de regressões, limpeza do Driver Store, Kit de Formatação, SignPath.io, 4 temas.~~
- ~~**v0.5.0** — Hardening de segurança (cadeia WHQL estrita, ambiente elevado isolado no Windows,
  proteção contra injeção de opções e APT Multi-Arch), streaming ao vivo no worker, restauração de
  Kits no Linux (pacotes/Snap/Flatpak), visibilidade de atualizações em Linux imutável, tabelas
  virtualizadas e acessibilidade WCAG AA na GUI, `rfd` nativo, ARM64 nativo e AppImage/WinGet
  endurecidos.~~

Fora de escopo de propósito:

- APIs de download dos fabricantes de GPU: não implementadas de propósito (§6.3).
- Aprovação de credenciais SignPath.io: o workflow já suporta assinatura Authenticode completa
  quando `SIGNPATH_API_TOKEN` e `SIGNPATH_ORGANIZATION_ID` estão configurados (§15 / `RELEASES.md`).

Decisões da Etapa 1 (tomadas com os padrões propostos):

1. **Licença: MIT OR Apache-2.0** — padrão do ecossistema Rust e reversível: código
   MIT/Apache pode entrar numa versão futura sob GPL; o caminho inverso exigiria o
   consentimento de todos os contribuidores.
2. **GUI: egui/eframe.**
3. **Pasta local de `.inf`: Etapa 3.**
4. **Sem ponto de restauração novo: parar e pedir confirmação** (`--allow-without-restore-point`).
5. **Idioma: pt-BR** em interface e comentários; i18n depois.
6. **Gerenciadores: apt, dnf e pacman**; zypper depois.

## 15. Distribuição e autoatualização (Etapas 4 e 5)

**Download (Etapa 4).** A cada tag `v*`, o workflow `release.yml` compila nos dois sistemas,
testa a instalação do `.deb` e do `.msi` e publica:

| | Arquivos | Instala em |
|---|---|---|
| Windows | `.msi` (atalho no Menu Iniciar, `calango` no PATH) e `.zip` portátil | `C:\Program Files\DriverCalango` (só administrador escreve) |
| Linux | `.deb`, `.rpm` (CLI + GUI + atalho + ícone) e `.tar.gz` portátil | `/usr/bin` (root) |
| Ambos | `SHA256SUMS` + `SHA256SUMS.minisig` (Ed25519) | — |

O local de instalação protegido é exigência de segurança: o worker elevado não pode ser um
executável que um usuário comum consiga trocar. No Windows, `.exe` sem assinatura Authenticode
dispara o aviso do SmartScreen; para projetos open-source existe assinatura gratuita (SignPath)
ou barata (Azure Trusted Signing). Configuração da chave e passo a passo: [RELEASES.md](RELEASES.md).

**Autoatualização (Etapa 5).** Crate `calango-updater` — o **único** código que acessa a rede
(`ureq` + rustls com o verificador da plataforma, proxy por `HTTPS_PROXY`). `calango
self-update` e o aviso na GUI:

1. Consulta a release mais nova no GitHub (GUI: ao abrir, desligável nas Configurações).
2. Compara versões (semver), ignora pré-releases e **recusa downgrade**.
3. Mostra a versão e pede confirmação (nada silencioso).
4. Baixa `SHA256SUMS` e a assinatura, verifica com a chave pública embutida no build
   (`CALANGO_UPDATE_PUBKEY`, via `minisign-verify`), baixa o pacote e confere o SHA-256.
5. Instala: binário portátil → troca no lugar (`self-replace`); Windows instalado pelo `.msi`
   → abre o `.msi` novo no `msiexec` (que pede o UAC); Linux via `.deb`/`.rpm` → **não se
   sobrescreve** e indica o gerenciador de pacotes.

Sem chave embutida (builds locais, ou antes de configurar o segredo), o DriverCalango só avisa
que existe versão nova e mostra o link.
