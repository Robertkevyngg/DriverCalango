//! Autoatualização do DriverCalango. É o **único** crate do projeto que acessa a rede.
//!
//! Fluxo:
//! 1. consulta a última release do GitHub (`api.github.com/repos/<repo>/releases/latest`);
//! 2. só aceita versão **maior** que a atual (semver; nunca faz downgrade nem reinstala);
//! 3. baixa `SHA256SUMS` e `SHA256SUMS.minisig` e verifica a assinatura minisign com a chave
//!    pública **embutida no build** (`CALANGO_UPDATE_PUBKEY`). Sem chave embutida, só avisa
//!    que há versão nova — nunca instala nada sem assinatura;
//! 4. baixa o pacote certo para esta instalação e confere o SHA-256 contra a lista assinada;
//! 5. instala: binário solto → troca no lugar (`self-replace`); Windows instalado pelo
//!    `.msi` → abre o `.msi` novo no `msiexec` (que pede o UAC); Linux instalado por `.deb`/
//!    `.rpm` → recusa: quem atualiza é o gerenciador de pacotes.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Repositório oficial.
pub const REPOSITORY: &str = "robertkevyngg/DriverCalango";
const LATEST_URL: &str = "https://api.github.com/repos/robertkevyngg/DriverCalango/releases/latest";
/// Chave pública minisign (base64, a segunda linha do `.pub`), embutida no build.
const PUBLIC_KEY: Option<&str> = option_env!("CALANGO_UPDATE_PUBKEY");

/// Ignora string vazia (ex.: `${{ vars.MINISIGN_PUBLIC_KEY }}` não definida no GitHub Actions).
fn configured_public_key(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|k| !k.is_empty())
}
const SUMS: &str = "SHA256SUMS";
const SUMS_SIGNATURE: &str = "SHA256SUMS.minisig";
const MAX_SMALL: u64 = 1024 * 1024;
const MAX_PACKAGE: u64 = 512 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateError {
    #[error("falha de rede: {0}")]
    Network(String),
    #[error(
        "nenhuma release pública encontrada no GitHub (se o repositório for privado, defina a variável CALANGO_GITHUB_TOKEN)"
    )]
    NotFound,
    #[error("resposta inesperada do GitHub: {0}")]
    Parse(String),
    #[error(
        "este build não tem chave de assinatura embutida: a atualização automática fica desligada; baixe a versão nova em {0}"
    )]
    NoSigningKey(String),
    #[error("assinatura da lista de SHA-256 inválida: {0}")]
    Signature(String),
    #[error("SHA-256 de {0} não confere com a lista assinada")]
    Digest(String),
    #[error("a release não tem o pacote {0}")]
    MissingAsset(String),
    #[error("{0}")]
    ManagedInstall(String),
    #[error("E/S: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T, E = UpdateError> = std::result::Result<T, E>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    /// URL da API do GitHub (`https://api.github.com/.../assets/<id>`) usada com `CALANGO_GITHUB_TOKEN` em repos privados.
    pub api_url: Option<String>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: semver::Version,
    pub tag: String,
    /// Página da release (para baixar manualmente).
    pub page: String,
    /// Notas da versão (changelog da release no GitHub), quando presentes.
    pub notes: Option<String>,
    pub assets: Vec<Asset>,
}

/// Qual binário do workspace está executando o updater (evita heurística pelo nome do arquivo,
/// que quebrava quando um usuário renomeava `calango-gui.exe` para `DriverCalango.exe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryKind {
    Cli,
    Gui,
}

/// Como este binário foi instalado (decide como atualizar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installation {
    /// `.zip`/`.tar.gz`: o binário é trocado no lugar.
    Portable { exe: PathBuf },
    /// Windows, instalado pelo `.msi` (em Program Files).
    Msi { exe: PathBuf },
    /// Linux, instalado por `.deb`/`.rpm` (em `/usr`): atualização pelo gerenciador.
    Package { exe: PathBuf },
    /// Linux, executando a partir de um `.AppImage` montado em FUSE somente-leitura.
    AppImage { path: PathBuf },
    /// Windows, instalado pelo Scoop (`\scoop\apps\`).
    Scoop { exe: PathBuf },
}

impl Installation {
    pub fn detect() -> Result<Self> {
        let exe = std::env::current_exe()?;
        Ok(Self::classify_with_env(
            exe,
            cfg!(windows),
            std::env::var_os("ProgramFiles").map(PathBuf::from),
            std::env::var_os("APPIMAGE").map(PathBuf::from),
            std::env::var_os("APPDIR").map(PathBuf::from),
        ))
    }

    fn classify_with_env(
        exe: PathBuf,
        is_windows: bool,
        program_files: Option<PathBuf>,
        appimage: Option<PathBuf>,
        appdir: Option<PathBuf>,
    ) -> Self {
        if !is_windows
            && let Some(path) = appimage
            && !path.as_os_str().is_empty()
        {
            let inside_mount = appdir
                .filter(|d| !d.as_os_str().is_empty())
                .is_some_and(|dir| exe.starts_with(dir))
                || exe.to_string_lossy().starts_with("/tmp/.mount_");
            if inside_mount {
                return Self::AppImage { path };
            }
        }
        if is_windows {
            let exe_l = strip_windows_verbatim_drive(&exe.to_string_lossy()).to_ascii_lowercase();
            if exe_l.contains("\\scoop\\apps\\") || exe_l.contains("/scoop/apps/") {
                return Self::Scoop { exe };
            }
            let under_program_files = program_files.is_some_and(|pf| {
                let pf_raw = pf.to_string_lossy();
                let pf_l = strip_windows_verbatim_drive(&pf_raw)
                    .trim_end_matches(['\\', '/'])
                    .to_ascii_lowercase();
                !pf_l.is_empty()
                    && (exe_l == pf_l
                        || exe_l.starts_with(&format!("{pf_l}\\"))
                        || exe_l.starts_with(&format!("{pf_l}/")))
            });
            if under_program_files {
                return Self::Msi { exe };
            }
        } else {
            let managed_unix = (exe.starts_with("/usr") && !exe.starts_with("/usr/local"))
                || exe.starts_with("/app")
                || exe.starts_with("/snap")
                || exe.starts_with("/home/linuxbrew")
                || exe.starts_with("/nix/store");
            if managed_unix {
                return Self::Package { exe };
            }
        }
        Self::Portable { exe }
    }
}

/// Resultado de [`Updater::install`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    /// Binários trocados; vale a partir da próxima execução.
    Replaced { version: semver::Version },
    /// O instalador `.msi` foi aberto (ele pede o UAC e termina a instalação).
    InstallerStarted { version: semver::Version },
}

impl Installed {
    pub fn message(&self) -> String {
        match self {
            Self::Replaced { version } => {
                format!("DriverCalango {version} instalado; abra o programa de novo para usar.")
            }
            Self::InstallerStarted { version } => {
                format!(
                    "Instalador do DriverCalango {version} iniciado; feche o DriverCalango para concluir a atualização."
                )
            }
        }
    }
}

/// Sufixo dos pacotes desta plataforma (`x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`).
fn target_triple() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-gnu"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-gnu"),
        ("windows", "x86_64") => Some("x86_64-pc-windows-msvc"),
        ("windows", "aarch64") => Some("aarch64-pc-windows-msvc"),
        _ => None,
    }
}

/// Nome do pacote que serve a esta instalação.
pub fn asset_name(version: &semver::Version, installation: &Installation) -> Option<String> {
    let triple = target_triple()?;
    let extension = match installation {
        Installation::Msi { .. } => "msi",
        Installation::Portable { .. } if cfg!(windows) => "zip",
        Installation::Portable { .. } => "tar.gz",
        Installation::Package { .. }
        | Installation::AppImage { .. }
        | Installation::Scoop { .. } => {
            return None;
        }
    };
    Some(format!("drivercalango-{version}-{triple}.{extension}"))
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    size: u64,
}

/// Interpreta a resposta do GitHub; `None` = nada mais novo que `current`.
fn parse_release(json: &str, current: &semver::Version) -> Result<Option<Release>> {
    let release: GithubRelease =
        serde_json::from_str(json).map_err(|e| UpdateError::Parse(e.to_string()))?;
    if release.draft || release.prerelease {
        return Ok(None);
    }
    let version = semver::Version::parse(release.tag_name.trim_start_matches('v'))
        .map_err(|e| UpdateError::Parse(format!("tag {}: {e}", release.tag_name)))?;
    if !version.pre.is_empty() || &version <= current {
        return Ok(None);
    }
    let notes = release
        .body
        .map(|b| b.trim().to_owned())
        .filter(|b| !b.is_empty())
        .map(|b| b.chars().take(16_384).collect());
    let page = if release.html_url.starts_with("https://") {
        release.html_url
    } else {
        format!("https://github.com/{REPOSITORY}/releases")
    };
    Ok(Some(Release {
        version,
        tag: release.tag_name,
        page,
        notes,
        assets: release
            .assets
            .into_iter()
            .filter(|a| a.browser_download_url.starts_with("https://"))
            .map(|a| Asset {
                name: a.name,
                url: a.browser_download_url,
                api_url: a.url.filter(|u| u.starts_with("https://api.github.com/")),
                size: a.size,
            })
            .collect(),
    }))
}

/// Linha `<sha256>  <arquivo>` da lista assinada.
fn expected_digest(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (digest, file) = line.split_once(char::is_whitespace)?;
        let file = file.trim_start().trim_start_matches('*');
        (file == name && digest.len() == 64).then(|| digest.to_ascii_lowercase())
    })
}

/// Confere se `expected` aparece no `trusted_comment` em fronteiras de token (evita que
/// `"DriverCalango v0.2.0"` case por engano com `"DriverCalango v0.2.0-rc1"` ou `"v0.2.01"`).
fn matches_trusted_comment(comment: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = comment[start..].find(expected) {
        let abs = start + pos;
        let before_ok = abs == 0
            || comment[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace());
        let end = abs + expected.len();
        let after_ok = end == comment.len()
            || comment[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_whitespace());
        if before_ok && after_ok {
            return true;
        }
        let step = comment[abs..].chars().next().map_or(1, char::len_utf8);
        start = abs + step;
    }
    false
}

/// Verifica a assinatura minisign da lista de SHA-256 e confere que o `trusted comment`
/// contém `expected_comment` (ex.: `"DriverCalango v0.2.0"`), impedindo replay de um
/// `SHA256SUMS` assinado de outra versão.
fn verify_sums(
    public_key: &str,
    sums: &[u8],
    signature: &str,
    expected_comment: &str,
) -> Result<()> {
    let key = minisign_verify::PublicKey::from_base64(public_key.trim())
        .map_err(|e| UpdateError::Signature(format!("chave pública: {e}")))?;
    let signature = minisign_verify::Signature::decode(signature)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    key.verify(sums, &signature, false)
        .map_err(|e| UpdateError::Signature(e.to_string()))?;
    if !matches_trusted_comment(signature.trusted_comment(), expected_comment) {
        return Err(UpdateError::Signature(format!(
            "assinatura não corresponde a {expected_comment}"
        )));
    }
    Ok(())
}

/// Loja de certificados do sistema (proxy corporativo incluído). Windows: SChannel.
fn tls_config() -> ureq::tls::TlsConfig {
    let builder =
        ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier);
    #[cfg(windows)]
    let builder = builder.provider(ureq::tls::TlsProvider::NativeTls);
    builder.build()
}

pub struct Updater {
    current: semver::Version,
    binary_kind: BinaryKind,
    check_agent: ureq::Agent,
    download_agent: ureq::Agent,
    installation: Installation,
    /// Token opcional (`CALANGO_GITHUB_TOKEN`) para consultar/baixar de repositórios privados.
    token: Option<String>,
}

impl fmt::Debug for Updater {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updater")
            .field("current", &self.current)
            .field("binary_kind", &self.binary_kind)
            .field("installation", &self.installation)
            .field("has_token", &self.token.is_some())
            .finish_non_exhaustive()
    }
}

impl Updater {
    /// `current` = `env!("CARGO_PKG_VERSION")` do binário que chama; `binary_kind` identifica
    /// explicitamente se o executável é CLI ou GUI (mesmo se renomeado).
    pub fn new(current: &str, binary_kind: BinaryKind) -> Result<Self> {
        let current =
            semver::Version::parse(current).map_err(|e| UpdateError::Parse(e.to_string()))?;
        let build_agent = |timeout: Duration| -> ureq::Agent {
            ureq::Agent::config_builder()
                .tls_config(tls_config())
                .https_only(true)
                .redirect_auth_headers(ureq::config::RedirectAuthHeaders::SameHost)
                .user_agent(format!("drivercalango-updater/{current}"))
                .timeout_global(Some(timeout))
                .http_status_as_error(false)
                .build()
                .into()
        };
        let token = std::env::var("CALANGO_GITHUB_TOKEN")
            .ok()
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty());
        let check_agent = build_agent(Duration::from_secs(20));
        let download_agent = build_agent(Duration::from_secs(600));
        Ok(Self {
            current,
            binary_kind,
            check_agent,
            download_agent,
            installation: Installation::detect()?,
            token,
        })
    }

    pub fn installation(&self) -> &Installation {
        &self.installation
    }

    /// Ainda pode instalar sozinho? (`Err` explica por que não.)
    pub fn can_install(&self, release: &Release) -> Result<()> {
        self.can_install_with_key(release, PUBLIC_KEY)
    }

    fn can_install_with_key(&self, release: &Release, public_key: Option<&str>) -> Result<()> {
        if configured_public_key(public_key).is_none() {
            return Err(UpdateError::NoSigningKey(release.page.clone()));
        }
        match &self.installation {
            Installation::Package { exe } => {
                return Err(UpdateError::ManagedInstall(format!(
                    "{} foi instalado por pacote (.deb/.rpm): atualize pelo gerenciador de pacotes (com o repositório APT configurado: sudo apt update && sudo apt upgrade) ou baixe o pacote novo em {}",
                    exe.display(),
                    release.page
                )));
            }
            Installation::AppImage { path } => {
                return Err(UpdateError::ManagedInstall(format!(
                    "executando via AppImage ({}): baixe a nova versão (.AppImage) em {}",
                    path.display(),
                    release.page
                )));
            }
            Installation::Scoop { .. } => {
                return Err(UpdateError::ManagedInstall(format!(
                    "instalado via Scoop: execute `scoop update drivercalango` ou baixe em {}",
                    release.page
                )));
            }
            Installation::Portable { exe } => {
                #[cfg(unix)]
                if let Some(dir) = exe.parent()
                    && dir_is_read_only(dir)
                {
                    return Err(UpdateError::ManagedInstall(format!(
                        "{} não tem permissão de escrita: atualize com permissão de administrador ou baixe em {}",
                        dir.display(),
                        release.page
                    )));
                }
                #[cfg(not(unix))]
                let _ = exe;
            }
            Installation::Msi { .. } => {}
        }
        let name = asset_name(&release.version, &self.installation)
            .ok_or_else(|| UpdateError::MissingAsset("pacote para esta plataforma".into()))?;
        for required in [SUMS, SUMS_SIGNATURE, name.as_str()] {
            Self::asset(release, required)?;
        }
        Ok(())
    }

    fn fetch_asset(&self, asset: &Asset, limit: u64) -> Result<Vec<u8>> {
        let (url, accept) = match (&self.token, &asset.api_url) {
            (Some(_), Some(api)) => (api.as_str(), "application/octet-stream"),
            _ => (asset.url.as_str(), "application/octet-stream"),
        };
        let mut req = self.download_agent.get(url).header("Accept", accept);
        if let Some(tok) = &self.token
            && url.starts_with("https://api.github.com/")
        {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut response = req
            .call()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(UpdateError::Network(format!(
                "{}: HTTP {}",
                asset.name,
                status.as_u16()
            )));
        }
        response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|e| UpdateError::Network(e.to_string()))
    }

    /// Release mais nova que a atual, se houver.
    pub fn check(&self) -> Result<Option<Release>> {
        let mut req = self
            .check_agent
            .get(LATEST_URL)
            .header("Accept", "application/vnd.github+json");
        if let Some(tok) = &self.token {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let mut response = req
            .call()
            .map_err(|e| UpdateError::Network(format!("sem conexão com o GitHub ({e})")))?;
        match response.status().as_u16() {
            404 => return Err(UpdateError::NotFound),
            401 => {
                return Err(UpdateError::Network(if self.token.is_some() {
                    "token CALANGO_GITHUB_TOKEN inválido ou expirado (HTTP 401)".into()
                } else {
                    "autenticação necessária no GitHub (HTTP 401); defina CALANGO_GITHUB_TOKEN"
                        .into()
                }));
            }
            403 | 429 => {
                let code = response.status().as_u16();
                return Err(UpdateError::Network(if self.token.is_some() {
                    format!(
                        "acesso negado ou limite da API do GitHub atingido (HTTP {code}); confira as permissões de CALANGO_GITHUB_TOKEN"
                    )
                } else {
                    format!(
                        "limite da API do GitHub atingido (HTTP {code}); aguarde alguns minutos ou defina CALANGO_GITHUB_TOKEN"
                    )
                }));
            }
            200 => {}
            code => {
                return Err(UpdateError::Network(format!(
                    "GitHub respondeu HTTP {code}"
                )));
            }
        }
        let json = response
            .body_mut()
            .with_config()
            .limit(MAX_SMALL * 4)
            .read_to_string()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        parse_release(&json, &self.current)
    }

    fn asset<'a>(release: &'a Release, name: &str) -> Result<&'a Asset> {
        release
            .assets
            .iter()
            .find(|a| a.name == name)
            .ok_or_else(|| UpdateError::MissingAsset(name.to_owned()))
    }

    /// Baixa, verifica (minisign + SHA-256) e instala. `progress(baixado, total)`.
    pub fn install(&self, release: &Release, progress: &dyn Fn(u64, u64)) -> Result<Installed> {
        self.can_install(release)?;
        let public_key = configured_public_key(PUBLIC_KEY)
            .ok_or_else(|| UpdateError::NoSigningKey(release.page.clone()))?;
        let name = asset_name(&release.version, &self.installation)
            .ok_or_else(|| UpdateError::MissingAsset("pacote para esta plataforma".into()))?;

        let sums = self.fetch_asset(Self::asset(release, SUMS)?, MAX_SMALL)?;
        let signature = self.fetch_asset(Self::asset(release, SUMS_SIGNATURE)?, MAX_SMALL)?;
        verify_sums(
            public_key,
            &sums,
            std::str::from_utf8(&signature).map_err(|e| UpdateError::Signature(e.to_string()))?,
            &format!("DriverCalango {}", release.tag),
        )?;
        let sums = String::from_utf8_lossy(&sums);
        let expected =
            expected_digest(&sums, &name).ok_or_else(|| UpdateError::Digest(name.clone()))?;

        let asset = Self::asset(release, &name)?;
        let dir = tempfile_dir()?;
        let path = dir.path().join(&name);
        self.download(asset, &path, &expected, progress)?;

        match &self.installation {
            Installation::Msi { .. } => {
                // O msiexec continua lendo o pacote em background após o spawn: preserva a pasta.
                let kept_dir = dir.keep();
                let kept_path = kept_dir.join(&name);
                if let Err(err) = std::process::Command::new(system_tool("msiexec.exe"))
                    .args(["/i"])
                    .arg(&kept_path)
                    .args(["/passive", "/norestart"])
                    .spawn()
                {
                    let _ = std::fs::remove_dir_all(&kept_dir);
                    return Err(err.into());
                }
                Ok(Installed::InstallerStarted {
                    version: release.version.clone(),
                })
            }
            Installation::Portable { exe } => {
                let extracted = dir.path().join("extracted");
                std::fs::create_dir_all(&extracted)?;
                extract(&path, &extracted)?;
                replace_binaries(exe, self.binary_kind, &extracted)?;
                Ok(Installed::Replaced {
                    version: release.version.clone(),
                })
            }
            Installation::Package { .. }
            | Installation::AppImage { .. }
            | Installation::Scoop { .. } => Err(UpdateError::ManagedInstall(
                "instalação gerenciada externamente".into(),
            )),
        }
    }

    fn download(
        &self,
        asset: &Asset,
        path: &Path,
        expected: &str,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        let url = match (&self.token, &asset.api_url) {
            (Some(_), Some(api)) => api.as_str(),
            _ => asset.url.as_str(),
        };
        let mut req = self
            .download_agent
            .get(url)
            .header("Accept", "application/octet-stream");
        if let Some(tok) = &self.token
            && url.starts_with("https://api.github.com/")
        {
            req = req.header("Authorization", &format!("Bearer {tok}"));
        }
        let response = req
            .call()
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        if !response.status().is_success() {
            return Err(UpdateError::Network(format!(
                "{}: HTTP {}",
                asset.name,
                response.status().as_u16()
            )));
        }
        let mut reader = response
            .into_body()
            .into_with_config()
            .limit(MAX_PACKAGE)
            .reader();
        let mut file = std::fs::File::create(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 128 * 1024];
        let mut done = 0_u64;
        loop {
            let read = reader
                .read(&mut buffer)
                .map_err(|e| UpdateError::Network(e.to_string()))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            std::io::Write::write_all(&mut file, &buffer[..read])?;
            done += read as u64;
            progress(done, asset.size);
        }
        file.sync_all()?;
        if hex::encode(hasher.finalize()) != expected {
            let _ = std::fs::remove_file(path);
            return Err(UpdateError::Digest(asset.name.clone()));
        }
        Ok(())
    }
}

/// Pasta temporária imprevisível (CSPRNG via `tempfile`), removida automaticamente no drop.
/// Também limpa diretórios `drivercalango-update-*` antigos (> 24 h) deixados por instaladores `.msi`.
fn tempfile_dir() -> Result<tempfile::TempDir> {
    prune_stale_update_dirs();
    Ok(tempfile::Builder::new()
        .prefix("drivercalango-update-")
        .tempdir()?)
}

fn prune_stale_update_dirs() {
    const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("drivercalango-update-") {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > MAX_AGE)
        {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Programa do sistema por caminho absoluto (nunca pelo PATH).
fn system_tool(name: &str) -> PathBuf {
    let raw = std::env::var("SystemRoot").ok();
    let trusted = raw.as_deref().map(str::trim).filter(|r| {
        let b = r.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/')
            && !r.starts_with(r"\\")
            && !r.split(['\\', '/']).any(|seg| seg == ".." || seg == ".")
    });
    PathBuf::from(trusted.unwrap_or(r"C:\Windows"))
        .join("System32")
        .join(name)
}

/// Binários do DriverCalango dentro do pacote.
const BINARIES: [&str; 2] = if cfg!(windows) {
    ["calango.exe", "calango-gui.exe"]
} else {
    ["calango", "calango-gui"]
};

fn copy_capped<R: Read>(mut reader: R, dest: &Path, remaining: &mut u64) -> Result<()> {
    let mut out = std::fs::File::create(dest)?;
    let limit = *remaining;
    let copied = std::io::copy(&mut reader.by_ref().take(limit.saturating_add(1)), &mut out)?;
    if copied > limit {
        let _ = std::fs::remove_file(dest);
        return Err(UpdateError::Parse(
            "pacote excede o limite de tamanho ao descompactar".into(),
        ));
    }
    *remaining = remaining.saturating_sub(copied);
    Ok(())
}

#[cfg(unix)]
fn extract(archive: &Path, dest: &Path) -> Result<()> {
    let file = std::fs::File::open(archive)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    let mut remaining = MAX_PACKAGE;
    for entry in tar.entries()? {
        let entry = entry?;
        let path = entry.path()?.into_owned();
        // Só os binários conhecidos, achatados (nada de caminhos do pacote no disco).
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if BINARIES.contains(&name) && entry.header().entry_type().is_file() {
            copy_capped(entry, &dest.join(name), &mut remaining)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn extract(archive: &Path, dest: &Path) -> Result<()> {
    let file = std::fs::File::open(archive)?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| UpdateError::Parse(e.to_string()))?;
    let mut remaining = MAX_PACKAGE;
    for index in 0..zip.len() {
        let entry = zip
            .by_index(index)
            .map_err(|e| UpdateError::Parse(e.to_string()))?;
        let Some(name) = entry
            .enclosed_name()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        else {
            continue;
        };
        if entry.is_file() && BINARIES.contains(&name.as_str()) {
            copy_capped(entry, &dest.join(&name), &mut remaining)?;
        }
    }
    Ok(())
}

/// Nome canônico do binário extraído para este processo (explícito por [`BinaryKind`], nunca
/// adivinhado pelo nome do executável no disco).
fn resolve_own_binary(kind: BinaryKind) -> &'static str {
    match kind {
        BinaryKind::Cli => BINARIES[0],
        BinaryKind::Gui => BINARIES[1],
    }
}

/// Troca o binário em execução (`self-replace`) e o vizinho (CLI ↔ GUI), se existir.
fn replace_binaries(exe: &Path, kind: BinaryKind, extracted: &Path) -> Result<()> {
    let canonical_own = resolve_own_binary(kind);
    let new_own = extracted.join(canonical_own);
    if !new_own.is_file() {
        return Err(UpdateError::MissingAsset(canonical_own.to_owned()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in BINARIES {
            let path = extracted.join(name);
            if path.is_file() {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    self_replace::self_replace(&new_own)?;
    if let Some(dir) = exe.parent() {
        for name in BINARIES.iter().filter(|n| **n != canonical_own) {
            let (new, old) = (extracted.join(name), dir.join(name));
            if new.is_file() && std::fs::symlink_metadata(&old).is_ok_and(|m| m.is_file()) {
                // O vizinho pode estar aberto (ex.: GUI aberta enquanto a CLI atualiza).
                // Usa nome único com PID e `create_new(true)` (+ `O_NOFOLLOW` no Unix) para
                // nunca seguir symlink plantado em `.<name>.new`.
                let staged = dir.join(format!(".{name}.{}.new", std::process::id()));
                let copy_ok = copy_new_binary(&new, &staged).is_ok();
                if !copy_ok || std::fs::rename(&staged, &old).is_err() {
                    let _ = std::fs::remove_file(&staged);
                    tracing::warn!("{} em uso; será atualizado na próxima vez", old.display());
                }
            }
        }
    }
    Ok(())
}

fn copy_new_binary(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut input = std::fs::File::open(src)?;
    let mut opts = std::fs::OpenOptions::new();
    // `create_new(true)` usa `O_CREAT | O_EXCL` (POSIX garante que nunca segue symlink, nem quebrado).
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755);
    }
    let mut output = opts.open(dst)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    Ok(())
}

fn strip_windows_verbatim_drive(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return rest;
        }
    }
    path
}

#[cfg(unix)]
fn dir_is_read_only(dir: &Path) -> bool {
    match tempfile::Builder::new()
        .prefix(".calango-write-check-")
        .tempfile_in(dir)
    {
        Ok(_) => false,
        Err(err) => matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release_json(tag: &str) -> String {
        format!(
            r###"{{"tag_name":"{tag}","html_url":"https://github.com/{REPOSITORY}/releases/tag/{tag}","body":"## Novidades\n- Item A\n","draft":false,"prerelease":false,
"assets":[{{"name":"SHA256SUMS","url":"https://api.github.com/repos/x/y/releases/assets/1","browser_download_url":"https://github.com/x/SHA256SUMS","size":10}},
{{"name":"evil","browser_download_url":"http://insecure/evil","size":1}}]}}"###
        )
    }

    #[test]
    fn never_downgrades_or_reinstalls() {
        let current = semver::Version::parse("0.2.0").unwrap();
        assert!(
            parse_release(&release_json("v0.1.9"), &current)
                .unwrap()
                .is_none()
        );
        assert!(
            parse_release(&release_json("v0.2.0"), &current)
                .unwrap()
                .is_none()
        );
        let newer = parse_release(&release_json("v0.10.0"), &current)
            .unwrap()
            .unwrap();
        assert_eq!(newer.version, semver::Version::parse("0.10.0").unwrap());
        assert_eq!(newer.notes.as_deref(), Some("## Novidades\n- Item A"));
        assert_eq!(newer.assets.len(), 1, "links sem https são ignorados");
        assert_eq!(
            newer.assets[0].api_url.as_deref(),
            Some("https://api.github.com/repos/x/y/releases/assets/1")
        );
        let pre = release_json("v9.0.0").replace(r#""prerelease":false"#, r#""prerelease":true"#);
        assert!(parse_release(&pre, &current).unwrap().is_none());
        // Prerelease semver (ex.: v9.0.0-rc.1) é ignorada mesmo se a flag `prerelease` vier false.
        assert!(
            parse_release(&release_json("v9.0.0-rc.1"), &current)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn finds_the_digest_of_each_package() {
        let sums = "aaaa  outro\n\
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  drivercalango-0.2.0-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            expected_digest(sums, "drivercalango-0.2.0-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(
            expected_digest(sums, "outro").is_none(),
            "hash curto demais"
        );
    }

    /// Vetor de teste do próprio `minisign-verify` (assinatura moderna, "prehashed").
    #[test]
    fn minisign_signature_is_enforced() {
        let public = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
        let signature = "untrusted comment: signature from minisign secret key\n\
RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n\
trusted comment: timestamp:1633700835\tfile:test\tprehashed\n\
wLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==\n";
        assert!(verify_sums(public, b"test", signature, "file:test").is_ok());
        assert!(verify_sums(public, b"test", signature, "DriverCalango v9.9.9").is_err());
        assert!(verify_sums(public, b"adulterado", signature, "file:test").is_err());
        // Outra chave: recusada.
        assert!(
            verify_sums(
                "RWTAPRW2qy9FjsBiMVkYtpTMjWQ9KEbHPD2BKhNMjsBlkg8BBf4tnXEN",
                b"test",
                signature,
                "file:test",
            )
            .is_err()
        );
    }

    #[test]
    fn blank_signing_key_is_treated_as_absent() {
        assert_eq!(configured_public_key(None), None);
        assert_eq!(configured_public_key(Some("")), None);
        assert_eq!(configured_public_key(Some("   \n")), None);
        assert_eq!(configured_public_key(Some(" RWabc ")), Some("RWabc"));
    }

    #[test]
    fn binary_kind_maps_explicitly_even_if_renamed() {
        assert_eq!(resolve_own_binary(BinaryKind::Cli), BINARIES[0]);
        assert_eq!(resolve_own_binary(BinaryKind::Gui), BINARIES[1]);
        assert!(matches_trusted_comment(
            "timestamp:1\tDriverCalango v0.4.0\tprehashed",
            "DriverCalango v0.4.0"
        ));
        assert!(!matches_trusted_comment(
            "timestamp:1\tDriverCalango v0.4.0-rc1\tprehashed",
            "DriverCalango v0.4.0"
        ));
        // UTF-8 multi-byte e expected vazio não devem entrar em pânico.
        assert!(!matches_trusted_comment(
            "versão: DriverCalango v0.4.0-rc1",
            "DriverCalango v0.4.0"
        ));
        assert!(!matches_trusted_comment("DriverCalango v0.4.0", ""));
    }

    #[test]
    fn package_and_appimage_installs_are_never_self_replaced() {
        // Unix: pacotes gerenciados, Flatpak/Snap/Brew/Nix, AppImage e Portable.
        assert!(matches!(
            Installation::classify_with_env("/usr/bin/calango".into(), false, None, None, None),
            Installation::Package { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env("/app/bin/calango".into(), false, None, None, None),
            Installation::Package { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                "/home/linuxbrew/.linuxbrew/bin/calango".into(),
                false,
                None,
                None,
                None
            ),
            Installation::Package { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                "/tmp/.mount_calango/usr/bin/calango-gui".into(),
                false,
                None,
                Some("/home/user/DriverCalango.AppImage".into()),
                Some("/tmp/.mount_calango".into()),
            ),
            Installation::AppImage { .. }
        ));
        // APPIMAGE herdado de outro processo fora da montagem não deve enganar a detecção.
        assert!(matches!(
            Installation::classify_with_env(
                "/home/user/.local/bin/calango".into(),
                false,
                None,
                Some("/home/user/Other.AppImage".into()),
                Some("/tmp/.mount_other".into()),
            ),
            Installation::Portable { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                "/usr/local/bin/calango".into(),
                false,
                None,
                None,
                None
            ),
            Installation::Portable { .. }
        ));

        // Windows (testado inclusive em CI Linux): MSI (incl. prefixo verbatim \\?\), Scoop e Portable.
        assert!(matches!(
            Installation::classify_with_env(
                r"C:\Program Files\DriverCalango\calango.exe".into(),
                true,
                Some(r"C:\Program Files".into()),
                None,
                None,
            ),
            Installation::Msi { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                r"\\?\C:\Program Files\DriverCalango\calango.exe".into(),
                true,
                Some(r"C:\Program Files".into()),
                None,
                None,
            ),
            Installation::Msi { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                r"C:\Tools\calango.exe".into(),
                true,
                Some("".into()),
                None,
                None,
            ),
            Installation::Portable { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                r"C:\Users\dev\scoop\apps\drivercalango\current\calango.exe".into(),
                true,
                Some(r"C:\Program Files".into()),
                None,
                None,
            ),
            Installation::Scoop { .. }
        ));
        assert!(matches!(
            Installation::classify_with_env(
                r"C:\Tools\calango\calango.exe".into(),
                true,
                Some(r"C:\Program Files".into()),
                None,
                None,
            ),
            Installation::Portable { .. }
        ));

        if cfg!(unix) {
            let version = semver::Version::parse("1.2.3").unwrap();
            let name = asset_name(
                &version,
                &Installation::Portable {
                    exe: "/opt/calango".into(),
                },
            );
            if cfg!(target_arch = "x86_64") {
                assert_eq!(
                    name.as_deref(),
                    Some("drivercalango-1.2.3-x86_64-unknown-linux-gnu.tar.gz")
                );
            }
        }
    }

    #[test]
    fn can_install_checks_required_release_assets_before_downloading() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = tmp.path().join(BINARIES[0]);
        std::fs::write(&exe, b"").unwrap();
        let mut updater = Updater::new("0.5.0", BinaryKind::Cli).unwrap();
        updater.installation = Installation::Portable { exe };

        let version = semver::Version::parse("0.6.0").unwrap();
        let pkg = asset_name(&version, &updater.installation).unwrap();
        let mk_asset = |name: &str| Asset {
            name: name.to_owned(),
            url: format!("https://github.com/x/{name}"),
            api_url: None,
            size: 100,
        };
        let mut release = Release {
            version,
            tag: "v0.6.0".into(),
            page: format!("https://github.com/{REPOSITORY}/releases/tag/v0.6.0"),
            notes: None,
            assets: vec![mk_asset(SUMS), mk_asset(&pkg)],
        };
        // Sem SHA256SUMS.minisig -> MissingAsset antes de baixar qualquer coisa.
        assert!(matches!(
            updater.can_install_with_key(&release, Some("RWkey")),
            Err(UpdateError::MissingAsset(name)) if name == SUMS_SIGNATURE
        ));
        // Com os 3 ativos obrigatórios -> Ok.
        release.assets.push(mk_asset(SUMS_SIGNATURE));
        assert!(
            updater
                .can_install_with_key(&release, Some("RWkey"))
                .is_ok()
        );
        // Sem chave embutida -> NoSigningKey.
        assert!(matches!(
            updater.can_install_with_key(&release, None),
            Err(UpdateError::NoSigningKey(_))
        ));
    }
}
