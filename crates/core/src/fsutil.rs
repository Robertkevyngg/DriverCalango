//! Operações de arquivo usadas por quem roda elevado (worker) ou lê backups: nunca seguem
//! links simbólicos/junções, têm limite de tamanho e não ecoam conteúdo em mensagens de erro.
//!
//! Um processo privilegiado que segue um link plantado pelo usuário pode ser levado a
//! escrever/alterar ACL de arquivos do sistema (ataques de symlink/junção). Por isso toda
//! árvore manipulada aqui é percorrida com `symlink_metadata` e qualquer link é recusado.

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::backup::BackupFile;
use crate::error::{CoreError, Result};
use crate::validate::Sha256Digest;

pub(crate) fn io_error(path: &Path) -> impl FnOnce(io::Error) -> CoreError + '_ {
    move |source| CoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Link simbólico, junção ou outro reparse point.
pub fn is_link(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Abre para leitura **sem seguir** um link no último componente (`O_NOFOLLOW` no Unix,
/// `FILE_FLAG_OPEN_REPARSE_POINT` no Windows) e confere o que foi aberto: fecha a janela
/// entre "conferi que não é link" e "abri".
pub fn open_nofollow(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|err| {
        // ELOOP = o último componente era um link.
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return refuse_link(path);
        }
        io_error(path)(err)
    })?;
    let meta = file.metadata().map_err(io_error(path))?;
    if is_link(&meta) {
        return Err(refuse_link(path));
    }
    if !meta.is_file() {
        return Err(CoreError::Policy(format!(
            "{} não é um arquivo regular",
            path.display()
        )));
    }
    Ok(file)
}

/// Abre para escrita (criando ou truncando) **sem seguir** links/junções no último componente.
pub fn create_file_nofollow(path: &Path) -> Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && is_link(&meta)
    {
        return Err(refuse_link(path));
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return refuse_link(path);
        }
        io_error(path)(err)
    })?;
    let meta = file.metadata().map_err(io_error(path))?;
    if is_link(&meta) {
        return Err(refuse_link(path));
    }
    Ok(file)
}

/// Grava `bytes` em `path` sem seguir links simbólicos ou junções.
pub fn write_nofollow(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = create_file_nofollow(path)?;
    file.write_all(bytes).map_err(io_error(path))?;
    file.sync_all().map_err(io_error(path))?;
    Ok(())
}

fn refuse_link(path: &Path) -> CoreError {
    CoreError::Policy(format!(
        "{} é um link simbólico ou junção; por segurança o DriverCalango não o segue",
        path.display()
    ))
}

/// SHA-256 e tamanho, lendo em blocos (pacotes de driver passam de 1 GiB).
pub fn sha256_file(path: &Path) -> Result<(Sha256Digest, u64)> {
    use sha2::{Digest, Sha256};
    let mut file = open_nofollow(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer).map_err(io_error(path))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&hasher.finalize());
    Ok((Sha256Digest::from_bytes(bytes), total))
}

/// Lê um arquivo regular (não link) de até `max` bytes, abrindo primeiro sem seguir links
/// para eliminar a janela TOCTOU entre inspeção e abertura (e com `O_NONBLOCK` no Unix para
/// não travar se um invasor trocar o caminho por um FIFO).
pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return refuse_link(path);
        }
        io_error(path)(err)
    })?;
    let meta = file.metadata().map_err(io_error(path))?;
    if is_link(&meta) {
        return Err(refuse_link(path));
    }
    if !meta.is_file() {
        return Err(CoreError::Policy(format!(
            "{} não é um arquivo comum",
            path.display()
        )));
    }
    if meta.len() > max {
        return Err(CoreError::Policy(format!(
            "{} tem {} bytes (máximo {max})",
            path.display(),
            meta.len()
        )));
    }
    let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(io_error(path))?;
    if data.len() as u64 > max {
        return Err(CoreError::Policy(format!(
            "{} cresceu durante a leitura",
            path.display()
        )));
    }
    Ok(data)
}

/// Garante que `path` exista como diretório do usuário sem seguir links nem alterar permissões
/// de diretórios pré-existentes (evita `chmod 0755` em `/tmp`, `$HOME` ou pendrives FAT32/exFAT).
pub fn ensure_user_dir_nolink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_link(&meta) {
                return Err(refuse_link(path));
            }
            if !meta.is_dir() {
                return Err(CoreError::Policy(format!(
                    "{} já existe e não é uma pasta",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(io_error(path))?;
            let meta = fs::symlink_metadata(path).map_err(io_error(path))?;
            if is_link(&meta) || !meta.is_dir() {
                return Err(refuse_link(path));
            }
            Ok(())
        }
        Err(err) => Err(io_error(path)(err)),
    }
}

/// Cria `path` (e os pais) e confere que o resultado é um diretório de verdade.
/// No Unix cria diretamente com modo 0700 (`private`) ou 0755 via `DirBuilderExt::mode`
/// (sem janela permissiva antes de `chmod`). Uso exclusivo para pastas protegidas do worker.
pub fn create_dir_checked(path: &Path, private: bool) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if is_link(&meta) || !meta.is_dir() {
            return Err(refuse_link(path));
        }
        return set_dir_mode(path, private);
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(if private { 0o700 } else { 0o755 });
    }
    builder.create(path).map_err(io_error(path))?;
    let meta = fs::symlink_metadata(path).map_err(io_error(path))?;
    if is_link(&meta) || !meta.is_dir() {
        return Err(refuse_link(path));
    }
    set_dir_mode(path, private)
}

#[cfg(unix)]
fn set_dir_mode(path: &Path, private: bool) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if private { 0o700 } else { 0o755 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io_error(path))
}

#[cfg(not(unix))]
fn set_dir_mode(_path: &Path, _private: bool) -> Result<()> {
    Ok(())
}

/// Recusa se houver qualquer link/junção dentro de `root` (inclusive o próprio `root`).
/// `root` inexistente é aceito (nada a conferir).
pub fn ensure_no_links(root: &Path) -> Result<()> {
    let mut pending = vec![root.to_path_buf()];
    let mut visited = 0_usize;
    while let Some(dir) = pending.pop() {
        let meta = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(io_error(&dir)(err)),
        };
        if is_link(&meta) {
            return Err(refuse_link(&dir));
        }
        if !meta.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&dir).map_err(io_error(&dir))? {
            let entry = entry.map_err(io_error(&dir))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).map_err(io_error(&path))?;
            if is_link(&meta) {
                return Err(refuse_link(&path));
            }
            visited += 1;
            if visited > 1_000_000 {
                return Err(CoreError::Policy(format!(
                    "{} tem arquivos demais",
                    root.display()
                )));
            }
            if meta.is_dir() {
                pending.push(path);
            }
        }
    }
    Ok(())
}

/// Arquivos (recursivo) de `dir`, com SHA-256 e caminho relativo a `base`, em ordem.
pub fn hashed_files(dir: &Path, base: &Path) -> Result<Vec<BackupFile>> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&current)
            .map_err(io_error(&current))?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<io::Result<_>>()
            .map_err(io_error(&current))?;
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).map_err(io_error(&path))?;
            if is_link(&meta) {
                return Err(refuse_link(&path));
            }
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                let (sha256, size) = sha256_file(&path)?;
                let stripped = path
                    .strip_prefix(base)
                    .map_err(|_| CoreError::Policy(format!("{} fora do backup", path.display())))?;
                // Sempre `/`: o manifesto é o mesmo em qualquer SO e só aceita componentes normais.
                let mut segments = Vec::new();
                for comp in stripped.components() {
                    match comp {
                        std::path::Component::Normal(seg) => {
                            segments.push(seg.to_string_lossy().into_owned());
                        }
                        _ => {
                            return Err(CoreError::Policy(format!(
                                "caminho inválido no backup: {}",
                                stripped.display()
                            )));
                        }
                    }
                }
                let relative = PathBuf::from(segments.join("/"));
                files.push(BackupFile {
                    path: relative,
                    sha256,
                    size,
                });
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Limites de [`copy_tree`].
#[derive(Debug, Clone, Copy)]
pub struct CopyLimits {
    pub max_bytes: u64,
    pub max_files: usize,
}

impl Default for CopyLimits {
    fn default() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024 * 1024,
            max_files: 20_000,
        }
    }
}

/// Copia a árvore `from` para `to` (que é recriado do zero), sem seguir links e com limites.
/// Devolve o total de bytes copiados.
pub fn copy_tree(from: &Path, to: &Path, limits: CopyLimits) -> Result<u64> {
    let meta = fs::symlink_metadata(from).map_err(io_error(from))?;
    if is_link(&meta) || !meta.is_dir() {
        return Err(refuse_link(from));
    }
    remove_tree(to)?;
    let mut pending = vec![(from.to_path_buf(), to.to_path_buf())];
    let (mut bytes, mut count) = (0_u64, 0_usize);
    while let Some((source_dir, dest_dir)) = pending.pop() {
        create_dir_checked(&dest_dir, true)?;
        for entry in fs::read_dir(&source_dir).map_err(io_error(&source_dir))? {
            let entry = entry.map_err(io_error(&source_dir))?;
            let source = entry.path();
            let dest = dest_dir.join(entry.file_name());
            let meta = fs::symlink_metadata(&source).map_err(io_error(&source))?;
            if is_link(&meta) {
                return Err(refuse_link(&source));
            }
            count += 1;
            if count > limits.max_files {
                return Err(CoreError::Policy(format!(
                    "{} tem mais de {} arquivos; coloque cada pacote de driver numa pasta própria",
                    from.display(),
                    limits.max_files
                )));
            }
            if meta.is_dir() {
                pending.push((source, dest));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let remaining = limits.max_bytes.saturating_sub(bytes);
            if meta.len() > remaining {
                return Err(CoreError::Policy(format!(
                    "{} passa de {} bytes; coloque cada pacote de driver numa pasta própria",
                    from.display(),
                    limits.max_bytes
                )));
            }
            let input = open_nofollow(&source)?;
            let mut output = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
                .map_err(io_error(&dest))?;
            let copied = io::copy(&mut input.take(remaining.saturating_add(1)), &mut output)
                .map_err(io_error(&dest))?;
            if copied > remaining {
                return Err(CoreError::Policy(format!(
                    "{} cresceu além de {} bytes durante a cópia",
                    from.display(),
                    limits.max_bytes
                )));
            }
            bytes = bytes.saturating_add(copied);
            output.sync_all().map_err(io_error(&dest))?;
        }
    }
    Ok(bytes)
}

/// Remove uma árvore sem seguir links (`remove_dir_all` do std já não segue; a conferência
/// do próprio `path` evita apagar o destino de um link no topo).
pub fn remove_tree(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_error(path)(err)),
        Ok(meta) if is_link(&meta) => Err(refuse_link(path)),
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path).map_err(io_error(path)),
        Ok(_) => fs::remove_file(path).map_err(io_error(path)),
    }
}

/// Grava `data` num arquivo novo (falha se já existir) e faz `fsync`.
pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_error(path))?;
    file.write_all(data).map_err(io_error(path))?;
    file.sync_all().map_err(io_error(path))
}

/// Grava atomicamente (temporário único + rename + sync_dir) — usado para relatórios e configs.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    if let Ok(meta) = fs::symlink_metadata(path)
        && is_link(&meta)
    {
        return Err(refuse_link(path));
    }
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp_name = format!(".{name}.{pid}.{seq}.tmp");
    let tmp = path
        .parent()
        .map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));
    remove_tree(&tmp)?;
    if let Err(err) = write_new(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_error(path)(err));
    }
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

/// `fsync` de um diretório (Unix), para que um rename sobreviva a queda de energia.
pub fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = File::open(path) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_copies_without_following_links() {
        let tmp = tempfile::tempdir().unwrap();
        let pkg = tmp.path().join("pkg");
        fs::create_dir_all(pkg.join("x64")).unwrap();
        fs::write(pkg.join("drv.inf"), b"[Version]\n").unwrap();
        fs::write(pkg.join("x64").join("drv.sys"), b"MZ").unwrap();

        let copied = copy_tree(&pkg, &tmp.path().join("copy"), CopyLimits::default()).unwrap();
        assert_eq!(copied, 12);
        let files = hashed_files(&tmp.path().join("copy"), tmp.path()).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|f| f.path.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names, ["copy/drv.inf", "copy/x64/drv.sys"]);
        assert_eq!(files[1].sha256, Sha256Digest::of(b"MZ"));

        let limited = copy_tree(
            &pkg,
            &tmp.path().join("copy2"),
            CopyLimits {
                max_bytes: 5,
                max_files: 10,
            },
        );
        assert!(limited.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused_everywhere() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("evil")).unwrap();
        assert!(ensure_no_links(&root).is_err());
        assert!(hashed_files(&root, &root).is_err());
        assert!(copy_tree(&root, &tmp.path().join("c"), CopyLimits::default()).is_err());
        assert!(read_limited(&root.join("evil"), 10).is_err());
        assert!(create_dir_checked(&root.join("evil"), true).is_err());
        assert!(remove_tree(&root.join("evil")).is_err());
        // O alvo do link continua intacto.
        assert!(Path::new("/etc").is_dir());
    }

    #[test]
    fn read_limited_enforces_size() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("plan.json");
        fs::write(&file, b"0123456789").unwrap();
        assert_eq!(read_limited(&file, 10).unwrap().len(), 10);
        assert!(read_limited(&file, 9).is_err());
    }
}
