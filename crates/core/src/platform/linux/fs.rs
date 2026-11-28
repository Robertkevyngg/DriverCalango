//! Leitura do sistema de arquivos do host (`/sys`, `/proc`, `/etc`) atrás de uma trait,
//! para que os testes usem uma árvore falsa em JSON — symlinks do sysfs não sobrevivem a um
//! checkout no Windows, e os testes precisam rodar nos dois sistemas.

#[cfg(any(test, feature = "testing"))]
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

pub trait HostFs: Send + Sync + fmt::Debug {
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    /// Leitura bruta (ex.: variáveis UEFI em `/sys/firmware/efi/efivars`).
    fn read_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.read_to_string(path).map(String::into_bytes)
    }
    /// Verifica existência de arquivo ou diretório sem ler o conteúdo.
    fn exists(&self, path: &Path) -> bool {
        self.read_bytes(path).is_ok() || self.list_dir(path).is_ok() || self.read_link(path).is_ok()
    }
    /// Nomes das entradas de um diretório, em ordem.
    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>>;
    /// Destino de um link simbólico.
    fn read_link(&self, path: &Path) -> io::Result<PathBuf>;
}

/// O sistema de arquivos de verdade.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl HostFs for RealFs {
    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn read_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        let mut names = std::fs::read_dir(path)?
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .collect::<Vec<_>>();
        names.sort();
        Ok(names)
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::read_link(path)
    }
}

/// Árvore falsa descrita em JSON:
/// `{"files": {"/sys/…/vendor": "0x8086\n"}, "links": {"/sys/…/driver": "../…/i915"}}`.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct FakeFs {
    #[serde(default)]
    files: BTreeMap<String, String>,
    #[serde(default)]
    links: BTreeMap<String, String>,
}

#[cfg(any(test, feature = "testing"))]
impl FakeFs {
    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        serde_json::from_str(json)
    }

    #[must_use]
    pub fn file(mut self, path: &str, content: &str) -> Self {
        self.files.insert(path.to_owned(), content.to_owned());
        self
    }

    /// Normaliza separadores: no Windows, `Path::join` usaria `\`.
    fn key(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    fn not_found(path: &Path) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} (FakeFs)", path.display()),
        )
    }
}

#[cfg(any(test, feature = "testing"))]
impl HostFs for FakeFs {
    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        self.files
            .get(&Self::key(path))
            .cloned()
            .ok_or_else(|| Self::not_found(path))
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        let prefix = format!("{}/", Self::key(path).trim_end_matches('/'));
        let names: BTreeSet<String> = self
            .files
            .keys()
            .chain(self.links.keys())
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter_map(|rest| rest.split('/').next())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        if names.is_empty() {
            return Err(Self::not_found(path));
        }
        Ok(names.into_iter().collect())
    }

    fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        self.links
            .get(&Self::key(path))
            .map(PathBuf::from)
            .ok_or_else(|| Self::not_found(path))
    }
}

/// Conteúdo de um arquivo sem espaços nas pontas; `None` se não existir ou estiver vazio.
pub(super) fn read_trimmed(fs: &dyn HostFs, path: &Path) -> Option<String> {
    let text = fs.read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Último componente do destino de um link (`../../bus/pci/drivers/i915` → `i915`).
pub(super) fn link_name(fs: &dyn HostFs, path: &Path) -> Option<String> {
    let target = fs.read_link(path).ok()?;
    let name = target.to_string_lossy().replace('\\', "/");
    name.rsplit('/')
        .find(|part| !part.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_fs_lists_children_and_follows_links() {
        let fs = FakeFs::from_json(
            r#"{"files": {"/sys/a/x/vendor": "0x8086\n", "/sys/a/y/vendor": "0x10de\n"},
                "links": {"/sys/a/x/driver": "../../drivers/i915"}}"#,
        )
        .unwrap();
        assert_eq!(fs.list_dir(Path::new("/sys/a")).unwrap(), ["x", "y"]);
        assert_eq!(
            read_trimmed(&fs, &Path::new("/sys/a").join("x").join("vendor")).as_deref(),
            Some("0x8086")
        );
        assert_eq!(
            link_name(&fs, Path::new("/sys/a/x/driver")).as_deref(),
            Some("i915")
        );
        assert!(link_name(&fs, Path::new("/sys/a/y/driver")).is_none());
    }
}
