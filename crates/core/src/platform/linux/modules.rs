//! Módulos do kernel: `/proc/modules`, `/sys/module/<m>/` e `modinfo`.

use std::path::{Path, PathBuf};

use super::fs::{HostFs, read_trimmed};
use crate::exec::{CommandSpec, Tool};
use crate::model::KernelModule;

pub(super) const MODINFO_KEY: &str = "linux.modinfo";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProcModule {
    pub name: String,
    pub used_by: Vec<String>,
    /// Flags de "taint" entre parênteses: `O` fora da árvore, `P` proprietário,
    /// `E` sem assinatura, `C` staging, `F` forçado.
    pub taints: String,
}

/// `nome tamanho refs usado_por estado endereço (taints)`.
pub(super) fn parse_proc_modules(text: &str) -> Vec<ProcModule> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?.to_owned();
            let _size = fields.next()?;
            let _refs = fields.next()?;
            let used_by = fields
                .next()
                .filter(|deps| *deps != "-")
                .map(|deps| {
                    deps.split(',')
                        .filter(|d| !d.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let taints = fields
                .find_map(|f| f.strip_prefix('(').and_then(|t| t.strip_suffix(')')))
                .unwrap_or_default()
                .to_owned();
            Some(ProcModule {
                name,
                used_by,
                taints,
            })
        })
        .collect()
}

/// Módulos carregados, com versão/srcversion do sysfs. Erro = kernel sem suporte a módulos.
pub(super) fn read_loaded(fs: &dyn HostFs) -> std::io::Result<Vec<KernelModule>> {
    let text = fs.read_to_string(Path::new("/proc/modules"))?;
    Ok(parse_proc_modules(&text)
        .into_iter()
        .map(|m| {
            let dir = Path::new("/sys/module").join(&m.name);
            KernelModule {
                version: read_trimmed(fs, &dir.join("version")),
                srcversion: read_trimmed(fs, &dir.join("srcversion")),
                signer: None,
                in_tree: Some(!m.taints.contains('O')),
                filename: None,
                used_by: m.used_by,
                name: m.name,
            }
        })
        .collect())
}

/// Nomes de módulo vêm do sysfs, mas ainda assim viram argumento: alfabeto restrito.
pub(super) fn is_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub(super) fn modinfo_spec(module: &str) -> CommandSpec {
    CommandSpec::read_only(
        MODINFO_KEY,
        Tool::Modinfo,
        format!("Ler informações do módulo {module} (modinfo)"),
    )
    .arg(module)
    .c_locale()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct ModInfo {
    pub filename: Option<String>,
    pub version: Option<String>,
    pub signer: Option<String>,
    pub intree: bool,
    pub srcversion: Option<String>,
}

/// `campo:   valor`; linhas iniciadas por espaço são continuação (assinatura) e são ignoradas.
pub(super) fn parse_modinfo(text: &str) -> ModInfo {
    let mut info = ModInfo::default();
    for line in text.lines() {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let value = (!value.is_empty()).then(|| value.to_owned());
        match key {
            "filename" => info.filename = value,
            "version" => info.version = value,
            "signer" => info.signer = value,
            "srcversion" => info.srcversion = value,
            "intree" => info.intree = value.as_deref() == Some("Y"),
            _ => {}
        }
    }
    info
}

/// Junta o `modinfo` ao módulo carregado.
pub(super) fn merge_modinfo(module: &mut KernelModule, info: ModInfo) {
    if module.version.is_none() {
        module.version = info.version;
    }
    if module.srcversion.is_none() {
        module.srcversion = info.srcversion;
    }
    module.signer = info.signer;
    module.filename = info
        .filename
        .filter(|f| f != "(builtin)")
        .map(PathBuf::from);
    if info.intree {
        module.in_tree = Some(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_MODULES: &str = "\
nvidia_drm 77824 4 - Live 0x0000000000000000 (POE)
nvidia 54255616 72 nvidia_uvm,nvidia_modeset, Live 0x0000000000000000 (POE)
iwlmvm 593920 0 - Live 0x0000000000000000
mac80211 1720320 1 iwlmvm, Live 0x0000000000000000
";

    #[test]
    fn parses_proc_modules_with_taints() {
        let mods = parse_proc_modules(PROC_MODULES);
        assert_eq!(mods.len(), 4);
        assert_eq!(mods[0].taints, "POE");
        assert_eq!(mods[1].used_by, ["nvidia_uvm", "nvidia_modeset"]);
        assert!(mods[2].used_by.is_empty());
        assert_eq!(mods[3].taints, "");
    }

    #[test]
    fn parses_modinfo_and_skips_signature_continuation() {
        let text = "filename:       /lib/modules/6.8.0-45-generic/kernel/drivers/net/wireless/intel/iwlwifi/iwlwifi.ko.zst\n\
license:        GPL\n\
srcversion:     8B6F2E1E4F6B1D3D5F2A1C9\n\
intree:         Y\n\
name:           iwlwifi\n\
signer:         Build time autogenerated kernel key\n\
sig_key:        3D:1F:22\n\
signature:      30:65:02:31\n\
\t\t00:AB:CD\n";
        let info = parse_modinfo(text);
        assert!(info.intree);
        assert_eq!(
            info.signer.as_deref(),
            Some("Build time autogenerated kernel key")
        );
        assert!(info.filename.unwrap().ends_with("iwlwifi.ko.zst"));
        assert_eq!(info.version, None);
    }

    #[test]
    fn module_names_are_restricted() {
        assert!(is_module_name("snd_hda_intel"));
        assert!(!is_module_name("-oDebug"));
        assert!(!is_module_name("a b"));
    }
}
