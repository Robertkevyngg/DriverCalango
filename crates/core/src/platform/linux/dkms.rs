//! `dkms status`: módulos fora da árvore compilados localmente.

use crate::exec::{CommandSpec, Tool};

pub(super) const KEY: &str = "linux.dkms-status";

pub(super) fn spec() -> CommandSpec {
    CommandSpec::read_only(KEY, Tool::Dkms, "Ler módulos DKMS (dkms status)")
        .arg("status")
        .c_locale()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DkmsEntry {
    pub module: String,
    pub version: String,
    pub kernel: Option<String>,
    pub arch: Option<String>,
    /// `installed`, `built`, `added`… (primeira palavra do estado).
    pub state: String,
}

/// Aceita os dois formatos:
/// - DKMS ≥ 3: `nvidia/550.90.07, 6.8.0-45-generic, x86_64: installed`
/// - antigo:   `nvidia, 550.90.07, 6.8.0-45-generic, x86_64: installed`
pub(super) fn parse(text: &str) -> Vec<DkmsEntry> {
    text.lines()
        .filter_map(|line| {
            let (left, state) = line.trim().split_once(": ")?;
            let parts: Vec<&str> = left.split(", ").map(str::trim).collect();
            let (module, version, rest) = match parts.first()?.split_once('/') {
                Some((module, version)) => (module, version, &parts[1..]),
                None => (
                    *parts.first()?,
                    *parts.get(1)?,
                    parts.get(2..).unwrap_or(&[]),
                ),
            };
            Some(DkmsEntry {
                module: module.to_owned(),
                version: version.to_owned(),
                kernel: rest.first().map(|s| (*s).to_owned()),
                arch: rest.get(1).map(|s| (*s).to_owned()),
                state: state
                    .split_whitespace()
                    .next()?
                    .trim_end_matches(',')
                    .to_owned(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_formats() {
        let text = "nvidia/550.90.07, 6.8.0-45-generic, x86_64: installed\n\
v4l2loopback, 0.12.7, 6.8.0-45-generic, x86_64: built\n\
virtualbox/7.0.16: added\n\
nvidia/550.90.07, 6.8.0-40-generic, x86_64: installed (WARNING! Diff between built and installed module!)\n";
        let entries = parse(text);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].module, "nvidia");
        assert_eq!(entries[0].kernel.as_deref(), Some("6.8.0-45-generic"));
        assert_eq!(entries[1].module, "v4l2loopback");
        assert_eq!(entries[1].version, "0.12.7");
        assert_eq!(entries[1].state, "built");
        assert_eq!(entries[2].kernel, None);
        assert_eq!(entries[3].state, "installed");
    }
}
