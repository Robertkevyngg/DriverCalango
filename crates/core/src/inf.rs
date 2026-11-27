//! Leitura de arquivos `.inf` de driver do Windows — só texto, nada é executado.
//!
//! Usado (1) pela fonte "pasta local de drivers", para saber a que hardware um pacote se
//! aplica e qual a versão dele, e (2) pelo worker, para descrever no manifesto do backup o
//! pacote exportado (fornecedor, versão, data).
//!
//! Formato: seções `[Nome]`, linhas `chave = valor1, valor2`, comentários com `;`, continuação
//! com `\` no fim da linha e tokens `%chave%` resolvidos em `[Strings]`. Arquivos reais vêm
//! em UTF-16LE (com ou sem BOM), UTF-8 ou ANSI.

use std::cmp::Ordering;
use std::collections::HashMap;

use jiff::civil::Date;

/// Arquitetura usada para escolher as seções decoradas (`Models.NTamd64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfArch {
    Amd64,
    Arm64,
    X86,
}

impl InfArch {
    /// A partir de `std::env::consts::ARCH` ou do `arch` do relatório (`x86_64`, `AMD64`…).
    pub fn from_arch(arch: &str) -> Self {
        match arch.to_ascii_lowercase().as_str() {
            "aarch64" | "arm64" => Self::Arm64,
            "x86" | "i686" | "i386" => Self::X86,
            _ => Self::Amd64,
        }
    }

    const fn decoration(self) -> &'static str {
        match self {
            Self::Amd64 => "ntamd64",
            Self::Arm64 => "ntarm64",
            Self::X86 => "ntx86",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    key: Option<String>,
    values: Vec<String>,
}

#[derive(Debug, Clone)]
struct Section {
    name: String,
    lines: Vec<Line>,
}

/// Um dispositivo declarado no `.inf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfModel {
    pub description: String,
    pub install_section: String,
    /// Hardware IDs e Compatible IDs, como escritos (comparar sem diferenciar maiúsculas).
    pub hardware_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverVer {
    pub date: Option<Date>,
    pub version: Option<String>,
}

#[derive(Debug, Clone)]
pub struct InfFile {
    sections: Vec<Section>,
    strings: HashMap<String, String>,
}

/// Decodifica: BOM UTF-16LE/BE/UTF-8; sem BOM, detecta UTF-16LE por zeros nas posições
/// ímpares; senão UTF-8, e por fim Latin-1 (cada byte vira um caractere).
pub fn decode(bytes: &[u8]) -> String {
    let utf16 = |data: &[u8], little: bool| {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|pair| {
                if little {
                    u16::from_le_bytes([pair[0], pair[1]])
                } else {
                    u16::from_be_bytes([pair[0], pair[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    let sample = &bytes[..bytes.len().min(512)];
    let odd_zeros = sample
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|b| **b == 0)
        .count();
    if sample.len() >= 4 && odd_zeros * 2 >= sample.len() / 2 {
        return utf16(bytes, true);
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

/// Remove o comentário (`;` fora de aspas).
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (index, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ';' if !quoted => return &line[..index],
            _ => {}
        }
    }
    line
}

/// Divide por vírgulas fora de aspas; tira espaços e aspas (`""` vira `"`).
fn split_values(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => values.push(std::mem::take(&mut current).trim().to_owned()),
            _ => current.push(c),
        }
    }
    values.push(current.trim().to_owned());
    if values.len() == 1 && values[0].is_empty() {
        values.clear();
    }
    values
}

/// Posição do primeiro `=` fora de aspas.
fn find_equals(text: &str) -> Option<usize> {
    let mut quoted = false;
    for (index, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '=' if !quoted => return Some(index),
            _ => {}
        }
    }
    None
}

pub fn parse(bytes: &[u8]) -> InfFile {
    let text = decode(bytes);
    let mut sections: Vec<Section> = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim_end();
        if let Some(stripped) = line.strip_suffix('\\') {
            pending.push_str(stripped);
            continue;
        }
        pending.push_str(line);
        let line = std::mem::take(&mut pending);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sections.push(Section {
                name: name.trim().to_owned(),
                lines: Vec::new(),
            });
            continue;
        }
        let Some(section) = sections.last_mut() else {
            continue;
        };
        let parsed = match find_equals(line) {
            Some(eq) => Line {
                key: Some(line[..eq].trim().trim_matches('"').to_owned()),
                values: split_values(&line[eq + 1..]),
            },
            None => Line {
                key: None,
                values: split_values(line),
            },
        };
        section.lines.push(parsed);
    }

    // [Strings] genérico primeiro; as seções localizadas ([Strings.0416]) só preenchem o que faltar.
    let mut strings = HashMap::new();
    let mut ordered: Vec<&Section> = sections
        .iter()
        .filter(|s| {
            let lower = s.name.to_ascii_lowercase();
            lower == "strings" || lower.starts_with("strings.")
        })
        .collect();
    ordered.sort_by_key(|s| !s.name.eq_ignore_ascii_case("strings"));
    for section in ordered {
        for line in &section.lines {
            if let (Some(key), Some(value)) = (&line.key, line.values.first()) {
                strings
                    .entry(key.to_ascii_lowercase())
                    .or_insert_with(|| value.clone());
            }
        }
    }
    InfFile { sections, strings }
}

impl InfFile {
    fn section(&self, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
    }

    /// Substitui `%chave%` pelos valores de `[Strings]` (`%%` = `%`).
    pub fn resolve(&self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let Some(end) = after.find('%') else {
                out.push_str(&rest[start..]);
                return out;
            };
            let key = &after[..end];
            if key.is_empty() {
                out.push('%');
            } else if let Some(value) = self.strings.get(&key.to_ascii_lowercase()) {
                out.push_str(value);
            } else {
                out.push_str(&rest[start..start + end + 2]);
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }

    /// Valor (resolvido) de uma chave de `[Version]`.
    pub fn version_value(&self, key: &str) -> Option<String> {
        self.section("Version")?
            .lines
            .iter()
            .find(|l| {
                l.key
                    .as_deref()
                    .is_some_and(|k| k.eq_ignore_ascii_case(key))
            })
            .and_then(|l| l.values.first())
            .map(|v| self.resolve(v))
            .filter(|v| !v.is_empty())
    }

    pub fn provider(&self) -> Option<String> {
        self.version_value("Provider")
    }

    pub fn class(&self) -> Option<String> {
        self.version_value("Class")
    }

    /// `DriverVer = mm/dd/aaaa[,versão]`.
    pub fn driver_ver(&self) -> Option<DriverVer> {
        let line = self.section("Version")?.lines.iter().find(|l| {
            l.key
                .as_deref()
                .is_some_and(|k| k.eq_ignore_ascii_case("DriverVer"))
        })?;
        let date = line
            .values
            .first()
            .and_then(|d| parse_inf_date(&self.resolve(d)));
        let version = line
            .values
            .get(1)
            .map(|v| self.resolve(v))
            .filter(|v| !v.is_empty());
        Some(DriverVer { date, version })
    }

    /// `CatalogFile.NTamd64` (e variações com versão de SO como `CatalogFile.NTamd64.10.0`)
    /// têm prioridade sobre `CatalogFile.NT` e `CatalogFile`.
    pub fn catalog_file(&self, arch: InfArch) -> Option<String> {
        let decorated = format!("catalogfile.{}", arch.decoration());
        let decorated_prefix = format!("{decorated}.");
        self.version_value(&decorated)
            .or_else(|| {
                self.section("Version")?
                    .lines
                    .iter()
                    .find(|l| {
                        l.key
                            .as_deref()
                            .is_some_and(|k| k.to_ascii_lowercase().starts_with(&decorated_prefix))
                    })
                    .and_then(|l| l.values.first())
                    .map(|v| self.resolve(v))
                    .filter(|v| !v.is_empty())
            })
            .or_else(|| self.version_value("CatalogFile.NT"))
            .or_else(|| self.version_value("CatalogFile"))
    }

    /// Dispositivos das seções de modelos referenciadas em `[Manufacturer]` que valem para
    /// `arch` (seção base, `.NT` e `.NT<arch>[.versão…]`).
    pub fn models(&self, arch: InfArch) -> Vec<InfModel> {
        let Some(manufacturer) = self.section("Manufacturer") else {
            return Vec::new();
        };
        let mut models = Vec::new();
        for line in &manufacturer.lines {
            let Some(base) = line.values.first().map(|v| self.resolve(v)) else {
                continue;
            };
            let decorations: Vec<String> = line.values[1..]
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect();
            for section in &self.sections {
                let lower = section.name.to_ascii_lowercase();
                let Some(rest) = lower.strip_prefix(&base.to_ascii_lowercase()) else {
                    continue;
                };
                let applies = if rest.is_empty() {
                    true
                } else if let Some(decoration) = rest.strip_prefix('.') {
                    let wanted = arch.decoration();
                    (decoration == "nt" || decoration.starts_with(wanted))
                        && (decorations.is_empty()
                            || decorations.iter().any(|d| decoration == d || d == "nt"))
                } else {
                    false
                };
                if !applies {
                    continue;
                }
                for model in &section.lines {
                    let (Some(key), [install, ids @ ..]) = (&model.key, model.values.as_slice())
                    else {
                        continue;
                    };
                    let hardware_ids: Vec<String> = ids
                        .iter()
                        .filter(|id| !id.is_empty())
                        .map(|id| self.resolve(id))
                        .collect();
                    if hardware_ids.is_empty() {
                        continue;
                    }
                    models.push(InfModel {
                        description: self.resolve(key),
                        install_section: install.clone(),
                        hardware_ids,
                    });
                }
            }
        }
        models
    }
}

/// `mm/dd/aaaa` ou `mm-dd-aaaa`.
fn parse_inf_date(text: &str) -> Option<Date> {
    let mut parts = text.trim().split(['/', '-']);
    let month: i8 = parts.next()?.trim().parse().ok()?;
    let day: i8 = parts.next()?.trim().parse().ok()?;
    let year: i16 = parts.next()?.trim().parse().ok()?;
    Date::new(year, month, day).ok()
}

/// Versões de driver do Windows (`31.0.15.5222`): comparação numérica parte a parte.
/// `None` se alguma parte não for número.
pub fn compare_driver_versions(a: &str, b: &str) -> Option<Ordering> {
    let parse = |v: &str| -> Option<Vec<u64>> {
        v.trim().split('.').map(|p| p.trim().parse().ok()).collect()
    };
    let (mut a, mut b) = (parse(a)?, parse(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"; Driver de exemplo
[Version]
Signature   = "$WINDOWS NT$"
Class       = Net
ClassGuid   = {4d36e972-e325-11ce-bfc1-08002be10318}
Provider    = %Intel%
CatalogFile = netwtw10.cat
CatalogFile.NTarm64 = netwtw10a.cat
DriverVer   = 05/14/2024,23.60.0.10 ; comentário

[Manufacturer]
%Intel% = Intel, NTamd64.10.0...16299, NTarm64

[Intel.NTamd64.10.0...16299]
%Wifi.Desc% = Install_AX201, PCI\VEN_8086&DEV_A0F0&SUBSYS_00748086, \
              PCI\VEN_8086&DEV_A0F0
%Other% = Install_Other, PCI\VEN_8086&DEV_2723

[Intel.NTarm64]
%Wifi.Desc% = Install_ARM, PCI\VEN_8086&DEV_ARM0

[Strings]
Intel     = "Intel Corporation"
Wifi.Desc = "Intel(R) Wi-Fi 6 AX201 160MHz"
Other     = "Wi-Fi ""6"" AX200"

[Strings.0416]
Wifi.Desc = "Wi-Fi Intel (pt-BR)"
"#;

    #[test]
    fn reads_version_section_and_strings() {
        let inf = parse(SAMPLE.as_bytes());
        assert_eq!(inf.provider().as_deref(), Some("Intel Corporation"));
        assert_eq!(inf.class().as_deref(), Some("Net"));
        let ver = inf.driver_ver().unwrap();
        assert_eq!(ver.version.as_deref(), Some("23.60.0.10"));
        assert_eq!(ver.date, Some(Date::new(2024, 5, 14).unwrap()));
        assert_eq!(
            inf.catalog_file(InfArch::Amd64).as_deref(),
            Some("netwtw10.cat")
        );
        assert_eq!(
            inf.catalog_file(InfArch::Arm64).as_deref(),
            Some("netwtw10a.cat")
        );
    }

    #[test]
    fn models_follow_manufacturer_decorations_and_continuations() {
        let inf = parse(SAMPLE.as_bytes());
        let models = inf.models(InfArch::Amd64);
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].description, "Intel(R) Wi-Fi 6 AX201 160MHz");
        assert_eq!(
            models[0].hardware_ids,
            [
                r"PCI\VEN_8086&DEV_A0F0&SUBSYS_00748086",
                r"PCI\VEN_8086&DEV_A0F0"
            ]
        );
        assert_eq!(models[1].description, r#"Wi-Fi "6" AX200"#);
        let arm = inf.models(InfArch::Arm64);
        assert_eq!(arm.len(), 1);
        assert_eq!(arm[0].hardware_ids, [r"PCI\VEN_8086&DEV_ARM0"]);
    }

    #[test]
    fn decodes_utf16_with_and_without_bom() {
        let utf16: Vec<u8> = SAMPLE.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let with_bom: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain(utf16.iter().copied())
            .collect();
        for bytes in [with_bom, utf16] {
            assert_eq!(
                parse(&bytes).provider().as_deref(),
                Some("Intel Corporation")
            );
        }
        // ANSI (Latin-1) não quebra a leitura.
        let ansi = b"[Version]\nProvider=\"Fabricante \xe9\"\n";
        assert_eq!(parse(ansi).provider().as_deref(), Some("Fabricante é"));
    }

    #[test]
    fn compares_windows_driver_versions_numerically() {
        assert_eq!(
            compare_driver_versions("31.0.15.5222", "31.0.15.900"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("10.0", "10.0.0.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(compare_driver_versions("1.2a", "1.3"), None);
    }
}
