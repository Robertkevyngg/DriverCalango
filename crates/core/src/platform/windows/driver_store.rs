//! Listagem segura de pacotes `oemNN.inf` publicados no Windows Driver Store.
//!
//! Identifica pacotes fora de uso e, em especial, versões antigas **substituídas**
//! (`superseded = true`: existe outro `oemMM.inf` com o mesmo `.inf` original atualmente
//! em uso). A remoção nunca usa `/force` nem `/uninstall`, e sempre faz backup antes.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use serde::Deserialize;

use super::powershell::{self, list};
use crate::error::{CoreError, Result};
use crate::exec::CommandRunner;
use crate::fsutil;
use crate::inf;
use crate::model::DriverStorePackage;
use crate::progress::OpContext;
use crate::validate::OemInf;

pub(super) const KEY: &str = "win.driver-store";

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct DriverStoreData {
    #[serde(deserialize_with = "list")]
    packages: Vec<RawPackage>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RawPackage {
    published_name: Option<String>,
    original_name: Option<String>,
    size_bytes: Option<u64>,
    in_use: bool,
    dch_extension: bool,
    disconnected: bool,
}

/// Consulta o Windows Driver Store sem privilégios via `driver_store.ps1`.
pub(super) async fn list_packages(
    runner: &dyn CommandRunner,
    ctx: &OpContext,
) -> Result<Vec<DriverStorePackage>> {
    let spec = powershell::read_only(
        KEY,
        &powershell::DRIVER_STORE,
        "Listar pacotes de driver de terceiro no Driver Store",
        &serde_json::Value::Null,
    )
    .timeout(std::time::Duration::from_secs(120));
    let output = runner.run(&spec, ctx).await?;
    let envelope = powershell::parse_envelope::<DriverStoreData>(&spec, &output)?;
    let packages = envelope.data.map(|d| d.packages).unwrap_or_default();
    if !envelope.ok && packages.is_empty() {
        let message = envelope.errors.first().map_or_else(
            || "falha ao consultar Driver Store".into(),
            |e| e.message.clone(),
        );
        return Err(CoreError::Tool {
            origin: "DriverStore",
            message,
        });
    }
    Ok(build_packages(packages, true))
}

fn build_packages(raw: Vec<RawPackage>, enrich_inf: bool) -> Vec<DriverStorePackage> {
    let active_originals: BTreeSet<String> = raw
        .iter()
        .filter(|p| p.in_use)
        .filter_map(|p| p.original_name.as_deref())
        .map(str::to_ascii_lowercase)
        .collect();

    let windows_inf_dir = enrich_inf.then(|| {
        std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("windir"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
            .join("INF")
    });

    let mut out = Vec::new();
    for item in raw {
        let Some(published_name) = item.published_name else {
            continue;
        };
        if OemInf::from_str(&published_name).is_err() {
            continue;
        }
        let superseded = !item.in_use
            && !item.dch_extension
            && !item.disconnected
            && item
                .original_name
                .as_deref()
                .is_some_and(|orig| active_originals.contains(&orig.to_ascii_lowercase()));

        let (mut provider, mut version, mut date) = (None, None, None);
        if cfg!(windows)
            && let Some(inf_dir) = &windows_inf_dir
        {
            let inf_path = inf_dir.join(&published_name);
            if let Ok(bytes) = fsutil::read_limited(&inf_path, 4 * 1024 * 1024) {
                let parsed = inf::parse(&bytes);
                provider = parsed.provider();
                if let Some(dv) = parsed.driver_ver() {
                    version = dv.version;
                    date = dv.date;
                }
            }
        }

        out.push(DriverStorePackage {
            published_name: published_name.to_ascii_lowercase(),
            original_name: item.original_name,
            provider,
            version,
            date,
            size_bytes: item.size_bytes.unwrap_or(0),
            in_use: item.in_use || item.dch_extension,
            superseded,
            dch_extension: item.dch_extension,
            disconnected: item.disconnected,
        });
    }

    // Mais seguros para remover (obsoletos substituídos) primeiro; periféricos desconectados
    // e drivers ativos por último.
    out.sort_by(|a, b| {
        b.superseded
            .cmp(&a.superseded)
            .then_with(|| a.in_use.cmp(&b.in_use))
            .then_with(|| a.disconnected.cmp(&b.disconnected))
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.published_name.cmp(&b.published_name))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeResponse, FakeRunner};

    #[tokio::test]
    async fn identifies_superseded_and_unused_driver_store_packages() {
        let json = r#"{
            "schema": 1,
            "ok": true,
            "data": {
                "packages": [
                    {"publishedName": "oem42.inf", "originalName": "nv_dispig.inf", "sizeBytes": 800000000, "inUse": true},
                    {"publishedName": "oem12.inf", "originalName": "nv_dispig.inf", "sizeBytes": 750000000, "inUse": false},
                    {"publishedName": "oem99.inf", "originalName": "oldprinter.inf", "sizeBytes": 5000000, "inUse": false},
                    {"publishedName": "not-an-oem.inf", "originalName": "x.inf", "sizeBytes": 100, "inUse": false}
                ]
            },
            "errors": []
        }"#;
        let runner = FakeRunner::new().on(KEY, FakeResponse::ok(json));
        let list = list_packages(&runner, &OpContext::detached())
            .await
            .unwrap();
        assert_eq!(
            list.len(),
            3,
            "entradas inválidas fora de oemNN.inf são ignoradas"
        );
        assert_eq!(list[0].published_name, "oem12.inf");
        assert!(list[0].superseded);
        assert!(!list[0].in_use);
        assert_eq!(list[1].published_name, "oem99.inf");
        assert!(!list[1].superseded);
        assert!(!list[1].in_use);
        assert_eq!(list[2].published_name, "oem42.inf");
        assert!(list[2].in_use);
        assert!(!list[2].superseded);
    }
}
