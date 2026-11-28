fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/drivercalango.ico");
    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os != "windows") {
            return;
        }
        let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
            Ok(dir) => std::path::PathBuf::from(dir),
            Err(err) => panic!("CARGO_MANIFEST_DIR ausente: {err}"),
        };
        let ico = manifest_dir
            .join("..")
            .join("..")
            .join("packaging")
            .join("windows")
            .join("drivercalango.ico");
        assert!(
            ico.is_file(),
            "ícone Windows não encontrado em {}",
            ico.display()
        );
        let Some(ico_str) = ico.to_str() else {
            panic!("caminho do ícone não é UTF-8: {}", ico.display());
        };
        let mut res = winresource::WindowsResource::new();
        res.set_icon_with_id(ico_str, "1");
        res.set("ProductName", "DriverCalango");
        res.set(
            "FileDescription",
            "DriverCalango — Atualizador seguro de drivers, firmware e aplicativos",
        );
        if let Err(err) = res.compile() {
            panic!("falha ao embutir ícone Windows: {err}");
        }
    }
}
