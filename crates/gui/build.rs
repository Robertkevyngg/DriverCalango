fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=../../packaging/windows/drivercalango.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../packaging/windows/drivercalango.ico");
        if let Err(err) = res.compile() {
            panic!("falha ao embutir ícone Windows: {err}");
        }
    }
}
