fn main() {
    slint_build::compile("ui/app.slint").expect("slint compile");

    // Windows gives the main thread a 1 MiB stack; building the generated UI tree needs
    // more than that in unoptimized builds. Reserve 8 MiB, as on other platforms.
    #[cfg(windows)]
    println!("cargo:rustc-link-arg-bins=/STACK:8388608");

    // Embed the application icon into the Windows .exe (shown in Explorer/taskbar).
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/icon.ico");
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not embed the executable icon: {e}");
        }
    }
}
