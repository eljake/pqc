//! On Windows, put the program's icon and name into `pqc-gui.exe`, which is
//! what Explorer and the taskbar show. Nothing happens on other systems.

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "pqc");
        res.set("FileDescription", "pqc: post-quantum file encryption");
        // A missing resource compiler should not stop the build: the program
        // works without the icon.
        if let Err(e) = res.compile() {
            println!("cargo:warning=could not put the icon into the exe: {e}");
        }
    }
}
