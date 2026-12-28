fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon.png");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        use std::env;
        use std::fs;
        use std::path::PathBuf;
        use std::process::Command;

        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let ico = manifest_dir.join("assets").join("icon.ico");
        if ico.exists() {
            let rc_path = out_dir.join("nts_icon.rc");
            let ico_escaped = ico.to_string_lossy().replace('\\', "/");
            let _ = fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n"));

            let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
            if target_env == "msvc" {
                let res_path = out_dir.join("nts_icon.res");
                let ok = Command::new("llvm-rc")
                    .args(["/fo", res_path.to_str().unwrap(), rc_path.to_str().unwrap()])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                    || Command::new("rc.exe")
                        .args(["/fo", res_path.to_str().unwrap(), rc_path.to_str().unwrap()])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                if ok {
                    println!("cargo:rustc-link-arg={}", res_path.display());
                }
            } else {
                let res_path = out_dir.join("nts_icon.o");
                let ok = ["x86_64-w64-mingw32-windres", "windres"]
                    .iter()
                    .any(|tool| {
                        Command::new(tool)
                            .args([
                                rc_path.to_str().unwrap(),
                                "-O",
                                "coff",
                                "-o",
                                res_path.to_str().unwrap(),
                            ])
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false)
                    });
                if ok {
                    println!("cargo:rustc-link-arg={}", res_path.display());
                }
            }
        }
    }
}
