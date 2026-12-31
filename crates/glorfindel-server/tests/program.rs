//! Runs the real `glorfindel-server` program.
//! 2026-12-31 (Claude, for alvonellos): it must refuse bad settings before it
//! creates anything, and must find the same data folder as `glorfindel`.

use std::net::TcpListener;
use std::path::Path;
use std::process::Command;

/// Start the server with its home in `home`, and wait for it to give up.
fn refused(home: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_glorfindel-server"))
        .args(args)
        .env_remove("GLORFINDEL_DATA")
        .env("HOME", home)
        .env("XDG_DATA_HOME", home)
        .env("LOCALAPPDATA", home)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.starts_with("glorfindel-server: "), "{text}");
    text
}

/// Where the server keeps its data when `home` is the home folder.
fn data(home: &Path) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/glorfindel")
    } else {
        home.join("glorfindel")
    }
}

#[test]
fn a_port_in_use_leaves_nothing_behind() {
    let home = tempfile::tempdir().unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    refused(home.path(), &["--http", &address]);
    refused(
        home.path(),
        &["--http", "127.0.0.1:0", "--socket", &address],
    );
    assert!(!data(home.path()).exists());
}

#[test]
fn broken_settings_in_the_default_folder_are_refused() {
    let home = tempfile::tempdir().unwrap();
    let folder = data(home.path());
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("glorfindel.toml"), "not settings").unwrap();
    let any = ["--http", "127.0.0.1:0", "--socket", "127.0.0.1:0"];
    let text = refused(home.path(), &any);
    assert!(text.contains("configuration: "), "{text}");
    assert!(!folder.join("api.token").exists());
}
