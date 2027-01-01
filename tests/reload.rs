//! `ghostport reload` against the real program, from edit to result.

use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn ghostport(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ghostport"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run ghostport")
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn reload_applies_an_edit_and_reports_a_bad_one() {
    let dir = std::env::temp_dir().join(format!("ghostport-reload-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    assert!(ghostport(&["keygen", "--out", "keys/id.key"], &dir)
        .status
        .success());
    let key = std::fs::read_to_string(dir.join("keys/id.key.pub")).unwrap();
    let base = format!(
        "role = \"client\"\nprivate_key_path = \"keys/id.key\"\npeer_public_key = \"{}\"\n\
         server_control_addr = \"127.0.0.1:1\"\nserver_data_addr = \"127.0.0.1:1\"\n",
        key.trim()
    );
    let config = dir.join("config.toml");
    std::fs::write(&config, &base).unwrap();

    let off = ghostport(&["reload", "--socket", "s/status.sock"], &dir);
    assert!(!off.status.success(), "nothing is running yet");

    let daemon = Command::new(env!("CARGO_BIN_EXE_ghostport"))
        .args(["run", "config.toml", "--socket", "s/status.sock"])
        .current_dir(&dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _daemon = Running(daemon);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.join("s/status.sock.reload").exists() || !dir.join("s/status.sock").exists() {
        assert!(Instant::now() < deadline, "the daemon never came up");
        std::thread::sleep(Duration::from_millis(20));
    }

    let link = "[[links]]\nid = \"web\"\nmode = \"forward\"\nlisten = \"127.0.0.1:23900\"\n";
    std::fs::write(&config, format!("{base}{link}")).unwrap();
    let good = ghostport(&["reload", "--socket", "s/status.sock"], &dir);
    assert!(good.status.success(), "{good:?}");
    assert!(String::from_utf8_lossy(&good.stdout).contains("added link \"web\""));

    std::fs::write(&config, "nonsense").unwrap();
    let bad = ghostport(&["reload", "--socket", "s/status.sock"], &dir);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("nothing was changed"));
    let status = ghostport(&["status", "--socket", "s/status.sock"], &dir);
    assert!(String::from_utf8_lossy(&status.stdout).contains("web"));

    std::fs::remove_dir_all(&dir).unwrap();
}
