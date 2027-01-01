//! Making a key and pointing a config at it. `keygen` must never replace a key that's already there: every paired
//! machine pins it, so losing it locks the user out of all of them.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn keygen(out: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ghostport"))
        .args(["keygen", "--out"])
        .arg(out)
        .output()
        .expect("run ghostport keygen")
}

#[test]
fn keygen_refuses_to_replace_an_existing_key() {
    let dir = std::env::temp_dir().join(format!("ghostport-keygen-test-{}", std::process::id()));
    let (key, public) = (dir.join("identity.key"), dir.join("identity.key.pub"));
    assert!(keygen(&key).status.success());
    let before = (
        std::fs::read(&key).unwrap(),
        std::fs::read(&public).unwrap(),
    );

    let second = keygen(&key);
    assert!(!second.status.success(), "a second keygen must fail");
    assert!(String::from_utf8_lossy(&second.stderr).contains("already exists"));
    let after = (
        std::fs::read(&key).unwrap(),
        std::fs::read(&public).unwrap(),
    );
    assert!(before == after, "the existing keypair must be untouched");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn keygen_saves_to_a_bare_filename() {
    let dir = std::env::temp_dir().join(format!("ghostport-keygen-bare-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ghostport"))
        .args(["keygen", "--out", "id.key"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir.join("id.key")), 0o600);
    assert!(dir.join("id.key.pub").exists());
    assert_eq!(mode(&dir), 0o755, "the current folder is left alone");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_config_can_name_its_key_with_a_tilde() {
    let home = std::env::temp_dir().join(format!("ghostport-tilde-{}", std::process::id()));
    let ghostport = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ghostport"));
        command.args(args).current_dir(&home).env("HOME", &home);
        command
    };
    std::fs::create_dir_all(&home).unwrap();
    let made = ghostport(&["keygen", "--out", "~/keys/id.key"]).output();
    assert!(made.unwrap().status.success());
    let public = std::fs::read_to_string(home.join("keys/id.key.pub")).unwrap();
    let config = format!(
        "role = \"client\"\nprivate_key_path = \"~/keys/id.key\"\npeer_public_key = \"{}\"\n\
         server_control_addr = \"127.0.0.1:1\"\nserver_data_addr = \"127.0.0.1:1\"\n",
        public.trim()
    );
    std::fs::write(home.join("config.toml"), config).unwrap();

    let check = ghostport(&["check", "config.toml"]).output().unwrap();
    let check = String::from_utf8_lossy(&check.stdout).into_owned();
    assert!(check.contains("local identity fingerprint"), "{check}");

    let mut daemon = ghostport(&["run", "config.toml", "--socket", "s/status.sock"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut stopped = false;
    while !stopped && !home.join("s/status.sock").exists() && Instant::now() < deadline {
        stopped = daemon.try_wait().unwrap().is_some();
        std::thread::sleep(Duration::from_millis(20));
    }
    let up = home.join("s/status.sock").exists();
    let _ = daemon.kill();
    let _ = daemon.wait();
    std::fs::remove_dir_all(&home).unwrap();
    assert!(up, "the daemon did not start");
}
