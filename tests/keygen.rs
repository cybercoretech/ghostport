//! `keygen` must never replace a key that's already there: every paired
//! machine pins it, so losing it locks the user out of all of them.

use std::process::{Command, Output};

fn keygen(out: &std::path::Path) -> Output {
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
