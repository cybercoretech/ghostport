//! Fills in the systemd unit template for the person installing it.

use std::path::Path;

/// Embedded at compile time so "install unit" doesn't need to know
/// where the source repo lives at runtime — the installed binary
/// carries its own copy of the template regardless of where it ends up
/// (e.g. symlinked into ~/.local/bin, run from a completely different
/// working directory).
const TEMPLATE: &str = include_str!("../../systemd/ghostport.service");

/// Builds the unit for the current user, this binary, and `config_path`.
/// Also creates `~/.local/state`, which the unit's `ReadWritePaths`
/// needs to exist before the service can start.
pub fn for_this_user(config_path: &Path) -> Result<String, String> {
    let var = |name: &str| std::env::var(name).map_err(|_| format!("${name} is not set"));
    let (user, home) = (var("USER")?, var("HOME")?);
    let bin =
        std::env::current_exe().map_err(|e| format!("can't find the ghostport binary: {e}"))?;
    if !bin.exists() {
        return Err("the ghostport binary was replaced; reopen the TUI and try again".to_string());
    }
    let config = std::fs::canonicalize(config_path)
        .map_err(|e| format!("can't find {}: {e}", config_path.display()))?;
    let state = Path::new(&home).join(".local/state");
    std::fs::create_dir_all(&state)
        .map_err(|e| format!("can't create {}: {e}", state.display()))?;
    render(&user, Path::new(&home), &bin, &config)
}

fn render(user: &str, home: &Path, bin: &Path, config: &Path) -> Result<String, String> {
    Ok(TEMPLATE
        .replace("@USER@", &escape(user)?)
        .replace("@HOME@", &escape_path(home)?)
        .replace("@BIN@", &escape_path(bin)?)
        .replace("@CONFIG@", &escape_path(config)?))
}

fn escape_path(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))?;
    if !path.is_absolute() {
        return Err(format!("{text} is not an absolute path"));
    }
    escape(text)
}

/// Escapes a value for use inside a double-quoted unit file setting.
/// `%` starts a systemd specifier, and `$` a variable in `ExecStart`.
fn escape(text: &str) -> Result<String, String> {
    if text.is_empty() || text.contains(char::is_control) {
        return Err(format!("{text:?} can't be used in a unit file"));
    }
    if text.contains(['"', '\\', '$']) {
        return Err(format!(
            "{text} contains a quote, backslash or dollar sign, which the unit file can't hold"
        ));
    }
    Ok(text.replace('%', "%%"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render_for(home: &str) -> Result<String, String> {
        let home = Path::new(home);
        render(
            "sam",
            home,
            &home.join("bin/ghostport"),
            &home.join("my config.toml"),
        )
    }

    #[test]
    fn fills_in_the_users_own_paths() {
        let unit = render_for("/home/sam").unwrap();
        assert!(unit.contains("\nUser=sam\n"));
        assert!(unit.contains(
            "\nExecStart=\"/home/sam/bin/ghostport\" run \"/home/sam/my config.toml\"\n"
        ));
        assert!(unit.contains("\nExecReload=\"/home/sam/bin/ghostport\" reload\n"));
        assert!(unit.contains("\nReadWritePaths=\"/home/sam/.local/state\"\n"));
    }

    #[test]
    fn leaves_no_placeholder_or_developer_path_behind() {
        let unit = render_for("/home/sam").unwrap();
        for line in unit.lines().filter(|l| !l.starts_with('#')) {
            assert!(!line.contains('@'), "{line}");
            assert!(!line.contains("raven"), "{line}");
            assert!(!line.starts_with("WorkingDirectory"), "{line}");
        }
    }

    #[test]
    fn escapes_percent_signs_and_refuses_what_it_cannot_hold() {
        assert!(render_for("/home/50%").unwrap().contains("/home/50%%/bin"));
        for bad in ["relative", "/home/a\nUser=root", "/home/a\"b", "/home/$x"] {
            assert!(render_for(bad).is_err(), "{bad:?}");
        }
    }
}
