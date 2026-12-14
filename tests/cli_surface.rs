//! Black-box tests of the binary's surface. None reaches the Keychain: the
//! service is an empty test one, the config and cache are temp dirs, and
//! every case either renders help or info, works on the empty index, or is
//! refused by argument checks before any credential read. The directory
//! commands run against the mock organization on 127.0.0.1.

#[path = "support/mock_oracle.rs"]
mod mock_oracle;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::{json, Value};

/// A fresh scratch dir per call. The counter, not the clock, makes it
/// unique: parallel tests read the same instant often enough on macOS.
fn tmp() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "cerner-cli-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cerner(home: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("cerner").unwrap();
    cmd.env("CERNER_KEYCHAIN_SERVICE", "piekstra.cerner.hermetic-tests")
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        // A config write takes its lock under HOME.
        .env("HOME", home.join("home"))
        .env("CERNER_BROWSER", "/usr/bin/false")
        .env_remove("CERNER_CONFIG")
        .env_remove("NO_COLOR");
    cmd
}

/// [`cerner`] as the profile `acct1`, which it adds the first time.
fn as_acct1(home: &std::path::Path) -> Command {
    with_acct1(home);
    let mut cmd = cerner(home);
    cmd.args(["--profile", "acct1"]);
    cmd
}

/// [`cerner`] with the profile `acct1` configured and not named.
fn with_acct1(home: &std::path::Path) -> Command {
    let config = std::fs::read_to_string(home.join("config/cerner/config.json"));
    if !config.unwrap_or_default().contains("acct1") {
        cerner(home)
            .args(["profiles", "add", "acct1"])
            .assert()
            .success();
    }
    cerner(home)
}

fn json_of(out: &[u8]) -> Value {
    serde_json::from_slice(out).unwrap_or_else(|e| {
        panic!(
            "not one JSON document ({e}): {}",
            String::from_utf8_lossy(out)
        )
    })
}

#[test]
fn every_command_renders_help() {
    let home = tmp();
    for args in [
        vec!["--help"],
        vec!["orgs", "--help"],
        vec!["orgs", "refresh", "--help"],
        vec!["orgs", "list", "--help"],
        vec!["orgs", "search", "--help"],
        vec!["registration", "--help"],
        vec!["auth", "--help"],
        vec!["auth", "login", "--help"],
        vec!["auth", "status", "--help"],
        vec!["auth", "logout", "--help"],
        vec!["patients", "--help"],
        vec!["patients", "list", "--help"],
        vec!["records", "--help"],
        vec!["records", "export", "--help"],
        vec!["documents", "--help"],
        vec!["documents", "list", "--help"],
        vec!["documents", "download", "--help"],
        vec!["api", "--help"],
        vec!["config", "--help"],
        vec!["config", "path", "--help"],
        vec!["config", "show", "--help"],
        vec!["config", "set", "--help"],
        vec!["config", "unset", "--help"],
        vec!["auth", "probe", "--help"],
        vec!["auth", "reset", "--help"],
        vec!["profiles", "--help"],
        vec!["profiles", "list", "--help"],
        vec!["profiles", "add", "--help"],
        vec!["profiles", "remove", "--help"],
        vec!["orgs", "alias", "--help"],
        vec!["orgs", "unalias", "--help"],
        vec!["orgs", "aliases", "--help"],
        vec!["profiles", "rename", "--help"],
        vec!["profiles", "leftovers", "--help"],
        vec!["auth", "key", "--help"],
        vec!["self-update", "--help"],
        vec!["completions", "--help"],
        vec!["info", "--help"],
    ] {
        cerner(&home).args(&args).assert().success();
    }
}

#[test]
fn version_and_completions() {
    let home = tmp();
    cerner(&home)
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
    for shell in ["bash", "zsh", "fish"] {
        cerner(&home)
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("cerner"));
    }
}

#[test]
fn info_declares_both_profiles() {
    let home = tmp();
    let out = cerner(&home)
        .args(["info", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["schema"], "cli-info/v1");
    assert_eq!(v["name"], "cerner");
    let profiles: Vec<&str> = v["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        profiles.contains(&"health-records/v1") && profiles.contains(&"documents/v1"),
        "{profiles:?}"
    );
    assert_eq!(v["auth"]["method"], "browser-session");
    // Login commands take --profile, which a records store checks for.
    assert!(v["capabilities"]
        .as_array()
        .unwrap()
        .contains(&Value::from(pk_med_records::LOGIN_PROFILES)));
}

/// `registration` prints what Code Console needs, and an install with no
/// client id says so in `info`, `auth status` and a sign-in, which stops
/// before Oracle's endpoint list is downloaded.
#[test]
fn an_install_without_a_client_says_how_to_register() {
    let home = tmp();
    let v = json_of(
        &cerner(&home)
            .args(["registration", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(v["schema"], "registration/v2");
    assert_eq!(v["cli"], "cerner");
    assert_eq!(v["registration"], "production");
    assert_eq!(v["command"], "cerner registration");
    assert_eq!(
        v["doc"],
        "https://github.com/own-your-health/cerner-cli/blob/main/docs/registration.md"
    );
    assert_eq!(v["client_type"], "public");
    assert_eq!(v["launch"], "standalone-patient");
    assert_eq!(v["pkce"], "S256");
    assert_eq!(
        v["redirect_uris"],
        json!(["http://127.0.0.1:7469/callback"])
    );
    assert_eq!(v["store"], "cerner config set client_id <CLIENT_ID>");
    assert_eq!(v["selections"][0]["label"], "Patient Product APIs (scopes)");
    assert_eq!(
        v["selections"][0]["items"].as_array().unwrap().len(),
        cerner::config::SCOPE_RESOURCES.len()
    );
    assert!(v["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n.as_str().unwrap().contains("CernerCare")));
    cerner(&home)
        .args(["registration", "--apis"])
        .assert()
        .code(2);

    let info = json_of(
        &cerner(&home)
            .args(["info", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(
        info["clients"],
        json!([
            {"configured": false, "registration": "production"},
            {"configured": false, "registration": "sandbox"}
        ])
    );
    assert!(info["capabilities"]
        .as_array()
        .unwrap()
        .contains(&Value::from(pk_med_records::REGISTRATION)));

    let status = json_of(
        &as_acct1(&home)
            .args(["auth", "status", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(status["clients"][0]["configured"], false);
    let text = as_acct1(&home)
        .args(["auth", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8_lossy(&text);
    for line in [
        "Client:        client (production): none configured; see https://github.com/own-your-health/cerner-cli/blob/main/docs/registration.md and `cerner registration`",
        "               client (sandbox): none configured",
    ] {
        assert!(text.contains(line), "{text}");
    }

    let out = as_acct1(&home)
        .args(["auth", "login", "--org", "1000", "--no-browser", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let err = json_of(&out);
    assert_eq!(err["error"]["code"], "usage", "{err}");
    assert_eq!(err["error"]["reason"], "no_client", "{err}");
    assert!(err["error"]["message"].as_str().unwrap().starts_with(
        "no Oracle Health Code Console client is configured for the production registration"
    ));
    let remedy = err["error"]["remedy"].as_str().unwrap();
    for part in [
        "https://github.com/own-your-health/cerner-cli/blob/main/docs/registration.md",
        "`cerner registration`",
        "`cerner config set client_id <CLIENT_ID>`",
    ] {
        assert!(remedy.contains(part), "{remedy}");
    }
    assert!(
        !home.join("cache").join("cerner").exists(),
        "the directory was read"
    );

    cerner(&home)
        .args(["config", "set", "client_id", "00000000-not-a-real-id-0001"])
        .assert()
        .success();
    let info = json_of(
        &cerner(&home)
            .args(["info", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(info["clients"][0]["configured"], true);
    assert_eq!(info["clients"][0]["stored_in"], "config");
    assert_eq!(info["clients"][0]["client_id_ends_with"], "0001");
    assert!(!info.to_string().contains("not-a-real-id"));
}

#[test]
fn nothing_signed_in_reads_as_such() {
    let home = tmp();
    let out = as_acct1(&home)
        .args(["auth", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["schema"], "auth-status/v1");
    assert_eq!(v["authenticated"], false);
    assert_eq!(v["patients"], serde_json::json!([]));

    let out = as_acct1(&home)
        .args(["patients", "list", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["schema"], "patient-list/v1");
    assert_eq!(v["items"], serde_json::json!([]));

    as_acct1(&home)
        .args(["records", "export", "--ndjson"])
        .assert()
        .code(3)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("auth login"));
    for args in [
        vec!["records", "export", "-o", "x", "--json"],
        vec!["documents", "list", "--json"],
        vec!["api", "GET", "Patient/x", "--json"],
    ] {
        let out = as_acct1(&home)
            .args(&args)
            .assert()
            .code(3)
            .get_output()
            .stdout
            .clone();
        assert!(
            json_of(&out)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("auth login"),
            "{args:?}"
        );
    }
    let out = as_acct1(&home)
        .args(["auth", "logout", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(
        (&v["settings_cleared"], &v["profiles_kept"]),
        (&Value::Bool(false), &Value::Bool(true))
    );
}

#[test]
fn bad_arguments_are_refused_before_anything_else() {
    let home = tmp();
    for (args, code) in [
        (vec!["records", "export"], 2),
        (
            vec!["records", "export", "--ndjson", "--since", "2026-13-01"],
            2,
        ),
        (vec!["records", "export", "--ndjson", "-o", "x"], 2),
        (vec!["records", "export", "--ndjson", "--json"], 2),
        (vec!["api", "POST", "Patient"], 2),
        (vec!["api", "DELETE", "Patient/x"], 2),
        (
            vec!["auth", "login", "--org", "sandbox", "--label", "has space"],
            2,
        ),
        (
            vec!["auth", "login", "--org", "sandbox", "--timeout", "0"],
            2,
        ),
        (vec!["auth", "login", "--org", "sandbox"], 2),
        (vec!["documents", "download"], 2),
        (
            vec![
                "documents",
                "list",
                "--since",
                "2026-02-01",
                "--until",
                "2026-01-01",
            ],
            2,
        ),
        (vec!["config", "set", "redirect_port", "80"], 2),
        (vec!["config", "set", "redirect_host", "example.com"], 2),
        (
            vec![
                "config",
                "set",
                "redirect_uri",
                "http://pages.example.org/cb",
            ],
            2,
        ),
        (
            vec![
                "config",
                "set",
                "directory_url",
                "http://example.com/endpoints.json",
            ],
            2,
        ),
        (vec!["config", "set", "no_such_key", "x"], 2),
        (vec!["auth", "probe"], 2),
        (vec!["orgs", "list", "--state", "XYZ"], 2),
        (vec!["orgs", "list", "--limit", "0"], 2),
        (vec!["nonsense"], 2),
    ] {
        // `--profile` only where the command takes it: elsewhere it is exit 2 itself.
        let mut cmd = match args[..2.min(args.len())] {
            ["auth", "login"] | ["records" | "documents" | "api", ..] => as_acct1(&home),
            _ => with_acct1(&home),
        };
        cmd.args(&args).assert().code(code);
    }
    let out = as_acct1(&home)
        .args(["auth", "login", "--org", "sandbox", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["error"]["code"], "usage");
    assert_eq!(v["error"]["reason"], "no_client");
}

#[test]
fn config_round_trips() {
    let home = tmp();
    with_acct1(&home)
        .args([
            "config",
            "set",
            "client_id",
            "00000000-0000-0000-0000-000000000001",
        ])
        .assert()
        .success();
    with_acct1(&home)
        .args(["config", "set", "redirect_port", "8123"])
        .assert()
        .success();
    with_acct1(&home)
        .args([
            "config",
            "set",
            "redirect_uri",
            "https://pages.example.org/callback",
        ])
        .assert()
        .success();
    let out = with_acct1(&home)
        .args(["config", "show", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["client_id"], "00000000-0000-0000-0000-000000000001");
    assert_eq!(v["redirect_port"], 8123);
    assert_eq!(v["redirect_uri"], "https://pages.example.org/callback");
    with_acct1(&home)
        .args(["config", "unset", "redirect_uri"])
        .assert()
        .success();
    with_acct1(&home)
        .args(["config", "unset", "redirect_port"])
        .assert()
        .success();
    let out = with_acct1(&home)
        .args(["config", "path", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(json_of(&out)["path"]
        .as_str()
        .unwrap()
        .ends_with("cerner/config.json"));
    let out = as_acct1(&home)
        .args(["auth", "logout", "--forget", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(
        (
            &v["settings_cleared"],
            &v["profiles_kept"],
            &v["config_cleared"]
        ),
        (&Value::Bool(true), &Value::Bool(true), &Value::Bool(true))
    );
    let out = with_acct1(&home)
        .args(["config", "show", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(json_of(&out).get("client_id").is_none());
}

#[test]
fn the_directory_downloads_once_and_resolves_organizations() {
    let mock = mock_oracle::MockOracle::start();
    let home = tmp();
    cerner(&home)
        .args(["config", "set", "directory_url", &mock.directory_url()])
        .assert()
        .success();
    let out = cerner(&home)
        .args(["orgs", "refresh", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["schema"], "org-refresh/v1");
    assert_eq!(v["organizations"], 2);
    assert_eq!(v["refreshed"], true);
    let out = cerner(&home)
        .args(["orgs", "refresh", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(json_of(&out)["refreshed"], false);

    let out = cerner(&home)
        .args(["orgs", "search", "exampleton ny", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["schema"], "org-list/v1");
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert_eq!(v["items"][0]["id"], mock_oracle::ORG_ID);
    assert_eq!(v["items"][0]["vendor"], "oracle-health");
    assert_eq!(v["items"][0]["location"], "Exampleton, NY");

    // An alias reaches one of two tenants that share a name.
    cerner(&home)
        .args(["orgs", "alias", "home", mock_oracle::ORG_NAME])
        .assert()
        .code(4);
    cerner(&home)
        .args(["orgs", "alias", "home", mock_oracle::TWIN_ID])
        .assert()
        .success();
    let v = json_of(
        &cerner(&home)
            .args(["orgs", "aliases", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout,
    );
    assert_eq!(v["schema"], "org-alias-list/v1");
    assert_eq!(
        v["items"],
        json!([{"alias": "home", "tenant": mock_oracle::TWIN_ID}])
    );
    cerner(&home)
        .args(["orgs", "unalias", "home"])
        .assert()
        .success();
    cerner(&home)
        .args(["orgs", "unalias", "home"])
        .assert()
        .code(4);

    let out = cerner(&home)
        .args(["orgs", "list", "--json", "--state", "ny"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let ids: Vec<String> = json_of(&out)["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&mock_oracle::ORG_ID.to_string()));
    cerner(&home)
        .args(["orgs", "search", "no such clinic anywhere"])
        .assert()
        .code(4);
    cerner(&home)
        .args(["orgs", "ls"])
        .assert()
        .success()
        .stdout(predicate::str::contains(mock_oracle::ORG_NAME));
}

#[test]
fn an_unreachable_directory_is_an_upstream_error() {
    let home = tmp();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cerner(&home)
        .args([
            "config",
            "set",
            "directory_url",
            &format!("http://127.0.0.1:{port}/endpoints.json"),
        ])
        .assert()
        .success();
    cerner(&home).args(["orgs", "list"]).assert().code(5);
}

#[test]
fn no_color_is_accepted() {
    let home = tmp();
    as_acct1(&home)
        .env("NO_COLOR", "1")
        .args(["patients", "list"])
        .assert()
        .success();
}

/// A command that uses a sign-in needs `--profile`:
/// without one it is exit 2, naming the remedy or the configured profiles,
/// before the Keychain or the network.
#[test]
fn a_login_command_needs_its_profile() {
    let home = tmp();
    let out = cerner(&home)
        .args(["auth", "status", "--json"])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let v = json_of(&out);
    assert_eq!(v["error"]["code"], "usage");
    assert!(v.to_string().contains("profiles add"), "{v}");
    as_acct1(&home);
    for args in [
        vec!["auth", "status"],
        vec!["auth", "logout"],
        vec!["patients", "list"],
        vec!["records", "export", "--ndjson"],
        vec!["documents", "list"],
        vec!["api", "GET", "Patient/x"],
        vec!["auth", "login", "--org", "sandbox"],
    ] {
        cerner(&home)
            .args(&args)
            .assert()
            .code(2)
            .stderr(predicate::str::contains("profiles: acct1"));
        cerner(&home)
            .args(&args)
            .args(["--profile", "acct9"])
            .assert()
            .code(2)
            .stderr(predicate::str::contains("no profile `acct9`"));
    }
    // Commands that use no sign-in take none.
    cerner(&home).args(["orgs", "--help"]).assert().success();
    cerner(&home).args(["config", "path"]).assert().success();
    cerner(&home).args(["info"]).assert().success();
}

#[test]
fn profiles_round_trip() {
    let home = tmp();
    let list = |home: &std::path::Path| {
        json_of(
            &cerner(home)
                .args(["profiles", "list", "--json"])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone(),
        )
    };
    let v = list(&home);
    assert_eq!(v["schema"], "profile-list/v1");
    assert_eq!(v["profiles"], serde_json::json!([]));
    for bad in ["Has Space", "UPPER", "", "-lead", &"a".repeat(33)] {
        cerner(&home)
            .args(["profiles", "add", bad])
            .assert()
            .code(2);
    }
    for name in ["adult2-org", "acct1"] {
        cerner(&home)
            .args(["profiles", "add", name])
            .assert()
            .success();
    }
    let v = list(&home);
    assert_eq!(
        v["profiles"],
        serde_json::json!([{"name": "acct1"}, {"name": "adult2-org"}])
    );
    // `config show` names the profiles and counts their patients, nothing
    // more.
    let shown = json_of(
        &cerner(&home)
            .args(["config", "show", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    );
    assert_eq!(
        shown["profiles"],
        serde_json::json!([{"name": "acct1", "patients": 0}, {"name": "adult2-org", "patients": 0}])
    );
    cerner(&home)
        .args(["profiles", "remove", "acct1"])
        .assert()
        .code(6);
    // Tests of what a removal deletes are in e2e.rs: here the keychain is out of
    // reach, as HOME is a scratch folder.
    cerner(&home)
        .args(["profiles", "remove", "acct9", "--force"])
        .assert()
        .code(2);
    assert_eq!(
        list(&home)["profiles"],
        serde_json::json!([{"name": "acct1"}, {"name": "adult2-org"}])
    );
}

/// The config holds each profile's patient contexts, so every write leaves
/// it owner-only, a file that was readable by others included.
#[cfg(unix)]
#[test]
fn the_config_is_written_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp();
    let path = json_of(
        &cerner(&home)
            .args(["config", "path", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )["path"]
        .as_str()
        .unwrap()
        .to_string();
    let path = std::path::Path::new(&path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "{}").unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for args in [
        vec!["profiles", "add", "acct1"],
        vec!["config", "set", "scope", "openid fhirUser"],
        vec!["config", "unset", "scope"],
    ] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        cerner(&home).args(&args).assert().success();
        assert_eq!(mode(path), 0o600, "{args:?}");
    }
    let shown = json_of(
        &cerner(&home)
            .args(["profiles", "list", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    );
    assert_eq!(shown["profiles"], serde_json::json!([{"name": "acct1"}]));
}

/// A config that is a symbolic link (into a dotfiles checkout, say) is
/// written at its target, owner-only, and the link stays a link.
#[cfg(unix)]
#[test]
fn a_symlinked_config_is_written_through_and_kept() {
    use std::os::unix::fs::PermissionsExt;
    let home = tmp();
    let path = json_of(
        &cerner(&home)
            .args(["config", "path", "--json"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )["path"]
        .as_str()
        .unwrap()
        .to_string();
    let link = std::path::Path::new(&path);
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    let dotfiles = home.join("dotfiles");
    std::fs::create_dir_all(&dotfiles).unwrap();
    let target = dotfiles.join("cerner.json");
    std::fs::write(&target, "{}").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    // Relative, as dotfile managers make them.
    std::os::unix::fs::symlink("../../dotfiles/cerner.json", link).unwrap();
    assert_eq!(
        std::fs::canonicalize(link).unwrap(),
        std::fs::canonicalize(&target).unwrap()
    );
    cerner(&home)
        .args(["profiles", "add", "acct1"])
        .assert()
        .success();
    assert!(std::fs::symlink_metadata(link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(std::fs::read_to_string(&target).unwrap().contains("acct1"));
}

/// An export that fails before its stream begins, here for want of
/// `--profile`, ends stderr with its `--json` error document, for medrec to
/// read its reason; stdout stays empty.
#[test]
fn an_export_that_fails_before_its_header_ends_stderr_with_its_error_document() {
    let home = tmp();
    let out = cerner(&home)
        .args(["records", "export", "--patient", "p-1", "--ndjson"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.starts_with("error: "), "{stderr}");
    let v: Value =
        serde_json::from_str(stderr.lines().last().unwrap()).unwrap_or_else(|_| panic!("{stderr}"));
    assert_eq!(v["error"]["reason"], "profile_required", "{v}");
}
