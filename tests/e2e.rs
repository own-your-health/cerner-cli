//! Sign-in end to end against the mock Oracle Health tenant, in-process:
//! the endpoint-list download, discovery, the standalone launch through a
//! stand-in browser, the code exchange, refresh-token renewal, proxy access
//! and logout.
//! The vault is in memory, so no Keychain is read on any platform; the
//! sign-in window is a stand-in too (Chrome is not run), and every command
//! runs as the profile `acct1`.

#[path = "support/mock_oracle.rs"]
mod mock_oracle;

use std::path::Path;

use cerner::cli::{AuthCmd, LoginArgs, LogoutArgs, PatientsCmd};
use cerner::commands::{self, Ctx};
use cerner::config::Config;
use mock_oracle::{MockOracle, Pick, CHILD_PATIENT, CLIENT_ID, ORG_ID, PROXY_USER, SELF_PATIENT};
use std::sync::Arc;

use cerner::session::{self, Live};
use cerner::vault::Sessions;
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::{KeyStore, MemoryKeys, Refusal, Vault};
use pk_cli_config::profile::command::ProfilesWithoutAdopt;
use pk_cli_config::profile::{ProfileName, StorageName, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, CommonArgs, Reason};
use pk_cli_http::BlockingTransport;
use pk_cli_secrets::Secret;
use pk_med_smart::{SessionStore, SmartSession};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A browser that follows the authorize redirect back to the loopback
/// listener, as the health system's sign-in page would after the person
/// signs in.
fn browser(url: &str) -> bool {
    let url = url.to_string();
    std::thread::spawn(move || {
        let client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let resp = client.get(&url).send().unwrap();
        assert_eq!(
            resp.status().as_u16(),
            302,
            "authorize refused: {}",
            resp.text().unwrap_or_default()
        );
        let back = resp.headers()["location"].to_str().unwrap().to_string();
        client.get(back).send().unwrap();
    });
    true
}

/// A browser for an app whose redirect is an https page: it follows the
/// authorize redirect to the page, which (as `site/callback.html` does)
/// passes the query on to the listener on `port`.
fn browser_through(page: &'static str, port: u16) -> impl Fn(&str) -> bool {
    move |url: &str| {
        let url = url.to_string();
        std::thread::spawn(move || {
            let client = reqwest::blocking::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let resp = client.get(&url).send().unwrap();
            assert_eq!(resp.status().as_u16(), 302, "authorize refused");
            let back = resp.headers()["location"].to_str().unwrap().to_string();
            let query = back
                .strip_prefix(page)
                .expect("the answer goes to the page")
                .to_string();
            client
                .get(format!("http://127.0.0.1:{port}/callback{query}"))
                .send()
                .unwrap();
        });
        true
    }
}

/// The profile every test runs as.
fn p() -> ProfileName {
    ProfileName::parse("acct1").unwrap()
}

fn ctx(dir: &Path, mock: &MockOracle, configure: impl FnOnce(&mut Config)) -> Ctx {
    let store = ConfigStore::new("cerner")
        .with_override(Some(dir.join("config.json")))
        .with_lock_dir(dir);
    let mut cfg = Config {
        client_id: Some(CLIENT_ID.into()),
        directory_url: Some(mock.directory_url()),
        redirect_port: Some(free_port()),
        ..Config::default()
    };
    cfg.profiles.add(p());
    configure(&mut cfg);
    store.save(&cfg).unwrap();
    Ctx {
        common: CommonArgs {
            json: true,
            quiet: true,
            ..CommonArgs::default()
        },
        profile: Some(p().to_string()),
        store: Arc::new(store),
        vault: Arc::new(Vault::new(MemoryKeys::new(), dir.join("vault"))),
        lock: RefreshLock::at(dir.join("token-refresh.lock")),
        cache_dir: dir.join("cache"),
        browser_profiles: commands::BrowserProfiles {
            forget: Box::new(|_: &StorageName| Ok(false)),
            kept: Box::new(|| Ok(Vec::new())),
        },
        // No Chrome here: the sign-in falls back to `browser`, the stand-in
        // that plays the sign-in page, as the binary falls back to the
        // default one.
        window: Box::new(|_: &commands::Opening<'_>| {
            Err(CliError::Other("no Chrome in the tests".into()))
        }),
        browser: Box::new(browser),
        vault_note: None,
    }
}

fn login(ctx: &Ctx, label: &str) {
    commands::auth::run(
        ctx,
        &AuthCmd::Login(LoginArgs {
            org: ORG_ID.into(),
            label: Some(label.into()),
            no_browser: false,
            timeout: 1,
        }),
    )
    .unwrap();
}

/// The profile as the config has it.
fn signed_in(ctx: &Ctx, name: &str) -> StoredProfile {
    let name = ProfileName::parse(name).unwrap();
    ctx.configured().unwrap().stored(&name).unwrap()
}

fn acct1(ctx: &Ctx) -> StoredProfile {
    signed_in(ctx, "acct1")
}

/// The contexts the profile lists.
fn contexts_of(ctx: &Ctx, name: &str) -> Vec<session::Context> {
    let p = signed_in(ctx, name);
    ctx.current(&p).unwrap().unwrap().1.contexts
}

fn contexts(ctx: &Ctx) -> Vec<session::Context> {
    contexts_of(ctx, "acct1")
}

fn sessions(ctx: &Ctx) -> Sessions {
    ctx.sessions(&acct1(ctx))
}

fn put_text(ctx: &Ctx, c: &session::Context, text: &str) {
    let entry = sessions(ctx).entry_name(&c.account()).unwrap();
    ctx.vault.put(&entry, &Secret::new(text)).unwrap();
}

/// The stored sign-in's text.
fn text(ctx: &Ctx, c: &session::Context) -> Option<String> {
    let entry = sessions(ctx).entry_name(&c.account()).unwrap();
    let text = ctx.vault.get(&entry).unwrap();
    text.map(|t| t.expose().to_string())
}

fn stored(ctx: &Ctx, patient: &str) -> SmartSession {
    sessions(ctx)
        .load(&session::account(ORG_ID, patient))
        .unwrap()
        .expect("a stored sign-in")
}

fn store(ctx: &Ctx, s: &SmartSession) {
    sessions(ctx).save(s).unwrap();
}

fn live(ctx: &Ctx, c: &session::Context) -> Result<Live<BlockingTransport>, CliError> {
    Live::start(
        &commands::transport().unwrap(),
        sessions(ctx),
        &ctx.lock,
        c,
        None,
    )
}

/// The context's session with a usable token, renewed when due.
fn fresh(ctx: &Ctx, c: &session::Context) -> Result<SmartSession, CliError> {
    live(ctx, c)?.fresh()
}

#[test]
fn a_sign_in_keeps_a_refresh_token_and_renews_without_the_browser() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");

    let s = stored(&ctx, SELF_PATIENT);
    assert!(s.dynamic_client.is_none());
    assert!(s.tokens.refresh_token.is_some());
    assert!(s.renewable());
    assert_eq!(s.client_id, CLIENT_ID);
    // The session keeps the claim as the server sent it; the index, `Type/id`.
    assert!(s
        .fhir_user
        .as_deref()
        .is_some_and(|u| u.ends_with(&format!("/Patient/{SELF_PATIENT}"))));
    assert_eq!(mock.get(|st| st.refresh_grants), 0);
    // `openid` is asked for, so the authorization carried a nonce, which
    // the ID token echoed (pk-med-smart refuses one that does not).
    assert_eq!(mock.get(|st| st.nonces), 1);

    let held = contexts(&ctx);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].label.as_deref(), Some("adult1"));
    assert_eq!(held[0].relationship.as_deref(), Some("self"));
    assert_eq!(
        held[0].fhir_user.as_deref(),
        Some(format!("Patient/{SELF_PATIENT}").as_str())
    );
    assert_eq!(held[0].organization_name, mock_oracle::ORG_NAME);

    // An expired access token renews through the refresh token, and the
    // answer's lack of a new one keeps the old one.
    let mut expired = s;
    let refresh = expired.tokens.refresh_token.clone();
    expired.tokens.expires_at = Some(0);
    store(&ctx, &expired);
    let renewed = fresh(&ctx, &held[0]).unwrap();
    assert!(session::is_fresh(&renewed, session::now()));
    assert_ne!(renewed.tokens.access_token, expired.tokens.access_token);
    assert_eq!(mock.get(|st| st.refresh_grants), 1);
    let kept = stored(&ctx, SELF_PATIENT);
    assert_eq!(kept.tokens.access_token, renewed.tokens.access_token);
    assert_eq!(kept.tokens.refresh_token, refresh);

    // A second renewal with the kept refresh token works too.
    let mut expired = kept;
    expired.tokens.expires_at = Some(0);
    store(&ctx, &expired);
    fresh(&ctx, &held[0]).unwrap();
    assert_eq!(mock.get(|st| st.refresh_grants), 2);

    // A fresh token is used as is.
    fresh(&ctx, &held[0]).unwrap();
    assert_eq!(mock.get(|st| st.refresh_grants), 2);

    // The profile's PatientContext: the Keychain account, never the token,
    // and the stored sign-in's state under `status`.
    let row = commands::auth::patient_dto(&held[0], Some(&stored(&ctx, SELF_PATIENT)));
    assert_eq!(
        row["session"],
        format!("smart/{}/{SELF_PATIENT}", mock_oracle::ORG_ID)
    );
    assert_eq!(row["kind"], "patient");
    assert_eq!(row["relationship"], "self");
    assert_eq!(row.pointer("/status/authenticated"), Some(&true.into()));
    assert_eq!(row.pointer("/status/renewable"), Some(&true.into()));
    assert!(commands::auth::usable(&row));
    assert!(!row.to_string().contains(&renewed.tokens.access_token));
    let bare = commands::auth::patient_dto(&held[0], None);
    assert!(bare.get("status").is_none() && !commands::auth::usable(&bare));

    commands::patients::run(&ctx, &PatientsCmd::List { status: true }).unwrap();
    commands::auth::run(&ctx, &AuthCmd::Status).unwrap();
}

/// An app may register an https page that passes the answer on to the
/// listener. The address and the code exchange name the page (the mock
/// refuses an exchange whose redirect differs from the authorization's),
/// and the code still arrives on the listener's port.
#[test]
fn a_sign_in_through_an_https_page_names_the_page_and_hears_the_answer_on_the_port() {
    const PAGE: &str = "https://pages.example.test/cerner-cli/callback";
    let mock = MockOracle::start();
    mock.set(|st| st.redirect_page = Some(PAGE.into()));
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut ctx = ctx(dir.path(), &mock, |c| {
        c.redirect_port = Some(port);
        c.redirect_uri = Some(PAGE.into());
    });
    ctx.browser = Box::new(browser_through(PAGE, port));
    login(&ctx, "adult1");
    assert!(stored(&ctx, SELF_PATIENT).renewable());
}

/// `auth probe` reads Oracle's answers from the authorize endpoint alone:
/// no browser, no listener, no Keychain, and no code exchanged. A known
/// client names the health system's sign-in host.
#[test]
fn a_probe_tells_a_known_client_from_an_unknown_one_and_a_refused_redirect() {
    let mock = MockOracle::start();
    mock.set(|st| {
        st.redirect_page = Some("https://pages.example.org/callback".into());
        st.send_to_sign_in = true;
    });
    let probe = |configure: &dyn Fn(&mut Config)| {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx(dir.path(), &mock, configure);
        ctx.browser = Box::new(|_: &str| panic!("no browser may open"));
        let v = commands::auth::probe_org(&ctx, ORG_ID).unwrap();
        assert!(contexts(&ctx).is_empty(), "nothing stored");
        v
    };
    let known = probe(&|_| {});
    assert_eq!(known["answer"], "known", "{known}");
    assert_eq!(known["client_key"], "client_id");
    assert_eq!(known["status"], 302);
    assert_eq!(known["sign_in_host"], mock_oracle::SIGN_IN_HOST);
    assert!(known.get("error").is_none(), "{known}");
    let page = probe(&|c| c.redirect_uri = Some("https://pages.example.org/callback".into()));
    assert_eq!(page["answer"], "known", "{page}");
    assert_eq!(page["redirect_uri"], "https://pages.example.org/callback");

    let unknown = probe(&|c| c.client_id = Some("00000000-0000-0000-0000-000000000009".into()));
    assert_eq!(unknown["answer"], "unknown", "{unknown}");
    assert_eq!(unknown["status"], 303);
    assert_eq!(unknown["error"], "client-type-invalid");

    let refused = probe(&|c| c.redirect_uri = Some("https://pages.example.org/elsewhere".into()));
    assert_eq!(refused["answer"], "refused", "{refused}");
    assert_eq!(refused["error"], "redirect-uri-invalid");

    assert!(mock.get(|st| st.hits.is_empty()), "no FHIR read");
}

/// Two tenants share a name in Oracle's list: the name alone is ambiguous,
/// the tenant id and a local alias are not.
#[test]
fn a_shared_name_needs_the_tenant_id_or_an_alias() {
    let mock = MockOracle::start();
    mock.set(|st| st.send_to_sign_in = true);
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    let e = commands::auth::probe_org(&ctx, mock_oracle::ORG_NAME).unwrap_err();
    assert_eq!(e.exit_code(), 4, "{e}");
    commands::orgs::run(
        &ctx,
        &cerner::cli::OrgsCmd::Alias {
            name: "Home".into(),
            org: ORG_ID.into(),
        },
    )
    .unwrap();
    assert_eq!(
        ctx.config()
            .unwrap()
            .org_aliases
            .get("home")
            .map(String::as_str),
        Some(ORG_ID)
    );
    let v = commands::auth::probe_org(&ctx, "home").unwrap();
    assert_eq!(v["org"], ORG_ID);
    assert_eq!(v["location"], "Exampleton, NY");
    // An alias to an ambiguous name is refused, and nothing is saved.
    let e = commands::orgs::run(
        &ctx,
        &cerner::cli::OrgsCmd::Alias {
            name: "twin".into(),
            org: mock_oracle::ORG_NAME.into(),
        },
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 4);
    assert!(!ctx.config().unwrap().org_aliases.contains_key("twin"));
    commands::orgs::run(
        &ctx,
        &cerner::cli::OrgsCmd::Unalias {
            name: "home".into(),
        },
    )
    .unwrap();
    assert!(ctx.config().unwrap().org_aliases.is_empty());
}

#[test]
fn a_parent_reaches_a_child_through_proxy_access() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    mock.set(|st| st.pick = Pick::Child);
    login(&ctx, "child1");

    let held = contexts(&ctx);
    assert_eq!(held.len(), 2);
    let child = session::pick(&p(), &held, Some("child1"), None).unwrap();
    assert_eq!(child.id, CHILD_PATIENT);
    assert_eq!(child.relationship.as_deref(), Some("proxy"));
    assert_eq!(child.fhir_user.as_deref(), Some(PROXY_USER));
    assert!(stored(&ctx, CHILD_PATIENT).renewable());
    // Two people held: a command that reads records must be told which.
    assert_eq!(
        session::pick(&p(), &held, None, None)
            .unwrap_err()
            .exit_code(),
        2
    );

    commands::auth::run(
        &ctx,
        &AuthCmd::Logout(LogoutArgs {
            org: None,
            patient: Some("child1".into()),
            forget: false,
        }),
    )
    .unwrap();
    let left = contexts(&ctx);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, SELF_PATIENT);
    assert!(sessions(&ctx)
        .load(&session::account(ORG_ID, CHILD_PATIENT))
        .unwrap()
        .is_none());

    commands::auth::run(
        &ctx,
        &AuthCmd::Logout(LogoutArgs {
            org: None,
            patient: None,
            forget: true,
        }),
    )
    .unwrap();
    assert!(contexts(&ctx).is_empty());
    // --forget clears the settings and keeps the profiles.
    let cfg = ctx.config().unwrap();
    assert!(cfg.client_id.is_none());
    assert!(cfg.profiles.contains(&p()));
}

#[test]
fn removed_access_asks_for_a_new_sign_in() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let c = contexts(&ctx).remove(0);
    let mut s = stored(&ctx, SELF_PATIENT);
    s.tokens.expires_at = Some(0);
    store(&ctx, &s);
    mock.set(|st| st.refuse_refresh = true);
    let Err(e) = fresh(&ctx, &c) else {
        panic!("a refused renewal returned a session")
    };
    assert_eq!(e.exit_code(), 3, "{e}");
    assert!(e.to_string().contains("auth login"), "{e}");
}

/// Without `offline_access` granted there is no refresh token: the sign-in
/// lasts its access token's minutes, and says so.
#[test]
fn without_offline_access_the_sign_in_lasts_its_token() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |c| {
        c.scope = Some("launch/patient openid fhirUser patient/Patient.read".into())
    });
    login(&ctx, "adult1");
    let s = stored(&ctx, SELF_PATIENT);
    assert!(s.tokens.refresh_token.is_none());
    assert!(!s.renewable());
    assert!(session::is_fresh(&s, session::now()));
}

#[test]
fn a_sign_in_without_a_client_id_stops_before_the_network() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |c| c.client_id = None);
    let e = commands::auth::run(
        &ctx,
        &AuthCmd::Login(LoginArgs {
            org: "sandbox".into(),
            label: None,
            no_browser: true,
            timeout: 1,
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(format!("{e:?}").contains("config set client_id"), "{e:?}");
    assert!(mock.get(|st| st.hits.is_empty()));
}

#[test]
fn an_unknown_organization_is_not_found() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    let e = commands::auth::run(
        &ctx,
        &AuthCmd::Login(LoginArgs {
            org: "No Such Clinic".into(),
            label: None,
            no_browser: true,
            timeout: 1,
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 4, "{e}");
}

fn export_stream(
    ctx: &Ctx,
    patient: &str,
    since: Option<&str>,
) -> (Vec<serde_json::Value>, Vec<String>) {
    let c = contexts(ctx).into_iter().find(|c| c.id == patient).unwrap();
    let t = commands::transport().unwrap();
    let live = live(ctx, &c).unwrap();
    let fhir = cerner::fhir::Fhir::new(&t, &live).unwrap();
    let mut buf = Vec::new();
    let mut w =
        pk_med_records::RecordsWriter::start(&mut buf, &commands::records::header(&c, since))
            .unwrap();
    cerner::export::run(&fhir, &mut w, &c.id, since, &|_| {}).unwrap();
    w.finish("2026-01-01T00:00:00Z", None).unwrap();
    let text = String::from_utf8(buf).unwrap();
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let values = lines
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (values, lines)
}

#[test]
fn an_export_is_one_records_stream_with_documents_after_their_references() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    mock.set(|st| st.refuse.push(("NutritionOrder".into(), 400)));
    let (values, lines) = export_stream(&ctx, SELF_PATIENT, None);

    let header = &values[0];
    assert_eq!(header["schema"], "records-stream/v1");
    assert_eq!(header["source"]["cli"], "cerner");
    assert_eq!(header["organization"]["id"], ORG_ID);
    assert_eq!(header["organization"]["vendor"], "oracle-health");
    assert_eq!(header["patient"]["id"], SELF_PATIENT);
    assert_eq!(header["patient"]["label"], "adult1");
    assert_eq!(header["patient"]["relationship"], "self");
    assert_eq!(header["fhir_version"], "4.0.1");
    assert!(header.get("since").is_none());
    assert!(header.get("since_unbounded").is_none(), "{header}");

    let trailer = values.last().unwrap();
    assert_eq!(trailer["schema"], "records-stream-end/v1");
    assert_eq!(trailer["complete"], true);

    // Counts agree with the lines, by type, as medrec checks them.
    let body = &values[1..values.len() - 1];
    let mut counted = std::collections::BTreeMap::<String, u64>::new();
    for v in body {
        *counted
            .entry(v["resourceType"].as_str().unwrap().to_string())
            .or_default() += 1;
    }
    let trailer_counts: std::collections::BTreeMap<String, u64> =
        serde_json::from_value(trailer["counts"].clone()).unwrap();
    assert_eq!(counted, trailer_counts);
    let expect = [
        ("AllergyIntolerance", 1),
        ("Binary", 3),
        ("Condition", 1),
        ("DiagnosticReport", 1),
        ("DocumentReference", 1),
        ("Media", 1),
        ("Medication", 1),
        ("MedicationRequest", 1),
        // One search, every category: laboratory, vital signs and the rest.
        ("Observation", 4),
        ("Patient", 1),
        ("Practitioner", 1),
        ("Specimen", 1),
    ];
    assert_eq!(
        trailer_counts,
        expect
            .iter()
            .map(|(k, v)| (k.to_string(), *v as u64))
            .collect()
    );

    // The server's text, minified: 13.50 stays 13.50.
    assert!(
        lines.iter().any(|l| l.contains(r#""value":13.50"#)),
        "decimal rewritten"
    );
    assert!(lines.iter().all(|l| !l.contains("\n  ")));
    // Each Binary follows its DocumentReference.
    let pos = |t: &str, id: &str| {
        body.iter()
            .position(|v| v["resourceType"] == t && v["id"] == id)
            .unwrap()
    };
    assert!(pos("DocumentReference", "doc-1") < pos("Binary", "bin-pdf-1"));
    assert!(pos("DocumentReference", "doc-1") < pos("Binary", "bin-html-1"));
    // Specimen and Media are read from what names them, Oracle's searches of
    // them taking only `_id`; a Media's file follows it.
    assert_eq!(pos("Media", "media-1") + 1, pos("Binary", "bin-media-1"));
    let hits = |path: &str| mock.get(|st| st.hits.get(path).copied());
    assert_eq!(hits("Specimen"), None);
    assert_eq!(hits("Media"), None);
    assert_eq!(hits("Specimen/spec-1"), Some(1));
    assert_eq!(hits("Media/media-1"), Some(1));
    assert_eq!(body[0]["resourceType"], "Patient");
    // No other patient's records.
    assert!(body.iter().all(|v| !v.to_string().contains(CHILD_PATIENT)));

    // Refused searches are skips, not the end of the export.
    let skipped = trailer["skipped"].as_array().unwrap();
    let skip = |search: &str| {
        skipped
            .iter()
            .find(|s| s["search"] == search)
            .map(|s| s["code"].as_str().unwrap().to_string())
    };
    assert_eq!(skip("NutritionOrder").as_deref(), Some("unsupported"));
    assert_eq!(skip("Device").as_deref(), Some("forbidden"));
}

#[test]
fn since_narrows_dated_searches() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let (values, _) = export_stream(&ctx, SELF_PATIENT, Some("2026-02-01"));
    assert_eq!(values[0]["since"], "2026-02-01");
    let unbounded: Vec<&str> = values[0]["since_unbounded"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for t in [
        "Patient",
        "AllergyIntolerance",
        "Condition",
        "Medication",
        "Practitioner",
    ] {
        assert!(unbounded.contains(&t), "{t} in {unbounded:?}");
    }
    for t in ["Observation", "DocumentReference", "Binary", "Encounter"] {
        assert!(!unbounded.contains(&t), "{t} in {unbounded:?}");
    }
    let trailer = values.last().unwrap();
    // One undated observation and two from February on.
    assert_eq!(trailer["counts"]["Observation"], 3);
    assert_eq!(trailer["counts"]["AllergyIntolerance"], 1);
}

#[test]
fn an_export_to_a_directory_writes_one_private_file() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    mock.set(|st| st.pick = Pick::Child);
    login(&ctx, "child1");
    let out = dir.path().join("export");
    commands::records::run(
        &ctx,
        &cerner::cli::RecordsCmd::Export(cerner::cli::ExportArgs {
            who: cerner::cli::PatientArgs {
                patient: Some("child1".into()),
                org: None,
            },
            since: None,
            ndjson: false,
            output: Some(out.clone()),
        }),
    )
    .unwrap();
    let path = out.join("records.ndjson");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.lines().next().unwrap().contains(CHILD_PATIENT));
    assert!(text.contains(r#""relationship":"proxy""#));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn export_to_a_file_is_for_synthetic_servers_only() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    ctx.update_settings(&acct1(&ctx), |s| {
        s.upsert(session::Context {
            id: "pat-0001".into(),
            organization: "1000-1".into(),
            organization_name: "Example Health".into(),
            fhir_base: "https://fhir.example.org/api/FHIR/R4".into(),
            label: Some("adult9".into()),
            relationship: Some("self".into()),
            fhir_user: None,
            signed_in_at: "2026-01-01T00:00:00Z".into(),
        })
    })
    .unwrap();
    let e = commands::records::run(
        &ctx,
        &cerner::cli::RecordsCmd::Export(cerner::cli::ExportArgs {
            who: cerner::cli::PatientArgs {
                patient: Some("adult9".into()),
                org: None,
            },
            since: None,
            ndjson: false,
            output: Some(dir.path().join("x")),
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 2);
    // The remedy is medrec's own import, which runs the export.
    assert!(
        format!("{e:?}")
            .contains("import --from cerner --from-profile acct1 --org 1000-1 --patient adult9"),
        "{e:?}"
    );
    assert!(!dir.path().join("x").exists());
}

#[test]
fn documents_list_and_download_verify_the_bytes() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let who = cerner::cli::PatientArgs::default();
    let docs = commands::documents::list(&ctx, &who, &pk_cli_documents::RangeArgs::default())
        .unwrap()
        .documents;
    let ids: Vec<&str> = docs.iter().map(|d| d.document.id.as_str()).collect();
    assert_eq!(ids, ["doc-1", "doc-1#2"]);
    assert_eq!(docs[0].document.date.as_deref(), Some("2026-01-06"));

    let out = dir.path().join("docs");
    commands::documents::run(
        &ctx,
        &cerner::cli::DocumentsCmd::Download {
            id: None,
            all: true,
            output: out.clone(),
            who: who.clone(),
            range: pk_cli_documents::RangeArgs::default(),
        },
    )
    .unwrap();
    let pdf = std::fs::read(out.join("2026-01-06_doc-1.pdf")).unwrap();
    assert!(pdf.starts_with(b"%PDF"));
    let html = std::fs::read_to_string(out.join("2026-01-06_doc-1_2.html")).unwrap();
    assert!(html.contains("Synthetic visit note"));

    let one = dir.path().join("one.html");
    commands::documents::run(
        &ctx,
        &cerner::cli::DocumentsCmd::Download {
            id: Some("doc-1#2".into()),
            all: false,
            output: one.clone(),
            who: who.clone(),
            range: pk_cli_documents::RangeArgs::default(),
        },
    )
    .unwrap();
    assert!(one.exists());
    let e = commands::documents::run(
        &ctx,
        &cerner::cli::DocumentsCmd::Download {
            id: Some("nope".into()),
            all: false,
            output: dir.path().join("nope"),
            who,
            range: pk_cli_documents::RangeArgs::default(),
        },
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 4);
}

#[test]
fn api_reads_and_refuses_writes_and_other_hosts() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let api = |method: &str, path: &str| {
        commands::api::run(
            &ctx,
            &cerner::cli::ApiArgs {
                method: method.into(),
                path: path.into(),
                who: Default::default(),
            },
        )
    };
    api("GET", &format!("Patient/{SELF_PATIENT}")).unwrap();
    assert_eq!(api("POST", "Patient").unwrap_err().exit_code(), 2);
    assert_eq!(
        api("GET", "https://elsewhere.example/Patient/x")
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        api("GET", "Observation/no-such").unwrap_err().exit_code(),
        4
    );
    assert_eq!(
        api("GET", &format!("Patient/{CHILD_PATIENT}"))
            .unwrap_err()
            .exit_code(),
        3
    );
}

fn skips(trailer: &serde_json::Value) -> Vec<(String, String, String)> {
    trailer["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let text = |k: &str| s[k].as_str().unwrap_or_default().to_string();
            (text("resource_type"), text("id"), text("code"))
        })
        .collect()
}

#[test]
fn results_the_server_withholds_are_one_skip_each() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    const OUTSIDE: &str = "Client not authorized for Condition - Outside Record Problems. \
         Search results of this type have not been included.";
    const SMARTDATA: &str = "User not authorized for Observation - SmartData Elements. \
         Search results of this type have not been included.";
    mock.set(|st| {
        st.withhold.push(("Condition".into(), OUTSIDE.into()));
        st.withhold.push(("Observation".into(), SMARTDATA.into()));
    });
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["complete"], true);
    // What was served is kept.
    assert_eq!(trailer["counts"]["Condition"], 1);
    assert_eq!(trailer["counts"]["Observation"], 4);
    let withheld: Vec<(String, String)> = trailer["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["reason"].as_str().unwrap().contains("left out"))
        .map(|s| {
            assert_eq!(s["code"], "forbidden", "{s}");
            assert!(s.get("id").is_none(), "{s}");
            // Its searches were served, so it names none as left out.
            assert!(s.get("search").is_none(), "{s}");
            let text = |k: &str| s[k].as_str().unwrap().to_string();
            (text("resource_type"), text("reason"))
        })
        .collect();
    assert_eq!(withheld.len(), 2, "{withheld:?}");
    assert_eq!(withheld[0].0, "Condition");
    assert!(withheld[0]
        .1
        .starts_with("the server left out some results of Condition: "));
    assert!(withheld[0].1.contains("Outside Record Problems"));
    assert_eq!(withheld[1].0, "Observation");
    assert!(withheld[1]
        .1
        .starts_with("the server left out some results of Observation: "));
    assert!(withheld[1].1.contains("SmartData Elements"));
}

#[test]
fn documents_list_carries_what_the_server_withheld() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    const NOTES: &str = "Client not authorized for DocumentReference - Outside Record - \
         Clinical Notes. Search results of this type have not been included.";
    // The DocumentReference search.
    mock.set(|st| st.withhold.push(("DocumentReference".into(), NOTES.into())));
    let who = cerner::cli::PatientArgs::default();
    let found =
        commands::documents::list(&ctx, &who, &pk_cli_documents::RangeArgs::default()).unwrap();
    // What was served is listed.
    assert_eq!(found.documents.len(), 2);
    let withheld = serde_json::to_value(&found.withheld).unwrap();
    assert_eq!(
        withheld,
        serde_json::json!([{
            "resource_type": "DocumentReference",
            "reason": format!(
                "the server left out some results of \
                 DocumentReference?category=clinical-note and 1 more: {NOTES}"
            ),
            "code": "forbidden",
        }])
    );
}

#[test]
fn an_export_goes_past_files_elsewhere_and_answers_that_are_not_fhir() {
    use serde_json::json;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    mock.set(|st| {
        let me = json!({"reference": format!("Patient/{SELF_PATIENT}")});
        // A note whose file is on another server.
        let far = json!({
            "resourceType": "DocumentReference", "id": "doc-far", "subject": me,
            "date": "2026-02-01T00:00:00Z",
            "category": [{"coding": [{"code": "clinical-note"}]}],
            "content": [{"attachment": {"contentType": "application/pdf",
                "url": "https://elsewhere.example.org/api/FHIR/R4/Binary/bin-far"}}]
        });
        st.resources
            .entry("DocumentReference".into())
            .or_default()
            .push((far.clone(), far.to_string()));
        // A search entry that is not a resource.
        let goal = json!({"id": "goal-x", "subject": me});
        st.resources
            .entry("Goal".into())
            .or_default()
            .push((goal.clone(), goal.to_string()));
        // An organization only the Patient names.
        let patients = st.resources.get_mut("Patient").unwrap();
        let (p, text) = patients
            .iter_mut()
            .find(|(p, _)| p["id"] == SELF_PATIENT)
            .unwrap();
        p["managingOrganization"] = json!({"reference": "Organization/org-1"});
        *text = p.to_string();
        let org = json!({"resourceType": "Organization", "id": "org-1", "name": "Example Clinic"});
        st.resources
            .entry("Organization".into())
            .or_default()
            .push((org.clone(), org.to_string()));
        st.faults
            .push(mock_oracle::Fault::not_fhir("Practitioner/prac-1"));
    });

    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["complete"], true);
    let skipped = skips(trailer);
    assert!(
        skipped.contains(&("Binary".into(), "bin-far".into(), "no_file".into())),
        "{skipped:?}"
    );
    assert!(
        skipped.contains(&("Practitioner".into(), "prac-1".into(), "upstream".into())),
        "{skipped:?}"
    );
    assert!(
        skipped
            .iter()
            .any(|(t, _, c)| t == "Goal" && c == "upstream"),
        "{skipped:?}"
    );
    // The searches after the documents ran, and the Patient's reference was read.
    assert_eq!(trailer["counts"]["MedicationRequest"], 1);
    assert_eq!(trailer["counts"]["DocumentReference"], 2);
    assert_eq!(trailer["counts"]["Organization"], 1);
    assert!(trailer["counts"].get("Goal").is_none());
    // Nor was the file fetched from this server under its id, as a path
    // rewritten onto the base would have been.
    assert_eq!(mock.get(|st| st.hits.get("Binary/bin-far").copied()), None);
}

#[test]
fn a_failing_binary_is_retried_in_place_and_fetched_once() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");

    // One 500 is retried at once and the export carries the file.
    mock.set(|st| {
        st.faults
            .push(mock_oracle::Fault::failing("Binary/bin-pdf-1", 1))
    });
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["counts"]["Binary"], 3);
    assert!(skips(trailer).iter().all(|(t, _, _)| t != "Binary"));

    // A file that keeps failing is one skip; doc-1 coming back from the
    // second DocumentReference search does not fetch it again.
    mock.set(|st| {
        st.hits.clear();
        st.faults
            .push(mock_oracle::Fault::failing("Binary/bin-pdf-1", 100));
    });
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["counts"]["Binary"], 2);
    let binary_skips: Vec<_> = skips(trailer)
        .into_iter()
        .filter(|(t, _, _)| t == "Binary")
        .collect();
    assert_eq!(
        binary_skips,
        [(
            "Binary".to_string(),
            "bin-pdf-1".to_string(),
            "upstream".to_string()
        )]
    );
    assert_eq!(mock.get(|st| st.hits["Binary/bin-pdf-1"]), 3);
    assert_eq!(mock.get(|st| st.hits["Binary/bin-html-1"]), 1);
}

#[test]
fn a_revoked_token_is_renewed_once_and_the_export_goes_on() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let grants = mock.get(|st| st.refresh_grants);
    mock.set(|st| st.forget_tokens());
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["complete"], true);
    assert_eq!(trailer["counts"]["Patient"], 1);
    assert_eq!(mock.get(|st| st.refresh_grants), grants + 1);
    assert!(stored(&ctx, SELF_PATIENT).refused_at.is_none());
}

/// The token ends partway and nothing renews it (the token endpoint is down): the
/// export and `documents download --all` stop there after one try, rather than
/// skip what is left.
#[test]
fn a_renewal_that_fails_ends_an_export_and_a_download() {
    for download in [false, true] {
        let mock = MockOracle::start();
        let dir = tempfile::tempdir().unwrap();
        let ctx = ctx(dir.path(), &mock, |_| {});
        login(&ctx, "adult1");
        let asked = mock.get(|st| st.token_requests);
        mock.set(|st| st.tokens_end_at = Some("Binary/"));
        let e = if download {
            let all = cerner::cli::DocumentsCmd::Download {
                id: None,
                all: true,
                output: dir.path().join("docs"),
                who: cerner::cli::PatientArgs::default(),
                range: pk_cli_documents::RangeArgs::default(),
            };
            commands::documents::run(&ctx, &all).unwrap_err()
        } else {
            export_result(&ctx, SELF_PATIENT).unwrap_err()
        };
        assert_eq!(e.exit_code(), 5, "{e}");
        assert_eq!(mock.get(|st| st.token_requests), asked + 1);
        let binaries =
            |st: &mock_oracle::State| st.hits.keys().filter(|k| k.starts_with("Binary/")).count();
        assert_eq!(mock.get(binaries), 0);
    }
}

/// An export of `patient` that may fail: the error, if any.
fn export_result(ctx: &Ctx, patient: &str) -> Result<(), CliError> {
    let c = contexts(ctx).into_iter().find(|c| c.id == patient).unwrap();
    let t = commands::transport().unwrap();
    let live = live(ctx, &c)?;
    let fhir = cerner::fhir::Fhir::new(&t, &live)?;
    let mut buf = Vec::new();
    let mut w =
        pk_med_records::RecordsWriter::start(&mut buf, &commands::records::header(&c, None))
            .unwrap();
    cerner::export::run(&fhir, &mut w, &c.id, None, &|_| {})
}

#[test]
fn a_refused_renewal_shows_in_status_and_its_token_is_not_sent_again() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    mock.set(|st| {
        st.forget_tokens();
        st.refuse_refresh = true;
    });
    let e = export_result(&ctx, SELF_PATIENT).unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");

    let c = contexts(&ctx).remove(0);
    let s = stored(&ctx, SELF_PATIENT);
    assert!(s.refused_at.is_some());
    let row = commands::auth::patient_dto(&c, Some(&s));
    assert_eq!(row["status"]["authenticated"], false, "{row}");
    assert!(row["status"]["refused_at"].is_string(), "{row}");

    // The next export asks for a grant first (refused again, so none is
    // counted) and sends no FHIR request.
    let reads: usize = mock.get(|st| st.hits.values().sum());
    let grants = mock.get(|st| st.refresh_grants);
    let e = export_result(&ctx, SELF_PATIENT).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert_eq!(mock.get(|st| st.hits.values().sum::<usize>()), reads);
    assert_eq!(mock.get(|st| st.refresh_grants), grants);
}

#[test]
fn a_401_to_a_just_renewed_token_ends_the_sign_in() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let grants = mock.get(|st| st.refresh_grants);
    mock.set(|st| {
        st.faults.push(mock_oracle::Fault {
            path: format!("Patient/{SELF_PATIENT}"),
            status: 401,
            body: "{}".into(),
            times: 2,
            start: None,
        })
    });
    let e = export_result(&ctx, SELF_PATIENT).unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    assert_eq!(mock.get(|st| st.refresh_grants), grants + 1);
    assert!(stored(&ctx, SELF_PATIENT).refused_at.is_some());
}

#[test]
fn a_patient_index_naming_another_server_is_refused() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let mut c = contexts(&ctx).remove(0);
    c.fhir_base = "https://elsewhere.example.org/api/FHIR/R4".into();
    ctx.update_settings(&acct1(&ctx), |s| s.upsert(c)).unwrap();
    let hits = mock.get(|st| st.hits.values().sum::<usize>());
    let Err(e) = commands::api::run(
        &ctx,
        &cerner::cli::ApiArgs {
            method: "GET".into(),
            path: format!("Patient/{SELF_PATIENT}"),
            who: cerner::cli::PatientArgs::default(),
        },
    ) else {
        panic!("a request went out under an edited index")
    };
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("patient index"), "{e}");
    assert_eq!(mock.get(|st| st.hits.values().sum::<usize>()), hits);
}

#[test]
fn an_organization_without_https_is_refused_before_the_network() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    let mut index = commands::orgs::index(&ctx, false).unwrap();
    let mut plain = index.orgs[0].clone();
    plain.id = "9000-9".into();
    plain.name = "Plain Example Clinic".into();
    plain.fhir_base = "http://fhir.example.org/api/FHIR/R4".into();
    plain.address = plain.fhir_base.clone();
    index.orgs.push(plain);
    cerner::fsutil::write_private(
        &cerner::orgs::index_path(&ctx.cache_dir),
        &serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    let Err(e) = commands::auth::run(
        &ctx,
        &AuthCmd::Login(LoginArgs {
            org: "9000-9".into(),
            label: None,
            no_browser: true,
            timeout: 1,
        }),
    ) else {
        panic!("a sign-in started over plain http")
    };
    assert_eq!(e.exit_code(), 2);
    assert!(e.to_string().contains("only https"), "{e}");
}

#[test]
fn a_401_to_a_token_another_process_replaced_uses_the_new_one_without_a_grant() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let c = contexts(&ctx).remove(0);
    let held = stored(&ctx, SELF_PATIENT).tokens.access_token.clone();
    let grants = mock.get(|st| st.refresh_grants);
    let live = live(&ctx, &c).unwrap();

    // This process was refused an older token; the Keychain holds a newer one.
    let s = live.after_refusal("an-older-token").unwrap();
    assert_eq!(s.tokens.access_token, held);
    assert_eq!(mock.get(|st| st.refresh_grants), grants);

    // A 401 to that token too ends this run, but another process has stored
    // a newer one meanwhile, and that one is not marked.
    let mut newer = stored(&ctx, SELF_PATIENT);
    newer.tokens.access_token = "a-newer-token".into();
    store(&ctx, &newer);
    let Err(e) = live.after_refusal(&held) else {
        panic!("a 401 to the token renewed to returned a session")
    };
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("another process"), "{e}");
    let kept = stored(&ctx, SELF_PATIENT);
    assert!(kept.refused_at.is_none());
    assert!(session::usable(&kept, session::now()));
}

#[test]
fn a_401_with_no_way_to_renew_marks_the_sign_in_refused() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |c| {
        c.scope = Some("launch/patient openid fhirUser patient/Patient.read".into())
    });
    login(&ctx, "adult1");
    let s = stored(&ctx, SELF_PATIENT);
    assert!(!s.renewable());
    let c = contexts(&ctx).remove(0);

    let Err(e) = live(&ctx, &c)
        .unwrap()
        .after_refusal(&s.tokens.access_token)
    else {
        panic!("a refused token that cannot be renewed returned a session")
    };
    assert_eq!(e.exit_code(), 3);
    assert!(stored(&ctx, SELF_PATIENT).refused_at.is_some());

    // Refused and not renewable: refused before any request.
    let reads: usize = mock.get(|st| st.hits.values().sum());
    let Err(e) = fresh(&ctx, &c) else {
        panic!("a refused sign-in returned a session")
    };
    assert_eq!(e.exit_code(), 3);
    assert!(e.message().contains("has ended"), "{e}");
    assert!(e.to_string().contains("auth login"), "{e}");
    assert_eq!(mock.get(|st| st.hits.values().sum::<usize>()), reads);
}

#[test]
fn a_sign_in_that_does_not_read_asks_for_a_new_one_and_logout_removes_it() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let c = contexts(&ctx).remove(0);
    // An entry in another shape under the same account.
    put_text(
        &ctx,
        &c,
        r#"{"version":1,"access_token":"an-old-token","expires_at":0,"patient":"x"}"#,
    );

    let held = commands::auth::stored(&ctx, &acct1(&ctx), &c).unwrap();
    let row = commands::auth::status_row(&c, &held);
    assert_eq!(row["status"]["authenticated"], false, "{row}");
    assert!(row["status"]["unreadable"].is_string(), "{row}");
    assert_eq!(row["status"]["stored"], true, "{row}");
    assert_eq!(row["credential_in_keychain"], true);
    assert!(!row.to_string().contains("an-old-token"), "{row}");
    commands::auth::run(&ctx, &AuthCmd::Status).unwrap();

    let hits = mock.get(|st| st.hits.values().sum::<usize>());
    let e = export_result(&ctx, SELF_PATIENT).unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    assert!(e.to_string().contains("auth login"), "{e}");
    assert!(!e.to_string().contains("an-old-token"), "{e}");
    assert_eq!(mock.get(|st| st.hits.values().sum::<usize>()), hits);

    commands::auth::run(
        &ctx,
        &AuthCmd::Logout(LogoutArgs {
            org: None,
            patient: None,
            forget: false,
        }),
    )
    .unwrap();
    assert!(text(&ctx, &c).is_none());
}

#[test]
fn an_id_token_without_this_sign_ins_nonce_is_refused_and_nothing_is_stored() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    mock.set(|st| st.wrong_nonce = true);
    let e = commands::auth::run(
        &ctx,
        &AuthCmd::Login(LoginArgs {
            org: ORG_ID.into(),
            label: Some("adult1".into()),
            no_browser: false,
            timeout: 1,
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 3, "{e}");
    assert!(e.to_string().contains("nonce"), "{e}");
    // Refused at the exchange: nothing kept.
    assert_eq!(mock.get(|st| st.nonces), 1);
    assert!(contexts(&ctx).is_empty());
    assert!(sessions(&ctx)
        .load(&session::account(ORG_ID, SELF_PATIENT))
        .unwrap()
        .is_none());
}

#[test]
fn a_search_page_that_fails_keeps_the_pages_before_it_and_is_one_skip() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    // The Observation search has four results, two to a page: its second
    // page is refused.
    mock.set(|st| {
        st.faults
            .push(mock_oracle::Fault::on_page("Observation", 2, 400))
    });
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let observations: Vec<&str> = values
        .iter()
        .filter(|v| v["resourceType"] == "Observation")
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(
        observations.contains(&"obs-lab-1") && observations.contains(&"obs-lab-2"),
        "{observations:?}"
    );
    assert!(!observations.contains(&"obs-lab-3"), "{observations:?}");
    let trailer = values.last().unwrap();
    let laboratory: Vec<&serde_json::Value> = trailer["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["search"] == "Observation")
        .collect();
    assert_eq!(laboratory.len(), 1, "{trailer}");
    assert_eq!(laboratory[0]["code"], "unsupported");
    assert!(
        laboratory[0]["reason"]
            .as_str()
            .unwrap()
            .starts_with("page 2 failed, after 1 that are kept"),
        "{}",
        laboratory[0]
    );
    // A refused search is a skip, not the end of the export.
    assert_eq!(trailer["complete"], true);
}

/// `records export -o <out>` for the signed-in adult, as the command runs
/// it, short of printing and exiting.
fn export_dir(ctx: &Ctx, out: &Path) -> commands::records::DirExport {
    let c = contexts(ctx)
        .into_iter()
        .find(|c| c.id == SELF_PATIENT)
        .unwrap();
    let t = commands::transport().unwrap();
    let live = live(ctx, &c).unwrap();
    let fhir = cerner::fhir::Fhir::new(&t, &live).unwrap();
    let file = pk_med_records::create_export_file(out).unwrap();
    commands::records::export_to_dir(
        file,
        &fhir,
        &commands::records::header(&c, None),
        &c.id,
        None,
        &|_| {},
    )
    .unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut n: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    n.sort();
    n
}

#[test]
fn an_export_to_a_directory_cut_short_keeps_the_last_complete_one() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let out = dir.path().join("export");
    let first = export_dir(&ctx, &out);
    assert!(first.error.is_none() && first.finished.trailer.complete);
    assert_eq!(first.path, out.join("records.ndjson"));
    assert!(first.kept.is_none());
    let before = std::fs::read(out.join("records.ndjson")).unwrap();

    // Partway through, the token is refused, and so is its renewal.
    mock.set(|st| {
        st.refuse_refresh = true;
        st.faults.push(mock_oracle::Fault {
            path: "Condition".into(),
            status: 401,
            body: "{}".into(),
            times: 1,
            start: None,
        });
    });
    let cut = export_dir(&ctx, &out);
    assert_eq!(cut.error.as_ref().map(CliError::exit_code), Some(3));
    assert!(!cut.finished.trailer.complete);
    assert_eq!(cut.path, out.join("records.incomplete.ndjson"));
    assert_eq!(cut.kept, Some(out.join("records.ndjson")));
    assert_eq!(std::fs::read(out.join("records.ndjson")).unwrap(), before);
    assert_eq!(
        names(&out),
        ["records.incomplete.ndjson", "records.ndjson"],
        "and no temporary file"
    );
    // What was read before the refusal is there, and the trailer says the
    // stream is cut short.
    let text = std::fs::read_to_string(&cut.path).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines
        .iter()
        .any(|v| v["resourceType"] == "Patient" && v["id"] == SELF_PATIENT));
    assert_eq!(lines.last().unwrap()["complete"], false);

    // The next complete export replaces records.ndjson and removes the
    // incomplete one.
    mock.set(|st| st.refuse_refresh = false);
    login(&ctx, "adult1");
    let again = export_dir(&ctx, &out);
    assert!(again.error.is_none() && again.kept.is_none());
    assert_eq!(names(&out), ["records.ndjson"]);
}

#[cfg(unix)]
#[test]
fn an_export_to_a_directory_refuses_a_symbolic_link_before_the_network() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let out = dir.path().join("export");
    std::fs::create_dir(&out).unwrap();
    let elsewhere = dir.path().join("elsewhere.ndjson");
    std::fs::write(&elsewhere, "not an export\n").unwrap();
    std::os::unix::fs::symlink(&elsewhere, out.join("records.ndjson")).unwrap();
    let requests = mock.get(|st| (st.hits.values().sum::<usize>(), st.refresh_grants));
    let e = commands::records::run(
        &ctx,
        &cerner::cli::RecordsCmd::Export(cerner::cli::ExportArgs {
            who: cerner::cli::PatientArgs {
                patient: Some("adult1".into()),
                org: None,
            },
            since: None,
            ndjson: false,
            output: Some(out.clone()),
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
    assert!(e.to_string().contains("symbolic link"), "{e}");
    assert_eq!(
        std::fs::read_to_string(&elsewhere).unwrap(),
        "not an export\n"
    );
    assert!(std::fs::symlink_metadata(out.join("records.ndjson"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(names(&out), ["records.ndjson"]);
    assert_eq!(
        mock.get(|st| (st.hits.values().sum::<usize>(), st.refresh_grants)),
        requests,
        "refused before any request"
    );
}

#[test]
fn a_token_answer_without_expires_in_lasts_an_hour_and_shows_when() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    mock.set(|st| st.omit_expires_in = true);
    login(&ctx, "adult1");
    let s = stored(&ctx, SELF_PATIENT);
    assert_eq!(
        s.tokens.expires_at,
        Some(s.tokens.obtained_at + session::UNSTATED_LIFETIME_SECS)
    );
    let c = contexts(&ctx).pop().unwrap();
    let row = commands::auth::patient_dto(&c, Some(&s));
    assert!(row["status"]["expires_at"].is_string(), "{row}");
    assert_eq!(row["status"]["authenticated"], true);
}

/// An id can run past FHIR's 64 characters: a sign-in keeps
/// such a patient, reads it, and exports it.
#[test]
fn a_patient_id_past_64_characters_signs_in_and_exports() {
    use serde_json::json;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    let long = format!("eLong{}", "x".repeat(195));
    mock.set(|st| {
        st.grant_patient = Some(long.clone());
        let patient = json!({"resourceType": "Patient", "id": long});
        let allergy = json!({
            "resourceType": "AllergyIntolerance",
            "id": "allergy-long-1",
            "patient": {"reference": format!("Patient/{long}")}
        });
        for r in [patient, allergy] {
            let kind = r["resourceType"].as_str().unwrap().to_string();
            let text = r.to_string();
            st.resources.entry(kind).or_default().push((r, text));
        }
    });
    login(&ctx, "adult1");
    let s = stored(&ctx, &long);
    assert_eq!(s.patient.as_deref(), Some(long.as_str()));
    let (values, _) = export_stream(&ctx, &long, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["complete"], true, "{trailer}");
    assert_eq!(trailer["counts"]["Patient"], 1, "{trailer}");
    assert_eq!(trailer["counts"]["AllergyIntolerance"], 1, "{trailer}");
}

/// A granted patient id that is not a FHIR id (`..` would climb a request
/// path) is refused, and nothing is kept.
#[test]
fn a_granted_patient_id_that_is_not_a_fhir_id_is_refused() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    mock.set(|st| st.grant_patient = Some("..".into()));
    let e = commands::auth::run(
        &ctx,
        &AuthCmd::Login(LoginArgs {
            org: ORG_ID.into(),
            label: Some("adult1".into()),
            no_browser: false,
            timeout: 1,
        }),
    )
    .unwrap_err();
    assert_eq!(e.exit_code(), 5, "{e}");
    assert!(e.to_string().contains("not a FHIR id"), "{e}");
    assert!(contexts(&ctx).is_empty());
}

/// References written absolute on this server, or with a `_history`
/// version, are followed like relative ones. One on another server is not
/// read as this server's: the mock holds a `Location/loc-far` that must not
/// reach the stream. (Reads by reference go only to this server's base, so
/// the sign-in cannot travel to another host this way; the unit test in
/// src/export.rs covers the base comparison.)
#[test]
fn absolute_and_versioned_references_on_this_server_are_read() {
    use serde_json::json;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let base = mock.fhir_base();
    mock.set(|st| {
        let me = json!({"reference": format!("Patient/{SELF_PATIENT}")});
        let goal = json!({
            "resourceType": "Goal", "id": "goal-refs", "subject": me,
            "expressedBy": {"reference": format!("{base}/Practitioner/prac-abs")},
            "addresses": [{"reference": "Organization/org-v/_history/2"}],
            "outcomeReference": [{"reference": "https://elsewhere.example.org/R4/Location/loc-far"}]
        });
        let prac = json!({"resourceType": "Practitioner", "id": "prac-abs"});
        let org = json!({"resourceType": "Organization", "id": "org-v"});
        // What a misread of the other server's reference would fetch here.
        let far = json!({"resourceType": "Location", "id": "loc-far"});
        for r in [goal, prac, org, far] {
            let kind = r["resourceType"].as_str().unwrap().to_string();
            let text = r.to_string();
            st.resources.entry(kind).or_default().push((r, text));
        }
    });
    let (values, _) = export_stream(&ctx, SELF_PATIENT, None);
    let ids: Vec<String> = values
        .iter()
        .filter_map(|v| {
            Some(format!(
                "{}/{}",
                v["resourceType"].as_str()?,
                v["id"].as_str()?
            ))
        })
        .collect();
    for want in [
        "Goal/goal-refs",
        "Practitioner/prac-abs",
        "Organization/org-v",
    ] {
        assert!(ids.iter().any(|i| i == want), "{want} missing from {ids:?}");
    }
    assert!(
        !ids.iter().any(|i| i == "Location/loc-far"),
        "the other server's Location was read here: {ids:?}"
    );
    assert_eq!(
        mock.get(|st| st.hits.get("Location/loc-far").copied()),
        None
    );
    assert_eq!(values.last().unwrap()["complete"], true);
}

/// A reference whose id FHIR does not allow is one skip in the trailer,
/// naming the type and never the id, and is not requested.
#[test]
fn a_reference_with_an_id_fhir_does_not_allow_is_a_skip() {
    use serde_json::json;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    mock.set(|st| {
        let me = json!({"reference": format!("Patient/{SELF_PATIENT}")});
        let goal = json!({
            "resourceType": "Goal", "id": "goal-bad-ref", "subject": me,
            "expressedBy": {"reference": "Practitioner/has space"},
            "addresses": [{"reference": "Practitioner/has space"}]
        });
        let text = goal.to_string();
        st.resources
            .entry("Goal".into())
            .or_default()
            .push((goal, text));
    });
    let (values, lines) = export_stream(&ctx, SELF_PATIENT, None);
    let trailer = values.last().unwrap();
    assert_eq!(trailer["complete"], true);
    let refused: Vec<_> = skips(trailer)
        .into_iter()
        .filter(|(t, _, code)| t == "Practitioner" && code == "invalid_reference")
        .collect();
    assert_eq!(
        refused,
        [(
            "Practitioner".into(),
            String::new(),
            "invalid_reference".into()
        )]
    );
    assert!(!lines.last().unwrap().contains("has space"));
    assert_eq!(
        mock.get(|st| st.hits.keys().filter(|k| k.contains("has")).count()),
        0
    );
}

/// A command that uses a sign-in names its profile: none, or one not
/// configured, is exit 2 naming the configured ones, before the vault or
/// the organization is reached.
#[test]
fn a_command_without_its_profile_is_refused_before_the_vault_or_the_network() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let hits = mock.get(|st| st.hits.values().sum::<usize>());
    for profile in [None, Some("acct9")] {
        ctx.profile = profile.map(str::to_string);
        let refusals = [
            commands::auth::run(&ctx, &AuthCmd::Status).unwrap_err(),
            commands::patients::run(&ctx, &PatientsCmd::List { status: true }).unwrap_err(),
            commands::api::run(
                &ctx,
                &cerner::cli::ApiArgs {
                    method: "GET".into(),
                    path: format!("Patient/{SELF_PATIENT}"),
                    who: cerner::cli::PatientArgs::default(),
                },
            )
            .unwrap_err(),
            commands::auth::run(
                &ctx,
                &AuthCmd::Login(LoginArgs {
                    org: ORG_ID.into(),
                    label: None,
                    no_browser: true,
                    timeout: 1,
                }),
            )
            .unwrap_err(),
        ];
        for e in refusals {
            assert_eq!(e.exit_code(), 2, "{e}");
            assert!(e.to_string().contains("acct1"), "{e}");
        }
    }
    assert_eq!(mock.get(|st| st.hits.values().sum::<usize>()), hits);
}

/// The sign-in opens in the profile's own window at the authorize address,
/// and the window is closed once the answer has arrived.
#[test]
fn a_sign_in_opens_the_profiles_window_and_closes_it_when_the_answer_arrives() {
    use std::sync::Mutex;
    struct Closes(Arc<Mutex<bool>>);
    impl Drop for Closes {
        fn drop(&mut self) {
            *self.0.lock().unwrap() = true;
        }
    }
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = ctx(dir.path(), &mock, |_| {});
    let opened: Arc<Mutex<Vec<(String, bool)>>> = Arc::default();
    let closed: Arc<Mutex<bool>> = Arc::default();
    let (o, c) = (opened.clone(), closed.clone());
    ctx.window = Box::new(move |w: &commands::Opening<'_>| {
        o.lock().unwrap().push((
            w.profile.name().to_string(),
            w.address.contains("/personas/patient/authorize?"),
        ));
        browser(w.address);
        Ok(Box::new(Closes(c.clone())) as commands::Window)
    });
    ctx.browser = Box::new(|_: &str| panic!("the default browser opens only without the window"));
    login(&ctx, "adult1");
    assert_eq!(*opened.lock().unwrap(), [("acct1".to_string(), true)]);
    assert!(*closed.lock().unwrap(), "the window outlived the sign-in");
    assert_eq!(contexts(&ctx).len(), 1);
}

/// `auth logout` in another terminal while an export runs: the export stops at its
/// next request, though its token is in date, and reads no keychain item to see it.
#[test]
fn a_logout_during_an_export_ends_it() {
    /// Signs out once the stream has the patient.
    struct SignsOut<'a> {
        ctx: &'a Ctx,
        keys: Arc<MemoryKeys>,
        reads: Option<usize>,
    }
    impl std::io::Write for SignsOut<'_> {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let patient = String::from_utf8_lossy(b).contains(r#""resourceType":"Patient""#);
            if self.reads.is_none() && patient {
                commands::auth::run(self.ctx, &logout()).unwrap();
                self.reads = Some(self.keys.reads());
            }
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn logout() -> AuthCmd {
        AuthCmd::Logout(LogoutArgs {
            org: None,
            patient: None,
            forget: false,
        })
    }
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = ctx(dir.path(), &mock, |_| {});
    let keys = Arc::new(MemoryKeys::new());
    ctx.vault = Arc::new(Vault::new(keys.clone(), dir.path().join("vault")));
    login(&ctx, "adult1");
    let c = contexts(&ctx).remove(0);
    let t = commands::transport().unwrap();
    let live = live(&ctx, &c).unwrap();
    let fhir = cerner::fhir::Fhir::new(&t, &live).unwrap();
    let mut out = SignsOut {
        ctx: &ctx,
        keys: keys.clone(),
        reads: None,
    };
    let mut w =
        pk_med_records::RecordsWriter::start(&mut out, &commands::records::header(&c, None))
            .unwrap();
    let hits = mock.get(|st| st.hits.values().sum::<usize>());
    let e = cerner::export::run(&fhir, &mut w, &c.id, None, &|_| {}).unwrap_err();
    assert_eq!((e.exit_code(), e.reason()), (3, Some(Reason::NoCredential)));
    drop(w);
    assert_eq!(out.reads, Some(keys.reads()));
    assert_eq!(
        mock.get(|st| st.hits.values().sum::<usize>()),
        hits + 1,
        "only the Patient"
    );
}

/// `profiles remove` asks first (exit 6 when it cannot), then deletes the
/// profile's sign-ins, its browser profile and the profile.
#[test]
fn profiles_remove_takes_the_sign_ins_and_the_browser_profile_with_it() {
    use std::sync::Mutex;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = ctx(dir.path(), &mock, |_| {});
    // The browser profile a sign-in in acct1 would have left, under the
    // test's own root: pk-cli-browser removes it there, never the owner's.
    let root = dir.path().join("data");
    let storage = acct1(&ctx).storage().clone();
    let kept = root
        .join("piekstra.cerner")
        .join(format!("browser-profile-{storage}"));
    std::fs::create_dir_all(&kept).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(pk_cli_browser::named_profile_exists_in(&root, "cerner", &storage).unwrap());
    let forgot: Arc<Mutex<Vec<String>>> = Arc::default();
    let (f, r) = (forgot.clone(), root.clone());
    ctx.browser_profiles.forget = Box::new(move |name: &StorageName| {
        f.lock().unwrap().push(name.to_string());
        pk_cli_browser::forget_named_profile_in(&r, "cerner", name).map_err(CliError::from)
    });
    login(&ctx, "adult1");
    let account = contexts(&ctx)[0].account();
    let was = sessions(&ctx);
    let remove = |force| {
        cerner::cli::ProfilesCmd::Shared(ProfilesWithoutAdopt::Remove {
            name: p().to_string(),
            force,
        })
    };
    let e = commands::profiles::run(&ctx, &remove(false)).unwrap_err();
    assert_eq!(e.exit_code(), 6, "{e}");
    assert!(sessions(&ctx).load(&account).unwrap().is_some());

    assert!(
        kept.exists(),
        "a refused removal removed the browser profile"
    );
    commands::profiles::run(&ctx, &remove(true)).unwrap();
    assert!(was.load(&account).unwrap().is_none());
    // Once before anything is deleted, and once more under the lock.
    let forgot = forgot.lock().unwrap();
    assert!(forgot.iter().all(|f| *f == storage.to_string()) && !forgot.is_empty());
    assert!(!kept.exists());
    assert!(!ctx.config().unwrap().profiles.contains(&p()));
    let e = commands::profiles::run(&ctx, &remove(true)).unwrap_err();
    assert_eq!(e.exit_code(), 2, "{e}");
}

/// An alias names the tenant for the commands that read a stored sign-in
/// too, and for logout.
#[test]
fn an_alias_reaches_the_stored_sign_in() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    commands::orgs::run(
        &ctx,
        &cerner::cli::OrgsCmd::Alias {
            name: "home".into(),
            org: ORG_ID.into(),
        },
    )
    .unwrap();
    let who = cerner::cli::PatientArgs {
        patient: Some("adult1".into()),
        org: Some("Home".into()),
    };
    let (_, c) = ctx.signed_in(&who).unwrap();
    assert_eq!(c.id, SELF_PATIENT);
    // An alias to a tenant with no sign-in names both.
    commands::orgs::run(
        &ctx,
        &cerner::cli::OrgsCmd::Alias {
            name: "twin".into(),
            org: mock_oracle::TWIN_ID.into(),
        },
    )
    .unwrap();
    let twin = cerner::cli::PatientArgs {
        patient: None,
        org: Some("twin".into()),
    };
    let e = ctx.signed_in(&twin).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    assert!(e.to_string().contains("`twin`"), "{e}");
    assert!(e.to_string().contains(mock_oracle::TWIN_ID), "{e}");
    let other = cerner::cli::PatientArgs {
        patient: Some("adult1".into()),
        org: Some("elsewhere".into()),
    };
    assert_eq!(ctx.signed_in(&other).unwrap_err().exit_code(), 3);
    commands::auth::run(
        &ctx,
        &AuthCmd::Logout(LogoutArgs {
            org: Some("home".into()),
            patient: None,
            forget: false,
        }),
    )
    .unwrap();
    assert!(contexts(&ctx).is_empty());
}

// ------------------------------------------------- profiles and the vault

/// `auth login` as the profile, with the stand-in browser.
fn try_login(ctx: &Ctx, label: &str) -> Result<(), CliError> {
    commands::auth::run(
        ctx,
        &AuthCmd::Login(LoginArgs {
            org: ORG_ID.into(),
            label: Some(label.into()),
            no_browser: false,
            timeout: 1,
        }),
    )
    .map(drop)
}

fn logout(ctx: &Ctx, patient: Option<&str>) -> Result<(), CliError> {
    commands::auth::run(
        ctx,
        &AuthCmd::Logout(LogoutArgs {
            org: None,
            patient: patient.map(str::to_string),
            forget: false,
        }),
    )
    .map(drop)
}

fn profiles(ctx: &Ctx, cmd: ProfilesWithoutAdopt) -> Result<(), CliError> {
    commands::profiles::run(ctx, &cerner::cli::ProfilesCmd::Shared(cmd))
}

fn remove(ctx: &Ctx, name: &str) -> Result<(), CliError> {
    let name = name.into();
    profiles(ctx, ProfilesWithoutAdopt::Remove { name, force: true })
}

/// A new process's vault: nothing of the key is remembered.
fn reopen(ctx: &mut Ctx, dir: &Path, keys: &Arc<MemoryKeys>) {
    ctx.vault = Arc::new(Vault::new(keys.clone(), dir.join("vault")));
}

/// The vault's entry files with their bytes.
fn files(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let all = std::fs::read_dir(dir.join("vault")).into_iter().flatten();
    let mut all: Vec<_> = all.map(|f| f.unwrap().path()).collect();
    all.retain(|f| f.extension().is_some_and(|e| e == "pkv"));
    all.sort();
    all.into_iter()
        .map(|f| (f.clone(), std::fs::read(f).unwrap()))
        .collect()
}

/// A context over the config, vault and key v0.1.1 wrote
/// (`fixtures/written-by-v0.1.1.json`), with `keys` as the keychain.
fn upgraded(dir: &Path, mock: &MockOracle, keys: &Arc<MemoryKeys>) -> Ctx {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let old: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/written-by-v0.1.1.json")).unwrap();
    let mut ctx = ctx(dir, mock, |_| {});
    std::fs::write(dir.join("config.json"), old["config"].to_string()).unwrap();
    std::fs::create_dir_all(dir.join("vault")).unwrap();
    for (file, sealed) in old["vault"].as_object().unwrap() {
        let bytes = STANDARD.decode(sealed.as_str().unwrap()).unwrap();
        std::fs::write(dir.join("vault").join(file), bytes).unwrap();
    }
    let key = Secret::new(old["vault_key"].as_str().unwrap());
    keys.set("vault-key", &key).unwrap();
    reopen(&mut ctx, dir, keys);
    ctx.profile = Some("adult1".into());
    ctx
}

/// Which of the profile's patients can be used, as `auth status` has it.
fn usable(ctx: &Ctx, name: &str) -> Vec<(String, bool)> {
    let p = signed_in(ctx, name);
    let row = |c: &session::Context| {
        let held = commands::auth::stored(ctx, &p, c).unwrap();
        let row = commands::auth::status_row(c, &held);
        (c.display(), commands::auth::usable(&row))
    };
    contexts_of(ctx, name).iter().map(row).collect()
}

/// What v0.1.1 stored is read with no new sign-in and no new vault key. A rename
/// moves nothing, and the config keeps the shape v0.1.1 reads until then. A
/// profile added under the old name is another one, signed out.
#[test]
fn what_an_earlier_release_stored_works_without_a_new_sign_in() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let keys = Arc::new(MemoryKeys::new());
    let mut ctx = upgraded(dir, &mock, &keys);
    let before = files(dir);
    assert_eq!(before.len(), 3);
    let both = [("adult1".to_string(), true), ("child1".to_string(), true)];
    assert_eq!(usable(&ctx, "adult1"), both);
    assert_eq!(usable(&ctx, "adult2"), [("adult2".to_string(), true)]);
    commands::auth::run(&ctx, &AuthCmd::Status).unwrap();
    let raw = || std::fs::read_to_string(dir.join("config.json")).unwrap();
    assert!(!raw().contains("storage_name"), "{}", raw());

    let rename = ProfilesWithoutAdopt::Rename {
        from: "adult1".into(),
        to: "home".into(),
    };
    profiles(&ctx, rename).unwrap();
    ctx.profile = Some("home".into());
    assert_eq!(usable(&ctx, "home"), both);
    assert_eq!(files(dir), before);
    assert_eq!(keys.writes(), 1, "the key stays the one that was there");

    let name = "adult1".into();
    profiles(&ctx, ProfilesWithoutAdopt::Add { name }).unwrap();
    assert!(usable(&ctx, "adult1").is_empty());
    assert_ne!(signed_in(&ctx, "adult1").storage().as_str(), "adult1");
    ctx.profile = Some("home".into());
    logout(&ctx, Some("child1")).unwrap();
    assert_eq!(usable(&ctx, "home"), [("adult1".to_string(), true)]);
    assert_eq!(files(dir).len(), 2);
}

/// A keychain that does not give the vault's key has lost nothing. A sign-in and
/// the removal of a leftover stop before the window opens, `auth status` and a
/// read have the error, and nothing changes. `auth logout` and `profiles remove`
/// read no vault key, and stop only where nothing can be deleted.
#[test]
fn a_keychain_that_does_not_give_the_key_stops_with_nothing_changed() {
    use pk_cli_config::profile::command::ProfileHost;
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let keys = Arc::new(MemoryKeys::new());
    let mut ctx = upgraded(dir, &mock, &keys);
    ctx.window = Box::new(|_: &commands::Opening<'_>| panic!("the window opened"));
    ctx.browser = Box::new(|_: &str| panic!("the browser opened"));
    let before = files(dir);
    let raw = || std::fs::read_to_string(dir.join("config.json")).unwrap();
    // The directory and its cache, so that a sign-in gets as far as the vault.
    ctx.update(|c| c.set("directory_url", &mock.directory_url()))
        .unwrap();
    let config = raw();
    let left = pk_cli_config::profile::leftovers::Leftover {
        storage_name: StorageName::parse("adult9").unwrap(),
        entries: 1,
        browser_profile: true,
        files: 0,
    };
    let refusals = Refusal::ALL.map(Some).into_iter().chain([None]);
    for (how, code) in refusals.zip([1, 3, 3, 5]) {
        match how {
            Some(how) => keys.refuse(how),
            None => keys.cut_off(),
        }
        reopen(&mut ctx, dir, &keys);
        let expect = |what: &str, r: Result<(), CliError>| {
            let e = r.err().unwrap_or_else(|| panic!("{what} went through"));
            assert_eq!(e.exit_code(), code, "{what}: {e}");
            if how.is_some() {
                assert_eq!(e.reason(), Some(Reason::KeyNotRead), "{what}: {e}");
            }
        };
        expect("login", try_login(&ctx, "adult1"));
        expect(
            "status",
            commands::auth::run(&ctx, &AuthCmd::Status).map(drop),
        );
        let who = signed_in(&ctx, "adult1");
        let c = contexts_of(&ctx, "adult1").remove(0);
        let live = ctx.live(&commands::transport().unwrap(), &who, &c);
        expect("a read", live.map(drop));
        ctx.browser_profiles.forget = Box::new(|_| panic!("the browser profile was touched"));
        let host = commands::profiles::Host(&ctx);
        expect("a leftover", host.remove_leftover(&left));
        ctx.browser_profiles.forget = Box::new(|_| Ok(false));
        assert_eq!(files(dir), before);
        assert_eq!(raw(), config);
        if how.is_none() {
            expect("logout", logout(&ctx, None));
            expect("remove", remove(&ctx, "adult1"));
            assert_eq!(files(dir), before);
            assert_eq!(raw(), config);
        }
    }

    keys.reconnect();
    keys.refuse(Refusal::Denied);
    reopen(&mut ctx, dir, &keys);
    let reads = keys.reads();
    logout(&ctx, None).unwrap();
    remove(&ctx, "adult2").unwrap();
    assert!(files(dir).is_empty());
    assert!(contexts_of(&ctx, "adult1").is_empty());
    assert_eq!(keys.reads(), reads, "a dialog");
}

/// With the vault's key lost, `auth status` and a sign-in say so and name `auth
/// reset`, which takes every sign-in of every config and needs a yes.
#[test]
fn a_lost_vault_key_is_named_and_reset() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let keys = Arc::new(MemoryKeys::new());
    let mut ctx = upgraded(dir, &mock, &keys);
    let asked = commands::auth::reset_question(&ctx);
    assert!(!asked.contains("of them"), "{asked}");
    assert!(asked.contains("again yourself"), "{asked}");
    keys.forget();
    reopen(&mut ctx, dir, &keys);
    ctx.update(|c| c.set("directory_url", &mock.directory_url()))
        .unwrap();
    for e in [
        commands::auth::run(&ctx, &AuthCmd::Status).unwrap_err(),
        try_login(&ctx, "adult1").unwrap_err(),
    ] {
        assert!(e.remedy().unwrap().contains("cerner auth reset"), "{e}");
    }
    // `auth key` reports the lost key and returns its exit code through `run`,
    // for `main` to end with: 1, as the README says.
    let key = AuthCmd::Key(pk_cli_auth::key::KeyArgs {
        no_dialog: true,
        wait: None,
    });
    assert_eq!(commands::auth::run(&ctx, &key).unwrap(), 1);
    let reset = |ctx: &Ctx, force| commands::auth::run(ctx, &AuthCmd::Reset { force });
    assert_eq!(reset(&ctx, false).unwrap_err().exit_code(), 6);
    assert_eq!(files(dir).len(), 3);
    // The family's `auth-reset/v1`: `entries_removed`, `sessions_removed` too
    // (v0.2's name, deprecated), and who signs in again.
    let v = commands::auth::reset_done(&ctx).unwrap();
    assert_eq!(v["entries_removed"], 3, "{v}");
    assert_eq!(v["sessions_removed"], v["entries_removed"], "{v}");
    assert_eq!(v["ended_at_provider"], false, "{v}");
    assert!(
        v["remedy"]
            .as_str()
            .unwrap_or_default()
            .contains("cerner auth login --profile adult1 --org <ORG>"),
        "{v}"
    );
    let text = commands::auth::reset_text(&v);
    assert!(
        text.starts_with(
            "removed 3 stored sign-in(s) and the vault's key\nSign in again: `cerner auth login \
             --profile adult1 --org <ORG>`"
        ),
        "{text}"
    );
    assert!(files(dir).is_empty());
    reopen(&mut ctx, dir, &keys);
    ctx.update(|c| {
        c.redirect_port = Some(free_port());
        Ok(())
    })
    .unwrap();
    login(&ctx, "adult1");
    assert_eq!(files(dir).len(), 1);
}

/// A profile removed while its sign-in window was open: nothing of the sign-in is
/// stored, also when one of its name was added since, and the browser profile the
/// window made goes.
#[test]
fn a_sign_in_stores_nothing_for_a_profile_removed_meanwhile() {
    use std::sync::Mutex;
    for added_again in [false, true] {
        let mock = MockOracle::start();
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = ctx(dir.path(), &mock, |_| {});
        let storage = acct1(&ctx).storage().to_string();
        let forgot: Arc<Mutex<Vec<String>>> = Arc::default();
        let f = forgot.clone();
        ctx.browser_profiles.forget = Box::new(move |name: &StorageName| {
            f.lock().unwrap().push(name.to_string());
            Ok(true)
        });
        let config = ctx.store.clone();
        ctx.window = Box::new(move |o: &commands::Opening<'_>| {
            config.update(|c: &mut Config| {
                c.profiles.remove(&p());
                if added_again {
                    c.profiles.add(p());
                }
                Ok(())
            })?;
            browser(o.address);
            Ok(Box::new(()) as commands::Window)
        });
        try_login(&ctx, "adult1").unwrap_err();
        assert!(files(dir.path()).is_empty());
        assert_eq!(ctx.configured().unwrap().contains(&p()), added_again);
        if added_again {
            assert!(contexts(&ctx).is_empty());
        }
        assert_eq!(*forgot.lock().unwrap(), [storage]);
    }
}

/// A sign-in that could not be stored leaves the profile listing what it listed.
#[test]
fn a_sign_in_that_cannot_be_stored_lists_no_patient() {
    for signed_in_before in [false, true] {
        let mock = MockOracle::start();
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut ctx = ctx(dir, &mock, |_| {});
        if signed_in_before {
            login(&ctx, "adult1");
        }
        let before = contexts(&ctx);
        // A directory is in the entry's place by the time the session is written.
        let scratch = Vault::new(MemoryKeys::new(), dir.join("scratch").join("vault"));
        let account = session::account(ORG_ID, SELF_PATIENT);
        let entry = sessions(&ctx).entry_name(&account).unwrap();
        scratch.put(&entry, &Secret::new("x")).unwrap();
        let file = files(&dir.join("scratch"))[0]
            .0
            .file_name()
            .unwrap()
            .to_owned();
        let place = dir.join("vault").join(file);
        ctx.window = Box::new(move |o: &commands::Opening<'_>| {
            assert_eq!(std::fs::remove_file(&place).is_ok(), signed_in_before);
            std::fs::create_dir_all(place.join("in-the-way")).unwrap();
            browser(o.address);
            Ok(Box::new(()) as commands::Window)
        });
        try_login(&ctx, "new").unwrap_err();
        assert_eq!(contexts(&ctx), before);
    }
}

/// A sign-in that held the lock had listed its patient when the logout's first
/// pass ran, and stores the session after it: the second pass takes that too.
#[test]
fn a_logout_during_a_sign_in_leaves_nothing() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx1 = ctx(dir.path(), &mock, |_| {});
    login(&ctx1, "adult1");
    let c = contexts(&ctx1).remove(0);
    let kept = text(&ctx1, &c).unwrap();
    let (ready, waits) = std::sync::mpsc::channel();
    let lock = dir.path().join("token-refresh.lock");
    let (store, dir2, entry) = (
        ctx1.store.clone(),
        dir.path().to_path_buf(),
        sessions(&ctx1).entry_name(&c.account()).unwrap(),
    );
    let vault = ctx1.vault.clone();
    std::thread::scope(|s| {
        s.spawn(move || {
            RefreshLock::at(lock)
                .hold(|| {
                    ready.send(()).unwrap();
                    let listed = || {
                        let c: Config = store.load().unwrap();
                        let s: session::ProfileSettings = c.profiles.settings(&p()).unwrap();
                        !s.contexts.is_empty()
                    };
                    // A logout that fails, or does not clear the profile, ends the
                    // test here rather than hang it.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while listed() {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "the logout never cleared the profile"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    assert!(files(&dir2).is_empty());
                    vault.put(&entry, &Secret::new(kept))
                })
                .unwrap();
        });
        waits.recv().unwrap();
        logout(&ctx1, None).unwrap();
    });
    assert!(contexts(&ctx1).is_empty());
    assert!(files(dir.path()).is_empty(), "the sign-in stayed");
}

/// An entry that does not read, and one a newer cerner stored, are in their own
/// row: the other patients of the profile show. A sign-in does not replace the
/// newer one.
#[test]
fn an_entry_that_does_not_read_is_named_in_its_row() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let mut ctx = upgraded(dir.path(), &mock, &Arc::new(MemoryKeys::new()));
    let p = signed_in(&ctx, "adult1");
    let c = contexts_of(&ctx, "adult1").remove(0);
    let entry = ctx.sessions(&p).entry_name(&c.account()).unwrap();
    ctx.window = Box::new(|_: &commands::Opening<'_>| panic!("the window opened"));
    ctx.update(|c| c.set("directory_url", &mock.directory_url()))
        .unwrap();
    for (text, says) in [
        ("not-a-session", "auth login --profile adult1"),
        (r#"{"format":99,"keys":[]}"#, "self-update"),
    ] {
        ctx.vault.put(&entry, &Secret::new(text)).unwrap();
        let held = commands::auth::stored(&ctx, &p, &c).unwrap();
        let commands::auth::Stored::Unreadable(e) = &held else {
            panic!("{text} read");
        };
        assert!(e.remedy().unwrap().contains(says), "{e}");
        let row = commands::auth::status_row(&c, &held);
        assert_eq!(row["credential_in_keychain"], true);
        assert!(!row.to_string().contains(text), "{row}");
        assert_eq!(usable(&ctx, "adult1")[1], ("child1".to_string(), true));
        commands::auth::run(&ctx, &AuthCmd::Status).unwrap();
    }
    let e = try_login(&ctx, "adult1").unwrap_err();
    assert!(e.remedy().unwrap().contains("self-update"), "{e}");
    assert_eq!(
        ctx.vault.get(&entry).unwrap().unwrap().expose(),
        r#"{"format":99,"keys":[]}"#
    );
}

/// A sign-in whose config write never came has no patient listed for it. `profiles
/// remove` takes it too when the vault reads without a dialog; else it stays and
/// `profiles leftovers` has it.
#[test]
fn a_removed_profile_leaves_no_sign_in_behind() {
    use pk_cli_config::profile::command::ProfileHost;
    let mock = MockOracle::start();
    for dialog in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let keys = Arc::new(MemoryKeys::new());
        let mut ctx = upgraded(dir, &mock, &keys);
        ctx.vault
            .put("adult1/9000-1/eOrphan", &Secret::new("{}"))
            .unwrap();
        reopen(&mut ctx, dir, &keys);
        if dialog {
            keys.refuse(Refusal::Denied);
        }
        remove(&ctx, "adult1").unwrap();
        assert_eq!(files(dir).len(), if dialog { 2 } else { 1 });
        if dialog {
            keys.reconnect();
            let asked = commands::auth::reset_question(&ctx);
            assert!(asked.contains("1 of them of no profile"), "{asked}");
            let left = pk_cli_config::profile::leftovers::Leftover {
                storage_name: StorageName::parse("adult1").unwrap(),
                entries: 1,
                browser_profile: false,
                files: 0,
            };
            commands::profiles::Host(&ctx)
                .remove_leftover(&left)
                .unwrap();
            assert_eq!(files(dir).len(), 1);
        }
        assert_eq!(usable(&ctx, "adult2"), [("adult2".to_string(), true)]);
    }
}

/// Settings that do not read name no patient, so the removal needs the vault's
/// key: not given, the browser profile and the sign-ins stay.
#[test]
fn a_profile_with_settings_that_do_not_read_is_removed_whole_or_not_at_all() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let keys = Arc::new(MemoryKeys::new());
    let mut ctx = upgraded(dir, &mock, &keys);
    let config = dir.join("config.json");
    let mut c: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    c["profiles"]["adult1"]["contexts"] = "not a list".into();
    std::fs::write(&config, c.to_string()).unwrap();
    keys.refuse(Refusal::Denied);
    reopen(&mut ctx, dir, &keys);
    ctx.browser_profiles.forget = Box::new(|_| panic!("the browser profile was touched"));
    let e = remove(&ctx, "adult1").unwrap_err();
    assert_eq!(e.reason(), Some(Reason::KeyNotRead), "{e}");
    assert_eq!(files(dir).len(), 3);

    keys.reconnect();
    ctx.browser_profiles.forget = Box::new(|_| Ok(false));
    remove(&ctx, "adult1").unwrap();
    assert_eq!(files(dir).len(), 1);
    let adult1 = ProfileName::parse("adult1").unwrap();
    assert!(!ctx.configured().unwrap().contains(&adult1));
}

/// Every status row says whether its sign-in is stored: `true` for a signed-in
/// patient, `false` for one listed with none.
#[test]
fn every_status_row_says_whether_its_sign_in_is_stored() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let ctx = ctx(dir.path(), &mock, |_| {});
    login(&ctx, "adult1");
    let c = contexts(&ctx).remove(0);
    let held = commands::auth::stored(&ctx, &acct1(&ctx), &c).unwrap();
    let row = commands::auth::status_row(&c, &held);
    assert_eq!(row["status"]["stored"], true, "{row}");
    let row = commands::auth::status_row(&c, &commands::auth::Stored::Missing);
    assert_eq!(row["status"]["stored"], false, "{row}");
    assert_eq!(row["status"]["authenticated"], false, "{row}");
}

/// A config that does not read: the reset's remedy says who signs in again is
/// not known, and why. A profile whose settings do not read is named, since it
/// may have listed patients.
#[test]
fn a_reset_names_whom_it_cannot_tell_from_the_config() {
    let mock = MockOracle::start();
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let keys = Arc::new(MemoryKeys::new());
    let ctx = upgraded(dir, &mock, &keys);
    let config = dir.join("config.json");
    let mut c: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    c["profiles"]["adult1"]["contexts"] = "not a list".into();
    std::fs::write(&config, c.to_string()).unwrap();
    let v = commands::auth::reset_done(&ctx).unwrap();
    let remedy = v["remedy"].as_str().unwrap();
    assert!(
        remedy.contains("cerner auth login --profile adult1 --org <ORG>"),
        "{remedy}"
    );

    std::fs::write(&config, "{broken").unwrap();
    let v = commands::auth::reset_done(&ctx).unwrap();
    let remedy = v["remedy"].as_str().unwrap();
    assert!(remedy.contains("which ones is not known"), "{remedy}");
}

#[test]
fn capitalised_takes_the_first_letter_whatever_its_width() {
    assert_eq!(commands::auth::capitalised("sign in"), "Sign in");
    assert_eq!(commands::auth::capitalised("été"), "Été");
    assert_eq!(commands::auth::capitalised(""), "");
}

/// A profile removal that could not sweep the vault says so when the vault
/// holds sign-ins, and when they could not be counted it says the count is
/// unknown, and why, rather than nothing.
#[test]
fn an_uncounted_vault_is_said_not_read_as_empty() {
    use commands::profiles::unswept_note;
    assert_eq!(unswept_note(Ok(0), "adult1"), None);
    let some = unswept_note(Ok(2), "adult1").unwrap();
    assert!(some.contains("cerner profiles leftovers"), "{some}");
    let e = CliError::Other("the vault's folder does not list".into());
    let unknown = unswept_note(Err(e), "adult1").unwrap();
    assert!(unknown.contains("is not known"), "{unknown}");
    assert!(unknown.contains("does not list"), "{unknown}");
}
