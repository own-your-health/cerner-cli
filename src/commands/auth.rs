//! `cerner auth login|status|logout|reset|probe`.

use std::cell::RefCell;
use std::time::Duration;

use pk_cli_auth::key::KeyArgs;
use pk_cli_auth::oauth::{random_token, AuthorizationRequest, ClientAuth, OAuthClient, Pkce};
use pk_cli_auth::profile::{browser_signin, store_signin, vault_leftovers};
use pk_cli_auth::vault::{Held, KEY_UNUSABLE};
use pk_cli_auth::{AuthMethod, AuthStatus};
use pk_cli_config::profile::leftovers::{Leftovers, LeftoversArgs};
use pk_cli_config::profile::StoredProfile;
use pk_cli_core::transport::{HttpRequest, Transport};
use pk_cli_core::{block_on, confirm, output, CliError};
use pk_med_smart::{
    begin, discover, LaunchRequest, ScopeSet, SessionStore, SmartApp, SmartSession, VendorQuirks,
};
use serde_json::{json, Value};

use super::{orgs as orgs_cmd, rfc3339, transport, Ctx, Opening, BIN};
use crate::cli::{AuthCmd, LoginArgs, LogoutArgs, ProbeArgs};
use crate::config::Config;
use crate::fhir::Fhir;
use crate::oracle::{self, OracleQuirks};
use crate::orgs::{self, Org};
use crate::registration::{self, Which};
use crate::session::{self, now, Context, ProfileSettings};
use crate::vault::{lost_key, Sessions, UPDATE_REMEDY};

fn now_u64() -> u64 {
    now().max(0) as u64
}

/// The command; `Ok` with the exit code to end with: a report's own (`auth
/// key`), else 0.
pub fn run(ctx: &Ctx, cmd: &AuthCmd) -> Result<i32, CliError> {
    let done = match cmd {
        AuthCmd::Key(args) => return key(ctx, args),
        AuthCmd::Login(args) => login(ctx, args),
        AuthCmd::Status => status(ctx),
        AuthCmd::Logout(args) => logout(ctx, args),
        AuthCmd::Probe(args) => probe(ctx, args),
        AuthCmd::Reset { force } => reset(ctx, *force),
    };
    done.map(|()| 0)
}

/// `auth key`: a lost key names `auth reset`, as every other read of the vault
/// does. Its report is printed here, and its exit code returned for `main` to
/// end with: an error returned as well would print a second document.
fn key(ctx: &Ctx, args: &KeyArgs) -> Result<i32, CliError> {
    let check = ctx.vault.check_key(args)?.map_failure(lost_key);
    Ok(check.emit(ctx.json()))
}

/// A label names a person in this household; it travels in commands and in
/// a Keychain-free index, so it is short and plain.
fn validate_label(label: &str) -> Result<(), CliError> {
    let ok = !label.is_empty()
        && label.len() <= 40
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(CliError::Usage(
            "a label is 1-40 letters, digits, '-', '_' or '.' (for example adult1 or child1)"
                .into(),
        ))
    }
}

/// The client id for `org` (the sandbox's, falling back to production's)
/// and the config key that holds it.
fn client_id_for(cfg: &Config, org: &Org) -> Result<(String, &'static str), CliError> {
    let which = if org.is_sandbox() {
        Which::Sandbox
    } else {
        Which::Production
    };
    let client_id = which
        .client_id(cfg)
        .ok_or_else(|| registration::missing(cfg, which))?
        .to_string();
    Ok((client_id, which.key_in_use(cfg)))
}

/// Every sign-in needs a client id, known before Oracle's endpoint list is
/// read (a download on a new install).
fn require_client(cfg: &Config) -> Result<(), CliError> {
    if cfg.client_id.is_none() && cfg.sandbox_client_id.is_none() {
        return Err(registration::missing(cfg, Which::Production));
    }
    Ok(())
}

fn probe(ctx: &Ctx, args: &ProbeArgs) -> Result<(), CliError> {
    let v = probe_org(ctx, &args.org)?;
    output::emit(ctx.json(), "auth-probe", v, |v| {
        let (name, id, client, redirect) = (
            v["organization"].as_str().unwrap_or_default(),
            v["org"].as_str().unwrap_or_default(),
            v["client_key"].as_str().unwrap_or_default(),
            v["redirect_uri"].as_str().unwrap_or_default(),
        );
        match v["answer"].as_str().unwrap_or_default() {
            "known" => {
                let page = match v["sign_in_host"].as_str() {
                    Some(host) => format!("its sign-in page is on {host}"),
                    None => "it answered straight back to the app, with no sign-in page".into(),
                };
                println!(
                    "{name} knows this app's client id (config key {client}) with the redirect \
                     {redirect}; {page}: `{BIN} auth login --profile <NAME> --org {id}` can sign in"
                )
            }
            "unknown" => println!(
                "{name} does not know this app's client id (config key {client}) yet ({}). \
                 Oracle provisions a patient app at every health system about 15 minutes \
                 after registration",
                v["error"].as_str().unwrap_or_default()
            ),
            "refused" => println!(
                "{name} knows this app's client id (config key {client}) but refused the \
                 request with {}: check that the app lists the redirect {redirect} and every \
                 scope `{BIN} registration` names",
                v["error"].as_str().unwrap_or_default()
            ),
            _ => println!(
                "{name} answered HTTP {}, which {BIN} does not recognize; \
                 `{BIN} auth login --profile <NAME> --org {id} --no-browser` prints the \
                 address to open",
                v["status"]
            ),
        }
    });
    Ok(())
}

/// `auth probe`: what the organization's authorize endpoint answers this
/// app's client id and redirect, from one GET with the parameters `auth
/// login` sends. Nothing listens, no browser opens, the Keychain is not
/// read, and the redirect is not followed: a known client's answer names the
/// health system's sign-in host, which tells tenants that share a name
/// apart.
pub fn probe_org(ctx: &Ctx, query: &str) -> Result<Value, CliError> {
    let cfg = ctx.config()?;
    require_client(&cfg)?;
    let org = resolve_org(ctx, query)?;
    let (client_id, key_name) = client_id_for(&cfg, &org)?;
    pk_cli_core::transport::require_secure_url(&org.fhir_base)?;
    let t = transport()?;
    let quirks = OracleQuirks;
    let version = env!("CARGO_PKG_VERSION");
    let config = block_on(discover(&t, &org.fhir_base, &quirks, BIN, version))?;
    pk_cli_core::transport::require_secure_url(&config.authorization_endpoint)?;
    let redirect = cfg.redirect_uri();
    // pk-med-smart's `begin` builds this request too, but binds the
    // listener; the parameters here are the ones it sends.
    let scope = quirks.scopes(ScopeSet::parse(&cfg.scope())).to_string();
    let pkce = Pkce::from_verifier(random_token(32)?)?;
    let mut request = AuthorizationRequest::new(
        &config.authorization_endpoint,
        &client_id,
        &redirect,
        &pkce,
        random_token(16)?,
    )
    .scope(&scope);
    if quirks.send_aud() {
        request = request.param("aud", org.aud());
    }
    for (name, value) in quirks.authorize_params() {
        request = request.param(name, value);
    }
    if quirks.send_nonce() && scope.split(' ').any(|s| s == "openid") {
        request = request.param("nonce", random_token(32)?);
    }
    let resp = block_on(t.send(HttpRequest::get(request.url()?)))?;
    let probe = oracle::probe_answer(resp.status, resp.header_value("location"), &redirect);
    let mut v = json!({
        "org": org.id,
        "organization": org.name,
        "location": org.place(),
        "client_key": key_name,
        "redirect_uri": redirect,
        "answer": probe.answer,
        "status": resp.status,
    });
    if let Some(e) = probe.error {
        v["error"] = json!(e);
    }
    if let Some(h) = probe.sign_in_host {
        v["sign_in_host"] = json!(h);
    }
    Ok(v)
}

/// `--org`: `sandbox` needs no directory; anything else (a local alias, a
/// tenant id or a name) resolves against the cached directory, downloading
/// it when it is missing or a week old.
pub fn resolve_org(ctx: &Ctx, query: &str) -> Result<Org, CliError> {
    if query.trim().eq_ignore_ascii_case(orgs::SANDBOX_ID) {
        return Ok(Org::sandbox());
    }
    let cfg = ctx.config()?;
    let index = orgs_cmd::index(ctx, false)?;
    let all = index.all();
    orgs::resolve(&all, &cfg.org_aliases, query).cloned()
}

fn login(ctx: &Ctx, args: &LoginArgs) -> Result<(), CliError> {
    if let Some(l) = &args.label {
        validate_label(l)?;
    }
    if args.timeout == 0 || args.timeout > 60 {
        return Err(CliError::Usage("--timeout is 1 to 60 minutes".into()));
    }
    let (signing_in, settings) = ctx.profile()?;
    let profile = signing_in.name();
    let cfg = ctx.config()?;
    require_client(&cfg)?;
    let org = resolve_org(ctx, &args.org)?;
    let (client_id, _) = client_id_for(&cfg, &org)?;
    // Discovery's answer names the endpoints the sign-in goes to, so it too
    // must come over https (or from this machine).
    pk_cli_core::transport::require_secure_url(&org.fhir_base)?;
    // Before anyone signs in for a session that could not be stored: the lock, the
    // profile, the vault's key, and an entry a newer cerner stored, which this one
    // must not replace.
    let lock = &ctx.lock;
    lock.before_signin()?;
    let sessions = ctx.sessions(&signing_in);
    sessions.before_signin()?;
    for c in settings
        .contexts
        .iter()
        .filter(|c| c.organization == org.id)
    {
        sessions.held(&c.account())?;
    }

    let t = transport()?;
    let quirks = OracleQuirks;
    let version = env!("CARGO_PKG_VERSION");
    let config = block_on(discover(&t, &org.fhir_base, &quirks, BIN, version))?;
    let client = ClientAuth::public(client_id.clone());
    let mut app = SmartApp::new(
        BIN,
        ClientAuth::public(client_id.clone()),
        vec![cfg.redirect_port()],
    );
    // A page registered on the app may pass the answer on to the listener.
    if let Some(page) = &cfg.redirect_uri {
        app = app.redirect_uri(page.clone());
    }
    let oauth = OAuthClient::new(t.clone(), BIN, version);
    let sign_in = || -> Result<(SmartSession, Context), CliError> {
        let signin = begin(
            &app,
            LaunchRequest {
                config: &config,
                fhir_base: &org.fhir_base,
                aud: Some(org.aud()),
                scopes: ScopeSet::parse(&cfg.scope()),
                quirks: &quirks,
            },
        )?;
        let url = signin.url().to_string();
        // The profile's own Chrome window, so one login's cookies never sign
        // in another; kept open until the answer arrives.
        let mut window = None;
        let mut opened = false;
        if !args.no_browser {
            match (ctx.window)(&Opening {
                profile: &signing_in,
                address: &url,
            }) {
                Ok(w) => {
                    window = Some(w);
                    opened = true;
                }
                Err(e) => {
                    ctx.note(format!(
                        "warning: the sign-in window did not open ({}); using the default browser, \
                         whose cookies every profile shares",
                        e.message()
                    ));
                    opened = (ctx.browser)(&url);
                }
            }
        }
        let through = cfg
            .redirect_uri
            .as_ref()
            .map(|page| format!("\nThe browser comes back through {page} to this computer."))
            .unwrap_or_default();
        eprintln!(
            "Sign in to {} in the browser{} with the health system's patient-portal account. If \
             a list of people appears, pick the one to link, then allow the app to read the \
             records: cerner renews access on its own until the access is removed or unused for \
             three months.{through}\n\
             If no browser opened, visit:\n  {url}",
            org.name,
            if opened { " window that opened" } else { "" }
        );
        let code = signin.wait_for_code(Duration::from_secs(args.timeout * 60), |why| {
            eprintln!("ignored an answer that is not this sign-in's: {why}")
        })?;
        drop(window);
        let mut session = block_on(signin.exchange(&oauth, &client, &code, &org.id, now_u64()))
            .map_err(|e| match e.remedy() {
                // pk-med-smart's generic "sign in again", as this sign-in's command.
                Some(pk_med_smart::remedy::SIGN_IN | pk_med_smart::remedy::SIGN_IN_AGAIN) => {
                    let label = args
                        .label
                        .as_ref()
                        .map(|l| format!(" --label {l}"))
                        .unwrap_or_default();
                    e.with_remedy(format!(
                        "sign in again: `{BIN} auth login --profile {profile} --org {}{label}`",
                        org.id
                    ))
                }
                _ => e,
            })?;
        session.tokens.expires_at = Some(session::expiry(&session.tokens));
        let patient = session.patient.clone().ok_or_else(|| {
            CliError::Upstream(
                "the organization granted access without a patient; the app is not registered \
                 for patients (docs/registration.md)"
                    .into(),
            )
        })?;
        // pk-med-fhir's id rule, so every patient a sign-in keeps can be read:
        // up to 256 characters, past FHIR's 64. The id also names the vault entry.
        if !pk_med_fhir::is_id(&patient) {
            return Err(CliError::Upstream(
                "the organization granted access to a patient id that is not a FHIR id".into(),
            ));
        }
        let fhir_user = session
            .fhir_user
            .as_deref()
            .and_then(oracle::fhir_user_reference);
        let at = now();
        let context = Context {
            id: patient.clone(),
            organization: org.id.clone(),
            organization_name: org.name.clone(),
            fhir_base: org.fhir_base.clone(),
            label: args.label.clone(),
            relationship: oracle::relationship(fhir_user.as_deref(), &patient).map(str::to_string),
            fhir_user,
            signed_in_at: rfc3339(at),
        };
        Ok((session, context))
    };
    // The window's browser profile goes when the profile went meanwhile; nothing
    // is stored then.
    let load = || ctx.configured();
    let (session, context) = if args.no_browser {
        let signed_in = sign_in()?;
        store_signin(lock, load, &signing_in, |_| keep(ctx, &sessions, signed_in))?
    } else {
        browser_signin(
            lock,
            load,
            &signing_in,
            sign_in,
            |_, signed_in| keep(ctx, &sessions, signed_in),
            &ctx.browser_profiles.forget,
        )?
    };

    if session.tokens.refresh_token.is_none() {
        ctx.note(format!(
            "warning: {} gave no refresh token (was offline access allowed?); this sign-in \
             lasts until {}",
            org.name,
            session::expires_at(&session.tokens)
        ));
    }

    let verified = verify(&t, &session);
    let expires_at = session::expires_at(&session.tokens);
    let payload = json!({
        "schema": "auth-login/v1",
        "stored": true,
        "verified": verified,
        "patient": patient_dto(&context, Some(&session)),
        "renewable": session.renewable(),
        "expires_at": expires_at,
    });
    if ctx.json() {
        output::json(&payload);
    } else {
        println!(
            "Signed in: patient {} at {} ({}){}",
            context.display(),
            org.name,
            context
                .relationship
                .as_deref()
                .unwrap_or("relationship unknown"),
            if verified {
                ""
            } else {
                "; the first read was refused"
            }
        );
        println!(
            "Access {}",
            if session.renewable() {
                "renews without a sign-in until it is removed or unused for three months"
                    .to_string()
            } else {
                format!("ends at {}", expires_at)
            }
        );
    }
    Ok(())
}

/// The context into the config, then the session into the vault, with the lock
/// held and the profile still configured. The context goes first: it names the
/// vault entry, so whatever is stored can be found and removed without the vault's
/// key. When the session cannot be stored the profile lists what it listed before.
fn keep(
    ctx: &Ctx,
    sessions: &Sessions,
    (session, context): (SmartSession, Context),
) -> Result<(SmartSession, Context), CliError> {
    let profile = sessions.stored_profile();
    let before = ctx.current(profile)?.map(|(_, s)| s).unwrap_or_default();
    let before = before.find(&context).cloned();
    ctx.update_settings(profile, |s| s.upsert(context.clone()))?;
    let Err(failed) = sessions.save(&session) else {
        return Ok((session, context));
    };
    let back = ctx.update_settings(profile, |s| {
        s.remove(&context.organization, &context.id);
        if let Some(before) = before {
            s.upsert(before);
        }
    });
    Err(match back {
        Ok(()) => failed,
        Err(e) => failed.with_note(format_args!(
            "the profile lists the patient all the same, since the config could not be put back: {e}"
        )),
    })
}

/// One read of the patient's own record, to prove the session works,
/// through the same origin and https checks as every other request. Only
/// the resource type is looked at. A session still waiting for its first
/// grant has no token to read with.
fn verify<T: Transport + Clone + Send + Sync + 'static>(t: &T, s: &SmartSession) -> bool {
    let (Some(patient), false) = (&s.patient, s.tokens.is_expired(now_u64(), 0)) else {
        return false;
    };
    Fhir::with_token(t, &s.fhir_base, s.bearer()).is_ok_and(|f| {
        f.read(&format!("Patient/{patient}"))
            .is_ok_and(|r| r.resource_type == "Patient")
    })
}

/// What the Keychain holds for a context.
pub enum Stored {
    Missing,
    /// An item this release cannot read (a damaged one): it needs a new
    /// sign-in, and `auth logout` removes it.
    Unreadable(CliError),
    Session(Box<SmartSession>),
}

impl Stored {
    pub fn session(&self) -> Option<&SmartSession> {
        match self {
            Stored::Session(s) => Some(s),
            _ => None,
        }
    }

    pub fn in_keychain(&self) -> bool {
        !matches!(self, Stored::Missing)
    }
}

/// The profile's `PatientContext` DTO. `session` names the Keychain item
/// holding the sign-in, never its content; a stored session's state goes
/// in the extra `status` object.
pub fn patient_dto(c: &Context, session: Option<&SmartSession>) -> Value {
    let mut pc = c.patient_context();
    pc.session = Some(c.account());
    // Strings and optional strings: nothing to fail on.
    let mut v = serde_json::to_value(pc).expect("a PatientContext serializes");
    v["organization_name"] = c.organization_name.clone().into();
    v["fhir_base"] = c.fhir_base.clone().into();
    v["signed_in_at"] = c.signed_in_at.clone().into();
    if let Some(s) = session {
        v["status"] = json!({
            "authenticated": session::usable(s, now()),
            "renewable": s.renewable(),
            "expires_at": session::expires_at(&s.tokens),
        });
        if let Some(at) = s.refused_at {
            v["status"]["refused_at"] = rfc3339(at as i64).into();
        }
    }
    v
}

/// [`patient_dto`] for whatever the Keychain holds.
pub fn status_row(c: &Context, stored: &Stored) -> Value {
    let mut row = patient_dto(c, stored.session());
    if let Stored::Unreadable(e) = stored {
        row["status"] = json!({
            "authenticated": false,
            "renewable": false,
            "unreadable": e.message(),
        });
    }
    row["credential_in_keychain"] = stored.in_keychain().into();
    if let Stored::Missing = stored {
        // A sign-in cut off between its config write and its vault write, or a
        // `auth reset`: the patient is listed, and a sign-in mends it.
        row["status"] = json!({ "authenticated": false, "renewable": false });
    }
    // Every row says whether a sign-in is stored for it, one that does not read
    // included.
    row["status"]["stored"] = (!matches!(stored, Stored::Missing)).into();
    row
}

/// Whether a `patient_dto` row's stored sign-in can make requests.
pub fn usable(row: &Value) -> bool {
    row.pointer("/status/authenticated")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// A context's stored session. A keychain that does not give the vault's key, or a
/// key that is lost, is the error: it never reads as signed out. An entry that does
/// not read, or that a newer cerner stored, is [`Stored::Unreadable`], so the rows
/// of the others show.
pub fn stored(ctx: &Ctx, profile: &StoredProfile, c: &Context) -> Result<Stored, CliError> {
    match ctx.sessions(profile).held(&c.account()) {
        Ok(Held::Nothing) => Ok(Stored::Missing),
        Ok(Held::Is(s)) => Ok(Stored::Session(Box::new(s))),
        Ok(Held::Lost(e)) if e.reason() == Some(KEY_UNUSABLE) => Err(e),
        Ok(Held::Lost(e)) => Ok(Stored::Unreadable(e)),
        Err(e) if e.remedy() == Some(UPDATE_REMEDY) => Ok(Stored::Unreadable(e)),
        Err(e) => Err(e),
    }
}

fn status(ctx: &Ctx) -> Result<(), CliError> {
    let (signed_in, ProfileSettings { contexts }) = ctx.profile()?;
    let profile = signed_in.name();
    let mut rows = Vec::new();
    let mut any_stored = false;
    let mut any_usable = false;
    for c in &contexts {
        let s = stored(ctx, &signed_in, c)?;
        any_stored |= s.in_keychain();
        any_usable |= s.session().is_some_and(|s| session::usable(s, now()));
        rows.push(status_row(c, &s));
    }
    let mut status = AuthStatus::new(true, any_usable, AuthMethod::BrowserSession);
    status.credential_in_keychain = Some(any_stored);
    status.session_valid = Some(any_usable);
    let cfg = ctx.config()?;
    let mut v = status.to_json();
    v["patients"] = Value::Array(rows.clone());
    let v = registration::with_both(&v, &cfg)?;
    if ctx.json() {
        output::json(&v);
    } else {
        status.render();
        for (i, line) in registration::client_lines(&cfg).iter().enumerate() {
            let label = if i == 0 { "Client:" } else { "" };
            println!("{label:<15}{line}");
        }
        if rows.is_empty() {
            println!(
                "Patients:      none signed in (`{BIN} auth login --profile {profile} --org <ORG>`)"
            );
        } else {
            println!();
            let view: Vec<Value> = rows
                .iter()
                .map(|r| {
                    json!({
                        "patient": r["label"].as_str().unwrap_or(r["id"].as_str().unwrap_or_default()),
                        "organization": r["organization_name"],
                        "relationship": r["relationship"],
                        "usable": usable(r),
                        "renewable": r.pointer("/status/renewable").cloned().unwrap_or(false.into()),
                        "token_expires": r.pointer("/status/expires_at").cloned().unwrap_or_default(),
                        "refused_at": r.pointer("/status/refused_at").cloned().unwrap_or_default(),
                    })
                })
                .collect();
            output::table(&view);
        }
    }
    Ok(())
}

fn logout(ctx: &Ctx, args: &LogoutArgs) -> Result<(), CliError> {
    let (signed_in, ProfileSettings { contexts }) = ctx.profile()?;
    let profile = signed_in.name();
    // Which ones is decided here; what there is to remove, under the lock.
    let chosen: Option<Vec<&Context>> = match (&args.patient, &args.org) {
        (None, None) => None,
        (patient, org) => {
            let org_id = match org {
                Some(o) if o.eq_ignore_ascii_case(orgs::SANDBOX_ID) => {
                    Some(orgs::SANDBOX_ID.to_string())
                }
                Some(o) => Some({
                    let o = &ctx.org_alias(o)?;
                    contexts
                        .iter()
                        .find(|c| {
                            c.organization == *o || c.organization_name.eq_ignore_ascii_case(o)
                        })
                        .map(|c| c.organization.clone())
                        .unwrap_or_else(|| o.clone())
                }),
                None => None,
            };
            Some(match patient {
                Some(p) => vec![session::pick(
                    profile,
                    &contexts,
                    Some(p),
                    org_id.as_deref(),
                )?],
                None => contexts
                    .iter()
                    .filter(|c| Some(&c.organization) == org_id.as_ref())
                    .collect(),
            })
        }
    };
    // The lock makes the directory it is in. Without one nothing was ever stored,
    // and no cerner is storing now.
    let had_vault = ctx.vault.dir().exists();
    let sessions = ctx.sessions(&signed_in);
    // Runs again when another cerner held the lock: then what that one stored
    // goes too, and what it stores for a context the first run took out of the
    // config.
    let gone = RefCell::new(Vec::<Context>::new());
    let take = || {
        let now = ctx.current(&signed_in)?;
        if let Some((_, s)) = &now {
            let wanted = |c: &&Context| match &chosen {
                None => true,
                Some(chosen) => chosen.iter().any(|o| o.account() == c.account()),
            };
            let mut gone = gone.borrow_mut();
            for c in s.contexts.iter().filter(wanted) {
                if !gone.iter().any(|g| g.account() == c.account()) {
                    gone.push(c.clone());
                }
            }
        }
        let gone = gone.borrow();
        for c in gone.iter() {
            sessions.delete(&c.account())?;
        }
        if now.is_none() || gone.is_empty() {
            return Ok(());
        }
        ctx.update_settings(&signed_in, |s| {
            s.contexts
                .retain(|c| !gone.iter().any(|g| g.account() == c.account()))
        })
    };
    if had_vault || !contexts.is_empty() {
        ctx.lock.forget(take)?;
    }
    let removed: Vec<Value> = gone
        .borrow()
        .iter()
        .map(|c| json!({ "id": c.id, "organization": c.organization }))
        .collect();
    if args.forget {
        // The settings other than profiles: another profile's sign-ins
        // stay listed with it.
        ctx.update(|cfg| {
            *cfg = Config {
                profiles: cfg.profiles.clone(),
                ..Config::default()
            };
            Ok(())
        })?;
    }
    // A logout never removes a profile, with `--forget` or without.
    // `config_cleared` is 0.4's name for `settings_cleared`, kept through
    // 0.5.
    let payload = json!({
        "profile": profile.as_str(),
        "removed": removed,
        "settings_cleared": args.forget,
        "profiles_kept": true,
        "config_cleared": args.forget,
    });
    output::emit(ctx.json(), "auth-logout", payload, |p| {
        let n = p["removed"].as_array().map_or(0, Vec::len);
        println!(
            "signed out of {n} patient context{}{}",
            if n == 1 { "" } else { "s" },
            if args.forget {
                "; settings cleared, profiles kept"
            } else {
                ""
            }
        );
    });
    Ok(())
}

/// What `auth reset` asks. One vault serves every `--config`, so it names how many
/// sign-ins no profile of this one has, when the vault can be listed without a
/// keychain dialog; its key is often why one resets it.
pub fn reset_question(ctx: &Ctx) -> String {
    let quietly = LeftoversArgs {
        no_dialog: true,
        ..Default::default()
    };
    let others = ctx.configured().and_then(|profiles| {
        let mut found = Leftovers::new(BIN, &profiles)?;
        vault_leftovers(&ctx.vault, &quietly, &[], &mut found)?;
        let left = found.list().leftovers;
        Ok(left.iter().map(|l| l.entries).sum::<usize>())
    });
    let others = match others {
        Ok(0) | Err(_) => String::new(),
        Ok(1) => ", 1 of them of no profile in this config".into(),
        Ok(n) => format!(", {n} of them of no profile in this config"),
    };
    format!(
        "Remove every sign-in in {BIN}'s vault{others}, and the vault's key? Every --config shares \
         the vault. No organization is told. You sign each patient in again yourself after, and \
         approve the sharing in Cerner again"
    )
}

/// `auth reset`: every sign-in in the vault and the vault's key, whichever
/// `--config` they are of. For a vault key that is lost, when no sign-in reads; the
/// profiles, the patients they list and the browser profiles stay. It asks on a
/// terminal and needs `--force` otherwise (exit 6), decided before the vault is
/// opened.
fn reset(ctx: &Ctx, force: bool) -> Result<(), CliError> {
    let what = "remove every --config's sign-ins and the vault's key";
    confirm::require_confirmable(force, ctx.common.interactive(), what)?;
    if !force {
        confirm::confirm(force, &reset_question(ctx))?;
    }
    let v = reset_done(ctx)?;
    output::emit(ctx.json(), "auth-reset", v, |v| {
        println!("{}", reset_text(v))
    });
    Ok(())
}

/// What `auth reset` prints without `--json`: the count, then the remedy.
pub fn reset_text(v: &Value) -> String {
    let mut text = format!(
        "removed {} stored sign-in(s) and the vault's key",
        v["entries_removed"]
    );
    if let Some(r) = v["remedy"].as_str() {
        text.push('\n');
        text.push_str(&capitalised(r));
    }
    text
}

/// `s` with its first letter upper case, whatever its width in bytes.
pub fn capitalised(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The reset itself, once asked, and its `auth-reset/v1` document.
pub fn reset_done(ctx: &Ctx) -> Result<Value, CliError> {
    ctx.note_vault();
    let removed = ctx.lock.forget(|| ctx.vault.clear())?;
    // The profiles of this config that listed patients: each signs in again.
    // One whose settings do not read may have listed patients: it is named too.
    let again: Result<Vec<String>, CliError> = ctx.configured().map(|profiles| {
        profiles
            .names()
            .filter(|n| {
                profiles
                    .settings::<ProfileSettings>(n)
                    .map_or(true, |s| !s.contexts.is_empty())
            })
            .map(|n| format!("`{BIN} auth login --profile {n} --org <ORG>`"))
            .collect()
    });
    // The family's `auth-reset/v1` (cli-common DESIGN §2.5): `entries_removed`.
    // `sessions_removed` is the earlier name for the count, deprecated, and goes at
    // the next minor.
    let mut v = json!({
        "entries_removed": removed,
        "sessions_removed": removed,
        "ended_at_provider": false,
    });
    match again {
        Ok(again) if again.is_empty() => {}
        Ok(again) => v["remedy"] = format!("sign in again: {}", again.join(", ")).into(),
        // Who signed in is not known: the remedy says so, and why.
        Err(e) => {
            v["remedy"] = format!(
                "sign in again with `{BIN} auth login --profile <NAME> --org <ORG>` for each \
                 profile that listed patients; which ones is not known, since this config did \
                 not read: {e}"
            )
            .into()
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_patient_id_must_be_a_fhir_id() {
        use pk_med_fhir::{is_id, MAX_ID_LEN};
        assert!(is_id("eExample-00000000000001"));
        assert!(is_id("a.b-1"));
        // Longer than FHIR's 64: pk-med-fhir allows up to its maximum.
        assert!(is_id(&"a".repeat(65)));
        assert!(is_id(&"a".repeat(MAX_ID_LEN)));
        for bad in [
            "",
            ".",
            "..",
            "x/../y",
            "x?y",
            "x y",
            &"a".repeat(MAX_ID_LEN + 1),
        ] {
            assert!(!is_id(bad), "{bad}");
        }
    }

    use super::*;

    #[test]
    fn labels_are_short_and_plain() {
        for ok in ["adult1", "child1", "adult-2", "a.b_c"] {
            validate_label(ok).unwrap();
        }
        for bad in ["", "has space", "slash/inside", &"x".repeat(41)] {
            assert_eq!(validate_label(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
    }
}
