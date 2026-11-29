//! `cerner profiles list|add|remove`: the logins this install signs in as.
//! A profile is one patient-portal account at one health system; its patient
//! contexts are in its config settings and its sign-ins in the vault, under
//! `<profile>/<organization>/<patient>`.

use pk_cli_config::profile::ProfileName;
use pk_cli_core::{confirm, output, CliError};
use pk_med_smart::{ProfileSessions, SessionStore};
use serde_json::{json, Value};

use super::{to_json, Ctx, BIN};
use crate::cli::ProfilesCmd;
use crate::session::ProfileSettings;

pub fn run(ctx: &Ctx, cmd: &ProfilesCmd) -> Result<(), CliError> {
    match cmd {
        ProfilesCmd::List => list(ctx),
        ProfilesCmd::Add { name } => add(ctx, name),
        ProfilesCmd::Remove { name, force } => remove(ctx, name, *force),
    }
}

fn list(ctx: &Ctx) -> Result<(), CliError> {
    let cfg = ctx.config()?;
    let list = cfg.profiles.list();
    if ctx.json() {
        output::json(&to_json(&list)?);
        return Ok(());
    }
    if list.profiles.is_empty() {
        println!("No profiles: `{BIN} profiles add <NAME>`, one per patient-portal account");
        return Ok(());
    }
    let mut rows = Vec::new();
    for name in cfg.profiles.names() {
        let settings: ProfileSettings = cfg.profiles.settings(name)?;
        let mut orgs: Vec<&str> = settings
            .contexts
            .iter()
            .map(|c| c.organization_name.as_str())
            .collect();
        orgs.dedup();
        rows.push(json!({
            "profile": name.as_str(),
            "patients": settings.contexts.len(),
            "organizations": orgs.join(", "),
        }));
    }
    output::table(&rows);
    Ok(())
}

fn add(ctx: &Ctx, name: &str) -> Result<(), CliError> {
    let name = ProfileName::parse(name)?;
    let mut cfg = ctx.config()?;
    let added = cfg.profiles.add(name.clone());
    if added {
        ctx.store.save(&cfg)?;
    }
    output::emit(
        ctx.json(),
        "profile-add",
        json!({ "profile": name.as_str(), "added": added }),
        |_| {
            if added {
                println!("Added profile {name}. Sign in: `{BIN} auth login --profile {name} --org <ORG>`");
            } else {
                println!("Profile {name} is already configured");
            }
        },
    );
    Ok(())
}

/// The profile's sign-ins, its browser profile, then the profile itself.
/// Asks first unless `--force`; exit 6 when it cannot ask.
fn remove(ctx: &Ctx, name: &str, force: bool) -> Result<(), CliError> {
    let name = ProfileName::parse(name)?;
    let cfg = ctx.config()?;
    if !cfg.profiles.contains(&name) {
        return Err(CliError::NotFound(format!("no profile `{name}`"))
            .with_remedy(format!("`{BIN} profiles list` shows the configured ones")));
    }
    ctx.note_vault();
    confirm::gate(
        &ctx.common,
        force,
        &format!("Remove profile {name}, its sign-ins and its browser profile?"),
    )?;
    let contexts = ctx.contexts(&name)?;
    let deleted = ctx.lock.forget(|| match ctx.vault.shared() {
        Some(vault) => ProfileSessions::new(vault, name.clone()).delete_all(),
        None => {
            let sessions = ctx.sessions(&name);
            let mut n = 0;
            for c in &contexts {
                n += usize::from(sessions.delete(&c.account())?);
            }
            Ok(n)
        }
    })?;
    let browser = (ctx.forget_browser)(&name)?;
    let mut cfg = ctx.config()?;
    cfg.profiles.remove(&name);
    ctx.store.save(&cfg)?;
    output::emit(
        ctx.json(),
        "profile-remove",
        json!({
            "profile": name.as_str(),
            "sign_ins_deleted": deleted,
            "browser_profile_removed": browser,
        }),
        |p| {
            println!(
                "Removed profile {name}: {} sign-in{} deleted{}",
                deleted,
                if deleted == 1 { "" } else { "s" },
                if p["browser_profile_removed"] == Value::Bool(true) {
                    ", browser profile removed"
                } else {
                    ""
                }
            )
        },
    );
    Ok(())
}
