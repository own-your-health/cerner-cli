//! `cerner profiles`: the logins this install signs in as. A profile is one
//! patient-portal account at one health system. The commands are cli-common's.
//! A profile's patient contexts are in its config settings; its sign-ins in the
//! vault and its browser profile go by its storage name.

use std::cell::Cell;

use pk_cli_auth::profile::{remove_vault_leftover, remove_with_browser, vault_leftovers};
use pk_cli_auth::vault::KeyState;
use pk_cli_config::profile::command::{
    run_without_adopt, update_in, Change, DropEntry, ProfileHost, ProfilesWithoutAdopt,
};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{Profiles, StoredProfile};
use pk_cli_core::{output, CliError};
use pk_med_smart::SessionStore;
use serde_json::json;

use super::{Ctx, BIN};
use crate::cli::ProfilesCmd;
use crate::config::Config;
use crate::session::ProfileSettings;
use crate::vault::{count, lost_key, sweep};

pub fn run(ctx: &Ctx, cmd: &ProfilesCmd) -> Result<(), CliError> {
    match cmd {
        ProfilesCmd::Shared(ProfilesWithoutAdopt::List) if !ctx.json() => list(ctx),
        ProfilesCmd::Shared(cmd) => {
            if matches!(
                cmd,
                ProfilesWithoutAdopt::Remove { .. } | ProfilesWithoutAdopt::Leftovers(_)
            ) {
                ctx.note_vault();
            }
            run_without_adopt(cmd, &Host(ctx), &ctx.common)
        }
    }
}

/// `profiles list` at a terminal; `--json` is the family's profile-list/v1.
fn list(ctx: &Ctx) -> Result<(), CliError> {
    let profiles = ctx.configured()?;
    if profiles.is_empty() {
        println!("No profiles: `{BIN} profiles add <NAME>`, one per patient-portal account");
        return Ok(());
    }
    let mut rows = Vec::new();
    for name in profiles.names() {
        let settings: ProfileSettings = profiles.settings(name)?;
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

/// What cli-common's `profiles` commands ask of cerner.
pub struct Host<'a>(pub &'a Ctx);

impl ProfileHost for Host<'_> {
    type Help = crate::cli::Help;
    fn bin(&self) -> &str {
        BIN
    }
    fn load(&self) -> Result<Profiles, CliError> {
        self.0.configured()
    }
    fn save(&self, profiles: &Profiles) -> Result<(), CliError> {
        self.update(&mut |now| {
            *now = profiles.clone();
            Ok(())
        })
    }
    fn update(&self, change: Change<'_>) -> Result<(), CliError> {
        update_in(&self.0.store, |c: &mut Config| &mut c.profiles, change)
    }

    /// Whatever can refuse does so first, with everything in place: the
    /// keychain, and a Chrome open on the browser profile.
    /// The sign-ins its settings list go by their names, which needs no key, and
    /// any other of the profile when the key is at hand without a dialog. Settings
    /// that do not read name no sign-in: then the key is needed.
    fn remove_data(&self, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
        let ctx = self.0;
        let check = || match ctx.current(gone) {
            Ok(_) => ctx.vault.reachable(),
            Err(_) => read_key(ctx),
        };
        let swept = Cell::new(true);
        let delete = || match ctx.current(gone) {
            // Another removal took the profile, and its sign-ins with it.
            Ok(None) => Ok(()),
            Ok(Some((_, s))) => {
                let sessions = ctx.sessions(gone);
                for c in &s.contexts {
                    sessions.delete(&c.account())?;
                }
                swept.set(sweep(&ctx.vault, gone)?);
                Ok(())
            }
            Err(_) => ctx.vault.remove_owned(gone).map(drop).map_err(lost_key),
        };
        remove_with_browser(
            &ctx.lock,
            gone,
            check,
            &ctx.browser_profiles.forget,
            delete,
            drop_entry,
        )?;
        if !swept.get() {
            if let Some(note) = unswept_note(count(&ctx.vault), gone.storage().as_str()) {
                ctx.note(note);
            }
        }
        Ok(())
    }

    fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        vault_leftovers(&self.0.vault, args, &[], found).map_err(lost_key)?;
        for storage in (self.0.browser_profiles.kept)()? {
            found.browser_profile(storage);
        }
        Ok(())
    }

    /// The steps that can refuse come first, with everything then left in
    /// place: the keychain, then the browser profile (a Chrome open on it).
    fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        let ctx = self.0;
        if left.entries > 0 {
            read_key(ctx)?;
        }
        (ctx.browser_profiles.forget)(&left.storage_name)?;
        let removed = ctx.lock.forget(|| remove_vault_leftover(&ctx.vault, left));
        removed.map(drop).map_err(lost_key)
    }
}

/// The vault's key, which what is asked next needs: lost or not given, nothing
/// changes.
fn read_key(ctx: &Ctx) -> Result<(), CliError> {
    match ctx.vault.read_key()? {
        KeyState::Lost(e) => Err(lost_key(e)),
        KeyState::NoEntries | KeyState::Read => Ok(()),
    }
}

/// What a removal that could not sweep the vault says: that only the listed
/// sign-ins were looked for, when the vault holds any; and when it could not be
/// counted, that the count is unknown and why, rather than nothing.
pub fn unswept_note(count: Result<usize, CliError>, storage: &str) -> Option<String> {
    let rest = format!("`{BIN} profiles leftovers` lists any other kept under `{storage}`");
    match count {
        Ok(0) => None,
        Ok(_) => Some(format!(
            "Only the sign-ins the profile lists were looked for: {rest}"
        )),
        Err(e) => Some(format!(
            "Only the sign-ins the profile lists were looked for, and how many the vault holds is \
             not known ({e}): {rest}"
        )),
    }
}
