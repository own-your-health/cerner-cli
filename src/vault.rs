//! Where sign-ins are kept: the CLI's one-key vault (`pk_cli_auth::vault`:
//! one Keychain item, its key, and an encrypted file per sign-in). Each entry
//! is one `pk_med_smart::SmartSession`, as JSON, named
//! `<storage name>/<organization>/<patient>` as
//! `pk_med_smart::ProfileSessions` names it. The profile's storage name is
//! what a rename leaves alone.
//!
//! [`Sessions`] is one profile's `SessionStore`, which pk-med-smart's
//! renewer reads and writes through. It is `Send + Sync` and owns its
//! vault, so a FHIR client's token source can hold it for a whole export.

use std::sync::Arc;

use pk_cli_auth::vault::{Held, QuietLoad, Vault, KEY_UNUSABLE};
use pk_cli_config::profile::{ProfileName, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, Reason};
use pk_med_smart::{ProfileSessions, SessionStore, SmartSession};

use crate::commands::BIN;
use crate::config::Config;

/// For an item a newer cerner stored: a sign-in with this release would
/// replace it with an older shape.
pub const UPDATE_REMEDY: &str = "update cerner with `cerner self-update`: a newer cerner \
     stored this sign-in";

/// What to do about a stored sign-in in `profile` that does not read.
pub fn unreadable_remedy(profile: &ProfileName) -> String {
    format!(
        "sign in again with `{BIN} auth login --profile {profile} --org <ORG>`; the new \
         sign-in replaces it"
    )
}

/// The error of a lost key, naming cerner's own way out.
pub fn lost_key(e: CliError) -> CliError {
    match e.reason() {
        Some(KEY_UNUSABLE) => e.with_remedy(format!(
            "`{BIN} auth reset` removes every sign-in and the key, for every --config; then sign \
             in again"
        )),
        _ => e,
    }
}

/// Delete what the vault still has under `gone`'s storage name, with the lock
/// held: a sign-in whose config write never came. Only when the vault's key is at
/// hand without a dialog; `false` when it is not, and nothing was looked for.
pub fn sweep(vault: &Vault, gone: &StoredProfile) -> Result<bool, CliError> {
    match vault.load_key_quietly() {
        Ok(QuietLoad::Loaded) => vault.remove_owned(gone).map(|_| true),
        Ok(QuietLoad::Empty | QuietLoad::EmptyLocked) => Ok(true),
        _ => Ok(false),
    }
}

/// The extension of a vault entry's file: cli-common's own, which it does not
/// export. `count_sees_what_the_vault_writes` fails when the two drift apart.
const ENTRY_EXTENSION: &str = "pkv";

/// How many sign-ins the vault holds, whoever's. Reads no keychain item.
pub fn count(vault: &Vault) -> usize {
    let files = std::fs::read_dir(vault.dir()).into_iter().flatten();
    let entry = |f: &std::fs::DirEntry| f.path().extension().is_some_and(|e| e == ENTRY_EXTENSION);
    files.flatten().filter(entry).count()
}

/// One profile's sign-ins in the vault, one `SmartSession` per account. Each
/// write reads the profiles in the config again, so nothing is stored for one
/// that was removed meanwhile.
#[derive(Clone)]
pub struct Sessions {
    vault: Arc<Vault>,
    profile: StoredProfile,
    config: Arc<ConfigStore>,
}

impl Sessions {
    pub fn new(vault: Arc<Vault>, profile: StoredProfile, config: Arc<ConfigStore>) -> Self {
        Sessions {
            vault,
            profile,
            config,
        }
    }

    pub fn profile(&self) -> &ProfileName {
        self.profile.name()
    }

    pub fn stored_profile(&self) -> &StoredProfile {
        &self.profile
    }

    /// pk-med-smart's store of the same entries.
    pub fn shared(&self) -> ProfileSessions<'_> {
        let config = &self.config;
        ProfileSessions::new(&self.vault, self.profile.clone(), move || {
            Ok(config.load::<Config>()?.profiles)
        })
    }

    /// The vault entry of `account` (`pk_med_smart::account`).
    pub fn entry_name(&self, account: &str) -> Result<String, CliError> {
        self.shared().entry_name(account)
    }

    /// Whether a sign-in is stored for `account`. Reads no Keychain item.
    pub fn contains(&self, account: &str) -> Result<bool, CliError> {
        self.vault.contains(&self.entry_name(account)?)
    }

    /// Whether a sign-in could be stored, asked before a window opens: the
    /// profile is there and the keychain gives the vault's key.
    pub fn before_signin(&self) -> Result<(), CliError> {
        self.shared().before_signin().map_err(lost_key)
    }
}

impl SessionStore for Sessions {
    /// An entry that never reads (damaged, of cerner 0.1's shape, or sealed
    /// with a lost key) is [`Held::Lost`], with cerner's own remedy. One a
    /// newer cerner stored is an error, and so is a keychain that did not give
    /// the key: neither may be replaced or removed over it.
    fn held(&self, account: &str) -> Result<Held<SmartSession>, CliError> {
        let held = self.shared().held(account).map_err(|e| {
            match e.remedy() == Some(pk_med_smart::remedy::UPDATE) {
                true => CliError::Auth(e.message().to_string()).with_remedy(UPDATE_REMEDY),
                false => e,
            }
        })?;
        Ok(held.map_lost(|e| match e.reason() {
            Some(KEY_UNUSABLE) => lost_key(e),
            // Exit 3 like any sign-in that no longer works: the remedy is
            // a new sign-in, which replaces the item.
            _ => CliError::Auth(e.message().to_string())
                .because(Reason::CredentialUnreadable)
                .with_remedy(unreadable_remedy(self.profile())),
        }))
    }

    fn save(&self, session: &SmartSession) -> Result<(), CliError> {
        // A renewal's answer without `expires_in` is stored with its hour,
        // as a sign-in's is.
        let mut session = session.clone();
        session.tokens.expires_at = Some(crate::session::expiry(&session.tokens));
        self.shared().save(&session).map_err(lost_key)
    }

    fn delete(&self, account: &str) -> Result<bool, CliError> {
        SessionStore::delete(&self.shared(), account)
    }

    fn may_save(&self) -> Result<(), CliError> {
        self.shared().may_save()
    }

    fn may_be_stored(&self, account: &str) -> Result<bool, CliError> {
        self.shared().may_be_stored(account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The count is of the files `Vault::put` writes, in the folder it writes them.
    #[test]
    fn count_sees_what_the_vault_writes() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::new(pk_cli_auth::vault::MemoryKeys::new(), dir.path());
        assert_eq!(count(&vault), 0);
        vault.put("a/b", &pk_cli_secrets::Secret::new("x")).unwrap();
        vault.put("c/d", &pk_cli_secrets::Secret::new("y")).unwrap();
        assert_eq!(count(&vault), 2);
    }
    use pk_cli_auth::vault::MemoryKeys;
    use pk_cli_secrets::Secret;
    use pk_med_smart::SESSION_FORMAT;

    /// A profile added before storage names: its storage name is its name.
    fn sessions(dir: &std::path::Path, keys: &Arc<MemoryKeys>) -> Sessions {
        let path = dir.join("config.json");
        std::fs::write(&path, r#"{"profiles":{"adult1":{}}}"#).unwrap();
        let config = ConfigStore::new(BIN)
            .with_override(Some(path))
            .with_lock_dir(dir);
        let adult1 = ProfileName::parse("adult1").unwrap();
        let profile = config.load::<Config>().unwrap().profiles.stored(&adult1);
        let vault = Vault::new(keys.clone(), dir.join("vault"));
        Sessions::new(Arc::new(vault), profile.unwrap(), Arc::new(config))
    }

    fn json(format: u32) -> Secret {
        Secret::new(format!(
            r#"{{"format":{format},"organization":"o","patient":"p","fhir_base":"https://fhir.example.org/R4","token_endpoint":"https://fhir.example.org/token","client_id":"c","scope":"openid","tokens":{{"access_token":"synthetic","token_type":"Bearer","obtained_at":0}}}}"#
        ))
    }

    #[test]
    fn an_unreadable_item_is_an_error_not_a_logout() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemoryKeys::new());
        let s = sessions(dir.path(), &keys);
        // Nothing stored: no key read, so a signed-out run raises no dialog.
        assert!(s.load("smart/o/p").unwrap().is_none());
        assert_eq!(keys.reads(), 0);
        // An item in another shape entirely.
        let old = Secret::new(r#"{"version":1,"access_token":"x"}"#);
        s.vault.put("adult1/o/p", &old).unwrap();
        let e = s.load("smart/o/p").unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert!(
            e.remedy().unwrap().contains("--profile adult1 --org"),
            "{e}"
        );
        assert!(!e.to_string().contains("\"x\""), "{e}");
        assert!(matches!(s.held("smart/o/p").unwrap(), Held::Lost(_)));
        assert!(s.delete("smart/o/p").unwrap());
        assert!(!s.delete("smart/o/p").unwrap());
    }

    /// An item a newer cerner stored asks for an update, not a sign-in
    /// that would replace it with an older shape.
    #[test]
    fn an_item_a_newer_release_stored_asks_for_an_update() {
        let dir = tempfile::tempdir().unwrap();
        let s = sessions(dir.path(), &Arc::new(MemoryKeys::new()));
        s.vault
            .put("adult1/o/p", &json(SESSION_FORMAT + 1))
            .unwrap();
        let e = s.held("smart/o/p").map(drop).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert_eq!(e.remedy(), Some(UPDATE_REMEDY));
        assert!(!e.to_string().contains("synthetic"), "{e}");
    }

    /// A renewal that names no end is stored with its hour, and a lost key
    /// names `auth reset`.
    #[test]
    fn a_session_is_stored_with_its_end() {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(MemoryKeys::new());
        let s = sessions(dir.path(), &keys);
        let session = pk_med_smart::decode_session(json(SESSION_FORMAT).expose()).unwrap();
        s.save(&session).unwrap();
        let back = s.load("smart/o/p").unwrap().unwrap();
        assert_eq!(back.tokens.expires_at, Some(3600));
        assert!(s.contains("smart/o/p").unwrap());
        keys.forget();
        let s = sessions(dir.path(), &keys);
        for e in [
            s.load("smart/o/p").map(drop).unwrap_err(),
            s.before_signin().unwrap_err(),
        ] {
            assert!(e.remedy().unwrap().contains("auth reset"), "{e}");
        }
        assert!(s.delete("smart/o/p").unwrap(), "no key needed");
    }
}
