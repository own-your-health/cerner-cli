//! Command implementations. `main` builds a [`Ctx`] and dispatches; the
//! tests build one over a vault with an in-memory key, a scratch lock and cache, and a
//! stand-in browser and window.

pub mod api;
pub mod auth;
pub mod config;
pub mod documents;
pub mod orgs;
pub mod patients;
pub mod profiles;
pub mod records;
pub mod registration;

use std::path::PathBuf;
use std::sync::Arc;

use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::Vault;
use pk_cli_config::profile::{ProfileName, Profiles, StorageName, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, CommonArgs};
use pk_cli_http::BlockingTransport;
use pk_cli_secrets::CredentialStore;
use pk_med_records::{require_profile, EarlierSignIns};

use crate::config::Config;
use crate::session::{Context, ProfileSettings};
use crate::vault::Sessions;

pub const BIN: &str = "cerner";
pub const REPO: &str = "own-your-health/cerner-cli";

/// Names the Keychain service a run uses instead of `piekstra.cerner`. For
/// the test suite and for dogfooding error paths: a service that holds
/// nothing reads as signed out without a Keychain prompt. The vault's
/// entries move with it, to `vault/<service>/` beside the config file, so
/// such a run never reads the real vault's files either, and no browser
/// profile is listed or removed.
pub const KEYCHAIN_SERVICE_ENV: &str = "CERNER_KEYCHAIN_SERVICE";

/// What a sign-in's window opens: the sign-in's address, in the profile's
/// own browser profile.
pub struct Opening<'a> {
    pub profile: &'a StoredProfile,
    /// The sign-in's address: the tenant's authorize address.
    pub address: &'a str,
}

/// What keeps a sign-in's window open; dropping it closes the window.
pub type Window = Box<dyn std::any::Any>;

/// Opens a sign-in's window.
pub type OpenWindow = Box<dyn Fn(&Opening<'_>) -> Result<Window, CliError>>;

/// Removes the browser profile kept under a storage name; whether there was
/// one.
pub type ForgetBrowser = Box<dyn Fn(&StorageName) -> Result<bool, CliError>>;

/// The browser profiles sign-ins keep: the owner's, or a test's.
pub struct BrowserProfiles {
    pub forget: ForgetBrowser,
    /// The storage names one is kept under.
    pub kept: Box<dyn Fn() -> Result<Vec<StorageName>, CliError>>,
}

pub struct Ctx {
    pub common: CommonArgs,
    /// `--profile`, before it is checked against the config.
    pub profile: Option<String>,
    pub store: Arc<ConfigStore>,
    /// Where sign-ins are kept: the CLI's vault.
    pub vault: Arc<Vault>,
    pub lock: RefreshLock,
    pub cache_dir: PathBuf,
    pub browser_profiles: BrowserProfiles,
    /// Opens a sign-in in the profile's own Chrome window.
    pub window: OpenWindow,
    /// Opens an address in the default browser, when the window cannot
    /// open; returns whether something was launched.
    pub browser: Box<dyn Fn(&str) -> bool>,
    /// Said before a command uses the vault, when the config file is not
    /// beside it: profiles' sign-ins and browser profiles are this
    /// computer's, whichever config names them.
    pub vault_note: Option<String>,
}

impl Ctx {
    /// The binary's context: the vault (with its key in the Keychain, or in
    /// `CERNER_KEYCHAIN_SERVICE`), the family's refresh lock,
    /// `~/.cache/cerner`, Chrome, and the system browser.
    pub fn for_binary(
        common: CommonArgs,
        config: Option<PathBuf>,
        profile: Option<String>,
    ) -> Result<Self, CliError> {
        let store = ConfigStore::new(BIN).with_override(config);
        let (vault, lock) = match test_service() {
            Some(service) => {
                let path = store.path()?;
                let dir = path.parent().unwrap_or(std::path::Path::new("."));
                let entries = dir.join("vault").join(&service);
                (
                    Vault::new(CredentialStore::new(service), entries),
                    RefreshLock::at(dir.join("token-refresh.lock")),
                )
            }
            None => (Vault::for_binary(BIN)?, RefreshLock::for_binary(BIN)?),
        };
        let vault_note = match test_service() {
            Some(_) => None,
            None => vault_note(&store.path()?, vault.dir()),
        };
        Ok(Ctx {
            common,
            profile,
            store: Arc::new(store),
            vault: Arc::new(vault),
            lock,
            cache_dir: crate::orgs::cache_dir()?,
            // A test-service run never lists or removes a real browser profile.
            browser_profiles: if test_service().is_some() {
                BrowserProfiles {
                    forget: Box::new(|_: &StorageName| Ok(false)),
                    kept: Box::new(|| Ok(Vec::new())),
                }
            } else {
                BrowserProfiles {
                    forget: Box::new(|storage: &StorageName| {
                        pk_cli_browser::forget_named_profile(BIN, storage).map_err(CliError::from)
                    }),
                    kept: Box::new(|| pk_cli_browser::named_profiles(BIN).map_err(CliError::from)),
                }
            },
            window: Box::new(|o: &Opening<'_>| {
                pk_med_smart::SignInWindow::open_at(BIN, o.profile.storage(), o.address, &[])
                    .map(|w| Box::new(w) as Window)
            }),
            browser: Box::new(crate::browser::open_browser),
            vault_note,
        })
    }

    pub fn json(&self) -> bool {
        self.common.json
    }

    pub fn config(&self) -> Result<Config, CliError> {
        self.store.load()
    }

    /// Change the config as it is now and write it, as one step no other
    /// cerner comes between.
    pub fn update<T>(
        &self,
        change: impl FnOnce(&mut Config) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        self.store.update(change)
    }

    /// The profiles in the config as it is now.
    pub fn configured(&self) -> Result<Profiles, CliError> {
        Ok(self.config()?.profiles)
    }

    /// The profile this command runs as, and its settings: `--profile`, which
    /// must be given and configured (exit 2), before any Keychain read or
    /// request. There is no default.
    pub fn profile(&self) -> Result<(StoredProfile, ProfileSettings), CliError> {
        let profiles = self.configured()?;
        let given = self.profile.as_deref();
        let p = require_profile(given, &profiles, BIN, EarlierSignIns::Never)?;
        self.note_vault();
        let s = profiles.settings(p.name())?;
        Ok((p, s))
    }

    /// `p` as the config has it now, whatever it was renamed to, and its
    /// settings; `None` once it was removed, also when a profile of the same
    /// name was added since.
    pub fn current(
        &self,
        p: &StoredProfile,
    ) -> Result<Option<(ProfileName, ProfileSettings)>, CliError> {
        let profiles = self.configured()?;
        let Ok(name) = profiles.holder(p) else {
            return Ok(None);
        };
        let s = profiles.settings(&name)?;
        Ok(Some((name, s)))
    }

    /// Change `p`'s settings, whatever it was renamed to; an error once it was
    /// removed.
    pub fn update_settings(
        &self,
        p: &StoredProfile,
        change: impl FnOnce(&mut ProfileSettings),
    ) -> Result<(), CliError> {
        self.update(|cfg| {
            let name = cfg.profiles.holder(p)?;
            let mut s: ProfileSettings = cfg.profiles.settings(&name)?;
            change(&mut s);
            cfg.profiles.set_settings(&name, &s)
        })
    }

    /// `p`'s sign-ins in the vault.
    pub fn sessions(&self, p: &StoredProfile) -> Sessions {
        Sessions::new(self.vault.clone(), p.clone(), self.store.clone())
    }

    /// The signed-in patient `who` names in the command's profile (the
    /// only one, when the profile holds one).
    pub fn signed_in(
        &self,
        who: &crate::cli::PatientArgs,
    ) -> Result<(StoredProfile, Context), CliError> {
        let (p, s) = self.profile()?;
        let org = match &who.org {
            Some(o) => Some(self.org_alias(o)?),
            None => None,
        };
        if let (Some(typed), Some(tenant)) = (&who.org, &org) {
            if typed != tenant && !s.contexts.iter().any(|c| &c.organization == tenant) {
                return Err(CliError::Auth(format!(
                    "no patient is signed in at `{typed}` (an alias for tenant {tenant})"
                ))
                .with_remedy(format!(
                    "run `{BIN} auth login --profile {} --org {typed} --label <WHO>`, or \
                     check the alias with `{BIN} orgs aliases`",
                    p.name()
                )));
            }
        }
        let c = crate::session::pick(
            p.name(),
            &s.contexts,
            who.patient.as_deref(),
            org.as_deref(),
        )?
        .clone();
        Ok((p, c))
    }

    /// `--org` as the stored sign-ins name it: an alias (`orgs alias`) is
    /// its tenant id; anything else is passed as given.
    pub fn org_alias(&self, org: &str) -> Result<String, CliError> {
        let cfg = self.config()?;
        Ok(cfg
            .org_aliases
            .get(&org.trim().to_lowercase())
            .cloned()
            .unwrap_or_else(|| org.to_string()))
    }

    /// [`Self::vault_note`], when there is one.
    pub fn note_vault(&self) {
        if let Some(n) = &self.vault_note {
            self.note(n);
        }
    }

    pub fn note(&self, msg: impl AsRef<str>) {
        if !self.common.quiet {
            eprintln!("{}", msg.as_ref());
        }
    }

    /// [`Self::note`] as a closure a FHIR client can own.
    pub fn notes(&self) -> impl Fn(&str) + Send + Sync + 'static {
        let quiet = self.common.quiet;
        move |line: &str| {
            if !quiet {
                eprintln!("{line}")
            }
        }
    }

    /// `c`'s sign-in in profile `p` for a run of requests, renewed first
    /// when it is due.
    pub fn live(
        &self,
        t: &BlockingTransport,
        p: &StoredProfile,
        c: &Context,
    ) -> Result<crate::session::Live<BlockingTransport>, CliError> {
        crate::session::Live::start(
            t,
            self.sessions(p),
            &self.lock,
            c,
            Some(std::sync::Arc::new(self.notes())),
        )
    }
}

/// The note for a config file that is not beside the vault (`--config`,
/// `CERNER_CONFIG` or `XDG_CONFIG_HOME` elsewhere): the vault and the
/// browser profiles belong to this computer's user, not to a config file.
pub fn vault_note(config: &std::path::Path, vault: &std::path::Path) -> Option<String> {
    (config.parent() != vault.parent()).then(|| {
        format!(
            "note: {} is not beside this computer's vault: its profiles' sign-ins are in {} and \
             their browser profiles in the user's data directory, shared with any config file \
             that has the same profile",
            config.display(),
            vault.display()
        )
    })
}

fn test_service() -> Option<String> {
    std::env::var(KEYCHAIN_SERVICE_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty())
}

/// The transport for an organization's FHIR and OAuth endpoints: no
/// redirects, the family's 60 s timeout.
pub fn transport() -> Result<BlockingTransport, CliError> {
    BlockingTransport::new()
}

/// A DTO as JSON for stdout; a failure is an error with an exit code, never
/// a `null` that reads as success.
pub fn to_json<T: serde::Serialize>(dto: &T) -> Result<serde_json::Value, CliError> {
    serde_json::to_value(dto).map_err(|e| CliError::Other(format!("serializing the output: {e}")))
}

/// RFC 3339 for unix seconds.
pub fn rfc3339(secs: i64) -> String {
    pk_cli_core::dates::fmt_rfc3339(secs)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn only_a_config_away_from_the_vault_is_noted() {
        let vault = Path::new("/home/u/.config/cerner/vault");
        assert_eq!(
            super::vault_note(Path::new("/home/u/.config/cerner/config.json"), vault),
            None
        );
        let n = super::vault_note(Path::new("/tmp/alt/config.json"), vault).unwrap();
        assert!(
            n.contains("/tmp/alt/config.json") && n.contains(vault.to_str().unwrap()),
            "{n}"
        );
    }
}
