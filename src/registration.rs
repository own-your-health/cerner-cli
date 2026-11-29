//! What to enter in Oracle Health's Code Console to register an app for
//! cerner (`cerner registration`, pk-med-smart's `registration/v2`), and
//! whether this install has its client id. One patient app serves every
//! Millennium tenant: Oracle provisions a consumer app at all of them on
//! registration, its sandbox included, so one client id is enough.
//! `sandbox_client_id` is for a household that registers a second app for
//! testing. docs/registration.md walks through the same form; tests keep its
//! scope list equal to [`crate::config::SCOPE_RESOURCES`] and every label
//! here in it.

use pk_cli_core::CliError;
use pk_med_smart::{
    missing_client, with_clients, ClientStatus, ClientType, Registration, ScopeSet, StoredIn,
};

use crate::config::{Config, SCOPE_RESOURCES};

const BIN: &str = "cerner";

/// The walkthrough, which a binary installed without the repository can
/// open.
pub const DOC_URL: &str =
    "https://github.com/own-your-health/cerner-cli/blob/main/docs/registration.md";

/// Oracle Health's developer console.
pub const PORTAL: &str = "https://code-console.cerner.com";

/// Who registers the app.
pub const VENDOR: &str = "Oracle Health Code Console";

pub const REPO_URL: &str = "https://github.com/own-your-health/cerner-cli";

/// The app's description.
pub const SUMMARY: &str = "A command-line tool that downloads a person's own health records from \
Oracle Health (Cerner) Millennium health systems through the patient-access FHIR API. It only \
reads. Records stay on the person's computer.";

/// The two client ids an install can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Production,
    Sandbox,
}

impl Which {
    /// The registration's name in `registration/v2`, errors and `clients`.
    pub fn name(self) -> &'static str {
        match self {
            Which::Production => "production",
            Which::Sandbox => "sandbox",
        }
    }

    /// The config key that holds its client id.
    pub fn key(self) -> &'static str {
        match self {
            Which::Production => "client_id",
            Which::Sandbox => "sandbox_client_id",
        }
    }

    /// The command that stores it.
    pub fn store(self) -> String {
        format!("{BIN} config set {} <CLIENT_ID>", self.key())
    }

    /// The client id it signs in with. The sandbox falls back to the
    /// production id, which Oracle provisions there too.
    pub fn client_id(self, cfg: &Config) -> Option<&str> {
        match self {
            Which::Production => cfg.client_id.as_deref(),
            Which::Sandbox => cfg
                .sandbox_client_id
                .as_deref()
                .or(cfg.client_id.as_deref()),
        }
    }

    /// The config key the id it signs in with comes from.
    pub fn key_in_use(self, cfg: &Config) -> &'static str {
        match self {
            Which::Sandbox if cfg.sandbox_client_id.is_some() => Which::Sandbox.key(),
            _ => Which::Production.key(),
        }
    }
}

/// The redirect URIs to list on the app: the listener, and the https page
/// when one is set.
pub fn redirect_uris(cfg: &Config) -> Vec<String> {
    let mut uris = vec![cfg.listener_uri()];
    if let Some(page) = cfg
        .redirect_uri
        .clone()
        .filter(|u| u.starts_with("https://"))
    {
        uris.push(page);
    }
    uris
}

/// The scopes to tick, as Code Console lists them: SMART v1 patient reads.
pub fn scope_items() -> Vec<String> {
    SCOPE_RESOURCES
        .iter()
        .map(|t| format!("patient/{t}.read"))
        .collect()
}

/// What to enter in Code Console for this install's port and scope.
pub fn registration(cfg: &Config, which: Which) -> Registration {
    let mut reg = Registration::new(
        BIN,
        VENDOR,
        PORTAL,
        DOC_URL,
        ClientType::Public,
        Which::Production.store(),
    )
    .registration(Which::Production.name())
    .scopes(&ScopeSet::parse(&cfg.scope()));
    for uri in redirect_uris(cfg) {
        reg = reg.redirect_uri(uri);
    }
    reg = reg
        .field_with_note(
            "Application Name",
            "A name you recognise",
            "the health system's consent page shows it to the person signing in",
        )
        .field("Type of Access", "Offline")
        .field("Application Type", "Patient")
        .field_with_note(
            "Application Privacy",
            "Public",
            "cerner keeps no secret; PKCE protects the sign-in",
        )
        .field("SMART Version", "SMART v1")
        .field("Intended Users", "Individual/Caregiver")
        .field("Intended Purposes", "Individuals' Access to their EHI")
        .field("Product Family", "Millennium")
        .field("FHIR Spec", "R4")
        .field_with_note(
            "Redirect URI",
            "The first redirect URI above",
            "exactly, port and path included; Oracle matches it character for character",
        )
        .field(
            "SMART Launch URI",
            "Leave empty: cerner launches standalone",
        )
        .url_with_note(
            "Application URL",
            REPO_URL,
            "or a page of your own describing the app",
        )
        .field("Description", SUMMARY)
        .selection_with_note(
            "Patient Product APIs (scopes)",
            scope_items(),
            format!(
                "tick these {}, the read of each type cerner exports; a scope asked for at \
                 sign-in that the app lacks fails the whole sign-in with invalid_scope",
                SCOPE_RESOURCES.len()
            ),
        )
        .note(
            "Sign in to Code Console with a free CernerCare (Oracle Health) developer account, \
             and accept the Terms and Conditions for Oracle Health APIs.",
        )
        .note(
            "Oracle provisions a patient app at every Millennium health system on its own, about \
             15 minutes after registration; there is no review and no per-hospital approval.",
        )
        .note(format!(
            "Oracle's sandbox (`--org sandbox`) accepts the same client id; `{BIN} auth probe \
             --org <TENANT>` says when a health system knows it."
        ));
    match which {
        Which::Production => reg,
        Which::Sandbox => {
            let mut sandbox = reg.registration(Which::Sandbox.name());
            sandbox.store = Which::Sandbox.store();
            sandbox
        }
    }
}

/// The error a sign-in or probe gives when `which` has no client id: exit 2,
/// reason `no_client`, naming the guide, `cerner registration` and the
/// command that stores the production id.
pub fn missing(cfg: &Config, which: Which) -> CliError {
    let _ = which;
    missing_client(&registration(cfg, Which::Production))
}

/// Whether `which` has a client id, for `info` and `auth status`: at most
/// its last four characters, never the id.
pub fn client_status(cfg: &Config, which: Which) -> ClientStatus {
    let reg = registration(cfg, which);
    match which.client_id(cfg) {
        Some(id) => ClientStatus::of(&reg, Some(StoredIn::Config)).client_id_last_four(id),
        None => ClientStatus::of(&reg, None),
    }
}

/// `dto` (`cli-info/v1`, `auth-status/v1`) with `clients`: production's
/// [`client_status`], then the sandbox's.
pub fn with_both<T: serde::Serialize>(
    dto: &T,
    cfg: &Config,
) -> Result<serde_json::Value, CliError> {
    with_clients(
        dto,
        &[
            client_status(cfg, Which::Production),
            client_status(cfg, Which::Sandbox),
        ],
    )
}

/// The human lines: one per registration.
pub fn client_lines(cfg: &Config) -> Vec<String> {
    [Which::Production, Which::Sandbox]
        .into_iter()
        .map(|w| client_status(cfg, w).text(&registration(cfg, w)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scopes listed under one `###` heading of docs/registration.md.
    fn doc_scopes(doc: &str, heading: &str) -> Vec<String> {
        let start = doc.find(heading).expect(heading);
        let rest = &doc[start + heading.len()..];
        let end = rest.find("\n#").unwrap_or(rest.len());
        rest[..end]
            .lines()
            .filter_map(|l| l.strip_prefix("- `"))
            .filter_map(|l| l.strip_suffix('`'))
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn the_scope_list_is_the_docs() {
        let doc = include_str!("../docs/registration.md");
        assert_eq!(doc_scopes(doc, "### Scopes to tick"), scope_items());
    }

    #[test]
    fn every_field_is_in_the_docs() {
        let doc = include_str!("../docs/registration.md");
        let reg = registration(&Config::default(), Which::Production);
        for field in reg.urls.iter().chain(&reg.fields) {
            assert!(
                doc.contains(field.label.as_str()),
                "docs/registration.md lacks {:?}",
                field.label
            );
        }
        for uri in &reg.redirect_uris {
            assert!(
                doc.contains(uri.as_str()),
                "docs/registration.md lacks {uri}"
            );
        }
        let v = serde_json::to_value(&reg).unwrap();
        assert_eq!(v["schema"], "registration/v2");
        assert_eq!(v["registration"], "production");
        assert_eq!(v["command"], "cerner registration");
        assert_eq!(v["client_type"], "public");
        assert_eq!(
            v["selections"][0]["items"].as_array().unwrap().len(),
            SCOPE_RESOURCES.len()
        );
    }

    #[test]
    fn the_sandbox_falls_back_to_the_production_id() {
        let mut cfg = Config::default();
        assert_eq!(Which::Sandbox.client_id(&cfg), None);
        cfg.client_id = Some("00000000-not-a-real-id-0001".into());
        assert_eq!(
            Which::Sandbox.client_id(&cfg),
            Some("00000000-not-a-real-id-0001")
        );
        assert_eq!(Which::Sandbox.key_in_use(&cfg), "client_id");
        cfg.sandbox_client_id = Some("00000000-not-a-real-id-0002".into());
        assert_eq!(
            Which::Sandbox.client_id(&cfg),
            Some("00000000-not-a-real-id-0002")
        );
        assert_eq!(Which::Sandbox.key_in_use(&cfg), "sandbox_client_id");
    }

    #[test]
    fn the_redirects_follow_the_port() {
        let mut cfg = Config::default();
        assert_eq!(redirect_uris(&cfg), ["http://127.0.0.1:7469/callback"]);
        cfg.redirect_port = Some(8123);
        cfg.redirect_uri = Some("https://pages.example.test/callback".into());
        assert_eq!(
            redirect_uris(&cfg),
            [
                "http://127.0.0.1:8123/callback",
                "https://pages.example.test/callback"
            ]
        );
    }

    #[test]
    fn a_missing_client_names_the_store_command() {
        let e = missing(&Config::default(), Which::Sandbox);
        assert_eq!(e.exit_code(), 2);
        assert_eq!(e.reason(), Some(pk_med_smart::registration::NO_CLIENT));
        let remedy = e.remedy().unwrap();
        assert!(remedy.contains(DOC_URL), "{remedy}");
        assert!(remedy.contains("`cerner registration`"), "{remedy}");
        assert!(
            remedy.contains("config set client_id <CLIENT_ID>"),
            "{remedy}"
        );
    }

    #[test]
    fn client_status_shows_at_most_the_last_four() {
        let mut cfg = Config::default();
        let v = serde_json::to_value(client_status(&cfg, Which::Production)).unwrap();
        assert_eq!(v["configured"], false);
        assert_eq!(v["registration"], "production");
        assert_eq!(client_lines(&cfg).len(), 2);
        cfg.client_id = Some("00000000-not-a-real-id-0001".into());
        let v = serde_json::to_value(client_status(&cfg, Which::Sandbox)).unwrap();
        assert_eq!(v["configured"], true);
        assert_eq!(v["client_id_ends_with"], "0001");
        assert!(!v.to_string().contains("not-a-real"));
        assert!(client_lines(&cfg).iter().all(|l| !l.contains("not-a-real")));
    }
}
