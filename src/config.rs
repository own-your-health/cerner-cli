//! Non-secret settings (`~/.config/cerner/config.json`).
//!
//! The client ids are configuration, never code: each household registers
//! its own app in Oracle Health's Code Console (docs/registration.md) and
//! sets the ids it was issued. For a public client they are not secrets.
//! Organization aliases are the household's own names for tenants, and stay
//! in this file.

use std::collections::BTreeMap;

use pk_cli_config::profile::Profiles;
use pk_cli_core::CliError;
use serde::{Deserialize, Serialize};

/// The loopback port the sign-in's redirect comes back to. Oracle matches
/// the registered redirect URI exactly, port included, so the port is fixed
/// (and configurable) rather than picked at random per sign-in. The
/// listener and the redirect are `http://127.0.0.1:<port>/callback`
/// (RFC 8252 §7.3, `pk_cli_auth`), unless `redirect_uri` names an https
/// page that forwards to it.
pub const DEFAULT_REDIRECT_PORT: u16 = 7469;

/// The patient resource types a sign-in asks to read, SMART v1
/// (`patient/<Type>.read`). Oracle refuses a scope the app is not
/// registered for (`invalid_scope`), so this list and the registration's
/// are the same list (docs/registration.md); `records export` searches
/// these types.
pub const SCOPE_RESOURCES: &[&str] = &[
    "AllergyIntolerance",
    "Appointment",
    "Binary",
    "CarePlan",
    "CareTeam",
    "Condition",
    "Coverage",
    "Device",
    "DiagnosticReport",
    "DocumentReference",
    "Encounter",
    "FamilyMemberHistory",
    "Goal",
    "Immunization",
    "Media",
    "MedicationAdministration",
    "MedicationDispense",
    "MedicationRequest",
    "NutritionOrder",
    "Observation",
    "Patient",
    "Procedure",
    "Provenance",
    "QuestionnaireResponse",
    "RelatedPerson",
    "ServiceRequest",
    "Specimen",
];

/// The launch scopes: a patient picked at sign-in, the signed-in user, and
/// a refresh token that outlasts the access token's ten minutes.
pub const LAUNCH_SCOPES: &[&str] = &["launch/patient", "openid", "fhirUser", "offline_access"];

/// The scope a sign-in asks for when `scope` is not set.
pub fn default_scope() -> String {
    LAUNCH_SCOPES
        .iter()
        .map(|s| s.to_string())
        .chain(SCOPE_RESOURCES.iter().map(|t| format!("patient/{t}.read")))
        .collect::<Vec<_>>()
        .join(" ")
}

pub const KEYS: &str =
    "client_id, sandbox_client_id, redirect_port, redirect_uri, scope, directory_url";

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The production client id Code Console issued to this household's
    /// app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// A second client id for Oracle's sandbox (`--org sandbox`), when the
    /// household registers one; the production id is used there otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_port: Option<u16>,
    /// An https page registered as the app's redirect that passes the answer
    /// on to the listener on `redirect_port`. Unset, the redirect is the
    /// listener's own address, which Oracle accepts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Where `orgs refresh` downloads Oracle's endpoint list from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory_url: Option<String>,
    /// The household's own names for tenants (`orgs alias`), lower case,
    /// to tenant ids.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub org_aliases: BTreeMap<String, String>,
    /// One profile per patient-portal account at one health system, each
    /// holding its patient contexts (`session::ProfileSettings`). Names are
    /// the household's own and stay in this file.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
}

impl Config {
    pub fn redirect_port(&self) -> u16 {
        self.redirect_port.unwrap_or(DEFAULT_REDIRECT_PORT)
    }

    pub fn scope(&self) -> String {
        self.scope.clone().unwrap_or_else(default_scope)
    }

    /// Where the sign-in's answer arrives (RFC 8252 §7.3).
    pub fn listener_uri(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.redirect_port())
    }

    /// The redirect URI every sign-in sends: the forwarding page when one is
    /// set, otherwise the listener.
    pub fn redirect_uri(&self) -> String {
        self.redirect_uri
            .clone()
            .unwrap_or_else(|| self.listener_uri())
    }

    pub fn set(&mut self, key: &str, value: &str) -> Result<(), CliError> {
        match key {
            "client_id" => self.client_id = Some(client_id(value)?),
            "sandbox_client_id" => self.sandbox_client_id = Some(client_id(value)?),
            "redirect_port" => {
                let port: u16 = value.parse().ok().filter(|p| *p >= 1024).ok_or_else(|| {
                    CliError::Usage(format!("`{value}` is not a port from 1024 to 65535"))
                })?;
                self.redirect_port = Some(port);
            }
            "redirect_uri" => self.redirect_uri = Some(forwarding_page(value)?),
            "scope" => {
                let v = value.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                    return Err(CliError::Usage(
                        "a scope is space-separated printable words".into(),
                    ));
                }
                self.scope = Some(v.to_string())
            }
            "directory_url" => {
                pk_cli_core::transport::require_secure_url(value)?;
                self.directory_url = Some(value.to_string());
            }
            other => return Err(unknown(other)),
        }
        Ok(())
    }

    pub fn unset(&mut self, key: &str) -> Result<(), CliError> {
        match key {
            "client_id" => self.client_id = None,
            "sandbox_client_id" => self.sandbox_client_id = None,
            "redirect_port" => self.redirect_port = None,
            "redirect_uri" => self.redirect_uri = None,
            "scope" => self.scope = None,
            "directory_url" => self.directory_url = None,
            other => return Err(unknown(other)),
        }
        Ok(())
    }
}

/// An alias is 1-40 lowercase letters, digits, '-' or '_', and not
/// `sandbox`: a name in commands, kept in this file.
pub fn alias_name(value: &str) -> Result<String, CliError> {
    let v = value.trim().to_lowercase();
    let ok = !v.is_empty()
        && v.len() <= 40
        && v != crate::orgs::SANDBOX_ID
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'));
    if ok {
        Ok(v)
    } else {
        Err(CliError::Usage(
            "an alias is 1-40 letters, digits, '-' or '_', other than `sandbox`".into(),
        ))
    }
}

/// A page that forwards the sign-in's answer: `https`, with a host and no
/// user, no fragment (RFC 6749 §3.1.2). pk-cli-auth checks the same at
/// sign-in; checking here too fails `config set` rather than the next
/// sign-in.
fn forwarding_page(value: &str) -> Result<String, CliError> {
    let v = value.trim();
    let authority = v
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
        .map(|(_, rest)| rest.split(['/', '?', '#', '\\']).next().unwrap_or_default());
    let ok = authority.is_some_and(|a| !a.is_empty() && !a.contains('@'))
        && !v.contains('#')
        && v.len() <= 2000
        && v.bytes().all(|b| b.is_ascii_graphic());
    if !ok {
        return Err(CliError::Usage(
            "redirect_uri is an https page registered on the app that forwards the sign-in \
             to this computer: https, with a host, no user, no fragment and no spaces"
                .into(),
        )
        .with_remedy(format!(
            "`{BIN} config unset redirect_uri` sends the listener's own address instead",
            BIN = crate::commands::BIN
        )));
    }
    Ok(v.to_string())
}

fn unknown(key: &str) -> CliError {
    CliError::Usage(format!("unknown config key `{key}` (known: {KEYS})"))
}

/// A client id is printable ASCII without spaces; anything else is a paste
/// gone wrong.
fn client_id(value: &str) -> Result<String, CliError> {
    let v = value.trim();
    if v.is_empty() || v.len() > 200 || !v.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(CliError::Usage(
            "a client id is the printable string Code Console shows on the app's page, with no \
             spaces"
                .into(),
        ));
    }
    Ok(v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_set_and_unset() {
        let mut c = Config::default();
        c.set("client_id", " 00000000-0000-0000-0000-000000000001 ")
            .unwrap();
        assert_eq!(
            c.client_id.as_deref(),
            Some("00000000-0000-0000-0000-000000000001")
        );
        c.set("redirect_port", "8123").unwrap();
        assert_eq!(c.redirect_port(), 8123);
        assert!(c.set("redirect_port", "80").is_err());
        assert!(c.set("client_id", "has space").is_err());
        assert!(c.set("directory_url", "http://example.com/x").is_err());
        c.set("directory_url", "http://127.0.0.1:9/endpoints.json")
            .unwrap();
        c.unset("redirect_port").unwrap();
        assert_eq!(c.redirect_port(), DEFAULT_REDIRECT_PORT);
        assert_eq!(c.set("nope", "x").unwrap_err().exit_code(), 2);
        assert_eq!(c.set("scope", " ").unwrap_err().exit_code(), 2);
        c.set("scope", "launch/patient patient/Patient.read")
            .unwrap();
        assert_eq!(c.scope(), "launch/patient patient/Patient.read");
        c.unset("scope").unwrap();
        assert_eq!(c.scope(), default_scope());
    }

    #[test]
    fn the_default_scope_is_the_launch_and_every_registered_type() {
        let s = default_scope();
        assert!(s.starts_with("launch/patient openid fhirUser offline_access "));
        assert!(s.contains(" patient/Observation.read"));
        assert!(s.contains(" patient/Binary.read"));
        assert_eq!(
            s.split(' ').count(),
            LAUNCH_SCOPES.len() + SCOPE_RESOURCES.len()
        );
    }

    #[test]
    fn every_searched_type_is_in_the_scope() {
        for (t, _, _) in crate::export::SEARCHES {
            assert!(SCOPE_RESOURCES.contains(t), "{t}");
        }
    }

    #[test]
    fn redirect_uri_is_an_https_page_and_falls_back_to_the_listener() {
        let mut c = Config::default();
        assert_eq!(c.redirect_uri(), "http://127.0.0.1:7469/callback");
        c.set("redirect_uri", " https://pages.example.test/callback ")
            .unwrap();
        assert_eq!(c.redirect_uri(), "https://pages.example.test/callback");
        assert_eq!(c.listener_uri(), "http://127.0.0.1:7469/callback");
        for bad in [
            "http://pages.example.test/callback",
            "https:///callback",
            "https://someone@pages.example.org/callback",
            "https://pages.example.test/callback#top",
            "https://pages.example.test/call back",
            "pages.example.test/callback",
        ] {
            let e = c.set("redirect_uri", bad).unwrap_err();
            assert_eq!(e.exit_code(), 2, "{bad}");
            assert!(!e.to_string().contains("pages.example"), "{e}");
        }
        c.unset("redirect_uri").unwrap();
        assert_eq!(c.redirect_uri(), "http://127.0.0.1:7469/callback");
    }

    #[test]
    fn aliases_are_short_plain_names() {
        assert_eq!(alias_name(" West-Region ").unwrap(), "west-region");
        for bad in ["", "sandbox", "has space", "a/b", &"x".repeat(41)] {
            assert_eq!(alias_name(bad).unwrap_err().exit_code(), 2, "{bad:?}");
        }
    }
}
