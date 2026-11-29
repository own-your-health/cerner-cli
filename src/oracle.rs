//! What Oracle Health's Millennium authorization server does, for
//! pk-med-smart and for `auth probe`.
//!
//! Discovery, the authorize request and renewal follow SMART as written, so
//! [`OracleQuirks`] changes nothing. What differs is how the authorize
//! endpoint answers a client it does not know (docs/api.md, "Authorize"):
//! a 303 to an error page (`authorization.cerner.com/errors/<urn>`) whose
//! URN ends in a code, instead of a redirect back with `error=`.

use pk_med_smart::VendorQuirks;

/// Oracle Health's departures from SMART App Launch: none that pk-med-smart
/// needs to know. A refresh answer carries no new refresh token, and
/// pk-med-smart keeps the one it holds (docs/api.md, "Tokens").
#[derive(Debug, Clone, Copy, Default)]
pub struct OracleQuirks;

impl VendorQuirks for OracleQuirks {}

/// What a tenant's authorize endpoint answered this app's client id and
/// redirect, with nobody signing in (`auth probe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeAnswer {
    /// A redirect to a sign-in page: the tenant knows the client id.
    Known,
    /// Oracle's error page for a client id the tenant does not know
    /// (`client-type-invalid`, `client-invalid` or `client-not-found`).
    Unknown,
    /// Oracle's error page with another code, or a redirect back carrying
    /// `error`: the client is known and this request was refused.
    Refused,
    /// Anything else.
    Unrecognized,
}

/// The answer to one authorize request, as `auth probe` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub answer: ProbeAnswer,
    /// The error's code, cut to 60 characters of `A-Z a-z 0-9 - . _`, since
    /// it comes from the server.
    pub error: Option<String>,
    /// Where a known client is sent to sign in: the health system's own
    /// sign-in host, which names the patient portal behind a tenant.
    pub sign_in_host: Option<String>,
}

fn clean(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "-._".contains(*c))
        .take(60)
        .collect()
}

/// The last `:`-separated part of an Oracle error URN in an `/errors/`
/// path (`/errors/urn%3Acerner%3Aerror%3A...%3Aclient-type-invalid/...`).
fn error_code(url: &reqwest::Url) -> Option<String> {
    let mut segments = url.path_segments()?;
    if segments.next()? != "errors" {
        return None;
    }
    let urn = segments.next()?.replace("%3A", ":").replace("%3a", ":");
    if !urn.starts_with("urn:cerner:error:") {
        return None;
    }
    urn.rsplit(':').next().map(clean)
}

/// Codes that mean the tenant does not know the client id.
const UNKNOWN_CLIENT: &[&str] = &["client-type-invalid", "client-invalid", "client-not-found"];

/// Oracle's answers as seen on 2026-11-29 (docs/api.md, "Authorize"): an
/// unknown client id gets a 303 to `authorization.cerner.com/errors/<urn>`
/// ending in `client-type-invalid`. A known one is sent on to sign in.
/// `redirect_uri` is the one the request sent: a redirect back to it, with
/// a code, names no sign-in page.
pub fn probe_answer(status: u16, location: Option<&str>, redirect_uri: &str) -> Probe {
    let unrecognized = Probe {
        answer: ProbeAnswer::Unrecognized,
        error: None,
        sign_in_host: None,
    };
    if !(300..400).contains(&status) {
        return unrecognized;
    }
    let base = reqwest::Url::parse("https://authorization.cerner.com/").expect("a base URL");
    let Some(url) = location.and_then(|l| base.join(l).ok()) else {
        return unrecognized;
    };
    if let Some(code) = error_code(&url) {
        let answer = if UNKNOWN_CLIENT.contains(&code.as_str()) {
            ProbeAnswer::Unknown
        } else {
            ProbeAnswer::Refused
        };
        return Probe {
            answer,
            error: Some(code),
            sign_in_host: None,
        };
    }
    if let Some((_, e)) = url.query_pairs().find(|(k, _)| k == "error") {
        return Probe {
            answer: ProbeAnswer::Refused,
            error: Some(clean(&e)),
            sign_in_host: None,
        };
    }
    // A redirect straight back to the app (a server that skips the sign-in)
    // or to any loopback listener names no sign-in page.
    let back = reqwest::Url::parse(redirect_uri).is_ok_and(|r| {
        r.scheme() == url.scheme()
            && r.host_str() == url.host_str()
            && r.port_or_known_default() == url.port_or_known_default()
            && r.path() == url.path()
    });
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    Probe {
        answer: ProbeAnswer::Known,
        error: None,
        sign_in_host: url
            .host_str()
            .filter(|_| !back && !loopback)
            .map(str::to_string),
    }
}

/// The `fhirUser` as `Type/id` ("Patient/abc", "RelatedPerson/x"). Oracle
/// sends it as an absolute URL; the type and id are kept. It decides only
/// how a context is labelled.
pub fn fhir_user_reference(raw: &str) -> Option<String> {
    let mut parts = raw.trim_end_matches('/').rsplitn(3, '/');
    let id = parts.next()?;
    let kind = parts.next()?;
    (!id.is_empty() && kind.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .then(|| format!("{kind}/{id}"))
}

/// `self` when the signed-in user is the patient, `proxy` when it is someone
/// else (a parent or caregiver with proxy access), unknown without a
/// `fhirUser`.
pub fn relationship(fhir_user: Option<&str>, patient: &str) -> Option<&'static str> {
    let user = fhir_user?;
    Some(if user == format!("Patient/{patient}") {
        "self"
    } else {
        "proxy"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTENER: &str = "http://127.0.0.1:7469/callback";

    #[test]
    fn an_unknown_client_is_oracles_error_page() {
        let p = probe_answer(
            303,
            Some(
                "https://authorization.cerner.com/errors/urn%3Acerner%3Aerror%3Aauthorization-server%3Aoauth2%3Agrant%3Aclient-type-invalid/instances/00000000-0000-0000-0000-000000000000?persona=patient",
            ),
            LISTENER,
        );
        assert_eq!(p.answer, ProbeAnswer::Unknown);
        assert_eq!(p.error.as_deref(), Some("client-type-invalid"));
        assert_eq!(p.sign_in_host, None);
    }

    #[test]
    fn another_error_code_is_a_refusal() {
        let p = probe_answer(
            303,
            Some("/errors/urn%3Acerner%3Aerror%3Aauthorization-server%3Aoauth2%3Agrant%3Aredirect-uri-invalid/instances/x"),
            LISTENER,
        );
        assert_eq!(p.answer, ProbeAnswer::Refused);
        assert_eq!(p.error.as_deref(), Some("redirect-uri-invalid"));
    }

    #[test]
    fn a_redirect_elsewhere_names_the_sign_in_host() {
        let p = probe_answer(
            302,
            Some("https://portal.example.org/login?state=s"),
            LISTENER,
        );
        assert_eq!(p.answer, ProbeAnswer::Known);
        assert_eq!(p.sign_in_host.as_deref(), Some("portal.example.org"));
        let p = probe_answer(
            302,
            Some("http://127.0.0.1:8765/callback?error=access_denied"),
            LISTENER,
        );
        assert_eq!(p.answer, ProbeAnswer::Refused);
        assert_eq!(p.error.as_deref(), Some("access_denied"));
    }

    #[test]
    fn a_redirect_back_to_the_app_names_no_sign_in_host() {
        const PAGE: &str = "https://pages.example.org/cerner/callback";
        for (location, redirect) in [
            ("http://127.0.0.1:7469/callback?code=c&state=s", LISTENER),
            ("http://[::1]:7469/callback?code=c", LISTENER),
            ("http://localhost:7469/callback?code=c", LISTENER),
            ("http://LOCALHOST:7469/callback?code=c", LISTENER),
            ("http://127.0.0.2:7469/callback?code=c", LISTENER),
            ("https://pages.example.org/cerner/callback?code=c", PAGE),
        ] {
            let p = probe_answer(302, Some(location), redirect);
            assert_eq!(p.answer, ProbeAnswer::Known, "{location}");
            assert_eq!(p.sign_in_host, None, "{location}");
        }
        // The forwarding page's host on another path is a sign-in page.
        let p = probe_answer(302, Some("https://pages.example.org/login"), PAGE);
        assert_eq!(p.sign_in_host.as_deref(), Some("pages.example.org"));
    }

    #[test]
    fn anything_else_is_unrecognized() {
        assert_eq!(
            probe_answer(200, None, LISTENER).answer,
            ProbeAnswer::Unrecognized
        );
        assert_eq!(
            probe_answer(302, None, LISTENER).answer,
            ProbeAnswer::Unrecognized
        );
    }

    #[test]
    fn fhir_user_and_relationship() {
        assert_eq!(
            fhir_user_reference("https://fhir.example.org/r4/t1/Patient/p1").as_deref(),
            Some("Patient/p1")
        );
        assert_eq!(
            fhir_user_reference("RelatedPerson/r1").as_deref(),
            Some("RelatedPerson/r1")
        );
        assert_eq!(fhir_user_reference("p1"), None);
        assert_eq!(relationship(Some("Patient/p1"), "p1"), Some("self"));
        assert_eq!(relationship(Some("RelatedPerson/r1"), "p1"), Some("proxy"));
        assert_eq!(relationship(None, "p1"), None);
    }
}
