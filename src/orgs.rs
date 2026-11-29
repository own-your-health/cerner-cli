//! Oracle Health's directory of patient-access endpoints, cached.
//!
//! Oracle publishes every Millennium health system a patient app can reach
//! as one FHIR Bundle in its `oracle-samples/ignite-endpoints` repository
//! (about 4 MB, updated about quarterly). `orgs refresh` downloads it at
//! most once a week and keeps a small index under `~/.cache/cerner`; every
//! lookup reads only that index.
//!
//! The bundle pairs each `Endpoint` (its `id` is the tenant, its `address`
//! the FHIR R4 base) with an `Organization` naming the health system, its
//! address and an OID (docs/api.md, "The directory"). Several tenants can
//! share a name; a tenant id always tells them apart, and a local alias
//! (`orgs alias`) gives one a name of the household's own.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pk_cli_core::transport::{require_secure_url, HttpRequest, Transport};
use pk_cli_core::{block_on, CliError};
use serde::{Deserialize, Serialize};

pub const DEFAULT_DIRECTORY_URL: &str = "https://raw.githubusercontent.com/oracle-samples/ignite-endpoints/main/oracle_health_fhir_endpoints/millennium_patient_r4_endpoints.json";

/// Oracle's public sandbox tenant, reached with the sandbox client id.
pub const SANDBOX_ID: &str = "sandbox";
pub const SANDBOX_TENANT: &str = "ec2458f2-1e24-41c8-b71b-0e701af7583d";
pub const SANDBOX_FHIR_BASE: &str =
    "https://fhir-myrecord.cerner.com/r4/ec2458f2-1e24-41c8-b71b-0e701af7583d";

/// Refresh at most this often.
pub const REFRESH_EVERY_SECS: i64 = 7 * 24 * 3600;

/// The download is a few megabytes; on a slow line the family's 60 s
/// client timeout can be too short.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

const INDEX_SCHEMA: &str = "cerner-org-index/1";

/// `Organization.vendor` for every organization cerner reaches.
pub const VENDOR: &str = "oracle-health";

/// One reachable organization: a Millennium tenant and its endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Org {
    /// The tenant id (the `Endpoint`'s id), the `--org` value; `sandbox`
    /// for Oracle's sandbox.
    pub id: String,
    pub name: String,
    /// The R4 base URL, trailing slash removed.
    pub fhir_base: String,
    /// The endpoint's address exactly as the directory spells it, trailing
    /// slash included: the `aud` a sign-in sends.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// The organization's OID (`urn:oid:...`), when the directory gives one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub city: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
}

impl Org {
    pub fn sandbox() -> Self {
        Org {
            id: SANDBOX_ID.into(),
            name: "Oracle Health sandbox (synthetic patients)".into(),
            fhir_base: SANDBOX_FHIR_BASE.into(),
            address: format!("{SANDBOX_FHIR_BASE}/"),
            oid: String::new(),
            city: String::new(),
            state: String::new(),
        }
    }

    /// The `aud` for this organization's authorize request.
    pub fn aud(&self) -> &str {
        if self.address.is_empty() {
            &self.fhir_base
        } else {
            &self.address
        }
    }

    pub fn is_sandbox(&self) -> bool {
        self.id == SANDBOX_ID
    }

    /// "City, ST", or what there is of it.
    pub fn place(&self) -> Option<String> {
        let p = [self.city.as_str(), self.state.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        (!p.is_empty()).then_some(p)
    }

    /// The profile's `Organization` (`org-list/v1`, the stream header's).
    pub fn organization(&self) -> pk_med_records::Organization {
        pk_med_records::Organization {
            id: self.id.clone(),
            name: self.name.clone(),
            fhir_base: self.fhir_base.clone(),
            vendor: Some(VENDOR.into()),
            location: self.place(),
            aliases: if self.oid.is_empty() {
                Vec::new()
            } else {
                vec![self.oid.clone()]
            },
        }
    }

    /// `organization()` and, from a search or an alias, what matched.
    pub fn dto(&self, matched: Option<&str>) -> serde_json::Value {
        // Strings, optional strings and a list of them: nothing to fail on.
        let mut v = serde_json::to_value(self.organization()).expect("an Organization serializes");
        if let Some(m) = matched {
            v["matched"] = m.into();
        }
        v
    }
}

/// The cached index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgIndex {
    pub schema: String,
    pub source_url: String,
    /// Unix seconds.
    pub fetched_at: i64,
    pub orgs: Vec<Org>,
}

impl OrgIndex {
    pub fn is_stale(&self, now: i64) -> bool {
        now - self.fetched_at >= REFRESH_EVERY_SECS
    }

    /// Every organization `--org` can name: the directory's, then Oracle's
    /// sandbox.
    pub fn all(&self) -> Vec<Org> {
        let mut all = self.orgs.clone();
        all.push(Org::sandbox());
        all
    }
}

// The bundle, read only as far as the index needs.
#[derive(Deserialize)]
struct Bundle {
    #[serde(default)]
    entry: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    resource: Resource,
}

#[derive(Deserialize)]
#[serde(tag = "resourceType")]
enum Resource {
    Organization(Organization),
    Endpoint(Endpoint),
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
struct Organization {
    #[serde(default)]
    identifier: Vec<Identifier>,
    #[serde(default = "yes")]
    active: bool,
    #[serde(default)]
    name: String,
    #[serde(default)]
    address: Vec<Address>,
    #[serde(default)]
    endpoint: Vec<Reference>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct Identifier {
    #[serde(default)]
    value: String,
}

#[derive(Deserialize)]
struct Address {
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Deserialize)]
struct Reference {
    #[serde(default)]
    reference: String,
}

#[derive(Deserialize)]
struct Endpoint {
    #[serde(default)]
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    address: String,
}

/// A FHIR base for joining paths and for the profile's `fhir_base`: scheme
/// and host lower case, trailing slashes removed, the path untouched (a
/// tenant id is case-sensitive).
pub use pk_med_fhir::normalize_base;

/// Whether a tenant id is one cerner can put in a URL path and a Keychain
/// account: Oracle's are UUIDs or 32 characters of `A-Z a-z 0-9 - _`.
pub fn is_tenant(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Build the index from the bundle's text.
pub fn parse_endpoints(text: &str) -> Result<Vec<Org>, CliError> {
    let bundle: Bundle = serde_json::from_str(text).map_err(|e| {
        CliError::Upstream(format!(
            "Oracle's endpoint list is not the Bundle it should be: {e}"
        ))
    })?;
    let mut endpoints: HashMap<String, Endpoint> = HashMap::new();
    let mut organizations: Vec<Organization> = Vec::new();
    for e in bundle.entry {
        match e.resource {
            Resource::Endpoint(ep) => {
                endpoints.insert(format!("Endpoint/{}", ep.id), ep);
            }
            Resource::Organization(o) => organizations.push(o),
            Resource::Other => {}
        }
    }
    let mut orgs = Vec::new();
    for o in organizations {
        if !o.active || o.name.trim().is_empty() {
            continue;
        }
        let Some(ep) = o.endpoint.iter().find_map(|r| endpoints.get(&r.reference)) else {
            continue;
        };
        if ep.address.is_empty()
            || (!ep.status.is_empty() && ep.status != "active")
            || !is_tenant(&ep.id)
        {
            continue;
        }
        let address = o.address.first();
        orgs.push(Org {
            id: ep.id.clone(),
            name: o.name.trim().to_string(),
            fhir_base: normalize_base(&ep.address),
            address: ep.address.trim().to_string(),
            oid: o
                .identifier
                .iter()
                .map(|i| i.value.clone())
                .find(|v| v.starts_with("urn:oid:"))
                .unwrap_or_default(),
            city: address
                .and_then(|a| a.city.clone())
                .unwrap_or_default()
                .trim()
                .to_string(),
            state: address
                .and_then(|a| a.state.clone())
                .unwrap_or_default()
                .trim()
                .to_string(),
        });
    }
    orgs.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.state, &a.id).cmp(&(b.name.to_lowercase(), &b.state, &b.id))
    });
    if orgs.is_empty() {
        return Err(CliError::Upstream(
            "Oracle's endpoint list names no organization with an endpoint".into(),
        ));
    }
    Ok(orgs)
}

/// `${XDG_CACHE_HOME:-~/.cache}/cerner`.
pub fn cache_dir() -> Result<PathBuf, CliError> {
    if let Some(x) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(x).join("cerner"));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliError::Other("cannot locate the home directory for the cache".into()))?;
    Ok(PathBuf::from(home).join(".cache").join("cerner"))
}

pub fn index_path(cache: &Path) -> PathBuf {
    cache.join("orgs.json")
}

pub fn load_index(cache: &Path) -> Result<Option<OrgIndex>, CliError> {
    let path = index_path(cache);
    match std::fs::read_to_string(&path) {
        Ok(s) => match serde_json::from_str::<OrgIndex>(&s) {
            Ok(i) if i.schema == INDEX_SCHEMA => Ok(Some(i)),
            // An index from another version is rebuilt, not an error.
            _ => Ok(None),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::Other(format!("reading {}: {e}", path.display()))),
    }
}

/// Download the directory and replace the index.
pub fn download<T: Transport>(
    t: &T,
    cache: &Path,
    url: &str,
    now: i64,
) -> Result<OrgIndex, CliError> {
    require_secure_url(url)?;
    let resp = block_on(
        t.send(
            HttpRequest::get(url)
                .header("Accept", "application/fhir+json, application/json")
                .user_agent("cerner", env!("CARGO_PKG_VERSION")),
        ),
    )?;
    if !resp.is_success() {
        return Err(CliError::Upstream(format!(
            "downloading Oracle's endpoint list failed (HTTP {})",
            resp.status
        )));
    }
    let orgs = parse_endpoints(&resp.body)?;
    let index = OrgIndex {
        schema: INDEX_SCHEMA.into(),
        source_url: url.into(),
        fetched_at: now,
        orgs,
    };
    let body = serde_json::to_vec(&index)
        .map_err(|e| CliError::Other(format!("serializing the directory index: {e}")))?;
    crate::fsutil::write_private(&index_path(cache), &body)?;
    Ok(index)
}

/// What [`ensure`] did.
pub enum Freshness {
    /// The cached index was young enough.
    Cached,
    /// Downloaded now.
    Refreshed,
    /// The download failed; the stale index is in use (the failure, for a
    /// warning).
    Stale(CliError),
}

/// The index, downloading the directory first when there is none, it is a
/// week old, or `force`. A failed download with an older index still
/// answers from that index.
pub fn ensure<T: Transport>(
    t: &T,
    cache: &Path,
    url: &str,
    now: i64,
    force: bool,
) -> Result<(OrgIndex, Freshness), CliError> {
    let cached = load_index(cache)?;
    match cached {
        Some(i) if !force && !i.is_stale(now) && i.source_url == url => Ok((i, Freshness::Cached)),
        cached => match download(t, cache, url, now) {
            Ok(i) => Ok((i, Freshness::Refreshed)),
            Err(e) => match cached {
                Some(old) if e.exit_code() == 5 => Ok((old, Freshness::Stale(e))),
                _ => Err(e),
            },
        },
    }
}

/// Resolve `--org`: a local alias first (`aliases`, name to tenant id),
/// then a tenant id, then a name (exact, then any case, then a unique
/// part), per `pk_cli_core::resolve::pick`. Names repeat across tenants, so
/// a shared name is ambiguous and never a silent first pick.
pub fn resolve<'a>(
    orgs: &'a [Org],
    aliases: &BTreeMap<String, String>,
    query: &str,
) -> Result<&'a Org, CliError> {
    let query = query.trim();
    if let Some(tenant) = aliases.get(&query.to_lowercase()) {
        return orgs.iter().find(|o| &o.id == tenant).ok_or_else(|| {
            CliError::NotFound(format!(
                "the alias `{query}` names tenant {tenant}, which Oracle's endpoint list no longer has"
            ))
            .with_remedy("`cerner orgs refresh --force`, or point the alias at another tenant")
        });
    }
    pk_cli_core::resolve::pick(
        orgs,
        query,
        |o| vec![o.id.clone()],
        |o| &o.name,
        "organization",
    )
    .map_err(|e| {
        e.with_remedy(
            "find it with `cerner orgs search <text>` and pass its tenant id (`--org <TENANT>`), \
                 or name it once with `cerner orgs alias <NAME> <TENANT>`",
        )
    })
}

/// Organizations whose name or place contains every word of `text` (any
/// case), or whose tenant id or OID is `text`.
pub fn search<'a>(orgs: &'a [Org], text: &str) -> Vec<&'a Org> {
    let words: Vec<String> = text.split_whitespace().map(str::to_lowercase).collect();
    if words.is_empty() {
        return Vec::new();
    }
    let exact = text.trim();
    orgs.iter()
        .filter(|o| {
            let hay = format!("{} {}", o.name, o.place().unwrap_or_default()).to_lowercase();
            words.iter().all(|w| hay.contains(w.as_str()))
                || o.id == exact
                || (!o.oid.is_empty() && o.oid == exact)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_base_is_lower_cased_in_scheme_and_host_only() {
        assert_eq!(
            normalize_base(" HTTPS://FHIR.Example.ORG/r4/AbC-1/ "),
            "https://fhir.example.org/r4/AbC-1"
        );
        assert_eq!(
            normalize_base("http://127.0.0.1:9481/r4/t1"),
            "http://127.0.0.1:9481/r4/t1"
        );
    }

    fn fixture() -> String {
        std::fs::read_to_string(format!(
            "{}/tests/fixtures/endpoints_bundle.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn none() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn the_bundle_becomes_one_org_per_endpoint() {
        let orgs = parse_endpoints(&fixture()).unwrap();
        let names: Vec<(&str, &str)> = orgs
            .iter()
            .map(|o| (o.name.as_str(), o.state.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("Example Health System", "NY"),
                ("Example Health System", "OR"),
                ("Sample Regional Medical Center", "KS"),
            ]
        );
        let ks = &orgs[2];
        assert_eq!(ks.id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(
            ks.fhir_base,
            "https://fhir-myrecord.example.org/r4/11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(
            ks.aud(),
            "https://fhir-myrecord.example.org/r4/11111111-2222-3333-4444-555555555555/"
        );
        assert_eq!(ks.oid, "urn:oid:2.16.840.1.113883.3.0000.1");
        assert_eq!(ks.place().as_deref(), Some("Exampleton, KS"));
    }

    #[test]
    fn an_inactive_endpoint_or_an_unsafe_tenant_is_left_out() {
        let orgs = parse_endpoints(&fixture()).unwrap();
        assert!(orgs.iter().all(|o| !o.name.contains("Closed")));
        assert!(orgs.iter().all(|o| is_tenant(&o.id)));
        assert!(!is_tenant("../x"));
        assert!(!is_tenant(""));
        assert!(is_tenant("-AbC_123"));
    }

    #[test]
    fn resolve_by_alias_tenant_or_unique_name() {
        let orgs = parse_endpoints(&fixture()).unwrap();
        assert_eq!(
            resolve(&orgs, &none(), "11111111-2222-3333-4444-555555555555")
                .unwrap()
                .name,
            "Sample Regional Medical Center"
        );
        assert_eq!(
            resolve(&orgs, &none(), "sample regional").unwrap().state,
            "KS"
        );
        // Two tenants share the name: ambiguous, never a silent first pick.
        assert_eq!(
            resolve(&orgs, &none(), "Example Health System")
                .unwrap_err()
                .exit_code(),
            4
        );
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "west".to_string(),
            "-AbCdEfGhIjKlMnOpQrStUvWxYz012345".to_string(),
        );
        assert_eq!(resolve(&orgs, &aliases, "WEST").unwrap().state, "OR");
        aliases.insert("gone".to_string(), "no-such-tenant".to_string());
        assert_eq!(resolve(&orgs, &aliases, "gone").unwrap_err().exit_code(), 4);
        assert_eq!(
            resolve(&orgs, &none(), "nowhere").unwrap_err().exit_code(),
            4
        );
    }

    #[test]
    fn search_reaches_names_places_and_oids() {
        let orgs = parse_endpoints(&fixture()).unwrap();
        assert_eq!(search(&orgs, "example health").len(), 2);
        assert_eq!(search(&orgs, "exampleton ks").len(), 1);
        assert_eq!(search(&orgs, "urn:oid:2.16.840.1.113883.3.0000.1").len(), 1);
        assert!(search(&orgs, "  ").is_empty());
    }

    #[test]
    fn a_wrong_shape_is_upstream() {
        assert_eq!(
            parse_endpoints("{\"entry\": 3}").unwrap_err().exit_code(),
            5
        );
        assert_eq!(
            parse_endpoints("{\"resourceType\":\"Bundle\",\"entry\":[]}")
                .unwrap_err()
                .exit_code(),
            5
        );
    }
}
