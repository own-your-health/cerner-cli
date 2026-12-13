//! A stand-in for one Oracle Health Millennium tenant on 127.0.0.1, for the
//! end-to-end tests and for dogfooding (`make mock`): Oracle's endpoint
//! list, `.well-known/smart-configuration`, a standalone patient launch that
//! redirects straight back (no sign-in page), Oracle's error page for an
//! unknown client, the code exchange with PKCE, refresh-token renewal that
//! returns no new refresh token (as Oracle's does), and FHIR reads and
//! searches over synthetic resources.
//!
//! Every person and record here is invented.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const CLIENT_ID: &str = "00000000-0000-0000-0000-0000000c11e7";
pub const SELF_PATIENT: &str = "eSelf0000000000000000001";
pub const CHILD_PATIENT: &str = "eChild000000000000000002";
pub const PROXY_USER: &str = "RelatedPerson/eRelated00000000000000003";
/// The mock's tenant id, the `--org` value.
pub const ORG_ID: &str = "00000000-0000-0000-0000-00000000e901";
pub const ORG_NAME: &str = "Mock Example Health";
/// A second tenant in the endpoint list with the same name, as Oracle's
/// list has; its endpoint is not served.
pub const TWIN_ID: &str = "00000000-0000-0000-0000-00000000e902";
/// The sign-in host a known client is sent to.
pub const SIGN_IN_HOST: &str = "patientportal.example.org";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Who the next sign-in links: the signed-in user themselves, or their
/// child through proxy access (the portal's person picker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Myself,
    Child,
}

#[derive(Default)]
struct Pending {
    challenge: String,
    redirect_uri: String,
    patient: String,
    fhir_user: String,
    scope: String,
    /// The authorization's `nonce`, which the ID token carries back.
    nonce: Option<String>,
}

struct Issued {
    patient: String,
    expires_at: i64,
}

pub struct State {
    pub pick: Pick,
    /// `expires_in` for every access token (Oracle's: 570).
    pub token_lifetime: i64,
    /// Token answers leave out `expires_in` (the tokens still last an hour).
    pub omit_expires_in: bool,
    /// Refresh grants are refused, as for access the person removed.
    pub refuse_refresh: bool,
    /// Every token ends when a path starting so is read (`Binary/`), and the token
    /// endpoint answers a 503 from then on.
    pub tokens_end_at: Option<&'static str>,
    pub token_endpoint_down: bool,
    /// Requests to the token endpoint.
    pub token_requests: usize,
    codes: HashMap<String, Pending>,
    tokens: HashMap<String, Issued>,
    /// refresh token → patient. Never rotated: a refresh answer carries no
    /// new one.
    refresh: HashMap<String, String>,
    pub refresh_grants: usize,
    /// The authorize endpoint sends a known client on to the health
    /// system's sign-in page instead of straight back, as a real one does
    /// before anyone signs in (`auth probe`).
    pub send_to_sign_in: bool,
    /// Authorizations that carried a `nonce`.
    pub nonces: usize,
    /// The ID token carries another nonce than the authorization's, as an
    /// answer to some other sign-in would.
    pub wrong_nonce: bool,
    /// The patient a sign-in grants, as themself, in place of the pick's.
    pub grant_patient: Option<String>,
    /// resourceType → resources, parsed and as the text served (decimals
    /// such as `13.50` kept).
    pub resources: HashMap<String, Vec<(Value, String)>>,
    /// Searches refused with a status: `Observation?category=x` or a
    /// bare type (every search of it, no read).
    pub refuse: Vec<(String, u16)>,
    /// Searches answered with a `suppressed` warning beside the results, as
    /// a server says results the client may not read were left out:
    /// (search as in `refuse`, the warning's `diagnostics`).
    pub withhold: Vec<(String, String)>,
    /// An https forwarding page registered on the app besides the loopback
    /// addresses.
    pub redirect_page: Option<String>,
    pub page_size: usize,
    /// Answers that replace a read's (`Binary/b1`, `Practitioner/p1`):
    /// a status and a body, for the given number of requests.
    pub faults: Vec<Fault>,
    /// Requests per FHIR path read or searched (`Binary/b1`, `Observation`).
    pub hits: HashMap<String, usize>,
    counter: u64,
    /// Per process, so a token from an earlier mock is unknown to this one.
    salt: u32,
}

impl State {
    /// Forget every access token issued, as a server that revoked them
    /// would; the refresh tokens stay.
    pub fn forget_tokens(&mut self) {
        self.tokens.clear();
    }

    /// Take `token` as one this organization issued for `patient`.
    pub fn accept(&mut self, token: &str, patient: &str) {
        let issued = Issued {
            patient: patient.into(),
            expires_at: i64::MAX,
        };
        self.tokens.insert(token.into(), issued);
    }

    fn next(&mut self, prefix: &str) -> String {
        self.counter += 1;
        format!("{prefix}{:08x}{:016}", self.salt, self.counter)
    }
}

pub struct Fault {
    pub path: String,
    pub status: u16,
    pub body: String,
    pub times: usize,
    /// Only the search page starting here (`start=`), when set.
    pub start: Option<usize>,
}

impl Fault {
    /// One `status` for the page of `path`'s search that starts at `start`.
    pub fn on_page(path: &str, start: usize, status: u16) -> Self {
        Fault {
            path: path.into(),
            status,
            body: "<html><body>Refused</body></html>".into(),
            times: 1,
            start: Some(start),
        }
    }

    /// `times` HTTP 500s for `path`, each saying to retry at once.
    pub fn failing(path: &str, times: usize) -> Self {
        Fault {
            path: path.into(),
            status: 500,
            body: "<html><body>Internal error</body></html>".into(),
            times,
            start: None,
        }
    }

    /// A 200 that is not FHIR JSON (a maintenance page), every time.
    pub fn not_fhir(path: &str) -> Self {
        Fault {
            path: path.into(),
            status: 200,
            body: "<html><body>Down for maintenance</body></html>".into(),
            times: usize::MAX,
            start: None,
        }
    }
}

pub struct MockOracle {
    pub port: u16,
    pub state: Arc<Mutex<State>>,
}

impl MockOracle {
    pub fn start() -> Self {
        Self::start_on(0)
    }

    pub fn start_on(port: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind mock");
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State {
            pick: Pick::Myself,
            token_lifetime: 570,
            omit_expires_in: false,
            refuse_refresh: false,
            tokens_end_at: None,
            token_endpoint_down: false,
            token_requests: 0,
            codes: HashMap::new(),
            tokens: HashMap::new(),
            refresh: HashMap::new(),
            refresh_grants: 0,
            send_to_sign_in: false,
            nonces: 0,
            wrong_nonce: false,
            grant_patient: None,
            resources: synthetic_resources(),
            refuse: vec![
                ("Device".into(), 403),
                // Oracle's Specimen search takes only `_id`; Media is
                // read-only.
                ("Specimen".into(), 400),
                ("Media".into(), 400),
            ],
            withhold: Vec::new(),
            redirect_page: None,
            page_size: 2,
            faults: Vec::new(),
            hits: HashMap::new(),
            counter: 0,
            salt: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos(),
        }));
        let shared = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = shared.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, port, &st);
                });
            }
        });
        MockOracle { port, state }
    }

    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn fhir_base(&self) -> String {
        format!("{}/r4/{ORG_ID}", self.origin())
    }

    pub fn directory_url(&self) -> String {
        format!("{}/endpoints.json", self.origin())
    }

    pub fn set(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state.lock().unwrap())
    }

    pub fn get<T>(&self, f: impl FnOnce(&State) -> T) -> T {
        f(&self.state.lock().unwrap())
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: String,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Some(Request {
        method,
        path,
        query,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn params(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn respond(stream: &mut TcpStream, status: u16, headers: &[(&str, String)], body: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        302 => "Found",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Status",
    };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

fn json_resp(stream: &mut TcpStream, status: u16, v: &Value) {
    respond(
        stream,
        status,
        &[("Content-Type", "application/json".into())],
        &v.to_string(),
    );
}

fn fhir_resp(stream: &mut TcpStream, status: u16, v: &Value) {
    respond(
        stream,
        status,
        &[("Content-Type", "application/fhir+json".into())],
        &v.to_string(),
    );
}

fn oauth_error(stream: &mut TcpStream, status: u16, error: &str, desc: &str) {
    json_resp(
        stream,
        status,
        &json!({ "error": error, "error_description": desc }),
    );
}

fn outcome(code: &str, diagnostics: &str) -> Value {
    json!({
        "resourceType": "OperationOutcome",
        "issue": [{ "severity": "error", "code": code, "diagnostics": diagnostics }]
    })
}

/// Oracle's error page for an authorize request it refuses: a 303 to
/// `/errors/<urn>/instances/<id>`.
fn oracle_error(stream: &mut TcpStream, code: &str) {
    respond(
        stream,
        303,
        &[(
            "Location",
            format!(
                "/errors/urn%3Acerner%3Aerror%3Aauthorization-server%3Aoauth2%3Agrant%3A{code}/instances/00000000-0000-0000-0000-000000000000?persona=patient"
            ),
        )],
        "",
    );
}

fn serve(mut stream: TcpStream, port: u16, state: &Arc<Mutex<State>>) -> Option<()> {
    let req = read_request(&mut stream)?;
    let origin = format!("http://127.0.0.1:{port}");
    let fhir_prefix = format!("/r4/{ORG_ID}/");
    let base = format!("{origin}/r4/{ORG_ID}");
    let tenant = format!("{origin}/tenants/{ORG_ID}");
    let authorize_path =
        format!("/tenants/{ORG_ID}/protocols/oauth2/profiles/smart-v1/personas/patient/authorize");
    let token_path =
        format!("/tenants/{ORG_ID}/hosts/fhir-myrecord/protocols/oauth2/profiles/smart-v1/token");
    let q = params(&req.query);
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/endpoints.json") => {
            json_resp(&mut stream, 200, &endpoints(&base, &origin));
        }
        ("GET", p) if p == format!("{fhir_prefix}.well-known/smart-configuration") => {
            json_resp(
                &mut stream,
                200,
                &json!({
                    "issuer": tenant,
                    "authorization_endpoint": format!("{origin}{authorize_path}"),
                    "token_endpoint": format!("{origin}{token_path}"),
                    "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
                    "grant_types_supported": ["authorization_code", "client_credentials"],
                    "code_challenge_methods_supported": ["S256"],
                    "capabilities": ["launch-standalone", "client-public", "context-standalone-patient", "permission-offline", "permission-patient", "permission-v1"],
                }),
            );
        }
        ("GET", p) if p == authorize_path => {
            let get = |k: &str| q.get(k).cloned().unwrap_or_default();
            if get("client_id") != CLIENT_ID {
                oracle_error(&mut stream, "client-type-invalid");
                return Some(());
            }
            if get("response_type") != "code"
                || get("code_challenge_method") != "S256"
                || get("aud").trim_end_matches('/') != base
            {
                respond(&mut stream, 400, &[], "bad authorize request");
                return Some(());
            }
            let redirect = get("redirect_uri");
            let page = state.lock().unwrap().redirect_page.clone();
            if !(redirect.starts_with("http://127.0.0.1:")
                || redirect.starts_with("http://localhost:")
                || page.as_deref() == Some(redirect.as_str()))
            {
                oracle_error(&mut stream, "redirect-uri-invalid");
                return Some(());
            }
            let probing = state.lock().unwrap().send_to_sign_in;
            if probing {
                // Where a person would be sent to sign in.
                respond(
                    &mut stream,
                    302,
                    &[("Location", format!("https://{SIGN_IN_HOST}/login"))],
                    "",
                );
                return Some(());
            }
            let mut st = state.lock().unwrap();
            let (patient, fhir_user) = match (&st.grant_patient, &st.pick) {
                (Some(id), _) => (id.clone(), format!("Patient/{id}")),
                (None, Pick::Myself) => {
                    (SELF_PATIENT.to_string(), format!("Patient/{SELF_PATIENT}"))
                }
                (None, Pick::Child) => (CHILD_PATIENT.to_string(), PROXY_USER.to_string()),
            };
            st.nonces += usize::from(q.contains_key("nonce"));
            let code = st.next("code");
            st.codes.insert(
                code.clone(),
                Pending {
                    challenge: get("code_challenge"),
                    redirect_uri: redirect.clone(),
                    patient,
                    fhir_user,
                    scope: get("scope"),
                    nonce: q.get("nonce").cloned(),
                },
            );
            drop(st);
            let sep = if redirect.contains('?') { '&' } else { '?' };
            let loc = format!(
                "{redirect}{sep}code={}&state={}",
                encode(&code),
                encode(&get("state"))
            );
            respond(&mut stream, 302, &[("Location", loc)], "");
        }
        ("POST", p) if p == token_path => token(&mut stream, &base, state, &params(&req.body)),
        ("GET", p) if p.starts_with(&fhir_prefix) => {
            fhir(&mut stream, &base, &fhir_prefix, state, &req, &q)
        }
        _ => respond(&mut stream, 404, &[], "not found"),
    }
    Some(())
}

fn token(
    stream: &mut TcpStream,
    base: &str,
    state: &Arc<Mutex<State>>,
    p: &HashMap<String, String>,
) {
    let get = |k: &str| p.get(k).cloned().unwrap_or_default();
    let mut st = state.lock().unwrap();
    st.token_requests += 1;
    if st.token_endpoint_down {
        drop(st);
        return respond(
            stream,
            503,
            &[("Content-Type", "text/plain".into())],
            "down",
        );
    }
    let lifetime = st.token_lifetime;
    let omit_expires_in = st.omit_expires_in;
    match get("grant_type").as_str() {
        "authorization_code" => {
            let Some(pending) = st.codes.remove(&get("code")) else {
                drop(st);
                return oauth_error(stream, 400, "invalid_grant", "unknown or used code");
            };
            let challenge = B64.encode(Sha256::digest(get("code_verifier").as_bytes()));
            if challenge != pending.challenge
                || get("redirect_uri") != pending.redirect_uri
                || get("client_id") != CLIENT_ID
            {
                drop(st);
                return oauth_error(
                    stream,
                    400,
                    "invalid_grant",
                    "PKCE, redirect_uri or client_id mismatch",
                );
            }
            let fhir_user = pending.fhir_user.clone();
            let patient = pending.patient.clone();
            let offline = pending.scope.split(' ').any(|s| s == "offline_access");
            let nonce = pending.nonce.clone().map(|n| {
                if st.wrong_nonce {
                    format!("{n}-other")
                } else {
                    n
                }
            });
            let token = st.next("access");
            st.tokens.insert(
                token.clone(),
                Issued {
                    patient: patient.clone(),
                    expires_at: now() + lifetime,
                },
            );
            let refresh = if offline {
                let r = st.next("refresh");
                st.refresh.insert(r.clone(), patient.clone());
                Some(r)
            } else {
                None
            };
            drop(st);
            let id_token = format!(
                "{}.{}.sig",
                B64.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
                B64.encode({
                    let mut claims = json!({ "sub": fhir_user, "fhirUser": format!("{base}/{fhir_user}"), "exp": now() + 300 });
                    if let Some(nonce) = nonce {
                        claims["nonce"] = nonce.into();
                    }
                    claims.to_string()
                })
            );
            let mut answer = json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": lifetime,
                "scope": pending.scope,
                "id_token": id_token,
                "patient": patient,
            });
            if let Some(r) = refresh {
                answer["refresh_token"] = r.into();
            }
            if omit_expires_in {
                answer.as_object_mut().unwrap().remove("expires_in");
            }
            json_resp(stream, 200, &answer);
        }
        "refresh_token" => {
            let Some(patient) = st.refresh.get(&get("refresh_token")).cloned() else {
                drop(st);
                return oauth_error(stream, 400, "invalid_grant", "unknown refresh token");
            };
            if st.refuse_refresh || get("client_id") != CLIENT_ID {
                drop(st);
                return oauth_error(stream, 400, "invalid_grant", "the access was removed");
            }
            st.refresh_grants += 1;
            let token = st.next("access");
            st.tokens.insert(
                token.clone(),
                Issued {
                    patient: patient.clone(),
                    expires_at: now() + lifetime,
                },
            );
            drop(st);
            // Oracle's refresh answer carries no new refresh token.
            let mut answer = json!({
                "access_token": token,
                "token_type": "Bearer",
                "expires_in": lifetime,
                "scope": "launch/patient offline_access patient/Patient.read",
                "patient": patient,
            });
            if omit_expires_in {
                answer.as_object_mut().unwrap().remove("expires_in");
            }
            json_resp(stream, 200, &answer);
        }
        _ => {
            drop(st);
            oauth_error(stream, 400, "unsupported_grant_type", "")
        }
    }
}

fn fhir(
    stream: &mut TcpStream,
    base: &str,
    prefix: &str,
    state: &Arc<Mutex<State>>,
    req: &Request,
    q: &HashMap<String, String>,
) {
    let bearer = req
        .headers
        .get("authorization")
        .and_then(|h| h.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string();
    let rest = req.path.trim_start_matches(prefix);
    let mut st = state.lock().unwrap();
    if st
        .tokens_end_at
        .take_if(|at| rest.starts_with(*at))
        .is_some()
    {
        st.forget_tokens();
        st.token_endpoint_down = true;
    }
    let Some(issued) = st.tokens.get(&bearer).filter(|t| t.expires_at > now()) else {
        drop(st);
        return fhir_resp(
            stream,
            401,
            &outcome("login", "invalid or expired access token"),
        );
    };
    let patient = issued.patient.clone();
    let mut st = st;
    *st.hits.entry(rest.to_string()).or_insert(0) += 1;
    let start = q.get("start").and_then(|s| s.parse().ok());
    if let Some(f) = st
        .faults
        .iter_mut()
        .find(|f| f.path == rest && f.times > 0 && f.start.is_none_or(|s| Some(s) == start))
    {
        f.times -= 1;
        let (status, body) = (f.status, f.body.clone());
        drop(st);
        return respond(
            stream,
            status,
            &[
                ("Content-Type", "text/html".into()),
                ("Retry-After", "0".into()),
            ],
            &body,
        );
    }
    let mut segs = rest.splitn(2, '/');
    let kind = segs.next().unwrap_or_default().to_string();
    let id = segs.next().map(str::to_string);
    let all = st.resources.get(&kind).cloned().unwrap_or_default();
    let page_size = st.page_size;
    let names = |what: &str| match what.split_once("?category=") {
        Some((t, c)) => t == kind && q.get("category").map(String::as_str) == Some(c),
        None => what == kind && id.is_none(),
    };
    let refused = st
        .refuse
        .iter()
        .find(|(what, _)| names(what))
        .map(|(_, status)| *status);
    let withheld: Vec<String> = st
        .withhold
        .iter()
        .filter(|(what, _)| names(what))
        .map(|(_, text)| text.clone())
        .collect();
    drop(st);
    let raw = |stream: &mut TcpStream, status: u16, body: &str| {
        respond(
            stream,
            status,
            &[("Content-Type", "application/fhir+json".into())],
            body,
        )
    };
    match id {
        Some(id) => match all.into_iter().find(|(v, _)| v["id"] == id.as_str()) {
            Some((v, text)) if owner(&v) == patient || owner(&v).is_empty() => {
                raw(stream, 200, &text)
            }
            Some(_) => fhir_resp(
                stream,
                403,
                &outcome("forbidden", "not this patient's record"),
            ),
            None => fhir_resp(stream, 404, &outcome("not-found", "no such resource")),
        },
        None => {
            if let Some(status) = refused {
                return fhir_resp(
                    stream,
                    status,
                    &outcome("not-supported", "this search is not available to this app"),
                );
            }
            if q.get("patient").map(String::as_str) != Some(patient.as_str()) {
                return fhir_resp(stream, 403, &outcome("forbidden", "search another patient"));
            }
            // Oracle's `date` takes a time; the synthetic records' dates
            // compare by day.
            let since = q
                .get("date")
                .and_then(|d| d.strip_prefix("ge"))
                .map(|d| d.chars().take(10).collect::<String>());
            let mine: Vec<(Value, String)> = all
                .into_iter()
                .filter(|(r, _)| owner(r) == patient)
                .filter(|(r, _)| match q.get("category") {
                    Some(c) => {
                        r.pointer("/category/0/coding/0/code")
                            .and_then(Value::as_str)
                            == Some(c)
                    }
                    None => true,
                })
                .filter(|(r, _)| match &since {
                    Some(d) => [
                        "effectiveDateTime",
                        "date",
                        "occurrenceDateTime",
                        "performedDateTime",
                    ]
                    .iter()
                    .find_map(|k| r[*k].as_str())
                    .is_none_or(|v| v >= d.as_str()),
                    None => true,
                })
                .collect();
            let start: usize = q.get("start").and_then(|s| s.parse().ok()).unwrap_or(0);
            let mut link =
                vec![json!({ "relation": "self", "url": format!("{base}/{kind}?{}", req.query) })];
            if start + page_size < mine.len() {
                let mut next = q.clone();
                next.insert("start".into(), (start + page_size).to_string());
                let mut pairs: Vec<_> = next.into_iter().collect();
                pairs.sort();
                let qs = pairs
                    .iter()
                    .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
                    .collect::<Vec<_>>()
                    .join("&");
                link.push(json!({ "relation": "next", "url": format!("{base}/{kind}?{qs}") }));
            }
            let mut entries: Vec<String> = mine
                .iter()
                .skip(start)
                .take(page_size)
                .map(|(v, text)| {
                    format!(
                        "{{\n  \"fullUrl\": \"{base}/{kind}/{}\",\n  \"resource\": {text},\n  \"search\": {{ \"mode\": \"match\" }}\n}}",
                        v["id"].as_str().unwrap_or_default()
                    )
                })
                .collect();
            for text in &withheld {
                entries.push(format!(
                    "{{\"resource\": {}, \"search\": {{\"mode\": \"outcome\"}}}}",
                    json!({"resourceType": "OperationOutcome", "issue": [{"severity": "warning", "code": "suppressed", "details": {"text": "Some results were left out because the client is not authorized to read them."}, "diagnostics": text}]})
                ));
            }
            let body = format!(
                "{{\n \"resourceType\": \"Bundle\",\n \"type\": \"searchset\",\n \"total\": {},\n \"link\": {},\n \"entry\": [\n{}\n ]\n}}",
                mine.len(),
                Value::Array(link),
                entries.join(",\n")
            );
            raw(stream, 200, &body);
        }
    }
}

/// The patient a synthetic resource belongs to, from `subject`/`patient`
/// (or its own id for a Patient).
fn owner(r: &Value) -> String {
    if r["resourceType"] == "Patient" {
        return r["id"].as_str().unwrap_or_default().to_string();
    }
    for k in ["subject", "patient", "beneficiary"] {
        if let Some(s) = r[k]["reference"].as_str() {
            return s.trim_start_matches("Patient/").to_string();
        }
    }
    String::new()
}

/// Oracle's endpoint list: this tenant, and a second one with the same
/// name elsewhere.
fn endpoints(base: &str, origin: &str) -> Value {
    let pair = |tenant: &str, address: &str, state: &str| {
        vec![
            json!({ "fullUrl": format!("{origin}/Endpoint/{tenant}"), "resource": {
                "resourceType": "Endpoint", "id": tenant, "status": "active",
                "connectionType": { "system": "http://terminology.hl7.org/CodeSystem/endpoint-connection-type", "code": "hl7-fhir-rest" },
                "payloadType": [{ "coding": [{ "system": "urn:oid:1.3.6.1.4.1.19376.1.2.3", "code": "urn:ihe:pcc:xphr:2007" }] }],
                "address": format!("{address}/")
            }}),
            json!({ "fullUrl": format!("{origin}/Organization/O{tenant}"), "resource": {
                "resourceType": "Organization", "id": format!("O{tenant}"),
                "name": ORG_NAME,
                "address": [{ "city": "Exampleton", "state": state, "country": "United States of America" }],
                "endpoint": [{ "reference": format!("Endpoint/{tenant}") }]
            }}),
        ]
    };
    let mut entry = pair(ORG_ID, base, "NY");
    entry.extend(pair(TWIN_ID, &format!("{origin}/r4/{TWIN_ID}"), "OR"));
    json!({ "resourceType": "Bundle", "id": "millennium-patient-r4", "type": "collection", "entry": entry })
}

/// The synthetic records: two patients (an adult and their child), a few
/// resources each, kept as the fixture's text.
pub fn synthetic_resources() -> HashMap<String, Vec<(Value, String)>> {
    let text = include_str!("../fixtures/mock_records.json");
    let all: Vec<Box<serde_json::value::RawValue>> =
        serde_json::from_str(text).expect("mock_records.json");
    let mut out: HashMap<String, Vec<(Value, String)>> = HashMap::new();
    for r in all {
        let v: Value = serde_json::from_str(r.get()).unwrap();
        let kind = v["resourceType"].as_str().unwrap_or_default().to_string();
        out.entry(kind).or_default().push((v, r.get().to_string()));
    }
    out
}
