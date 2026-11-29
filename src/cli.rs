//! The command tree.

use clap::{Args, Parser, Subcommand};
use clap_complete::Shell;
use pk_cli_core::CommonArgs;
use pk_cli_selfupdate::SelfUpdateArgs;

/// Pull your own health records from any Oracle Health (Cerner) Millennium
/// health system through its patient-access SMART on FHIR API. Unofficial;
/// not affiliated with Oracle.
#[derive(Parser, Debug)]
#[command(name = "cerner", version, long_version = pk_cli_core::version!(), about, long_about = None)]
pub struct Cli {
    #[command(flatten)]
    pub common: CommonArgs,

    /// Config file location (default ~/.config/cerner/config.json).
    #[arg(long, global = true, value_name = "PATH", env = "CERNER_CONFIG")]
    pub config: Option<std::path::PathBuf>,

    /// The login a command runs as: one patient-portal account at one
    /// health system (`cerner profiles list`). Required by every command
    /// that uses a sign-in; `CERNER_PROFILE` when not given.
    #[arg(long, global = true, value_name = "NAME")]
    pub profile: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Health systems reachable through Oracle's endpoint list (org-list/v1),
    /// and the household's own names for them.
    #[command(subcommand)]
    Orgs(OrgsCmd),
    /// Sign in to an organization as a patient, and the stored sign-ins.
    #[command(subcommand)]
    Auth(AuthCmd),
    /// The patient contexts signed in (patient-list/v1).
    #[command(subcommand)]
    Patients(PatientsCmd),
    /// A patient's records as a records-stream/v1 NDJSON stream.
    #[command(subcommand)]
    Records(RecordsCmd),
    /// Clinical notes, reports and scans (documents/v1).
    #[command(subcommand)]
    Documents(DocumentsCmd),
    /// One FHIR read as the signed-in patient: `cerner api GET Patient/<id>`.
    Api(ApiArgs),
    /// The logins this install signs in as, one per patient-portal account
    /// at a health system (profile-list/v1).
    #[command(subcommand)]
    Profiles(ProfilesCmd),
    /// Non-secret settings: the client ids, the redirect port.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// What to enter in Oracle Health's Code Console to register an app for
    /// cerner: every field, the redirect URI for this install's port, the
    /// scopes, and the command that stores the client id (registration/v2;
    /// docs/registration.md). Reads no secret and makes no request.
    Registration,
    /// Update to the latest release from GitHub.
    SelfUpdate(SelfUpdateArgs),
    /// Print a shell completion script.
    Completions { shell: Shell },
    /// Machine-readable capability discovery (cli-info/v1).
    Info,
}

#[derive(Subcommand, Debug)]
pub enum OrgsCmd {
    /// Download Oracle's endpoint list if the cached copy is a week old.
    Refresh {
        /// Download even if the cached copy is less than a week old.
        #[arg(long)]
        force: bool,
    },
    /// List every organization in the directory, by name.
    #[command(visible_alias = "ls")]
    List(OrgListArgs),
    /// Organizations whose name or city and state contain every word of
    /// TEXT, or whose tenant id or OID is TEXT.
    Search {
        text: String,
        #[command(flatten)]
        list: OrgListArgs,
    },
    /// Give a tenant a name of the household's own (`--org NAME`), kept in
    /// the config file. Several tenants can share a name in Oracle's list;
    /// ORG is a tenant id, or a name that matches one tenant.
    Alias {
        /// 1-40 letters, digits, '-' or '_'.
        name: String,
        /// The tenant id from `orgs search`.
        org: String,
    },
    /// Remove an alias.
    Unalias { name: String },
    /// The aliases (org-alias-list/v1); reads the config file only.
    Aliases,
}

#[derive(Args, Debug, Clone, Default)]
pub struct OrgListArgs {
    /// At most N organizations.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Only organizations in this US state (two letters).
    #[arg(long, value_name = "ST")]
    pub state: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum AuthCmd {
    /// Sign in as a patient in the profile's own Chrome window (the health
    /// system's own sign-in page, PKCE, a redirect to this machine). One
    /// sign-in per organization and person; someone with proxy access signs
    /// in once per person, picking them at the health system.
    Login(LoginArgs),
    /// Each stored sign-in and whether it can still be used (auth-status/v1).
    Status,
    /// Remove the profile's stored sign-ins (all, or those --org/--patient
    /// select); --forget also clears the settings other than profiles.
    Logout(LogoutArgs),
    /// Whether a health system knows this app's client id and redirect,
    /// and where its sign-in page is, without signing in: one request to
    /// its authorize endpoint, no browser, no Keychain (auth-probe/v1).
    Probe(ProbeArgs),
}

#[derive(Args, Debug)]
pub struct ProbeArgs {
    /// The organization: an alias, or its tenant id or name from `cerner orgs
    /// search`, or `sandbox` for Oracle's sandbox.
    #[arg(long, value_name = "ORG")]
    pub org: String,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    /// The organization: an alias, or its tenant id or name from `cerner orgs
    /// search`, or `sandbox` for Oracle's sandbox.
    #[arg(long, value_name = "ORG")]
    pub org: String,
    /// A name for this person in this household (`adult1`, `child1`), to
    /// pick them with `--patient` later.
    #[arg(long, value_name = "WHO")]
    pub label: Option<String>,
    /// Print the sign-in URL instead of opening a window.
    #[arg(long)]
    pub no_browser: bool,
    /// How long to wait for the sign-in to finish, in minutes.
    #[arg(long, value_name = "MIN", default_value_t = 10)]
    pub timeout: u64,
}

#[derive(Args, Debug)]
pub struct LogoutArgs {
    /// Only sign-ins at this organization: its tenant id, name, or an alias.
    #[arg(long, value_name = "ORG")]
    pub org: Option<String>,
    /// Only this patient (FHIR id or label).
    #[arg(long, value_name = "ID")]
    pub patient: Option<String>,
    /// Also clear the settings other than profiles (client ids, redirect).
    #[arg(long)]
    pub forget: bool,
}

#[derive(Subcommand, Debug)]
pub enum PatientsCmd {
    /// The patient contexts held: each person signed in, at each
    /// organization, with how they were reached (self or proxy).
    #[command(visible_alias = "ls")]
    List {
        /// Also read each stored sign-in to report whether it is usable
        /// (reads the Keychain).
        #[arg(long)]
        status: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProfilesCmd {
    /// The configured profiles (profile-list/v1).
    #[command(visible_alias = "ls")]
    List,
    /// Add a profile: 1-32 lowercase letters, digits, '-' or '_'
    /// (`adult1-org`).
    Add { name: String },
    /// Remove a profile with its sign-ins and its browser profile.
    Remove {
        name: String,
        /// Do not ask first.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print the config file path.
    Path,
    /// Show the effective configuration.
    Show,
    /// Set a key: client_id, sandbox_client_id, redirect_port, redirect_uri
    /// (an https page that forwards a sign-in here), scope, directory_url.
    Set { key: String, value: String },
    /// Remove a key.
    Unset { key: String },
}

/// Which signed-in patient a command reads.
#[derive(Args, Debug, Clone, Default)]
pub struct PatientArgs {
    /// The patient: a label from `auth login --label` or the FHIR id from
    /// `patients list`. Needed when more than one patient is signed in.
    #[arg(long, value_name = "ID")]
    pub patient: Option<String>,
    /// Only patients at this organization: its tenant id, name, or an alias
    /// from `orgs alias`.
    #[arg(long, value_name = "ORG")]
    pub org: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum RecordsCmd {
    /// Every resource the organization serves for the patient, documents
    /// included, as records-stream/v1 (what `medrec import --from cerner`
    /// runs and reads).
    Export(ExportArgs),
}

#[derive(Args, Debug)]
pub struct ExportArgs {
    #[command(flatten)]
    pub who: PatientArgs,
    /// Only results, notes, visits, procedures and immunizations dated on or
    /// after this day (YYYY-MM-DD); other types come whole.
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub since: Option<String>,
    /// Write the stream to stdout.
    #[arg(long, conflicts_with = "output")]
    pub ndjson: bool,
    /// Write the stream to DIR/records.ndjson instead (Oracle's sandbox and
    /// test servers only: real records go straight into medrec).
    #[arg(short, long, value_name = "DIR")]
    pub output: Option<std::path::PathBuf>,
}

#[derive(Subcommand, Debug)]
pub enum DocumentsCmd {
    /// The patient's documents, newest first (document-list/v1).
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        who: PatientArgs,
        #[command(flatten)]
        range: pk_cli_documents::RangeArgs,
    },
    /// Save one document (`documents download <ID> -o <PATH>`) or every one
    /// (`--all -o <DIR>`).
    Download {
        /// The document id from `documents list`.
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Every document in the list.
        #[arg(long)]
        all: bool,
        /// A file, or a directory to save into.
        #[arg(short, long, value_name = "PATH")]
        output: std::path::PathBuf,
        #[command(flatten)]
        who: PatientArgs,
        #[command(flatten)]
        range: pk_cli_documents::RangeArgs,
    },
}

#[derive(Args, Debug)]
pub struct ApiArgs {
    /// GET only: cerner reads and never writes.
    pub method: String,
    /// A path under the organization's FHIR base (`Patient/<id>`,
    /// `Observation?patient=<id>&category=laboratory`), or a URL on that
    /// server.
    pub path: String,
    #[command(flatten)]
    pub who: PatientArgs,
}
