use clap::{CommandFactory, Parser};
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, CliError};
use pk_cli_selfupdate::Updater;

use cerner::cli::{Cli, Command, RecordsCmd};
use cerner::commands::{self, Ctx, BIN, REPO};

/// The profiles `info` declares.
const PROFILES: &[&str] = &["health-records/v1", pk_cli_documents::PROFILE];

fn main() {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            // An export that failed before its stream began: after the line
            // people read, its `--json` document as stderr's last line, for
            // medrec to read its reason (medical-common v0.6.20). One that
            // failed after the header ended its stream and exited already.
            if let Command::Records(RecordsCmd::Export(a)) = &cli.command {
                if a.ndjson && !cli.common.json {
                    std::process::exit(pk_med_records::fail_before_header(&e));
                }
            }
            std::process::exit(output::fail(&e, cli.common.json));
        }
    }
}

/// The command; `Ok` with the exit code to end with: a report's own (`auth
/// key`), else 0.
fn run(cli: &Cli) -> Result<i32, CliError> {
    let given = cli.profile.profile.clone();
    if let Some(command) = cli.command.without_profile() {
        pk_med_records::refuse_profile(given.as_deref(), BIN, command)?;
    }
    // These two run wherever the binary does, whatever its config or HOME.
    match &cli.command {
        Command::SelfUpdate(args) => {
            return Updater {
                repo: REPO.into(),
                binary: BIN.into(),
                target: env!("BUILD_TARGET").into(),
                current: env!("CARGO_PKG_VERSION").into(),
            }
            .run(args, cli.common.json, cli.common.quiet)
            .map(|()| 0)
        }
        Command::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            return Ok(0);
        }
        _ => {}
    }
    let ctx = Ctx::for_binary(cli.common.clone(), cli.config.clone(), given)?;
    let done = match &cli.command {
        Command::Auth(cmd) => return commands::auth::run(&ctx, cmd),
        Command::Orgs(cmd) => commands::orgs::run(&ctx, cmd),
        Command::Patients(cmd) => commands::patients::run(&ctx, cmd),
        Command::Records(cmd) => commands::records::run(&ctx, cmd),
        Command::Documents(cmd) => commands::documents::run(&ctx, cmd),
        Command::Api(args) => commands::api::run(&ctx, args),
        Command::Profiles(cmd) => commands::profiles::run(&ctx, cmd),
        Command::Config(cmd) => commands::config::run(&ctx, cmd),
        Command::Registration => commands::registration::run(&ctx),
        Command::SelfUpdate(_) | Command::Completions { .. } => unreachable!("ran above"),
        Command::Info => {
            let info = CliInfo::new(
                BIN,
                env!("CARGO_PKG_VERSION"),
                &format!("https://github.com/{REPO}"),
                AuthInfo {
                    required: true,
                    method: "browser-session".into(),
                    login_hint: Some(format!(
                        "{BIN} profiles add <NAME>; {BIN} auth login --profile <NAME> --org <ORG> --label <WHO>"
                    )),
                },
                &[
                    "orgs",
                    "auth",
                    "patients",
                    "records",
                    "documents",
                    "api",
                    "profiles",
                    "config",
                    pk_med_records::REGISTRATION,
                    pk_med_records::LOGIN_PROFILES,
                ],
            )
            .with_profiles(PROFILES)
            .with_build(pk_cli_core::build_info!());
            // Whether this install has its client ids. A config that does
            // not read has none to sign in with: `info` still answers, and
            // says why on stderr.
            let cfg = ctx.config().unwrap_or_else(|e| {
                eprintln!("warning: the config does not read: {}", e.message());
                cerner::config::Config::default()
            });
            output::json(&cerner::registration::with_both(&info, &cfg)?);
            Ok(())
        }
    };
    done.map(|()| 0)
}
