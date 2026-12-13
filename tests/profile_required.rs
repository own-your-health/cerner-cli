//! Every command names its login, and nothing picks one silently
//! (medical-common DESIGN.md §1.1). The tests are pk-med-records'; this is
//! cerner's command table.

use clap::CommandFactory;
use pk_med_records::test_util::commands::{Commands, Needs::*};

fn commands() -> Commands {
    Commands::new(
        env!("CARGO_BIN_EXE_cerner"),
        cerner::cli::Cli::command(),
        // The arguments leave only the command's login missing.
        &[
            ("auth login", &["--org", "sandbox"], Login),
            ("auth status", &[], Login),
            ("auth logout", &[], Login),
            ("auth probe", &["--org", "sandbox"], Nothing),
            ("auth key", &[], Nothing),
            ("auth reset", &[], Nothing),
            ("patients list", &[], Login),
            ("records export", &["--ndjson"], Records),
            ("documents list", &[], Records),
            ("documents download", &["doc-1", "-o", "out"], Records),
            ("api", &["GET", "Patient/x"], Login),
            // These download Oracle's directory. An argument stops each before
            // that, since a request would wait on the trap.
            (
                "orgs refresh",
                &["--config", "/dev/null/config.json"],
                Nothing,
            ),
            ("orgs list", &["--limit", "0"], Nothing),
            ("orgs search", &["example", "--limit", "0"], Nothing),
            ("orgs alias", &["home", "sandbox"], Nothing),
            ("orgs unalias", &["home"], Nothing),
            ("orgs aliases", &[], Nothing),
            ("profiles list", &[], Nothing),
            ("profiles add", &["adult9"], Nothing),
            ("profiles rename", &["adult1", "adult9"], Nothing),
            ("profiles remove", &["adult1"], Nothing),
            ("profiles leftovers", &[], Nothing),
            ("config path", &[], Nothing),
            ("config show", &[], Nothing),
            ("config set", &["scope", "openid"], Nothing),
            ("config unset", &["scope"], Nothing),
            ("registration", &[], Nothing),
            ("self-update", &["--check"], Nothing),
            ("completions", &["bash"], Nothing),
            ("info", &[], Nothing),
        ],
    )
    // `profiles leftovers` lists the vault's entries: in the tests' sandbox, whose
    // vault is a plain file, it is the command that shows that trap springs.
    .reads_a_sign_in(&["profiles", "leftovers"])
}

pk_med_records::command_tests!(commands());
