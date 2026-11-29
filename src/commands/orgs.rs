//! `cerner orgs refresh|list|search|alias|aliases|unalias`.

use pk_cli_core::{output, CliError};
use pk_cli_http::BlockingTransport;
use serde_json::{json, Value};

use super::{rfc3339, Ctx};
use crate::cli::{OrgListArgs, OrgsCmd};
use crate::config::alias_name;
use crate::orgs::{self, Freshness, Org, OrgIndex};
use crate::session::now;

pub fn run(ctx: &Ctx, cmd: &OrgsCmd) -> Result<(), CliError> {
    match cmd {
        OrgsCmd::Refresh { force } => refresh(ctx, *force),
        OrgsCmd::List(list) => {
            validate(list)?;
            let index = index(ctx, false)?;
            let all = index.all();
            emit(ctx, all.iter().collect(), list);
            Ok(())
        }
        OrgsCmd::Search { text, list } => {
            validate(list)?;
            if text.trim().is_empty() {
                return Err(CliError::Usage("search text is empty".into()));
            }
            let index = index(ctx, false)?;
            let all = index.all();
            let hits = orgs::search(&all, text);
            if hits.is_empty() {
                return Err(CliError::NotFound(format!(
                    "no organization in Oracle's endpoint list matches `{text}`"
                )));
            }
            emit(ctx, hits, list);
            Ok(())
        }
        OrgsCmd::Alias { name, org } => alias(ctx, name, org),
        OrgsCmd::Unalias { name } => unalias(ctx, name),
        OrgsCmd::Aliases => aliases(ctx),
    }
}

/// `orgs alias NAME ORG`: the household's own name for a tenant, kept in
/// the config file, so `--org NAME` reaches it. ORG is a tenant id, or a
/// name or alias that names one tenant.
fn alias(ctx: &Ctx, name: &str, org: &str) -> Result<(), CliError> {
    let name = alias_name(name)?;
    if org.trim().eq_ignore_ascii_case(orgs::SANDBOX_ID) {
        return Err(CliError::Usage(
            "the sandbox needs no alias: `--org sandbox`".into(),
        ));
    }
    let mut cfg = ctx.config()?;
    let index = index(ctx, false)?;
    let tenant = orgs::resolve(&index.orgs, &cfg.org_aliases, org)?.clone();
    cfg.org_aliases.insert(name.clone(), tenant.id.clone());
    ctx.store.save(&cfg)?;
    output::emit(
        ctx.json(),
        "org-alias",
        json!({ "alias": name, "organization": tenant.dto(None) }),
        |v| {
            println!(
                "`--org {name}` is {} ({}, tenant {})",
                tenant.name,
                tenant.place().unwrap_or_default(),
                tenant.id
            );
            let _ = v;
        },
    );
    Ok(())
}

fn unalias(ctx: &Ctx, name: &str) -> Result<(), CliError> {
    let name = alias_name(name)?;
    let mut cfg = ctx.config()?;
    let removed = cfg.org_aliases.remove(&name).is_some();
    if !removed {
        return Err(CliError::NotFound(format!("no alias `{name}`")));
    }
    ctx.store.save(&cfg)?;
    output::emit(
        ctx.json(),
        "org-unalias",
        json!({ "alias": name, "removed": true }),
        |_| println!("removed the alias `{name}`"),
    );
    Ok(())
}

/// The aliases, from the config file only: no download.
fn aliases(ctx: &Ctx) -> Result<(), CliError> {
    let cfg = ctx.config()?;
    let items: Vec<Value> = cfg
        .org_aliases
        .iter()
        .map(|(a, t)| json!({ "alias": a, "tenant": t }))
        .collect();
    if ctx.json() {
        output::json(&json!({ "schema": "org-alias-list/v1", "items": items }));
    } else if items.is_empty() {
        eprintln!("no aliases (`cerner orgs alias <NAME> <TENANT>`)");
    } else {
        output::table(&output::table_view(&items, &["alias", "tenant"]));
    }
    Ok(())
}

fn validate(list: &OrgListArgs) -> Result<(), CliError> {
    if let Some(st) = &list.state {
        if st.len() != 2 || !st.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(CliError::Usage(format!("`{st}` is not a two-letter state")));
        }
    }
    if list.limit == Some(0) {
        return Err(CliError::Usage("--limit must be at least 1".into()));
    }
    Ok(())
}

/// The download needs a longer timeout than the family's 60 s; the
/// directory is public, so the client carries no credential.
pub fn directory_transport() -> Result<BlockingTransport, CliError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(orgs::DOWNLOAD_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| CliError::Other(format!("failed to build HTTP client: {e}")))?;
    Ok(BlockingTransport::with_client(client))
}

pub fn directory_url(ctx: &Ctx) -> Result<String, CliError> {
    Ok(ctx
        .config()?
        .directory_url
        .unwrap_or_else(|| orgs::DEFAULT_DIRECTORY_URL.to_string()))
}

/// The index, downloading Oracle's endpoint list first when the cache is
/// missing or a week old.
pub fn index(ctx: &Ctx, force: bool) -> Result<OrgIndex, CliError> {
    let url = directory_url(ctx)?;
    let had = orgs::load_index(&ctx.cache_dir)?.is_some();
    if force || !had {
        ctx.note("downloading Oracle Health's endpoint list (about 4 MB; at most once a week)");
    }
    let (index, freshness) =
        orgs::ensure(&directory_transport()?, &ctx.cache_dir, &url, now(), force)?;
    match freshness {
        Freshness::Refreshed if had && !force => {
            ctx.note("refreshed Oracle Health's endpoint list (the cached copy was a week old)")
        }
        Freshness::Stale(e) => ctx.note(format!(
            "warning: could not refresh Oracle Health's endpoint list ({e}); using the copy from {}",
            rfc3339(index.fetched_at)
        )),
        _ => {}
    }
    Ok(index)
}

fn refresh(ctx: &Ctx, force: bool) -> Result<(), CliError> {
    let before = orgs::load_index(&ctx.cache_dir)?.map(|i| i.fetched_at);
    let index = index(ctx, force)?;
    let refreshed = before != Some(index.fetched_at);
    let payload = json!({
        "source_url": index.source_url,
        "fetched_at": rfc3339(index.fetched_at),
        "organizations": index.orgs.len(),
        "refreshed": refreshed,
        "next_refresh_after": rfc3339(index.fetched_at + orgs::REFRESH_EVERY_SECS),
        "cache": orgs::index_path(&ctx.cache_dir).display().to_string(),
    });
    output::emit(ctx.json(), "org-refresh", payload, |p| {
        println!(
            "{} organizations{}; next refresh after {}",
            p["organizations"],
            if refreshed {
                ", downloaded now"
            } else {
                ", cached copy is current"
            },
            p["next_refresh_after"].as_str().unwrap_or_default()
        );
    });
    Ok(())
}

fn emit(ctx: &Ctx, rows: Vec<&Org>, list: &OrgListArgs) {
    let items: Vec<Value> = rows
        .into_iter()
        .filter(|o| {
            list.state
                .as_ref()
                .is_none_or(|st| o.state.eq_ignore_ascii_case(st))
        })
        .take(list.limit.unwrap_or(usize::MAX))
        .map(|o| o.dto(None))
        .collect();
    if ctx.json() {
        output::json(&json!({ "schema": "org-list/v1", "items": items }));
    } else {
        output::table(&output::table_view(&items, &["id", "name", "location"]));
    }
}
