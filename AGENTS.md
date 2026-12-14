# AGENTS.md — cerner-cli

`cerner` reads a household member's own records from any Oracle Health
(Cerner) Millennium health system, through Oracle's patient-access SMART on
FHIR R4 API. It conforms to piekstra-cli/1 and to the `health-records/v1`
and `documents/v1` profiles. It is built on the `pk-cli-*` crates from
[cli-common](https://github.com/piekstra/cli-common) and the `pk-med-*`
crates from medical-common. Its shape follows
[mychart-cli](https://github.com/own-your-health/mychart-cli).

## Layout

| File | Owns |
|---|---|
| `src/main.rs` | Parsing, the `Ctx`, dispatch, `info` and exit codes. |
| `src/cli.rs` | The clap tree. |
| `src/commands/*.rs` | One module per command group. `mod.rs` holds `Ctx`: the config, `--profile`, the vault, the lock, the cache, the sign-in window and the browser. |
| `src/orgs.rs` | Oracle's endpoint list: download, weekly cache, index, `--org` resolution (alias, tenant id, then name) and search. |
| `src/oracle.rs` | `OracleQuirks` (none needed), the reading of the authorize endpoint's answer for `auth probe`, `fhirUser`, and the self/proxy relationship. |
| `src/registration.rs` | What Code Console needs, as pk-med-smart's `Registration` (`cerner registration`, `registration/v2`). It holds the form's fields, the redirect URI for the configured port, and the scopes as a selection kept equal to docs/registration.md's list by a test. It also gives the `no_client` error and the `ClientStatus` rows (`clients`) for `info` and `auth status`. |
| `src/browser.rs` | The default browser, used when the profile's Chrome window cannot open. `CERNER_BROWSER` overrides the system's. |
| `src/session.rs` | A profile's contexts (`ProfileSettings`, in the config), `pick`, and `Live`: a context's token for one run, renewed by pk-med-smart's `Renewer` under the refresh lock. A 401 to a just-renewed token ends the sign-in. |
| `src/vault.rs` | `Sessions`, one profile's `SessionStore` over pk-med-smart's `ProfileSessions`, with cerner's remedies; what is left in the vault for a profile that goes (`sweep`). |
| `src/fsutil.rs` | Owner-only files written whole (`write_private`). |
| `src/fhir.rs` | `Fhir` over `pk_med_fhir::FhirClient`, with `Live` as its token source. It decides whether a request's error stops the export or is a skip (`Failure`). |
| `src/export.rs` | Oracle's search plan (one search per type; dated, undated or always dated), the export order, and the types `--since` leaves unbounded. |
| `tests/support/mock_oracle.rs` | A mock Oracle tenant on 127.0.0.1, with two tenants sharing a name (also `make mock`). |
| `docs/api.md` | Oracle's behaviour and traps. Read it before changing sign-in or export, and change it in the same commit. |

medical-common, pinned with the cli-common tag it builds on, owns the protocol and the stream:

- `pk-med-smart` handles discovery, the standalone launch with PKCE, the
  code exchange, the refresh grant (`Renewer`), the `SmartSession` each
  vault entry holds, `ProfileSessions`, and `SignInWindow` (feature
  `browser`), a profile's own Chrome window. A refresh answer without a
  refresh token keeps the one held, which Oracle relies on.
- `pk-med-fhir` owns `FhirClient`: reads, paged searches, `Binary`, retries,
  the bearer from a token source, renewal after a 401, and the base's origin
  only. It also owns `RawResource` and `normalize_base`.
- `pk-med-records` owns the stream (`RecordsWriter`, `Header`, `Skip`, the
  trailer), the DTOs, `records-export/v1`, and `create_export_file` for `-o`.

cerner keeps what is Oracle's or its own: the directory, the probe, the
search plan, which failure is a skip, the patient index and the commands.
Move every `pk-cli-*` and `pk-med-*` together, so the build holds one copy
of each crate.

## Medical data

Medical records are the most sensitive data a household has.

- The repository carries no personal data. Fixtures are invented
  (`tests/fixtures/README.md`), checked by `tests/no_personal_data.rs` and
  `tests/fixture_shapes.rs`.
- Develop and dogfood against the mock or Oracle's sandbox, whose patients
  are synthetic. A check against real data reports counts, statuses and exit
  codes only, or is left to the owner in their own terminal. An agent never
  reads, prints or summarizes a real record, document or patient name.
- `records export -o <DIR>` writes a plain file, and refuses any
  organization but the sandbox and 127.0.0.1. Real records go into medrec's
  encrypted records folder through `medrec import --from cerner
  --from-profile <NAME>`, which runs `records export --ndjson` itself.
- There is no MCP surface. cerner is not registered in cli-mcp and ships no
  `mcp` command, because a tool call would hand records to the model making
  it.
- A clinician's or staff account at a health system holds other people's
  data and is never signed in with. A sign-in is a patient-portal account.

## Credentials

- There is one vault entry per (profile, organization, patient), named
  `<storage name>/<organization>/<patient>`. Each is an encrypted file under
  `~/.config/cerner/vault/` holding the access and refresh tokens, sealed
  with one key in the Keychain (service `piekstra.cerner`, account
  `vault-key`; `pk_cli_auth::vault`). Tokens are never printed, logged, or
  put in argv.
- The vault, the refresh lock and the browser profiles belong to this
  computer's user (cli-common anchors them to the home directory), not to a
  config file. A storage name means one login whichever config has it.
  `Ctx::vault_note` says so when the config is not beside the vault.
- The config holds patient contexts and organization aliases, so it stays
  owner-only. cli-common's `ConfigStore::save` writes it 0600 and whole
  (temporary file, then rename). `tests/cli_surface.rs` checks this.
- A patient context carries no profile. The commands resolve it and pass a
  `StoredProfile` beside the context. Whatever is kept goes by its storage
  name, never by its name, which a rename changes; a remedy names it.
- Every command that uses a sign-in checks `--profile` with
  `pk_med_records::require_profile` (`Ctx::profile`) before the vault or the
  network. There is no default, and nothing else names one. `main` refuses the
  flag for the others (`Command::without_profile`).
  `tests/profile_required.rs` has every command; add a new one there.
- Every `auth status` row has `status.stored`. A patient listed with no stored
  sign-in (`status.stored` is false) is what a
  sign-in cut off between those two writes, or an `auth reset`, leaves: `auth
  login` mends it, and nothing in the vault is left that no patient names.
- Every write and removal of a sign-in holds the refresh lock, and checks there
  that the profile is still configured. The patient goes into the config before
  its session goes into the vault, and is put back when that fails, so what is
  stored can be found without the vault's key. `auth logout` deletes what it
  found before and after it waited for the lock.
- `Sessions::held` tells a session that never reads from a keychain that did
  not give the key and from a newer cerner's session. Only the first may be
  replaced or called gone. `auth login` asks for the vault's key before a window
  opens. `auth logout`, `profiles remove` and `auth reset` need no key.
- A run ends at its first failed renewal, and at its next request once its
  sign-in was removed. `FhirClient` keeps the first error of its token source,
  and `Fhir::failure` asks `skippable` before it calls an error a skip.
- Renewals run under `pk_cli_auth::refresh_lock::RefreshLock`, so two
  processes never renew one sign-in at once. Oracle's access token lasts
  570 seconds; the refresh token lasts until revoked or three months unused.
- Tests and `make verify` never read the real Keychain.
  `CERNER_KEYCHAIN_SERVICE` names an empty service for the surface tests
  and `smoke`, and moves the vault's files to `vault/<service>/` and the
  refresh lock to `token-refresh.lock`, both beside the config. The in-process
  tests use a vault over `MemoryKeys` and a stand-in window that never runs
  Chrome.
- If a `cerner` call hangs, it is waiting on a Keychain approval; without a
  terminal it ends after 60 seconds with exit 3 (`key_not_read`). Stop calling
  it and tell the owner; a retry only raises another dialog.

## Conventions

- `--json` on every command gives one schema-tagged document on stdout.
  `records export --ndjson` writes the stream instead, so `--json` with it is
  a usage error (exit 2, health-records/v1 §1.1). A failure before the header
  prints the error line, then its `--json` error document as stderr's last
  line (`pk_med_records::fail_before_header` in `main`), with stdout empty, so
  medrec reads its reason. A failure after the header ends the stream with an
  incomplete trailer and the exit code.
- The DTOs are `pk-med-records`' (medical-common `DESIGN.md` §1). A
  `PatientContext`'s `session` is the vault entry's name, never its content.
- Arguments are checked before the Keychain or the network.
- Read-only: `api` takes GET and nothing else.
- A token goes only to the organization's own origin, the one the vault
  session records (`Live::fhir_base`), never the index's. Absolute paths,
  next links and attachment URLs are checked (`fhir::origin`).
- An export stops only when the sign-in, the network or the output fails.
  Anything else (a refusal, an answer that is not FHIR, a file on another
  server) is a skip. A Binary is fetched once, right after the first
  resource that names it.
- The scope asked for and the registration's scopes are one list
  (`config::SCOPE_RESOURCES`), because Oracle fails a sign-in that asks for
  an unregistered scope.
- Every binary-producing `make` target signs with the stable
  `pk-cli-codesign` identity.

## Tests

`make verify` runs fmt, clippy, the tests and smoke, offline:

- `tests/e2e.rs` covers sign-in, refresh renewal, the probe, aliases, proxy,
  logout, export, documents and `api`, in-process against the mock.
- `tests/cli_surface.rs` covers the binary's help, exit codes, JSON errors,
  `info`, completions, and the directory against the mock.
- `tests/profile_required.rs` covers which commands need `--profile`, in
  pk-med-records' tests.
- `tests/fixture_shapes.rs` and `tests/no_personal_data.rs`.

## Definition of done

- `make verify` and CI are green.
- The installed binary is dogfooded against the mock and Oracle's sandbox:
  orgs, login, patients, export into a synthetic medrec vault, documents,
  `api`, and the error paths.
- `docs/api.md` matches what Oracle does.
- No personal data is anywhere in the diff.
