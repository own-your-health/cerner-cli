# cerner

Pull your own health records, and your children's through proxy access,
from any health system that runs Oracle Health (formerly Cerner)
Millennium. It uses Oracle's patient-access SMART on FHIR API.

It is for anyone with a patient-portal account at such a health system: a
patient, or a parent or caregiver with proxy access. It runs on your own
computer (macOS; Linux builds too). You register your own free app with
Oracle once, so no company or server stands between you and your health
system.

Unofficial; not affiliated with or endorsed by Oracle. Oracle Health and
Cerner are Oracle's trademarks.

## Quick start

1. **Install** cerner ([Install](#install)) and, to file the records,
   [medrec](https://github.com/own-your-health/medrec-cli).
2. **Register your app with Oracle, once.** It is free, at
   [code-console.cerner.com](https://code-console.cerner.com) with a
   CernerCare account. Oracle provisions it at every health system about 15
   minutes later, with no review. `cerner registration` prints every field
   and the value to enter, and [docs/registration.md](docs/registration.md)
   walks through it step by step. Store the client id Oracle gives you:

   ```sh
   cerner config set client_id <CLIENT_ID>
   ```

3. **Find your health system** and check that it knows your app:

   ```sh
   cerner orgs search "<health system>"   # Oracle's endpoint list, cached weekly
   cerner auth probe --org <TENANT>       # `known`: you can sign in
   ```

   Several tenants can share one name. `auth probe` names each tenant's
   sign-in host, which tells them apart. `cerner orgs alias <NAME> <TENANT>`
   gives the right one a name of your own.

4. **Sign in**, one profile per portal account:

   ```sh
   cerner profiles add <NAME>
   cerner auth login --profile <NAME> --org <TENANT> --label <WHO>
   ```

   A Chrome window opens at your health system's sign-in page. Sign in,
   pick the person if several are listed, and allow the app to read the
   records.

5. **Export into medrec**, which runs cerner's export itself:

   ```sh
   medrec --profile <FOLDER> import --from cerner --from-profile <NAME> --org <TENANT> --patient <WHO>
   ```

Other reads: `cerner patients list`, `cerner documents list|download`,
`cerner api GET Patient/<id>`, and `cerner records export --ndjson`, the
`records-stream/v1` stream medrec reads. Every command that uses a sign-in
takes `--profile <NAME>`.

**What needs you:**

- Registering the app in Code Console: an account, its confirmation, and
  the form.
- Each sign-in: the portal's username, password and any code it sends, the
  choice of patient, and the approval to share.
- Once per newly installed or upgraded cerner, the macOS dialog asking to
  use its Keychain key. Choose **Always Allow**.

**How long a sign-in lasts.** Until you remove the app's access, or until
it goes three months unused. cerner renews access by itself, without a
browser. `cerner auth logout` ends it sooner.

`cerner` only reads. Records go where you send them; nothing is sent
anywhere else.

## What this app does with your records

`cerner` runs on your own computer. There is no cerner server, account or
company between you and your health system: each person or household
registers its own copy of the app with Oracle.

- **What it reads.** The records your health system shares with patient
  apps over Oracle's patient-access FHIR API: allergies, conditions,
  medications, immunizations, lab results and vital signs, procedures,
  encounters, appointments, care plans and goals, coverage, clinical notes,
  and the reports and documents attached to them. For a child, only what
  your proxy access allows.
- **What it changes.** Nothing. It never writes to your health system.
- **Where records go.** To the computer it runs on: printed to its output
  or saved to a file or folder you name. It sends them to no other server,
  sells and shares nothing, and has no analytics or tracking.
- **What it keeps:**
  - Your sign-ins (access and refresh tokens), encrypted under
    `~/.config/cerner/vault/` with one key in the macOS Keychain.
  - Your profiles, who each one signed in (patient ids and labels, no
    record contents) and your organization aliases, in
    `~/.config/cerner/config.json`.
  - Each profile's Chrome profile, which keeps your health system's sign-in
    cookies.
- **Ending access.** `cerner auth logout` deletes the stored sign-in. Your
  health system's list of authorized apps ends the app's access there.

The source code is public in this repository, and anyone can read what it
does.

## Install

```sh
curl -sSL https://github.com/own-your-health/cerner-cli/releases/latest/download/cerner-aarch64-apple-darwin.tar.gz | tar xz
mv cerner ~/.local/bin/        # or anywhere on PATH
cerner self-update             # later releases
```

Release assets are `cerner-<target>.tar.gz` and `.sha256` for
`aarch64-apple-darwin`, `x86_64-apple-darwin` and
`x86_64-unknown-linux-gnu`. From source: `make install`.

## Commands

| Command | What it does |
|---|---|
| `orgs refresh\|list\|search` | Oracle's list of Millennium tenants (`org-list/v1`), downloaded at most weekly into `~/.cache/cerner`. |
| `orgs alias <NAME> <ORG>`, `unalias <NAME>`, `aliases` | Your own names for tenants, kept in the config. Every `--org` takes them, on sign-in, export, documents, `api` and logout. |
| `profiles list\|add\|rename\|remove\|leftovers` | The logins this install signs in as, one per portal account, and what is kept that no profile has (`profile-list/v1`, `profile-change/v1`, `profile-leftovers/v1`, `profile-leftover-removed/v1`). |
| `auth login --org <ORG> [--label <WHO>]` | Standalone patient launch in the profile's Chrome window (PKCE), keeping a refresh token. |
| `auth status` / `auth logout [--forget]` | Each of the profile's sign-ins and its state (`auth-status/v1`), and whether this install has its client id (`clients`). Each row's `status.stored` is `true` when a sign-in is stored for the patient, one that does not read included, and `false` for a listed patient with none, as after an interrupted sign-in or a reset. `logout` removes one or all; `--forget` also clears the settings other than profiles. |
| `auth key [--no-dialog] [--wait <SECONDS>]` | Asks the keychain for the vault's key and says what it did (`auth-key/v1`). Run it first after an install, at the screen. |
| `auth reset` | Removes every sign-in and the vault's key, for every `--config`, and asks first (`auth-reset/v1`, the family's: `entries_removed`, and `sessions_removed`, the same count, deprecated: it goes at the next minor version; `ended_at_provider: false`, since no health system is told; its `remedy` names `cerner auth login --profile <NAME> --org <ORG>` for each profile of this config that listed patients, or one whose settings do not read; when the config does not read, it says who signs in again is not known, and why). |
| `auth probe --org <ORG>` | Whether the tenant knows this app's client id and redirect, and which sign-in host it sends a person to, without signing in (`auth-probe/v1`). |
| `patients list [--status]` | The patients signed in, each with `self` or `proxy` (`patient-list/v1`). |
| `records export --patient <ID> [--since D] --ndjson` | Every resource the health system serves, documents included, as `records-stream/v1`. |
| `records export --patient <ID> -o <DIR>` | The same stream into `<DIR>/records.ndjson`, for Oracle's sandbox and test servers only (`records-export/v1`). One cut short goes to `records.incomplete.ndjson`. |
| `documents list\|download` | Notes, reports and scans (`documents/v1`). |
| `api GET <path>` | One FHIR read as the signed-in patient. |
| `registration` | What to enter in Code Console: every field, the redirect URI for this install's port, the scopes to tick, and the command that stores the client id (`registration/v2`). It reads no secret and makes no request. |
| `config path\|show\|set\|unset` | Client ids, redirect port, scope and directory URL. `show` lists profiles by name and patient count only. |
| `info` | Family standard (`cli-info/v1`), plus `clients`: whether the client ids are set, with at most their last four characters. |
| `completions`, `self-update` | Family standard. |

Every command takes `--json`. Every command that uses a sign-in (`auth
login|status|logout`, `patients`, `records`, `documents`, `api`) takes
`--profile <NAME>`. There is no default, and no variable or setting picks one, so
one login's command never runs as another's. The other commands refuse it.

| Exit code | When |
|---|---|
| 0 | OK |
| 1 | Other errors. From the keychain, for every command but `auth key`: the vault's key is lost (`cerner auth reset`), or it was not given at a terminal: its dialog was denied there, or the keychain is locked; nothing is lost, so run the command again and allow it. While the dialog is open the command waits. |
| 2 | Usage |
| 3 | No sign-in is stored, the health system ended it, it was removed while the command ran, or what is stored does not read. `error.remedy` has the command. Also the vault's key not given with nobody to answer: a read without a terminal that waited 60 seconds for its dialog (`CERNER_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none; do not run it again at once, since each run raises another dialog: answer it, or run `cerner auth key` at the screen), `profiles leftovers` with `--no-dialog` or `--wait`, and `auth key` whenever it did not get the key (a denied dialog, `--no-dialog` when one is needed, `--wait` ran out). |
| 4 | Not found, or a name that matches several tenants |
| 5 | The health system or the network failed, partway through an export too; the keychain is out of reach (`error.reason` is `keychain_unreachable`: the process outlived its login session, or runs with another HOME); or another cerner held the lock on the stored sign-ins for too long. After that last one `auth logout` has deleted the sign-ins: run it again to finish. |
| 6 | A command that asks first (`auth reset`, `profiles remove`, `profiles leftovers --remove`) without a terminal to ask on and without `--force` |

A key that was not given has `error.reason` `key_not_read`, whatever the exit
code: exit 1 at a terminal, exit 3 without one past its wait, and exit 3 from
`auth key` always (cli-common's `auth key` contract, DESIGN.md §1.4). A script
that must tell "allow the keychain's dialog" from "sign in again" reads
`error.reason`.

`records export --ndjson` that fails before its stream begins prints the error
line, then its `--json` error document as the last line of stderr, so medrec
reads why; stdout stays empty. `--ndjson` with `--json` is refused (exit 2),
with its document on stdout as `--json` asks, since no stream begins.

## Profiles

What cerner keeps for a profile is its sign-ins, the vault entries `<storage
name>/<organization>/<patient>`, and its Chrome profile.

A storage name is a profile's own and never changes: the name the profile was
added with, or for one added since `profiles rename` came, that name and 16
random hex digits (`storage_name` in the config). So a rename keeps the sign-ins,
and a profile removed and added again, or a config made anew, starts signed out.

`profiles leftovers` lists what is kept that no profile in this config has, and
`--remove <STORAGE_NAME>` deletes one after asking. Another `--config` of yours
may still use a listed one. `profiles remove` takes the sign-ins the profile lists,
and any other of its own when the vault reads without a dialog; when it does not,
the command says to look at `profiles leftovers`.

`medrec refresh` finds a source's login by the profile's name. After a rename,
bind the source again: `medrec --profile <FOLDER> refresh add --source <ID>
--provider-profile <NEW NAME>`.

### Upgrading to v0.3.0

To v0.3.0 (cli-common v0.57.0, medical-common v0.6.21), nothing to do for
sign-ins. Scripts change where they relied on one of these:

- `auth-reset/v1` counts what went as `entries_removed`, with
  `ended_at_provider: false`. `sessions_removed`, the same count, is still there
  and deprecated: it goes at the next minor version. When the config does not
  read, its `remedy` is there all the same and says why.
- `auth status` has `status.stored` on every row: `true` is new, beside the
  `false` of a patient listed with no stored sign-in.
- A command that nobody watches no longer waits for ever for the keychain:
  without a terminal it ends after 60 seconds with exit 3 (`key_not_read`).
  `CERNER_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none. At a
  terminal nothing changes.
- A missing, unknown or malformed `--profile` has a reason in the JSON error:
  `profile_required`, `profile_unknown`, `profile_invalid`. Exit 2, as before.
- `records export --ndjson` without `--json` that fails before its stream begins
  ends stderr with its error document.

Going back to v0.2.0 needs nothing: the config and the vault are as v0.2.0 left
them.

### Upgrading to v0.2.0

Nothing to do for sign-ins: the profiles you have keep their names, sign-ins and
settings. Scripts change where they relied on one of these:

- `CERNER_PROFILE` is not read. Pass `--profile`.
- A command that uses no sign-in refuses `--profile` (exit 2). It ignored it.
- `profiles add` and `profiles remove` print `profile-change/v1`.
- `profiles add` of a configured profile is exit 2 (it was 0), and `profiles
  remove` of one that is not is exit 2 (it was 4). A setup step that may run
  twice checks `profiles list --json` first.
- A keychain that is out of reach is exit 5 (it was 1), with `error.reason`
  `keychain_unreachable`. A vault key that was not given is exit 1 with
  `key_not_read`.
- `auth login` asks the keychain before the window opens.
- `records export` ends incomplete and `documents download --all` stops, both
  with exit 5, when the token cannot be renewed partway for another reason than a
  refusal (a server error, no connection). They skipped what was left and were
  exit 0.
- A sign-in that a newer cerner stored has no `error.reason` any more (it was
  `credential_unreadable`): it is not damaged. The exit code stays 3.

Going back to v0.1.1 works until a profile is added or renamed. After that v0.1.1
refuses the config (exit 1, "was written by a newer version") and changes
nothing. Before going back, remove each profile added since and rename each
renamed one back, with this release. A profile removed for this is added and
signed in again there.

## How sign-in works

1. `cerner` reads the tenant's endpoints from its FHIR server. It opens
   the health system's sign-in page in a Chrome window of the profile's
   own, so one login's cookies never sign in another. A parent with proxy
   access picks the child there; each person is one sign-in. Without
   Chrome it falls back to the default browser, whose cookies every
   profile shares.
2. The sign-in page redirects to `http://127.0.0.1:7469/callback`, where
   `cerner` listens. Oracle matches the redirect exactly, so the port is
   fixed (`redirect_port` changes it, and the registration with it).
3. `cerner` exchanges the code (PKCE S256) for an access token, which lasts
   about ten minutes, and a refresh token. From then on it renews with the
   refresh token, without a browser.

Tokens are one encrypted file per profile and patient under
`~/.config/cerner/vault/` (`<storage name>/<organization>/<patient>`). They are
sealed with one key in the macOS Keychain (`piekstra.cerner`, account
`vault-key`), so a newly built cerner asks macOS once, however many
sign-ins it keeps. Nothing secret is written anywhere else. The vault and
each profile's Chrome profile belong to your user on this computer, not to
a config file: a second config that has a profile with the same storage name is
the same login.

## Docs

- [docs/registration.md](docs/registration.md): registering your app.
- [docs/api.md](docs/api.md): Oracle's behaviour and traps.
- [AGENTS.md](AGENTS.md): working on the code.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General
Public License, version 3 only (AGPL-3.0-only); see LICENSE.
