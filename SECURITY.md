# Security

Report a vulnerability privately through GitHub's "Report a vulnerability"
on this repository. Please do not open a public issue.

## What cerner protects

- **Tokens** live only in the CLI's vault. There is one encrypted file per
  profile and patient under `~/.config/cerner/vault/`: owner-only,
  XChaCha20-Poly1305, with hashed file names. They are sealed with one key
  in the OS keychain (service `piekstra.cerner`, account `vault-key`).
  Tokens are never printed, logged, written anywhere else, or passed in
  argv.
- **The refresh token** keeps a sign-in usable without the browser until
  the person removes the app's access, or it goes unused for three months.
  Anyone holding the vault's key and its files can read that patient's
  records until then. `cerner auth logout` deletes it. The health system's
  "my authorizations" page revokes it at Oracle.
- A keychain dialog that is denied, or a keychain out of reach, stops `auth
  login` before its window opens, with nothing changed. `auth logout` and
  `profiles remove` delete by name and need no key. `auth reset` removes every
  sign-in and the vault's key, for every `--config`. A command that is still
  running with a sign-in that was removed stops at its next request. No health
  system is told of a removal.
- A keychain dialog nobody answers: at a terminal the command waits for it;
  without one, it ends after 60 seconds with exit 3 (`key_not_read`), and
  `CERNER_KEYCHAIN_WAIT` sets another wait.
- **Profiles** keep logins apart. Every command that uses a sign-in names
  its profile, with no default. Each profile signs in in its own Chrome
  profile, so one portal account's cookies never sign in another. The
  config file holds each profile's patient contexts (patient ids, labels,
  organizations) and the household's organization aliases, so cerner writes
  it owner-only (0600) and whole. The first storage name written to it leaves
  a copy of the file as it was beside it, `config.json.before-storage-names`
  (owner-only), for going back to a release before. `cerner config show` prints only the
  profiles' names and patient counts, so its output can be shared to debug
  a setting.
- **The sign-in redirect** ends at `127.0.0.1`, and its `state` and PKCE
  S256 verifier are checked, so a code another program catches is useless.
  A request to the redirect without this sign-in's `state` (an old tab, a
  web page, another program) is answered and ignored; it cannot end the
  sign-in.
- **Tokens go only to the health system's own server**, over https (http
  only to this machine). The origin is the one the vault's sign-in was made
  at, not the plain-file patient index. Paths, next links and attachment
  URLs on another host are refused or skipped without the token.
- **`auth probe`** sends one authorize request with no credential and
  follows no redirect. It reads only the status and the redirect's host or
  error code.
- **Files** are created new under a temporary name (`O_EXCL`, `0600`, which
  never follows a symbolic link), synced, and renamed over the target. So a
  file or symbolic link another account plants never receives the records;
  at worst the write fails. `records export -o` streams into its temporary
  file and renames it only once its trailer is written and synced. A
  complete stream replaces `records.ndjson`. One cut short becomes
  `records.incomplete.ndjson` and leaves the last complete export whole. A
  symbolic link at `records.ndjson` is refused (exit 2).
- **Renewals** are serialized across processes by a refresh lock under
  `~/.config/cerner/`, so two processes never renew one sign-in at once. Every
  write and removal of a sign-in holds it too, and one for a profile that was
  removed meanwhile stores nothing.
- **Records** go to stdout (`--ndjson`), which `medrec import --from
  cerner` runs and reads into its encrypted records folder. For Oracle's
  sandbox and local test servers only, they can go to a `0600` file. Saved
  documents are `0600`.

`cerner` is read-only: it makes no request that changes a record.
