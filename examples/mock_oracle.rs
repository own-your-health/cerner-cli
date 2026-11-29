//! A mock Oracle Health tenant on 127.0.0.1 for dogfooding the installed
//! binary end to end with invented data: `make mock`, then follow what it
//! prints. Everything it serves is synthetic (tests/fixtures/README.md).

#[path = "../tests/support/mock_oracle.rs"]
mod mock_oracle;

fn main() {
    let port: u16 = std::env::var("MOCK_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(9481);
    let mock = mock_oracle::MockOracle::start_on(port);
    if std::env::args().any(|a| a == "--child") {
        mock.set(|st| st.pick = mock_oracle::Pick::Child);
    }
    println!(
        "Mock Oracle Health tenant `{}` ({}) on {}\n\n\
         In another terminal, with a scratch config and Keychain service:\n\n  \
         export CERNER_CONFIG=/tmp/cerner-mock/config.json\n  \
         export CERNER_KEYCHAIN_SERVICE=piekstra.cerner.mock\n  \
         export XDG_CACHE_HOME=/tmp/cerner-mock/cache\n  \
         export CERNER_BROWSER='curl -s -o /dev/null -L'\n  \
         cerner config set directory_url {}\n  \
         cerner config set client_id {}\n  \
         cerner profiles add mock\n  \
         export CERNER_PROFILE=mock\n  \
         cerner auth login --org {} --label adult1\n  \
         cerner records export --patient adult1 --ndjson | head -c 400\n\n\
         `auth login` opens the profile's Chrome window, where the mock's sign-in redirects\n\
         straight back; where Chrome cannot open, the stand-in browser (curl) follows the\n\
         redirect instead. `--child` signs in a child through proxy access instead. Ctrl-C\n\
         stops the mock.",
        mock_oracle::ORG_ID,
        mock_oracle::ORG_NAME,
        mock.origin(),
        mock.directory_url(),
        mock_oracle::CLIENT_ID,
        mock_oracle::ORG_ID,
    );
    loop {
        std::thread::park();
    }
}
