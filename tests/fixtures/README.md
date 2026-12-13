# Fixtures

Every person, record, organization and identifier here is invented. None is
a capture of a real patient's data, and none may become one: real records
never enter this repository, its issues or its pull requests.

| File | What it is | Read by |
|---|---|---|
| `endpoints_bundle.json` | The structure of Oracle Health's public endpoint list (`oracle-samples/ignite-endpoints`, `millennium_patient_r4_endpoints.json`, 2026-11-29). It is a collection Bundle of `Endpoint` and `Organization` pairs. An Endpoint's `id` is the tenant; an Organization's `id` is `O<tenant>`, with an `identifier` OID, `address` and `endpoint` reference. There are five invented pairs: two share a name, one is inactive and one has an unsafe tenant id. Names, places, OIDs (`2.16.840.1.113883.3.0000.n`) and hosts (`fhir-myrecord.example.org`) are invented. | `src/orgs.rs`, `tests/fixture_shapes.rs` |
| `smart_configuration.json` | Oracle's sandbox `.well-known/smart-configuration` (2026-11-29) with the hosts changed to `authorization.example.org` and `fhir-myrecord.example.org`, an invented tenant, and the scopes cut to the launch scopes and four `patient/` reads. | `src/orgs.rs` and `tests/fixture_shapes.rs` tests |
| `mock_records.json` | The mock tenant's records (`tests/support/mock_oracle.rs`). There are two invented patients, Pat and Sam Example, with a few US Core resources. A DocumentReference has a PDF and an HTML Binary, an Observation names a Specimen, and an imaging DiagnosticReport names a Media with a PDF Binary. A decimal is written `13.50`, to prove the stream keeps the server's text. | `tests/e2e.rs`, `tests/fixture_shapes.rs` |
| `written-by-v0.1.1.json` | A config, the vault's files and the vault's key as v0.1.1's own code wrote them, with two profiles and the mock's invented patients. The tokens are invented and the key is `ab` 32 times. | `tests/e2e.rs` |

## Rules

- Patients are named `Example`. Ids follow `e<Word>000…<n>`. Birth dates
  are `1990-01-01` or `2026-01-01`. There is no telephone, email or street
  address.
- Organizations are named with `Example` or `Sample`, at `Example Campus`, postal code
  `00000`.
- Hosts are `example.org`, `example.com` or 127.0.0.1. Ids of Oracle's own
  public sandbox are allowed only where Oracle publishes them.
- `tests/fixture_shapes.rs` checks these rules positively, and
  `tests/no_personal_data.rs` scans every tracked file for personal-data
  shapes.
