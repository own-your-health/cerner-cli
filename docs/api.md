# Oracle Health's patient-access API, as cerner uses it

cerner reads a patient's own records from Oracle Health (formerly Cerner)
Millennium health systems. It uses the SMART on FHIR R4 patient-access API
that ONC certification requires of every such system. The API is sanctioned
and structured. cerner never drives a patient-portal website.

Sources:

- Oracle's developer documentation
  (`docs.oracle.com/en/industries/health/millennium-platform-apis`).
- The `.well-known/smart-configuration` and CapabilityStatement that Oracle's
  sandbox serves.
- Oracle's public endpoint list.
- What a sign-in to a production tenant answered (see "Confirmed in
  production" below).

## The route

| Step | What | Where |
|---|---|---|
| Directory | Every Millennium tenant a patient app can reach | `https://raw.githubusercontent.com/oracle-samples/ignite-endpoints/main/oracle_health_fhir_endpoints/millennium_patient_r4_endpoints.json` |
| Discovery | Authorize and token endpoints, capabilities | `<base>/.well-known/smart-configuration` |
| Sign-in | Standalone patient launch, authorization code + PKCE S256, public client | `https://authorization.cerner.com/tenants/<tenant>/protocols/oauth2/profiles/smart-v1/personas/patient/authorize` |
| Token | Code exchange, then `refresh_token` grants | `https://authorization.cerner.com/tenants/<tenant>/hosts/fhir-myrecord.cerner.com/protocols/oauth2/profiles/smart-v1/token` |
| Records | FHIR R4 reads and searches as the patient | `https://fhir-myrecord.cerner.com/r4/<tenant>/` |

There is one registered app for every tenant. Oracle provisions a consumer
(patient) app at every Millennium tenant on its own, about 15 minutes after
registration, with no review and no approval per health system. Provider and
system apps are different: each health system enables those.
docs/registration.md walks through the registration.

## The directory

Oracle publishes the patient endpoints as one FHIR `Bundle` (`type:
collection`). It is about 4 MB and holds about 1,300 tenants (2026-11-29).
Oracle updates it about quarterly. Each tenant is a pair of entries:

- `Endpoint`
  - `id` is the **tenant id**.
  - `status` is `active`.
  - `connectionType.code` is `hl7-fhir-rest`.
  - `payloadType` is `urn:ihe:pcc:xphr:2007`.
  - `address` is the FHIR base, with a trailing slash.
- `Organization`
  - `id` is `O` followed by the tenant id.
  - `name` is the organization's name.
  - `identifier` holds the organization's OID as `urn:oid:...` under the
    system `urn:ietf:rfc:3986`.
  - `address` holds the line, city, state, postal code and country.
  - `endpoint` is `[{reference: "Endpoint/<tenant>"}]`.

Traps:

- **Names repeat.** One health-system operator can run several tenants
  (regions, acquisitions) under one name and one headquarters address. The
  name and address may not be those of the hospital a patient knows, either.
  So `--org <name>` is ambiguous whenever a name repeats, and cerner never
  picks one silently. The tenant id always tells tenants apart.
  `cerner orgs alias <NAME> <TENANT>` gives a tenant a name of the
  household's own, kept in its config.
- **The public directory cannot say which tenant holds a person's records.**
  Its metadata are identical across tenants. With a client id,
  `cerner auth probe --org <TENANT>` asks a tenant's authorize endpoint where
  it would send a person to sign in. That host names the health system's own
  portal. Nobody signs in and the redirect is not followed.
- Tenant ids are UUIDs or 32 characters of `A-Z a-z 0-9 - _`. Some begin
  with `-`. cerner refuses any other shape before putting one in a URL or a
  Keychain account.

## Authorize

Oracle's answers, seen on 2026-11-29 against the sandbox tenant with a
made-up client id:

- **Unknown client id:** `303` to
  `https://authorization.cerner.com/errors/urn%3Acerner%3Aerror%3Aauthorization-server%3Aoauth2%3Agrant%3Aclient-type-invalid/instances/<uuid>?persona=patient&client=<id>&tenant=<tenant>`.
  The URN's last part is the reason. Every refusal is an error page on
  Oracle's host, never a redirect back to the app with `error=`, so a
  refused sign-in never reaches cerner's listener. `auth probe` reads the
  code from the URN:
  - `client-type-invalid`, `client-invalid` or `client-not-found` mean
    "unknown".
  - Any other code means "refused".
- **Known client id:** a redirect onward to the health system's identity
  provider, which is the patient portal's sign-in page. `auth probe` reports
  its host as `sign_in_host`. A redirect straight back to the app (a server
  that skips the sign-in) is also "known", with no `sign_in_host`: one to
  the `redirect_uri` sent (same scheme, host, port and path, a forwarding
  page included), or to any loopback address.

The authorize request carries `response_type=code`, `client_id`,
`redirect_uri`, `scope`, `state`, `aud`, `code_challenge`,
`code_challenge_method=S256`, and a `nonce` because `openid` is asked for.
`aud` is the endpoint's address exactly as the directory spells it.

The redirect URI is matched exactly, character for character, port and path
included. That is why the port is fixed (`redirect_port`, default 7469)
rather than chosen at random per sign-in. Oracle accepts
`http://127.0.0.1:<port>/callback`.

## Scopes

- SMART v1 spellings: `patient/<Type>.read`.
- `launch/patient`, `openid`, `fhirUser` and `offline_access`.
- **A scope the app is not registered for fails the whole sign-in**
  (`invalid_scope`). The scope cerner asks for and the registration's are
  therefore the same list: `config::SCOPE_RESOURCES`, checked against
  docs/registration.md by a test.
- `scopes_supported` on the sandbox lists `patient/<Type>.read` and
  `patient/<Type>.rs` (v2) for 33 types. It lists no ExplanationOfBenefit,
  and none of Practitioner, Organization, Location or Medication.

## Tokens

- The access token lasts 570 seconds.
- With `offline_access`, the refresh token lasts until the person revokes it,
  or until it goes unused for more than three months.
- **A refresh answer carries no new refresh token.** The one from the sign-in
  is kept and used again. pk-med-smart keeps the held refresh token when an
  answer has none.
- Oracle may throttle refreshes made more often than once a minute. cerner
  renews only when a token is within two minutes of its end, or after a 401.
- Revocation is at `.../token/revoke`. A patient sees and removes linked apps
  at the tenant's `personas/patient/my-authorizations` page.

## Searches

All of the following was checked against the sandbox's open base
(`fhir-open.cerner.com/r4/<sandbox tenant>`) with Oracle's published test
patient on 2026-11-29.

- Every search needs `patient`. No category is required, so each type is one
  search.
- **`date` takes a time.** `date=ge2020-01-01` answers 400 "date: must have a
  time", so `--since D` sends `date=geDT00:00:00Z`.
- **Appointment refuses a search without a date** ("at least one of date and
  -date-or-req-period must be provided"). It always carries one: `--since`,
  else `ge1900-01-01T00:00:00Z`.
- CarePlan's `date` wants two values (a range). CarePlan is searched undated.
- RelatedPerson requires `-relationship-level=Patient`.
- ExplanationOfBenefit answers 404. Account needs an `identifier`. Neither is
  searched.
- `_count` is capped silently: Observation at 200, DocumentReference at 100.
  Paging follows `link[next]`, whose opaque `-pageContext` is passed back as
  given.
- Specimen's search takes only `_id`, and Media is read-only. Both are read
  from what names them.
- A large search on the sandbox can answer 504 after about 55 seconds. It is
  a skip in the export's trailer, not the export's end.
- An export ends, rather than skip what is left, when its token cannot be
  renewed partway (one try; exit 5 for a 5xx or no answer, exit 3 for a refused
  grant), and at its next request once its sign-in was removed (exit 3).

| Type | `--since` | Notes |
|---|---|---|
| AllergyIntolerance, Condition, MedicationRequest, MedicationAdministration, CarePlan, CareTeam, Goal, Coverage, FamilyMemberHistory, NutritionOrder, QuestionnaireResponse, Device, ServiceRequest, RelatedPerson | whole | |
| Observation, DiagnosticReport, DocumentReference, Encounter, Immunization, MedicationDispense, Procedure | `date=ge…T00:00:00Z` | |
| Appointment | always dated | |

## Documents

- `DocumentReference.content[].attachment.url` names `Binary/<id>` on the
  same base. The sandbox serves PDF and XML (C-CDA) variants.
- A `Binary` fetch needs an explicit `Accept`:
  - `application/fhir+json` returns a FHIR Binary with base64 `data`. cerner
    sends this one.
  - `application/pdf` returns the bytes.
  - `*/*` answers 406.

## Confirmed in production

Nothing in this section is confirmed yet. It records what a real sign-in
shows once the app is registered: the sign-in host the authorize endpoint
sends a person to, the grant's `scope` and `patient`, whether a refresh token
came, and each search's answer. It gives counts only, never record contents.
