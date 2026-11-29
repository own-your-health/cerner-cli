# Registering an app for cerner with Oracle Health

cerner signs in through Oracle Health's patient-access API, which only
answers apps registered in Oracle's Code Console. Each household registers
its own app. Registration is free and takes about 15 minutes to reach every
health system. `cerner registration` prints everything below for this
install's port (`--json` for the same as data).

This page was written from Oracle's documentation before the form was filled
in for the first time. Where the live form's wording differs, the form wins;
please open an issue or a pull request with the difference.

## 1. An account

1. Go to <https://code-console.cerner.com>.
2. Sign in with a CernerCare (Oracle Health) account. Create one with your
   own name and email if you have none. A personal account is fine: cerner
   is a tool you run for yourself.
3. Accept the **Terms and Conditions for Oracle Health APIs** when Code
   Console shows them. Read them first. In short, as Oracle's documentation
   describes them:
   - Registration is free.
   - An app that skips Oracle's optional paid validation must follow Oracle's
     marketing guidelines. Do not say Oracle endorses or validated it.
   - The data is the patient's. They can remove the app's access at any time
     from the health system's portal.

## 2. The app

Choose **New App**. Fill in the form:

| Field | Value |
|---|---|
| Application Name | A name you recognise. The health system's consent page shows it to the person signing in. |
| Type of Access | Offline. This gives a refresh token, so exports run without signing in again. |
| Application Type | Patient |
| Application Privacy | Public. cerner keeps no secret; PKCE protects the sign-in. |
| SMART Version | SMART v1 |
| Intended Users | Individual/Caregiver |
| Intended Purposes | Individuals' Access to their EHI |
| Product Family | Millennium |
| FHIR Spec | R4 |
| Redirect URI | `http://127.0.0.1:7469/callback`, exactly. Use another port if you set `redirect_port`; `cerner registration` prints yours. |
| SMART Launch URI | Leave empty: cerner launches standalone. |
| Application URL | `https://github.com/own-your-health/cerner-cli`, or a page of your own describing the app. |
| Description | What `cerner registration` prints: it only reads, and the records stay on the person's computer. |

Oracle matches the redirect URI character for character. A trailing slash,
`localhost` instead of `127.0.0.1`, or another port all fail the sign-in on
Oracle's error page.

### Scopes to tick

Tick exactly these patient read scopes (Patient Product APIs). cerner asks
for all of them at sign-in. **A scope the app lacks fails the whole sign-in**
with `invalid_scope`, so do not leave one out. A household that wants fewer
sets `cerner config set scope "<list>"` to match.

- `patient/AllergyIntolerance.read`
- `patient/Appointment.read`
- `patient/Binary.read`
- `patient/CarePlan.read`
- `patient/CareTeam.read`
- `patient/Condition.read`
- `patient/Coverage.read`
- `patient/Device.read`
- `patient/DiagnosticReport.read`
- `patient/DocumentReference.read`
- `patient/Encounter.read`
- `patient/FamilyMemberHistory.read`
- `patient/Goal.read`
- `patient/Immunization.read`
- `patient/Media.read`
- `patient/MedicationAdministration.read`
- `patient/MedicationDispense.read`
- `patient/MedicationRequest.read`
- `patient/NutritionOrder.read`
- `patient/Observation.read`
- `patient/Patient.read`
- `patient/Procedure.read`
- `patient/Provenance.read`
- `patient/QuestionnaireResponse.read`
- `patient/RelatedPerson.read`
- `patient/ServiceRequest.read`
- `patient/Specimen.read`

The launch scopes `launch/patient`, `openid`, `fhirUser` and `offline_access`
come with a patient app with offline access.

## 3. Store the client id

Code Console shows the app's **Client ID** once it is saved. It is not a
secret for a public client. Store it:

```sh
cerner config set client_id <CLIENT_ID>
```

`cerner info` and `cerner auth status` then show its last four characters.

## 4. Wait, then check

Oracle provisions a patient app at every Millennium health system on its own,
about 15 minutes after it is saved. There is no review and no per-hospital
approval. Oracle's sandbox gets the same client id.

Check a health system without signing in:

```sh
cerner orgs search "<health system name>"
cerner auth probe --org <TENANT>
```

`auth probe` sends one request to the tenant's authorize endpoint and reads
the answer:

- **known**: the tenant knows the client id. The answer names the health
  system's sign-in host (`sign_in_host`), which tells apart tenants that
  share a name. A tenant that answers straight back to the app, with no
  sign-in page, gives no `sign_in_host`.
- **unknown** (`client-type-invalid`): not provisioned yet. Wait and try
  again.
- **refused**: the redirect URI or a scope does not match the registration.

## 5. Try the sandbox

Oracle's sandbox has published test patients. A sign-in there shares no
real person's data:

```sh
cerner profiles add sandbox
cerner auth login --profile sandbox --org sandbox --label test
cerner records export --profile sandbox --patient test -o ./sandbox-export
```

Oracle publishes the test patients' sign-in names and password in its
developer documentation.

## What changes later

- Redirect URIs and scopes can be edited in Code Console. A change takes
  about 15 minutes to reach health systems.
- Removing the app ends every sign-in made with it.
