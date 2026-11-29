//! The fixtures hold invented people only (tests/fixtures/README.md), and
//! carry the shapes the code reads.

use serde_json::Value;

fn fixture(name: &str) -> Value {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap_or_else(|e| panic!("{name}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn mock_patients_are_invented_people() {
    let records = fixture("mock_records.json");
    let patients: Vec<&Value> = records
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["resourceType"] == "Patient")
        .collect();
    assert_eq!(patients.len(), 2);
    for p in patients {
        let id = p["id"].as_str().unwrap();
        assert!(
            id.starts_with('e') && id.contains("0000000000"),
            "patient id {id}"
        );
        for n in p["name"].as_array().unwrap() {
            assert_eq!(n["family"], "Example");
        }
        assert!(matches!(
            p["birthDate"].as_str(),
            Some("1990-01-01") | Some("2026-01-01")
        ));
        for absent in ["telecom", "address", "identifier", "contact"] {
            assert!(p.get(absent).is_none(), "{id} carries {absent}");
        }
    }
}

#[test]
fn every_mock_resource_has_a_type_and_an_id() {
    for r in fixture("mock_records.json").as_array().unwrap() {
        assert!(r["resourceType"].is_string() && r["id"].is_string(), "{r}");
        if let Some(s) = r
            .pointer("/subject/reference")
            .or(r.pointer("/patient/reference"))
            .and_then(Value::as_str)
        {
            assert!(s.starts_with("Patient/e"), "{s}");
        }
    }
}

#[test]
fn the_endpoint_list_has_the_directory_shape_on_example_hosts() {
    let b = fixture("endpoints_bundle.json");
    assert_eq!(b["resourceType"], "Bundle");
    assert_eq!(b["type"], "collection");
    let entries = b["entry"].as_array().unwrap();
    let endpoints: Vec<&Value> = entries
        .iter()
        .map(|e| &e["resource"])
        .filter(|r| r["resourceType"] == "Endpoint")
        .collect();
    let orgs: Vec<&Value> = entries
        .iter()
        .map(|e| &e["resource"])
        .filter(|r| r["resourceType"] == "Organization")
        .collect();
    assert_eq!(endpoints.len(), orgs.len());
    for e in &endpoints {
        let url = e["address"].as_str().unwrap();
        assert!(
            url.starts_with("https://fhir-myrecord.example.org/r4/") && url.ends_with('/'),
            "{url}"
        );
        let id = e["id"].as_str().unwrap();
        // Every endpoint has its organization, `O<tenant>`, pointing back.
        let org = orgs
            .iter()
            .find(|o| o["id"] == format!("O{id}"))
            .unwrap_or_else(|| panic!("no organization for {id}"));
        assert_eq!(
            org.pointer("/endpoint/0/reference").and_then(Value::as_str),
            Some(format!("Endpoint/{id}").as_str())
        );
    }
    for o in orgs {
        let name = o["name"].as_str().unwrap();
        assert!(
            name.contains("Example") || name.contains("Sample"),
            "{name}"
        );
        for a in o["address"].as_array().into_iter().flatten() {
            assert_eq!(a["line"], serde_json::json!(["Example Campus"]));
            assert_eq!(a["postalCode"], "00000");
        }
        for i in o["identifier"].as_array().into_iter().flatten() {
            assert!(i["value"]
                .as_str()
                .unwrap()
                .starts_with("urn:oid:2.16.840.1.113883.3.0000."));
        }
    }
}

#[test]
fn the_smart_configuration_names_example_hosts() {
    let s = fixture("smart_configuration.json");
    assert!(s.get("registration_endpoint").is_none());
    for k in ["authorization_endpoint", "token_endpoint"] {
        assert!(
            s[k].as_str()
                .unwrap()
                .starts_with("https://authorization.example.org/tenants/"),
            "{k}"
        );
    }
    assert!(s["scopes_supported"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| !v.as_str().unwrap().starts_with("user/")));
}
