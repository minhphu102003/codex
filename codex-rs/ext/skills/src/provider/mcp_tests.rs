use super::catalog_entry;
use super::verify_contents;
use codex_mcp::McpSkillEntry;
use codex_mcp::McpSkillResource;
use sha2::Digest;
use sha2::Sha256;

fn entry(uri: &str, frontmatter: serde_json::Value, resources: serde_json::Value) -> McpSkillEntry {
    let mut value = serde_json::Map::new();
    value.insert("uri".to_string(), uri.into());
    value.insert("frontmatter".to_string(), frontmatter);
    value.insert("resources".to_string(), resources);
    serde_json::from_value(serde_json::Value::Object(value)).expect("test entry should deserialize")
}

fn sha256_hex(contents: &str) -> String {
    format!("{:x}", Sha256::digest(contents.as_bytes()))
}

#[test]
fn builds_catalog_entry_for_mcp_skill() {
    let contents = "hello skill";
    let entry = entry(
        "skill://demo/greet/SKILL.md",
        serde_json::json!({
            "name": "greet",
            "description": "Greet the user.",
            "metadata": {"short-description": "Say hi"}
        }),
        serde_json::json!([{
            "uri": "skill://demo/greet/SKILL.md",
            "digest": format!("sha256:{}", sha256_hex(contents)),
            "size": contents.len()
        }]),
    );

    let catalog_entry = catalog_entry("demo-server", &entry).expect("entry should validate");

    assert_eq!(catalog_entry.name, "greet");
    assert_eq!(catalog_entry.description, "Greet the user.");
    assert_eq!(catalog_entry.short_description.as_deref(), Some("Say hi"));
    assert_eq!(catalog_entry.id.0, "skill://demo/greet");
    assert_eq!(catalog_entry.authority.id, "demo-server");
    assert_eq!(catalog_entry.authority.kind, super::mcp_skill_kind());
    assert_eq!(
        catalog_entry.main_prompt.as_str(),
        "skill://demo/greet/SKILL.md"
    );
}

#[test]
fn rejects_entry_outside_package_and_missing_main_resource() {
    let outside = entry(
        "skill://demo/greet/SKILL.md",
        serde_json::json!({"name": "greet", "description": "Greet."}),
        serde_json::json!([{
            "uri": "skill://demo/other/SKILL.md",
            "digest": format!("sha256:{}", "a".repeat(64)),
            "size": 1
        }]),
    );
    assert!(catalog_entry("demo-server", &outside).is_err());

    let missing_name = entry(
        "skill://demo/greet/SKILL.md",
        serde_json::json!({"description": "Greet."}),
        serde_json::json!([{
            "uri": "skill://demo/greet/SKILL.md",
            "digest": format!("sha256:{}", "a".repeat(64)),
            "size": 1
        }]),
    );
    assert!(catalog_entry("demo-server", &missing_name).is_err());
}

#[test]
fn verifies_digest_and_size() {
    let contents = "skill body";
    let resource = McpSkillResource {
        uri: "skill://demo/greet/SKILL.md".to_string(),
        digest: format!("sha256:{}", sha256_hex(contents)),
        size: contents.len() as u64,
    };
    assert!(verify_contents(contents, Some(&resource)).is_ok());
    assert!(verify_contents("tampered!", Some(&resource)).is_err());
    assert!(verify_contents(contents, None).is_ok());
}
