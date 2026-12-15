//! Skills served by user-configured MCP servers over the MCP Skills
//! extension (SEP-2640, `io.modelcontextprotocol/skills`).
//!
//! The provider enumerates each connected MCP server that declares the
//! extension with `skills/list`, exposes the entries under a per-server
//! authority, and reads files back with `resources/read` against the same
//! server. Content is verified against the SHA-256 digest and size from the
//! listing before it is handed to the model, per the extension's integrity
//! rules. Catalogs are cached per MCP connection generation so a turn does
//! not re-list every server.

use std::collections::HashMap;

use codex_mcp::CODEX_APPS_MCP_SERVER_NAME;
use codex_mcp::McpResourceClient;
use codex_mcp::McpResourceClientCacheKey;
use codex_mcp::McpSkillEntry;
use codex_mcp::McpSkillResource;
use codex_mcp::McpSkillResources;
use codex_protocol::mcp::ResourceContent;
use sha2::Digest;
use sha2::Sha256;
use tokio::sync::Mutex;

use super::MAX_SKILL_RESOURCE_CONTENT_BYTES;
use super::SkillListQuery;
use super::SkillProvider;
use super::SkillProviderFuture;
use super::SkillReadContext;
use super::SkillReadRequest;
use super::SkillSearchRequest;
use crate::catalog::SkillAuthority;
use crate::catalog::SkillCatalog;
use crate::catalog::SkillCatalogEntry;
use crate::catalog::SkillPackageId;
use crate::catalog::SkillProviderError;
use crate::catalog::SkillProviderResult;
use crate::catalog::SkillReadResult;
use crate::catalog::SkillResourceId;
use crate::catalog::SkillSearchResult;
use crate::catalog::SkillSourceKind;

/// Source kind suffix for skills served by configured MCP servers.
pub const MCP_SKILL_SOURCE_KIND: &str = "mcp";

/// SEP-2640 limits: at most 512 files and 16 MiB per skill.
const MAX_RESOURCES_PER_SKILL: usize = 512;
const MAX_TOTAL_SKILL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SKILL_LIST_PAGES: usize = 100;

#[derive(Default)]
struct ProviderCache {
    generation: Option<McpResourceClientCacheKey>,
    catalog: SkillCatalog,
    /// Manifests keyed by `(server name, SKILL.md URI)`.
    entries: HashMap<(String, String), McpSkillEntry>,
}

/// Lists and reads skills served over MCP by configured MCP servers.
pub struct McpSkillProvider {
    cache: Mutex<ProviderCache>,
}

impl McpSkillProvider {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(ProviderCache::default()),
        }
    }

    async fn cached_entry(&self, server: &str, main_uri: &str) -> Option<McpSkillEntry> {
        let cache = self.cache.lock().await;
        cache
            .entries
            .get(&(server.to_string(), main_uri.to_string()))
            .cloned()
    }

    async fn store_entry(&self, server: &str, entry: McpSkillEntry) {
        let mut cache = self.cache.lock().await;
        cache
            .entries
            .insert((server.to_string(), entry.uri.clone()), entry);
    }
}

impl Default for McpSkillProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl SkillProvider for McpSkillProvider {
    fn list<'a>(&'a self, query: SkillListQuery<'a>) -> SkillProviderFuture<'a, SkillCatalog> {
        Box::pin(async move {
            let Some(client) = query.mcp_resources.clone() else {
                return Ok(SkillCatalog::default());
            };
            let generation = client.cache_key();
            {
                let cache = self.cache.lock().await;
                if cache.generation.as_ref() == Some(&generation) {
                    return Ok(cache.catalog.clone());
                }
            }

            let servers: Vec<String> = client
                .server_names()
                .into_iter()
                .filter(|server| {
                    // Hosted plugin skills from the first-party Apps server are
                    // owned by the cloud provider, not this generic one.
                    server != CODEX_APPS_MCP_SERVER_NAME
                        && client.server_declares_skills_extension(server) != Some(false)
                })
                .collect();
            // Query servers concurrently so one slow or failing server does
            // not serialize the catalog behind every other server's timeout.
            let results = futures::future::join_all(servers.iter().map(|server| {
                let client = client.clone();
                async move { (server.clone(), list_all_skills(&client, server).await) }
            }))
            .await;

            let mut catalog = SkillCatalog::default();
            let mut entries: HashMap<(String, String), McpSkillEntry> = HashMap::new();
            for (server, result) in results {
                match result {
                    Ok(server_skills) => {
                        for entry in server_skills {
                            match catalog_entry(&server, &entry) {
                                Ok(catalog_entry) => {
                                    entries.insert((server.clone(), entry.uri.clone()), entry);
                                    catalog.push_entry(catalog_entry);
                                }
                                Err(message) => catalog
                                    .warnings
                                    .push(format!("mcp skill from `{server}` skipped: {message}")),
                            }
                        }
                    }
                    Err(err) => {
                        if is_method_not_found(&err) {
                            continue;
                        }
                        catalog.is_partial = true;
                        catalog
                            .warnings
                            .push(format!("mcp skills unavailable from `{server}`: {err:#}"));
                    }
                }
            }
            catalog
                .entries
                .sort_by(|a, b| a.id.0.cmp(&b.id.0).then_with(|| a.name.cmp(&b.name)));

            let mut cache = self.cache.lock().await;
            cache.generation = Some(generation);
            cache.catalog = catalog.clone();
            cache.entries = entries;
            Ok(catalog)
        })
    }

    fn read<'a>(
        &'a self,
        request: SkillReadRequest<'a>,
    ) -> SkillProviderFuture<'a, SkillReadResult> {
        Box::pin(async move {
            if request.authority.kind != mcp_skill_kind() {
                return Err(SkillProviderError::new("not an MCP skill authority"));
            }
            let SkillReadContext::Custom { mcp_resources } = &request.context else {
                return Err(SkillProviderError::new(
                    "MCP skill reads require MCP resource access",
                ));
            };
            let Some(client) = mcp_resources.clone() else {
                return Err(SkillProviderError::new(
                    "MCP resource access is not available",
                ));
            };
            let server = request.authority.id.clone();
            let package = request.package.0.clone();
            // Accept relative resource paths (for example `references/guide.md`)
            // in addition to complete resource URIs inside the package.
            let requested = request.resource.as_str();
            let resource_uri = if requested == package
                || request.package.relative_resource_path(requested).is_some()
            {
                requested.to_string()
            } else if SkillResourceId::valid_relative_path(requested) {
                format!("{}/{}", package.trim_end_matches('/'), requested)
            } else {
                requested.to_string()
            };
            if resource_uri != package
                && request
                    .package
                    .relative_resource_path(&resource_uri)
                    .is_none()
            {
                return Err(SkillProviderError::new(
                    "MCP skill resource is outside the skill package",
                ));
            }

            let main_uri = main_skill_uri(&package);
            let entry = match self.cached_entry(&server, &main_uri).await {
                Some(entry) => entry,
                None => {
                    let entry = client
                        .get_mcp_skill(&server, &main_uri)
                        .await
                        .map_err(|err| {
                            SkillProviderError::new(format!(
                                "failed to fetch MCP skill entry: {err:#}"
                            ))
                        })?;
                    if entry.uri != main_uri {
                        return Err(SkillProviderError::new(
                            "MCP skills/get returned a different skill URI",
                        ));
                    }
                    self.store_entry(&server, entry.clone()).await;
                    entry
                }
            };
            let expected = expected_resource(&entry, &resource_uri)?;

            let result = client
                .read_resource(&server, &resource_uri)
                .await
                .map_err(|err| {
                    SkillProviderError::new(format!("failed to read MCP skill resource: {err:#}"))
                })?;
            let contents = first_text_content(result.contents)?;
            verify_contents(&contents, expected)?;
            Ok(SkillReadResult {
                resource: request.resource,
                contents,
            })
        })
    }

    fn search(&self, _request: SkillSearchRequest) -> SkillProviderFuture<'_, SkillSearchResult> {
        Box::pin(async { Ok(SkillSearchResult::default()) })
    }
}

fn mcp_skill_kind() -> SkillSourceKind {
    SkillSourceKind::Custom(MCP_SKILL_SOURCE_KIND.to_string())
}

fn main_skill_uri(package_root: &str) -> String {
    format!("{}/SKILL.md", package_root.trim_end_matches('/'))
}

async fn list_all_skills(
    client: &McpResourceClient,
    server: &str,
) -> anyhow::Result<Vec<McpSkillEntry>> {
    let mut skills = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_SKILL_LIST_PAGES {
        let page = client.list_mcp_skills(server, cursor.clone()).await?;
        skills.extend(page.skills);
        let Some(next) = page.next_cursor else {
            return Ok(skills);
        };
        if cursor.as_deref() == Some(next.as_str()) {
            anyhow::bail!("skills/list repeated its pagination cursor");
        }
        cursor = Some(next);
    }
    anyhow::bail!("skills/list exceeded {MAX_SKILL_LIST_PAGES} pages");
}

fn is_method_not_found(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}").to_lowercase();
    message.contains("-32601") || message.contains("method not found")
}

/// Validates a SEP-2640 skill entry and converts it to a catalog entry.
fn catalog_entry(server: &str, entry: &McpSkillEntry) -> Result<SkillCatalogEntry, String> {
    let root = entry
        .uri
        .strip_suffix("/SKILL.md")
        .filter(|root| !root.is_empty())
        .ok_or_else(|| "skill URI must end with /SKILL.md".to_string())?;
    let name = entry
        .frontmatter
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| "skill frontmatter is missing a name".to_string())?;
    let description = entry
        .frontmatter
        .get("description")
        .and_then(serde_json::Value::as_str)
        .filter(|description| !description.trim().is_empty())
        .ok_or_else(|| "skill frontmatter is missing a description".to_string())?;
    validate_resources(root, &entry.uri, &entry.resources)?;
    let short_description = entry
        .frontmatter
        .get("metadata")
        .and_then(serde_json::Value::as_object)
        .and_then(|metadata| metadata.get("short-description"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    Ok(SkillCatalogEntry::new(
        SkillPackageId(root.to_string()),
        SkillAuthority::new(mcp_skill_kind(), server.to_string()),
        name.to_string(),
        description.to_string(),
        SkillResourceId::new(entry.uri.clone()),
    )
    .with_short_description(short_description)
    .with_display_path(root.to_string())
    .with_alias_root(root.to_string()))
}

fn validate_resources(
    root: &str,
    main_uri: &str,
    resources: &McpSkillResources,
) -> Result<(), String> {
    let list = match resources {
        McpSkillResources::List(list) => list,
        McpSkillResources::Dynamic(marker) => {
            return if marker == "dynamic" {
                Ok(())
            } else {
                Err("skill resources marker is not \"dynamic\"".to_string())
            };
        }
    };
    if list.len() > MAX_RESOURCES_PER_SKILL {
        return Err(format!(
            "skill has more than {MAX_RESOURCES_PER_SKILL} resources"
        ));
    }
    let package = SkillPackageId(root.to_string());
    let mut seen: Vec<&str> = Vec::with_capacity(list.len());
    let mut main_seen = false;
    let mut total_size: u64 = 0;
    for resource in list {
        if seen.contains(&resource.uri.as_str()) {
            return Err("skill manifest lists a resource twice".to_string());
        }
        seen.push(&resource.uri);
        main_seen |= resource.uri == main_uri;
        if package.relative_resource_path(&resource.uri).is_none() {
            return Err("skill manifest resource is outside the skill package".to_string());
        }
        let digest = resource
            .digest
            .strip_prefix("sha256:")
            .ok_or_else(|| "skill resource digest is not a sha256 digest".to_string())?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("skill resource digest is not a sha256 digest".to_string());
        }
        total_size = total_size.saturating_add(resource.size);
    }
    if !main_seen {
        return Err("skill manifest does not list SKILL.md".to_string());
    }
    if total_size > MAX_TOTAL_SKILL_BYTES {
        return Err("skill exceeds the 16 MiB total size limit".to_string());
    }
    Ok(())
}

fn expected_resource<'a>(
    entry: &'a McpSkillEntry,
    uri: &str,
) -> Result<Option<&'a McpSkillResource>, SkillProviderError> {
    match &entry.resources {
        McpSkillResources::List(list) => list
            .iter()
            .find(|resource| resource.uri == uri)
            .map(Some)
            .ok_or_else(|| {
                SkillProviderError::new("MCP skill resource is not in the skill manifest")
            }),
        McpSkillResources::Dynamic(marker) => {
            if marker == "dynamic" {
                Ok(None)
            } else {
                Err(SkillProviderError::new(
                    "invalid MCP skill resources marker",
                ))
            }
        }
    }
}

fn first_text_content(contents: Vec<ResourceContent>) -> SkillProviderResult<String> {
    let mut contents = contents.into_iter();
    match contents.next() {
        Some(ResourceContent::Text { text, .. }) => Ok(text),
        Some(ResourceContent::Blob { .. }) => Err(SkillProviderError::new(
            "binary MCP skill resources are not supported",
        )),
        None => Err(SkillProviderError::new("MCP skill resource was empty")),
    }
}

fn verify_contents(contents: &str, expected: Option<&McpSkillResource>) -> SkillProviderResult<()> {
    if contents.len() > MAX_SKILL_RESOURCE_CONTENT_BYTES {
        return Err(SkillProviderError::new(
            "MCP skill resource exceeds the size limit",
        ));
    }
    let Some(expected) = expected else {
        return Ok(());
    };
    if contents.len() as u64 != expected.size {
        return Err(SkillProviderError::new(
            "MCP skill resource size does not match the skill manifest",
        ));
    }
    let Some(expected_digest) = expected.digest.strip_prefix("sha256:") else {
        return Err(SkillProviderError::new(
            "MCP skill resource digest is not a sha256 digest",
        ));
    };
    let actual = format!("{:x}", Sha256::digest(contents.as_bytes()));
    if actual != expected_digest.to_lowercase() {
        return Err(SkillProviderError::new(
            "MCP skill resource digest does not match the skill manifest",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
