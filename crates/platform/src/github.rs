use crate::Config;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::process::Command;
use uuid::Uuid;

#[derive(Debug)]
pub enum PrError {
    PatchApply(String),
    Github(String),
    Git(String),
}

impl std::fmt::Display for PrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PatchApply(msg) | Self::Github(msg) | Self::Git(msg) => f.write_str(msg),
        }
    }
}

pub struct PrRequest<'a> {
    pub repo: &'a str,
    pub base_branch: Option<&'a str>,
    pub seq: i64,
    pub title: &'a str,
    pub severity: &'a str,
    pub cwe: Option<&'a str>,
    pub cve: Option<&'a str>,
    pub impact: Option<&'a str>,
    pub fix_note: Option<&'a str>,
    pub validation: Option<&'a str>,
    pub patch: &'a str,
}

pub fn configured(config: &Config) -> bool {
    config.github_token.is_some()
}

pub async fn create_pull_request(
    config: &Config,
    token: &str,
    request: PrRequest<'_>,
) -> Result<String, PrError> {
    let client = reqwest::Client::builder()
        .user_agent("HackInfra")
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|err| PrError::Github(format!("{err:#}")))?;
    let base = match request.base_branch.filter(|value| !value.is_empty()) {
        Some(branch) => branch.to_string(),
        None => default_branch(&client, config, token, request.repo)
            .await
            .map_err(|err| PrError::Github(format!("{err:#}")))?,
    };
    let slug = slugify(request.title);
    let branch = format!("hackinfra/VULN-{:03}-{}", request.seq, slug);
    if let Some(url) = existing_pr(&client, config, token, request.repo, &branch)
        .await
        .map_err(|err| PrError::Github(format!("{err:#}")))?
    {
        return Ok(url);
    }

    let work = std::env::temp_dir().join(format!("hackinfra-pr-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&work).map_err(|err| PrError::Git(err.to_string()))?;
    let result = push_branch(
        &work,
        token,
        &config.github_clone_base,
        request.repo,
        &base,
        &branch,
        request.patch,
    )
    .await;
    if let Err(err) = result {
        let _ = std::fs::remove_dir_all(&work);
        return Err(err);
    }

    let body = pr_body(&request);
    let response = client
        .post(format!(
            "{}/repos/{}/pulls",
            config.github_api_url, request.repo
        ))
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .json(&json!({
            "title": format!("[HackInfra] {} (VULN-{:03})", request.title, request.seq),
            "head": branch,
            "base": base,
            "body": body,
        }))
        .send()
        .await
        .map_err(|err| PrError::Github(format!("{err:#}")))?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    let _ = std::fs::remove_dir_all(&work);
    if !status.is_success() {
        return Err(PrError::Github(format!(
            "GitHub PR returned {status}: {}",
            value
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("error")
        )));
    }
    value
        .get("html_url")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| PrError::Github("PR sin html_url".into()))
}

async fn default_branch(
    client: &reqwest::Client,
    config: &Config,
    token: &str,
    repo: &str,
) -> Result<String> {
    let value: Value = client
        .get(format!("{}/repos/{}", config.github_api_url, repo))
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    value
        .get("default_branch")
        .and_then(Value::as_str)
        .map(str::to_string)
        .context("repo sin default_branch")
}

async fn existing_pr(
    client: &reqwest::Client,
    config: &Config,
    token: &str,
    repo: &str,
    branch: &str,
) -> Result<Option<String>> {
    let owner = repo.split('/').next().unwrap_or("");
    let response = client
        .get(format!("{}/repos/{}/pulls", config.github_api_url, repo))
        .bearer_auth(token)
        .header("accept", "application/vnd.github+json")
        .query(&[("state", "open"), ("head", &format!("{owner}:{branch}"))])
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        tracing::warn!(
            %status,
            body = %body.chars().take(300).collect::<String>(),
            "github existing PR lookup failed"
        );
        return Ok(None);
    }
    let value: Value = response.json().await.unwrap_or(Value::Array(vec![]));
    Ok(value
        .as_array()
        .and_then(|items| items.first())
        .and_then(|item| item.get("html_url"))
        .and_then(Value::as_str)
        .map(str::to_string))
}

async fn push_branch(
    work: &std::path::Path,
    token: &str,
    clone_base: &str,
    repo: &str,
    base: &str,
    branch: &str,
    patch: &str,
) -> Result<(), PrError> {
    let askpass = work.join("askpass.sh");
    std::fs::write(&askpass, "#!/bin/sh\necho \"$HACKINFRA_GITHUB_TOKEN\"\n")
        .map_err(|err| PrError::Git(err.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| PrError::Git(err.to_string()))?;
    }
    let patch_path = work.join("patch.diff");
    let patch_data = if patch.ends_with('\n') {
        patch.to_string()
    } else {
        format!("{patch}\n")
    };
    std::fs::write(&patch_path, patch_data).map_err(|err| PrError::Git(err.to_string()))?;
    let run = |args: &[&str]| {
        let mut command = Command::new("git");
        command
            .args(args)
            .current_dir(work)
            .env("GIT_ASKPASS", &askpass)
            .env("HACKINFRA_GITHUB_TOKEN", token)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "HackInfra")
            .env("GIT_AUTHOR_EMAIL", "hackinfra@localhost")
            .env("GIT_COMMITTER_NAME", "HackInfra")
            .env("GIT_COMMITTER_EMAIL", "hackinfra@localhost");
        command
    };
    let clone = run(&[
        "clone",
        "--depth",
        "1",
        "--branch",
        base,
        &format!("{clone_base}/{repo}.git"),
        "repo",
    ])
    .output()
    .await
    .map_err(|err| PrError::Git(format!("git clone: {err}")))?;
    if !clone.status.success() {
        return Err(PrError::Git(format!(
            "git clone: {}",
            String::from_utf8_lossy(&clone.stderr).trim()
        )));
    }
    let repo_dir = work.join("repo");
    let run_repo = |args: &[&str]| {
        let mut command = Command::new("git");
        command
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_ASKPASS", &askpass)
            .env("HACKINFRA_GITHUB_TOKEN", token)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "HackInfra")
            .env("GIT_AUTHOR_EMAIL", "hackinfra@localhost")
            .env("GIT_COMMITTER_NAME", "HackInfra")
            .env("GIT_COMMITTER_EMAIL", "hackinfra@localhost");
        command
    };
    let checkout = run_repo(&["checkout", "-b", branch])
        .output()
        .await
        .map_err(|err| PrError::Git(err.to_string()))?;
    if !checkout.status.success() {
        return Err(PrError::Git(format!(
            "git checkout: {}",
            String::from_utf8_lossy(&checkout.stderr).trim()
        )));
    }
    let check = run_repo(&[
        "apply",
        "--check",
        patch_path.to_str().unwrap_or("patch.diff"),
    ])
    .output()
    .await
    .map_err(|err| PrError::Git(err.to_string()))?;
    if !check.status.success() {
        return Err(PrError::PatchApply(
            String::from_utf8_lossy(&check.stderr).trim().to_string(),
        ));
    }
    let apply = run_repo(&[
        "apply",
        "--recount",
        patch_path.to_str().unwrap_or("patch.diff"),
    ])
    .output()
    .await
    .map_err(|err| PrError::Git(err.to_string()))?;
    if !apply.status.success() {
        return Err(PrError::PatchApply(
            String::from_utf8_lossy(&apply.stderr).trim().to_string(),
        ));
    }
    let add = run_repo(&["add", "-A"])
        .output()
        .await
        .map_err(|err| PrError::Git(err.to_string()))?;
    if !add.status.success() {
        return Err(PrError::Git(
            String::from_utf8_lossy(&add.stderr).trim().to_string(),
        ));
    }
    let commit = run_repo(&["commit", "-m", "fix: apply HackInfra patch"])
        .output()
        .await
        .map_err(|err| PrError::Git(err.to_string()))?;
    if !commit.status.success() {
        return Err(PrError::Git(format!(
            "git commit: {}",
            String::from_utf8_lossy(&commit.stderr).trim()
        )));
    }
    let push = run_repo(&["push", "--force", "origin", &format!("HEAD:{branch}")])
        .output()
        .await
        .map_err(|err| PrError::Git(err.to_string()))?;
    if !push.status.success() {
        return Err(PrError::Git(format!(
            "git push: {}",
            String::from_utf8_lossy(&push.stderr).trim()
        )));
    }
    Ok(())
}

fn pr_body(request: &PrRequest<'_>) -> String {
    let diff = if request.patch.chars().count() > 55_000 {
        let truncated: String = request.patch.chars().take(55_000).collect();
        format!("{truncated}...\n(diff truncado)")
    } else {
        request.patch.to_string()
    };
    format!(
        "## Qué arregla\n\n{}\n\n- Severidad: {}\n- CWE: {}\n- CVE: {}\n\n## Parche\n\n{}\n\n## Validación\n\n{}\n\n## Diff\n\n```diff\n{}\n```\n",
        request.impact.unwrap_or(request.title),
        request.severity,
        request.cwe.unwrap_or("N/A"),
        request.cve.unwrap_or("N/A"),
        request.fix_note.unwrap_or("Ver diff."),
        request.validation.unwrap_or("Pendiente de validación."),
        diff
    )
}

fn slugify(value: &str) -> String {
    let slug: String = value
        .to_lowercase()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect();
    let slug = slug.trim_matches('-').replace("--", "-");
    slug.chars()
        .take(48)
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}
