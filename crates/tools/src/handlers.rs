//! Builtin tool implementations for `krun.tools.v1`.
//!
//! Every handler runs inside a [`PathSandbox`] rooted at the workspace.
//! Paths are workspace-relative and canonicalized against traversal.
//! Shell `Bash` tokenizes a single argv without shell operators.

#[cfg(test)]
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
#[cfg(test)]
use std::process::Command;
use std::time::Duration;

use regex::RegexBuilder;
use serde_json::{Value, json};
use thiserror::Error;

use crate::path::{PathSandbox, SandboxError};

/// Default admitted set when activate does not pass an explicit list.
///
/// High-risk / inspect-sensitive tool names **`Bash`** and **`Git`** are
/// omitted by default (same FailClosed strategy): admit explicitly via
/// activate `tools_admitted` / Core `ProductConfig` / `KRUN_TOOLS_ADMITTED`.
///
/// Alias pairs (e.g. `list_tree`/`ListTree`) are expanded in [`ToolRegistry::new`].
pub const DEFAULT_ADMITTED: &[&str] = &[
    "Read",
    "Write",
    "Edit",
    "Glob",
    "Grep",
    "list_tree",
    "create_directory",
    "move_file",
    "copy_file",
];

/// Every local tool name `krun.tools.v1` can execute (must match
/// `contracts/builtin-tools.json`).
pub const ALL_BUILTIN_NAMES: &[&str] = &[
    "Read",
    "Write",
    "Edit",
    "Glob",
    "Grep",
    "Bash",
    "run_command",
    "Git",
    "list_tree",
    "ListTree",
    "create_directory",
    "CreateDirectory",
    "move_file",
    "MoveFile",
    "copy_file",
    "CopyFile",
];

/// Names that are equivalent for admit / call purposes.
const ADMIT_ALIAS_GROUPS: &[&[&str]] = &[
    &["list_tree", "ListTree"],
    &["create_directory", "CreateDirectory"],
    &["move_file", "MoveFile"],
    &["copy_file", "CopyFile"],
    &["Bash", "run_command"],
];

const MAX_READ_BYTES: usize = 262_144;
const MAX_GLOB_HITS: usize = 500;
const MAX_GREP_HITS: usize = 500;

fn expand_admitted_aliases(mut admitted: Vec<String>) -> Vec<String> {
    for group in ADMIT_ALIAS_GROUPS {
        if group.iter().any(|n| admitted.iter().any(|a| a == n)) {
            for n in *group {
                if !admitted.iter().any(|a| a == n) {
                    admitted.push((*n).to_string());
                }
            }
        }
    }
    admitted.sort();
    admitted.dedup();
    admitted
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("not admitted: {0}")]
    NotAdmitted(String),
    #[error("unknown tool: {0}")]
    Unknown(String),
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),
    #[error("cancelled")]
    Cancelled,
    #[error("resource exhausted: {0}")]
    ResourceExhausted(String),
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct ToolRegistry {
    admitted: Vec<String>,
    commands: crate::CommandPolicy,
}

impl ToolRegistry {
    /// Explicit empty admission denies every tool; defaults are chosen by the activator.
    pub fn explicit(admitted: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            admitted: expand_admitted_aliases(admitted.into_iter().map(Into::into).collect()),
            commands: crate::CommandPolicy::default(),
        }
    }

    pub fn new(admitted: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut admitted: Vec<String> = admitted.into_iter().map(Into::into).collect();
        if admitted.is_empty() {
            admitted = DEFAULT_ADMITTED.iter().map(|s| (*s).to_string()).collect();
        }
        Self {
            admitted: expand_admitted_aliases(admitted),
            commands: crate::CommandPolicy::default(),
        }
    }

    pub fn with_command_policy(mut self, commands: crate::CommandPolicy) -> Self {
        self.commands = commands;
        self
    }

    #[must_use]
    pub fn list(&self) -> Vec<Value> {
        self.admitted
            .iter()
            .filter_map(|name| tool_descriptor(name))
            .collect()
    }

    pub fn ensure_admitted(&self, name: &str) -> Result<(), ToolError> {
        if self.admitted.iter().any(|a| a == name) {
            Ok(())
        } else {
            Err(ToolError::NotAdmitted(name.to_string()))
        }
    }
}

pub fn list_tools(reg: &ToolRegistry) -> Value {
    json!({ "tools": reg.list() })
}

pub fn call_tool(
    reg: &ToolRegistry,
    sandbox: &PathSandbox,
    name: &str,
    arguments: &Value,
) -> Result<Value, ToolError> {
    call_tool_with_cancel(reg, sandbox, name, arguments, None)
}

/// Like [`call_tool`], but long-running tools (Bash) poll `cancel` and kill the child.
pub fn call_tool_with_cancel(
    reg: &ToolRegistry,
    sandbox: &PathSandbox,
    name: &str,
    arguments: &Value,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Value, ToolError> {
    reg.ensure_admitted(name)?;
    sandbox.validate_binding()?;
    if cancel.map(|f| f()).unwrap_or(false) {
        return Err(ToolError::Cancelled);
    }
    match name {
        "Read" => tool_read(sandbox, arguments),
        "Write" => tool_write(sandbox, arguments),
        "Edit" => tool_edit(sandbox, arguments),
        "Glob" => tool_glob(sandbox, arguments),
        "Grep" => tool_grep(sandbox, arguments),
        "list_tree" | "ListTree" => tool_list_tree(sandbox, arguments),
        "create_directory" | "CreateDirectory" => tool_create_directory(sandbox, arguments),
        "move_file" | "MoveFile" => tool_move_file(sandbox, arguments),
        "copy_file" | "CopyFile" => tool_copy_file(sandbox, arguments),
        // Builtin Bash; alias run_command.
        "Bash" | "run_command" => tool_bash(sandbox, arguments, cancel, &reg.commands),
        // Builtin Git: status|diff|log only (read-only; default not admitted).
        "Git" => tool_git(sandbox, arguments, cancel, &reg.commands),
        other => Err(ToolError::Unknown(other.to_string())),
    }
}

fn tool_descriptor(name: &str) -> Option<Value> {
    let desc = match name {
        "Read" => "Read a text file from the Project. Paths must be relative.",
        "Write" => "Create a new UTF-8 file. Never overwrites; use Edit for existing files.",
        "Edit" => "Replace an exact string in an existing text file.",
        "Glob" => "Find files by a glob pattern. Returns Project-relative paths.",
        "Grep" => "Search file contents using a regular expression.",
        "list_tree" | "ListTree" => "List a bounded Project tree without a shell.",
        "create_directory" | "CreateDirectory" => "Create a missing directory (parents ok).",
        "move_file" | "MoveFile" => "Move/rename a file within the Project.",
        "copy_file" | "CopyFile" => "Copy a file within the Project without overwrite.",
        "Bash" | "run_command" => {
            "Run one local command (argv tokenization; no shell operators; no shell -c)."
        }
        "Git" => "Inspect Git status, diff, or log without modifying the repository.",
        _ => return None,
    };
    Some(json!({ "name": name, "description": desc }))
}

fn arg_str(args: &Value, key: &str) -> Result<String, ToolError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ToolError::InvalidArgs(format!("missing string `{key}`")))
}

fn tool_read(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    let file_path = arg_str(args, "file_path")?;
    let path = sb.resolve(&file_path)?;
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args
        .get("limit_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(MAX_READ_BYTES as u64) as usize;
    let limit = limit.clamp(1, MAX_READ_BYTES);
    let mut f = sb.open_file(&path, false, false)?;
    let total_bytes = f.metadata()?.len();
    if offset > 0 {
        use std::io::Seek;
        f.seek(std::io::SeekFrom::Start(offset as u64))?;
    }
    let mut buf = vec![0_u8; limit];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    let truncated = (offset as u64).saturating_add(n as u64) < total_bytes;
    let content = String::from_utf8_lossy(&buf).into_owned();
    Ok(json!({
        "content": content,
        "bytes": n,
        "truncated": truncated,
        "total_bytes": total_bytes,
        "next_offset": if truncated { json!(offset + n) } else { Value::Null },
    }))
}

fn tool_write(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    sb.require_writable()?;
    let file_path = arg_str(args, "file_path")?;
    let content = arg_str(args, "content")?;
    let path = sb.resolve(&file_path)?;
    if path.exists() {
        return Err(ToolError::Msg(
            "Write refuses overwrite; use Edit for existing files".into(),
        ));
    }
    // Parents are NOT created automatically — use create_directory.
    if let Some(parent) = path.parent() {
        if parent != sb.root() && !parent.exists() {
            return Err(ToolError::Msg(
                "parent directory missing; call create_directory first".into(),
            ));
        }
    }
    let mut f = sb.open_file(&path, true, true).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            ToolError::Msg("Write refuses overwrite; use Edit for existing files".into())
        } else {
            ToolError::Io(e)
        }
    })?;
    f.write_all(content.as_bytes())?;
    Ok(json!({ "ok": true, "bytes": content.len() }))
}

fn tool_edit(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    sb.require_writable()?;
    let file_path = arg_str(args, "file_path")?;
    let old = arg_str(args, "old_string")?;
    if old.is_empty() {
        return Err(ToolError::InvalidArgs(
            "old_string must not be empty".into(),
        ));
    }
    let new = arg_str(args, "new_string")?;
    let replace_all = args
        .get("replace_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let path = sb.resolve(&file_path)?;
    let mut file = sb.open_file(&path, true, false)?;
    let mut text = String::new();
    (&mut file)
        .take(8 * 1024 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 8 * 1024 * 1024 {
        return Err(ToolError::ResourceExhausted(
            "Edit file exceeds 8 MiB; use a scoped command or smaller files".into(),
        ));
    }
    let count = text.matches(&old).count();
    if count == 0 {
        return Err(ToolError::Msg("old_string not found".into()));
    }
    if count > 1 && !replace_all {
        return Err(ToolError::Msg(format!(
            "old_string matched {count} times; set replace_all=true or make it unique"
        )));
    }
    let updated = if replace_all {
        text.replace(&old, &new)
    } else {
        text.replacen(&old, &new, 1)
    };
    use std::io::Seek;
    file.rewind()?;
    file.write_all(updated.as_bytes())?;
    file.set_len(updated.len() as u64)?;
    Ok(json!({ "ok": true, "replacements": if replace_all { count } else { 1 } }))
}

fn tool_glob(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    let pattern = arg_str(args, "pattern")?;
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(MAX_GLOB_HITS as u64)
        .clamp(1, MAX_GLOB_HITS as u64) as usize;
    let start = match args.get("path").and_then(Value::as_str) {
        Some(p) if !p.is_empty() && p != "." => sb.resolve(p)?,
        _ => sb.root().to_path_buf(),
    };
    let mut matches = Vec::new();
    // Pattern is matched relative to `path`; results stay workspace-relative.
    walk_collect(
        sb,
        &start,
        &start,
        &pattern,
        &mut matches,
        limit,
        &mut 100_000,
        0,
    )?;
    matches.sort();
    Ok(json!({ "matches": matches }))
}

fn tool_grep(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    // Contract uses `pattern`; accept `regexp` as a compatibility alias.
    let pattern = arg_str(args, "pattern").or_else(|_| arg_str(args, "regexp"))?;
    let case_sensitive = args
        .get("case_sensitive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(MAX_GREP_HITS as u64)
        .clamp(1, MAX_GREP_HITS as u64) as usize;
    let file_glob = args.get("glob").and_then(Value::as_str);
    let re = RegexBuilder::new(&pattern)
        .case_insensitive(!case_sensitive)
        .build()
        .map_err(|e| ToolError::InvalidArgs(format!("invalid regexp: {e}")))?;
    let start = match args.get("path").and_then(Value::as_str) {
        Some(p) if !p.is_empty() => sb.resolve(p)?,
        _ => sb.root().to_path_buf(),
    };
    let mut hits = Vec::new();
    grep_walk(
        &start,
        sb,
        &re,
        file_glob,
        &mut hits,
        limit,
        &mut 100_000,
        0,
    )?;
    Ok(json!({ "hits": hits }))
}

fn tool_list_tree(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    let rel = args
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or(".")
        .to_string();
    let path = sb.resolve(&rel)?;
    let max_nodes = args
        .get("max_nodes")
        .and_then(Value::as_u64)
        .unwrap_or(4096)
        .clamp(1, 4096) as usize;
    let mut entries = Vec::new();
    for ent in sb.entries(&path)? {
        if entries.len() >= max_nodes {
            break;
        }
        let ent = ent?;
        let name = ent.file_name().to_string_lossy().into_owned();
        if sb
            .resolve(
                path.join(&name)
                    .strip_prefix(sb.root())
                    .unwrap_or(Path::new(".."))
                    .to_string_lossy()
                    .as_ref(),
            )
            .is_err()
        {
            continue;
        }
        let ty = if ent.file_type()?.is_dir() {
            "dir"
        } else {
            "file"
        };
        entries.push(json!({ "name": name, "type": ty }));
    }
    Ok(json!({
        "entries": entries,
        "partial": entries.len() >= max_nodes,
    }))
}

fn tool_create_directory(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    sb.require_writable()?;
    // Accept flat `path` or nested `target.path`.
    let rel = if let Ok(p) = arg_str(args, "path") {
        p
    } else {
        args.get("target")
            .and_then(|t| t.get("path"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| ToolError::InvalidArgs("path required".into()))?
    };
    let path = sb.resolve(&rel)?;
    sb.create_directory(&path)?;
    Ok(json!({ "ok": true }))
}

fn tool_move_file(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    sb.require_writable()?;
    let from = resolve_copy_arg(sb, args, "from", "source", "source_path")?;
    let to = resolve_copy_arg(sb, args, "to", "destination", "destination_path")?;
    if to.exists() {
        return Err(ToolError::Msg(
            "destination exists; refuse overwrite".into(),
        ));
    }
    if let Some(parent) = to.parent() {
        if parent != sb.root() && !parent.exists() {
            return Err(ToolError::Msg(
                "destination parent missing; call create_directory first".into(),
            ));
        }
    }
    sb.move_file(&from, &to)?;
    Ok(json!({ "ok": true }))
}

fn tool_copy_file(sb: &PathSandbox, args: &Value) -> Result<Value, ToolError> {
    sb.require_writable()?;
    let from = resolve_copy_arg(sb, args, "from", "source", "source_path")?;
    let to = resolve_copy_arg(sb, args, "to", "destination", "destination_path")?;
    if to.exists() {
        return Err(ToolError::Msg(
            "destination exists; refuse overwrite".into(),
        ));
    }
    if let Some(parent) = to.parent() {
        if parent != sb.root() && !parent.exists() {
            return Err(ToolError::Msg(
                "destination parent missing; call create_directory first".into(),
            ));
        }
    }
    let mut source = sb.open_file(&from, false, false)?;
    let mut destination = sb.open_file(&to, true, true)?;
    std::io::copy(&mut source, &mut destination)?;
    Ok(json!({ "ok": true }))
}

fn resolve_copy_arg(
    sb: &PathSandbox,
    args: &Value,
    simple: &str,
    obj: &str,
    alias: &str,
) -> Result<std::path::PathBuf, ToolError> {
    if let Ok(p) = arg_str(args, simple) {
        return Ok(sb.resolve(&p)?);
    }
    if let Ok(p) = arg_str(args, alias) {
        return Ok(sb.resolve(&p)?);
    }
    if let Some(v) = args.get(obj) {
        let p = if v.is_string() {
            v.as_str().unwrap().to_string()
        } else {
            v.get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| ToolError::InvalidArgs(format!("{obj}.path required")))?
                .to_string()
        };
        return Ok(sb.resolve(&p)?);
    }
    Err(ToolError::InvalidArgs(format!(
        "{simple}/{obj}/{alias} required"
    )))
}

/// Builtin `Git`: `operation=status|diff|log` only — never mutates the repo.
///
/// Parameter rules follow Core catalog / `project-core-v1-v2.tools.json`:
/// - `status`: cwd only (paths rejected)
/// - `diff`: cwd + optional paths
/// - `log`: cwd + optional paths + optional limit (1..=100)
fn tool_git(
    sb: &PathSandbox,
    args: &Value,
    cancel: Option<&dyn Fn() -> bool>,
    commands: &crate::CommandPolicy,
) -> Result<Value, ToolError> {
    let operation = arg_str(args, "operation")?;
    let cwd = match args.get("cwd").and_then(Value::as_str) {
        Some(p) if !p.is_empty() => sb.resolve(p)?,
        _ => sb.root().to_path_buf(),
    };
    let paths = parse_git_paths(sb, args)?;
    match operation.as_str() {
        "status" => {
            if !paths.is_empty() {
                return Err(ToolError::InvalidArgs(
                    "Git status rejects paths; only cwd is allowed".into(),
                ));
            }
            // Porcelain keeps output bounded and parse-friendly.
            run_git(
                sb,
                &cwd,
                &["status", "--porcelain=v1", "-b"],
                "status",
                commands,
                cancel,
            )
        }
        "diff" => {
            let mut argv = vec![
                "diff".into(),
                "--no-color".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
                "--".into(),
            ];
            for p in &paths {
                argv.push(p.clone());
            }
            let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
            run_git(sb, &cwd, &argv_ref, "diff", commands, cancel)
        }
        "log" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(1, 100);
            let n = format!("-{limit}");
            let mut argv = vec![
                "log".into(),
                "--no-color".into(),
                "--oneline".into(),
                n,
                "--".into(),
            ];
            for p in &paths {
                argv.push(p.clone());
            }
            let argv_ref: Vec<&str> = argv.iter().map(String::as_str).collect();
            run_git(sb, &cwd, &argv_ref, "log", commands, cancel)
        }
        other => Err(ToolError::InvalidArgs(format!(
            "Git operation must be status|diff|log, got `{other}`"
        ))),
    }
}

fn parse_git_paths(sb: &PathSandbox, args: &Value) -> Result<Vec<String>, ToolError> {
    let Some(arr) = args.get("paths").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if arr.len() > 128 {
        return Err(ToolError::InvalidArgs("paths maxItems is 128".into()));
    }
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let rel = v
            .as_str()
            .ok_or_else(|| ToolError::InvalidArgs("paths items must be strings".into()))?;
        // Resolve under sandbox (escape/absolute/protected rejected); pass
        // Project-relative form to git (not host-absolute).
        let _ = sb.resolve(rel)?;
        let cleaned = rel.trim().trim_start_matches("./");
        if cleaned.is_empty() {
            return Err(ToolError::InvalidArgs("empty path in paths".into()));
        }
        out.push(cleaned.replace('\\', "/"));
    }
    Ok(out)
}

fn command_env(root: &Path) -> std::collections::BTreeMap<String, String> {
    let mut env = std::collections::BTreeMap::new();
    env.insert("PATH".into(), std::env::var("PATH").unwrap_or_default());
    env.insert("HOME".into(), root.to_string_lossy().into_owned());
    #[cfg(windows)]
    if let Ok(system_root) = std::env::var("SystemRoot") {
        env.insert("SystemRoot".into(), system_root);
    }
    env
}

fn run_git(
    sb: &PathSandbox,
    cwd: &Path,
    argv: &[&str],
    operation: &str,
    commands: &crate::CommandPolicy,
    cancel: Option<&dyn Fn() -> bool>,
) -> Result<Value, ToolError> {
    let mut env = command_env(sb.root());
    env.insert("GIT_TERMINAL_PROMPT".into(), "0".into());
    env.insert("GIT_OPTIONAL_LOCKS".into(), "0".into());
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert(
        "GIT_CONFIG_GLOBAL".into(),
        if cfg!(windows) { "NUL" } else { "/dev/null" }.into(),
    );
    let null_path = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut args = vec![
        "git".into(),
        "--no-pager".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        format!("core.hooksPath={null_path}"),
    ];
    args.extend(argv.iter().map(|arg| (*arg).to_owned()));
    let mut result = commands.run(
        &crate::CommandSpec {
            argv: args,
            cwd: cwd.to_path_buf(),
            workspace_root: sb.root().to_path_buf(),
            read_only: true,
            env,
            timeout: Duration::from_secs(30),
        },
        cancel,
    )?;
    result["operation"] = Value::String(operation.into());
    Ok(result)
}

/// Builtin `Bash`: one executable + args via tokenization; reject shell operators.
fn tool_bash(
    sb: &PathSandbox,
    args: &Value,
    cancel: Option<&dyn Fn() -> bool>,
    commands: &crate::CommandPolicy,
) -> Result<Value, ToolError> {
    let command = if let Ok(c) = arg_str(args, "command") {
        c
    } else if let Some(argv) = args.get("argv").and_then(Value::as_array) {
        // Compatibility alias; prefer `command`.
        let parts: Result<Vec<_>, _> = argv
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| ToolError::InvalidArgs("argv must be strings".into()))
            })
            .collect();
        return run_argv(sb, &parts?, args, cancel, commands);
    } else {
        return Err(ToolError::InvalidArgs("command required".into()));
    };
    reject_shell_operators(&command)?;
    let argv = tokenize_argv(&command)?;
    run_argv(sb, &argv, args, cancel, commands)
}

fn reject_shell_operators(command: &str) -> Result<(), ToolError> {
    const FORBIDDEN: &[&str] = &["&&", "||", ";", "|", ">", "<", "`", "$(", "${", "\n", "\r"];
    for f in FORBIDDEN {
        if command.contains(f) {
            return Err(ToolError::InvalidArgs(format!(
                "shell operator `{f}` rejected; supply one executable and its arguments"
            )));
        }
    }
    let lowered = command.to_ascii_lowercase();
    for bad in ["sudo ", "doas ", "su ", "pkexec "] {
        if lowered.contains(bad) {
            return Err(ToolError::InvalidArgs(
                "privilege escalation rejected".into(),
            ));
        }
    }
    Ok(())
}

fn tokenize_argv(command: &str) -> Result<Vec<String>, ToolError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ' ' | '\t' if !in_single && !in_double => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            '\\' if !in_single => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            _ => cur.push(c),
        }
    }
    if in_single || in_double {
        return Err(ToolError::InvalidArgs("unclosed quote in command".into()));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        return Err(ToolError::InvalidArgs("empty command".into()));
    }
    Ok(out)
}

fn argv0_basename(program: &str) -> &str {
    std::path::Path::new(program)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program)
}

/// Reject `sh -c` / `bash -lc` style interpreter wrappers (one executable + args).
fn reject_shell_dash_c(argv: &[String]) -> Result<(), ToolError> {
    const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "busybox"];
    let base_raw = argv0_basename(&argv[0]).to_ascii_lowercase();
    let base = base_raw.strip_suffix(".exe").unwrap_or(&base_raw);
    if !SHELLS.iter().any(|s| *s == base) {
        return Ok(());
    }
    for a in &argv[1..] {
        let t = a.as_str();
        if t == "-c" || t == "-lc" || t == "-cl" {
            return Err(ToolError::InvalidArgs(format!(
                "shell interpreter `{base}` with `{t}` rejected; supply one executable and its arguments"
            )));
        }
        // Combined short flags: -ec, -ce, etc.
        if t.starts_with('-')
            && !t.starts_with("--")
            && t.contains('c')
            && t.chars().all(|ch| ch == '-' || ch.is_ascii_alphabetic())
        {
            return Err(ToolError::InvalidArgs(format!(
                "shell interpreter `{base}` with `{t}` rejected; supply one executable and its arguments"
            )));
        }
    }
    Ok(())
}

fn run_argv(
    sb: &PathSandbox,
    argv: &[String],
    args: &Value,
    cancel: Option<&dyn Fn() -> bool>,
    commands: &crate::CommandPolicy,
) -> Result<Value, ToolError> {
    if argv.is_empty() {
        return Err(ToolError::InvalidArgs("empty argv".into()));
    }
    reject_shell_dash_c(argv)?;
    let cwd = match args.get("cwd").and_then(Value::as_str) {
        Some(p) if !p.is_empty() => sb.resolve(p)?,
        _ => sb.root().to_path_buf(),
    };
    let timeout_ms = args
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(120_000)
        .clamp(1_000, 600_000);
    commands.run(
        &crate::CommandSpec {
            argv: argv.to_vec(),
            cwd,
            workspace_root: sb.root().to_path_buf(),
            read_only: sb.read_only(),
            env: command_env(sb.root()),
            timeout: Duration::from_millis(timeout_ms),
        },
        cancel,
    )
}

fn walk_collect(
    sb: &PathSandbox,
    base: &Path,
    dir: &Path,
    pattern: &str,
    out: &mut Vec<String>,
    limit: usize,
    remaining: &mut usize,
    depth: usize,
) -> Result<(), ToolError> {
    if out.len() >= limit {
        return Ok(());
    }
    if depth > 64 {
        return Err(ToolError::ResourceExhausted(
            "workspace walk depth exceeded; narrow the path".into(),
        ));
    }
    let root = sb.root();
    let rd = match sb.entries(dir) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for ent in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            ToolError::ResourceExhausted("workspace walk budget exhausted; narrow the path".into())
        })?;
        let path = dir.join(ent.file_name());
        let project_rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let match_rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if sb.resolve(&project_rel).is_err() {
            continue;
        }
        let kind = ent.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            walk_collect(sb, base, &path, pattern, out, limit, remaining, depth + 1)?;
        } else if glob_match(pattern, &match_rel) {
            out.push(project_rel);
        }
    }
    Ok(())
}

fn grep_walk(
    start: &Path,
    sb: &PathSandbox,
    re: &regex::Regex,
    file_glob: Option<&str>,
    out: &mut Vec<Value>,
    limit: usize,
    remaining: &mut usize,
    depth: usize,
) -> Result<(), ToolError> {
    if out.len() >= limit {
        return Ok(());
    }
    if depth > 64 {
        return Err(ToolError::ResourceExhausted(
            "workspace walk depth exceeded; narrow the path".into(),
        ));
    }
    if sb.open_file(start, false, false).is_ok() {
        grep_file(start, sb, re, file_glob, out, limit)?;
        return Ok(());
    }
    let rd = match sb.entries(start) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for ent in rd.flatten() {
        if out.len() >= limit {
            break;
        }
        *remaining = remaining.checked_sub(1).ok_or_else(|| {
            ToolError::ResourceExhausted("workspace walk budget exhausted; narrow the path".into())
        })?;
        let p = start.join(ent.file_name());
        let rel = p.strip_prefix(sb.root()).unwrap_or(Path::new(".."));
        if sb.resolve(&rel.to_string_lossy()).is_err() {
            continue;
        }
        let kind = ent.file_type()?;
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            grep_walk(&p, sb, re, file_glob, out, limit, remaining, depth + 1)?;
        } else {
            grep_file(&p, sb, re, file_glob, out, limit)?;
        }
    }
    Ok(())
}

fn grep_file(
    path: &Path,
    sb: &PathSandbox,
    re: &regex::Regex,
    file_glob: Option<&str>,
    out: &mut Vec<Value>,
    limit: usize,
) -> Result<(), ToolError> {
    if out.len() >= limit {
        return Ok(());
    }
    let rel = path
        .strip_prefix(sb.root())
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    if let Some(g) = file_glob {
        if !glob_match(g, &rel)
            && !glob_match(g, path.file_name().and_then(|s| s.to_str()).unwrap_or(""))
        {
            return Ok(());
        }
    }
    let file = match sb.open_file(path, false, false) {
        Ok(file) => file,
        Err(_) => return Ok(()),
    };
    let mut data = String::new();
    match file.take(8 * 1024 * 1024 + 1).read_to_string(&mut data) {
        Ok(_) => {}
        Err(_) => return Ok(()),
    }
    if data.len() > 8 * 1024 * 1024 {
        return Err(ToolError::ResourceExhausted(
            "Grep file exceeds 8 MiB; use Read or narrow the path".into(),
        ));
    }
    for (i, line) in data.lines().enumerate() {
        if out.len() >= limit {
            break;
        }
        if re.is_match(line) {
            out.push(json!({
                "path": rel,
                "line": i + 1,
                "text": line,
            }));
        }
    }
    Ok(())
}

/// Minimal glob: `*` segment wildcard, `**` any depth, `?` one char.
fn glob_match(pattern: &str, path: &str) -> bool {
    let pat: Vec<&str> = pattern.split('/').collect();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    glob_match_parts(&pat, &parts)
}

fn glob_match_parts(pat: &[&str], parts: &[&str]) -> bool {
    if pat.is_empty() {
        return parts.is_empty();
    }
    if pat[0] == "**" {
        if glob_match_parts(&pat[1..], parts) {
            return true;
        }
        if parts.is_empty() {
            return false;
        }
        return glob_match_parts(pat, &parts[1..]);
    }
    if parts.is_empty() {
        return false;
    }
    if segment_match(pat[0], parts[0]) {
        return glob_match_parts(&pat[1..], &parts[1..]);
    }
    false
}

fn segment_match(pat: &str, seg: &str) -> bool {
    let pb: Vec<char> = pat.chars().collect();
    let sb: Vec<char> = seg.chars().collect();
    fn rec(p: &[char], s: &[char]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        match p[0] {
            '*' => {
                if rec(&p[1..], s) {
                    return true;
                }
                if s.is_empty() {
                    return false;
                }
                rec(p, &s[1..])
            }
            '?' => !s.is_empty() && rec(&p[1..], &s[1..]),
            c => !s.is_empty() && s[0] == c && rec(&p[1..], &s[1..]),
        }
    }
    rec(&pb, &sb)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::PathSandbox;

    #[test]
    fn read_write_edit_roundtrip_and_ro_deny() {
        let dir = std::env::temp_dir().join(format!("krun-tools-h-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(DEFAULT_ADMITTED.iter().copied());
        call_tool(
            &reg,
            &sb,
            "Write",
            &json!({"file_path":"a.txt","content":"hi"}),
        )
        .unwrap();
        let out = call_tool(&reg, &sb, "Read", &json!({"file_path":"a.txt"})).unwrap();
        assert_eq!(out["content"], "hi");
        call_tool(
            &reg,
            &sb,
            "Edit",
            &json!({"file_path":"a.txt","old_string":"hi","new_string":"yo"}),
        )
        .unwrap();
        let out = call_tool(&reg, &sb, "Read", &json!({"file_path":"a.txt"})).unwrap();
        assert_eq!(out["content"], "yo");
        let ro = PathSandbox::new(&dir, true).unwrap();
        assert!(
            call_tool(
                &reg,
                &ro,
                "Write",
                &json!({"file_path":"b.txt","content":"x"}),
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_refuses_missing_parent() {
        let dir = std::env::temp_dir().join(format!("krun-tools-p-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Write", "create_directory"]);
        assert!(
            call_tool(
                &reg,
                &sb,
                "Write",
                &json!({"file_path":"sub/a.txt","content":"x"}),
            )
            .is_err()
        );
        call_tool(&reg, &sb, "create_directory", &json!({"path":"sub"})).unwrap();
        call_tool(
            &reg,
            &sb,
            "Write",
            &json!({"file_path":"sub/a.txt","content":"x"}),
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_rejects_shell_operators() {
        let dir = std::env::temp_dir().join(format!("krun-tools-b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Bash"]);
        assert!(call_tool(&reg, &sb, "Bash", &json!({"command":"echo hi && ls"})).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_rejects_shell_dash_c() {
        let dir = std::env::temp_dir().join(format!("krun-tools-bc2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Bash"]);
        for cmd in [
            "sh -c 'echo hi'",
            "bash -c echo",
            "bash -lc echo",
            "/bin/bash -c id",
            "zsh -c true",
            "dash -ec true",
        ] {
            let err = call_tool(&reg, &sb, "Bash", &json!({"command": cmd}));
            assert!(
                matches!(err, Err(ToolError::InvalidArgs(_))),
                "expected InvalidArgs for {cmd:?}, got {err:?}"
            );
        }
        // Non-shell -c must still be allowed (argument to the program).
        let allowed_cmd = if cfg!(windows) {
            "git -c color.ui=false --version"
        } else {
            "echo -c notshell"
        };
        let ok = call_tool(
            &reg,
            &sb,
            "Bash",
            &json!({"command": allowed_cmd, "timeout_ms": 5000}),
        );
        assert!(ok.is_ok(), "non-shell -c should be allowed: {ok:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_cancel_kills_sleep() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!("krun-tools-bc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Bash"]);
        let flag = Arc::new(AtomicBool::new(false));
        let flag_w = Arc::clone(&flag);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            flag_w.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        let sleep_cmd = if cfg!(windows) {
            "ping -n 30 127.0.0.1"
        } else {
            "sleep 30"
        };
        let err = call_tool_with_cancel(
            &reg,
            &sb,
            "Bash",
            &json!({"command": sleep_cmd, "timeout_ms": 60000}),
            Some(&|| flag.load(Ordering::SeqCst)),
        );
        assert!(
            matches!(err, Err(ToolError::Cancelled)),
            "expected Cancelled, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "cancel should not wait for sleep 30"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn not_admitted_rejected() {
        let dir = std::env::temp_dir().join(format!("krun-tools-a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Read"]);
        assert!(matches!(
            call_tool(&reg, &sb, "Write", &json!({"file_path":"x","content":"y"})),
            Err(ToolError::NotAdmitted(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_star() {
        assert!(glob_match("**/*.rs", "src/a.rs"));
        assert!(!glob_match("*.rs", "src/a.rs"));
    }

    #[test]
    fn write_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!("krun-tools-ow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Write"]);
        call_tool(
            &reg,
            &sb,
            "Write",
            &json!({"file_path":"a.txt","content":"one"}),
        )
        .unwrap();
        let err = call_tool(
            &reg,
            &sb,
            "Write",
            &json!({"file_path":"a.txt","content":"two"}),
        )
        .unwrap_err();
        assert!(err.to_string().contains("overwrite"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grep_limit_glob_and_case() {
        let dir = std::env::temp_dir().join(format!("krun-tools-g-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), "Hello\nhello\n").unwrap();
        fs::write(dir.join("sub/b.rs"), "hello rust\n").unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Grep"]);
        let hits = call_tool(
            &reg,
            &sb,
            "Grep",
            &json!({
                "pattern": "hello",
                "case_sensitive": false,
                "glob": "**/*.txt",
                "limit": 10
            }),
        )
        .unwrap();
        assert_eq!(hits["hits"].as_array().unwrap().len(), 2);
        let limited = call_tool(
            &reg,
            &sb,
            "Grep",
            &json!({"regexp":"hello","case_sensitive":true,"limit":1}),
        )
        .unwrap();
        assert_eq!(limited["hits"].as_array().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_path_and_limit() {
        let dir = std::env::temp_dir().join(format!("krun-tools-gl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("nested")).unwrap();
        fs::write(dir.join("a.txt"), "x").unwrap();
        fs::write(dir.join("nested/b.txt"), "y").unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Glob"]);
        let all = call_tool(&reg, &sb, "Glob", &json!({"pattern":"**/*.txt"})).unwrap();
        assert_eq!(all["matches"].as_array().unwrap().len(), 2);
        let nested = call_tool(
            &reg,
            &sb,
            "Glob",
            &json!({"pattern":"*.txt","path":"nested","limit":5}),
        )
        .unwrap();
        assert_eq!(nested["matches"].as_array().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_timeout_and_cwd() {
        let dir = std::env::temp_dir().join(format!("krun-tools-cwd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("here")).unwrap();
        fs::write(dir.join("here/marker"), "ok").unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["Bash"]);
        let cat_cmd = if cfg!(windows) {
            "findstr ok marker"
        } else {
            "cat marker"
        };
        let out = call_tool(
            &reg,
            &sb,
            "Bash",
            &json!({"command":cat_cmd,"cwd":"here","timeout_ms":5000}),
        )
        .unwrap();
        assert!(out["stdout"].as_str().unwrap().contains("ok"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_default_not_admitted_and_status_diff_log() {
        let dir = std::env::temp_dir().join(format!("krun-tools-git-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Init a tiny repo for read-only inspect.
        assert!(
            Command::new("git")
                .args(["init"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success()
        );
        let _ = Command::new("git")
            .args(["config", "user.email", "t@example.com"])
            .current_dir(&dir)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "t"])
            .current_dir(&dir)
            .status();
        fs::write(dir.join("f.txt"), "one\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "f.txt"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["commit", "-m", "c1"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success()
        );
        fs::write(dir.join("f.txt"), "two\n").unwrap();

        let sb = PathSandbox::new(&dir, false).unwrap();
        let defaults = ToolRegistry::new(DEFAULT_ADMITTED.iter().copied());
        assert!(matches!(
            call_tool(&defaults, &sb, "Git", &json!({"operation":"status"})),
            Err(ToolError::NotAdmitted(_))
        ));

        let reg = ToolRegistry::new(["Git"]);
        let st = call_tool(&reg, &sb, "Git", &json!({"operation":"status"})).unwrap();
        assert_eq!(st["operation"], "status");
        assert!(
            call_tool(
                &reg,
                &sb,
                "Git",
                &json!({"operation":"status","paths":["f.txt"]}),
            )
            .is_err(),
            "status must reject paths"
        );
        let diff = call_tool(
            &reg,
            &sb,
            "Git",
            &json!({"operation":"diff","paths":["f.txt"]}),
        )
        .unwrap();
        assert!(
            diff["stdout"].as_str().unwrap().contains("two")
                || diff["stdout"].as_str().unwrap().contains("f.txt")
                || diff["exit_code"].as_i64() == Some(0)
        );
        let log = call_tool(&reg, &sb, "Git", &json!({"operation":"log","limit":5})).unwrap();
        assert_eq!(log["operation"], "log");
        assert!(
            call_tool(&reg, &sb, "Git", &json!({"operation":"show"})).is_err(),
            "only status|diff|log"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_tree_move_copy_roundtrip() {
        let dir = std::env::temp_dir().join(format!("krun-tools-fs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.txt"), "src\n").unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new([
            "list_tree",
            "create_directory",
            "move_file",
            "copy_file",
            "Read",
        ]);
        let tree = call_tool(&reg, &sb, "list_tree", &json!({"path":"."})).unwrap();
        assert!(
            tree["entries"].as_array().is_some(),
            "list_tree entries: {tree}"
        );
        call_tool(&reg, &sb, "create_directory", &json!({"path":"sub"})).unwrap();
        call_tool(
            &reg,
            &sb,
            "copy_file",
            &json!({"from":"a.txt","to":"sub/b.txt"}),
        )
        .unwrap();
        call_tool(
            &reg,
            &sb,
            "move_file",
            &json!({"from":"sub/b.txt","to":"sub/c.txt"}),
        )
        .unwrap();
        let body = call_tool(&reg, &sb, "Read", &json!({"file_path":"sub/c.txt"})).unwrap();
        assert!(body["content"].as_str().unwrap().contains("src"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn admitting_snake_allows_pascal_alias() {
        let dir = std::env::temp_dir().join(format!("krun-tools-alias-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(["list_tree", "create_directory"]);
        call_tool(&reg, &sb, "ListTree", &json!({"path":"."})).unwrap();
        call_tool(&reg, &sb, "CreateDirectory", &json!({"path":"nested"})).unwrap();
        // Bash ↔ run_command
        let bash_reg = ToolRegistry::new(["Bash"]);
        assert!(bash_reg.ensure_admitted("run_command").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_builtin_names_have_descriptors_and_match_contract() {
        let doc: Value =
            serde_json::from_str(include_str!("../../../contracts/builtin-tools.json"))
                .unwrap();
        let names = doc["names"].as_array().expect("names array");
        let mut from_json: Vec<String> = names
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        from_json.sort();
        let mut from_rust: Vec<String> =
            ALL_BUILTIN_NAMES.iter().map(|s| (*s).to_string()).collect();
        from_rust.sort();
        assert_eq!(from_json, from_rust, "ALL_BUILTIN_NAMES drift vs contract");
        for n in ALL_BUILTIN_NAMES {
            assert!(
                tool_descriptor(n).is_some(),
                "missing tool_descriptor for {n}"
            );
        }
        // Every contract name is executable when fully admitted.
        let dir = std::env::temp_dir().join(format!("krun-tools-all-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        let reg = ToolRegistry::new(ALL_BUILTIN_NAMES.iter().copied());
        for n in ALL_BUILTIN_NAMES {
            // Unknown would be Err(Unknown); NotAdmitted must not happen.
            let err = call_tool(&reg, &sb, n, &json!({}));
            assert!(
                !matches!(err, Err(ToolError::NotAdmitted(_))),
                "{n} should be admitted: {err:?}"
            );
            assert!(
                !matches!(err, Err(ToolError::Unknown(_))),
                "{n} should be known: {err:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
