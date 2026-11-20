//! 生成到 workspace 里的文本资产：
//!
//! * `AGENTS.md` —— 角色指导模板，**显式声明"发现 ≠ 授权"**；
//! * `.woohaa3/canvas.md` —— `woohaa3-canvas` 命令参考；
//! * `.woohaa3/bin/woohaa3-canvas` —— 转发到 `woohaa3-cli canvas "$@"` 的 0755 shell wrapper；
//!   可选地把 `woohaa3-cli` 固定为绝对路径（见 [`render_canvas_wrapper_with_bin`]）。

use std::fmt::Write as _;

use crate::layout::WorkspaceLayout;
use crate::manifest::WorkspaceManifest;

/// 一个角色的指导文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleGuidance {
    /// 角色标识。
    pub role: &'static str,
    /// 一句话职责。
    pub headline: &'static str,
    /// 细节指导（多行）。
    pub body: &'static str,
}

/// 通用（未知角色）指导，同时也是所有角色共享的基线。
pub const GENERIC_ROLE_GUIDANCE: RoleGuidance = RoleGuidance {
    role: "worker",
    headline: "在受控 canvas workspace 中完成被授权的任务。",
    body: "\
- 只使用 manifest 中 `tool_scope` 明确授予的能力；scope 之外的资源必须向 owner 申请。\n\
- 中间草稿写入 `runs/<run_key>/drafts/`，待发布媒体写入 `runs/<run_key>/media-staging/`。\n\
- 需要与其他协作者交换文件时使用 `shared/`，不要越出 canvas 根目录。\n\
- 所有跨边界调用走 `.woohaa3/bin/woohaa3-canvas`，不要绕过 manifest。",
};

/// 按角色名取指导模板；未知角色回退到 [`GENERIC_ROLE_GUIDANCE`]。
pub fn role_guidance(role: &str) -> RoleGuidance {
    match role {
        "planner" => RoleGuidance {
            role: "planner",
            headline: "把目标拆解为可执行步骤，并把计划写入 drafts。",
            body: "\
- 先读 manifest 的 `tool_scope` 与 generation，再产出一份带步骤/依赖/验收标准的计划。\n\
- 计划文件写入 `runs/<run_key>/drafts/plan.md`，不要直接发布到 `shared/`。\n\
- 不要执行任何写入类 operation —— 计划阶段的 scope 通常只读。",
        },
        "worker" => GENERIC_ROLE_GUIDANCE,
        "reviewer" => RoleGuidance {
            role: "reviewer",
            headline: "独立复核产物，只报告发现，不修改被审对象。",
            body: "\
- 审查结论写入 `runs/<run_key>/drafts/review.md`，引用具体路径与行号。\n\
- 只读取被授权范围；不要为了验证而扩大 `tool_scope`。\n\
- 明确区分“缺少授权”与“实现错误”两类问题。",
        },
        "publisher" => RoleGuidance {
            role: "publisher",
            headline: "把通过审查的产物从 staging 发布出去。",
            body: "\
- 只发布 `runs/<run_key>/media-staging/` 中已通过审查的文件。\n\
- 发布是唯一允许跨出 drafts/staging 的阶段，但仍受 `tool_scope` 约束。\n\
- 每次发布都要在 drafts 留下可追溯记录。",
        },
        _ => GENERIC_ROLE_GUIDANCE,
    }
}

/// 渲染 `AGENTS.md`。
///
/// `role_guidance_override` 非空时完整替换模板 body（headline 仍取自角色模板）。
pub fn render_agents_md(
    manifest: &WorkspaceManifest,
    role_guidance_override: Option<&str>,
) -> String {
    let role = manifest.role.as_deref().unwrap_or("worker");
    let template = role_guidance(role);

    let mut scope = String::new();
    if manifest.tool_scope.is_empty() {
        scope.push_str("(empty — 未授予任何能力，所有工具都必须先申请)");
    } else {
        for item in &manifest.tool_scope {
            let _ = writeln!(scope, "- `{item}`");
        }
    }

    let body = role_guidance_override.unwrap_or(template.body);

    format!(
        "# Canvas Agent Guidance\n\n\
         > **发现 ≠ 授权（Discovery is not authorization）。**\n\
         > 在这个 workspace 里能“看到”某个工具、文件、socket 或能力，**不等于**已被授权使用它。\n\
         > 唯一有效的授权来源是 `.woohaa3/manifest.json` 中冻结的 `tool_scope`。任何 scope 之外的\n\
         > 资源都必须通过 owner 申请，绝不能凭“它就在那里”或“我能连上”来推断授权。\n\n\
         ## 冻结身份（只读）\n\n\
         | 字段 | 值 |\n\
         | --- | --- |\n\
         | owner | `{owner}` |\n\
         | canvas_id | `{canvas_id}` |\n\
         | request_id | `{request_id}` |\n\
         | run_key | `{run_key}` |\n\
         | prepared_hash | `{prepared_hash}` |\n\
         | generation | `{generation}` |\n\n\
         以上字段在 workspace 生命周期内不可变。若观察到与 `.woohaa3/manifest.json` 不一致的值，\n\
         应立即停止并通过 `woohaa3-canvas context` 重新确认，而不是就地修正。\n\n\
         ## 授权范围（tool_scope）\n\n\
         {scope}\n\
         ## 角色：{role}\n\n\
         {headline}\n\n\
         {body}\n\n\
         ## 目录约定\n\n\
         - `runs/<run_key>/drafts/`：中间草稿。\n\
         - `runs/<run_key>/media-staging/`：待发布媒体。\n\
         - `shared/`：跨协作者交换。\n\
         - `.woohaa3/bin/woohaa3-canvas`：唯一的 canvas 桥接入口（`woohaa3-cli canvas`）。\n",
        owner = manifest.owner,
        canvas_id = manifest.canvas_id,
        request_id = manifest.request_id,
        run_key = manifest.run_key,
        prepared_hash = manifest.prepared_hash,
        generation = manifest.generation,
        role = role,
        headline = template.headline,
        body = body,
    )
}

/// 渲染 `.woohaa3/canvas.md`（`woohaa3-canvas` 命令参考）。
pub fn render_canvas_md() -> String {
    "\
# `woohaa3-canvas` Command Reference

`.woohaa3/bin/woohaa3-canvas` 是本 workspace 唯一的 canvas 桥接入口；它把参数原样转发给
`woohaa3-cli canvas`，并注入指向本 turn socket / manifest 的环境变量。

## 用法

```sh
woohaa3-canvas <group> <action> [args...]
```

## `context`

查询当前 run 的冻结上下文（owner / canvas_id / request_id / generation / tool_scope）。

```sh
woohaa3-canvas context show
woohaa3-canvas context check --hash \"$WOOHAA3_PREPARED_HASH\"
```

## `resource`

按授权范围读写资源。

```sh
woohaa3-canvas resource read  <ref>
woohaa3-canvas resource write <ref> --file <path>
woohaa3-canvas resource list  <prefix>
```

## `operation`

执行受控操作。

```sh
woohaa3-canvas operation list
woohaa3-canvas operation call <name> [--arg k=v ...]
```

## 环境变量

wrapper 会注入以下变量：

| 变量 | 含义 |
| --- | --- |
| `WOOHAA3_WORKSPACE_ROOT` | canvas 根目录 |
| `WOOHAA3_MANIFEST` | `.woohaa3/manifest.json` 路径 |
| `WOOHAA3_TURN_SOCKET` | 本 turn 的 socket（可能为空） |
| `WOOHAA3_OWNER` / `WOOHAA3_CANVAS_ID` / `WOOHAA3_RUN_KEY` | 冻结身份 |
| `WOOHAA3_REQUEST_ID` / `WOOHAA3_GENERATION` / `WOOHAA3_PREPARED_HASH` | 请求与 generation |
| `WOOHAA3_TOOL_SCOPE` | 冒号分隔的授权范围 |

> 再次强调：**发现 ≠ 授权。** 命令存在不代表允许调用；请先核对 `tool_scope`。
"
    .to_owned()
}

/// 渲染 `.woohaa3/bin/woohaa3-canvas`。
///
/// 向后兼容入口：等价于 [`render_canvas_wrapper_with_bin`] 传入 `cli_bin = None`，
/// 末行保持 `exec woohaa3-cli canvas "$@"`（依赖 `PATH` 解析）。
pub fn render_canvas_wrapper(layout: &WorkspaceLayout, manifest: &WorkspaceManifest) -> String {
    render_canvas_wrapper_with_bin(layout, manifest, None)
}

/// 渲染 `.woohaa3/bin/woohaa3-canvas`，并可选地固定 `woohaa3-cli` 二进制路径。
///
/// * `cli_bin` 为 `Some(bin)` 且 `bin.trim()` 非空时，末行生成
///   `exec <sh_quote(bin)> canvas "$@"`，从而不依赖 `PATH` 与具体安装位置；
/// * `None` 或空白串时回退为 `exec woohaa3-cli canvas "$@"`。
///
/// 所有环境变量导出（`WOOHAA3_MANIFEST` / `WOOHAA3_WORKSPACE_ROOT` /
/// `WOOHAA3_TURN_SOCKET` 等）与旧版本完全一致。
pub fn render_canvas_wrapper_with_bin(
    layout: &WorkspaceLayout,
    manifest: &WorkspaceManifest,
    cli_bin: Option<&str>,
) -> String {
    let manifest_path = layout.manifest_path();
    let scope = manifest.tool_scope.join(":");
    let turn_socket = manifest.turn_socket.as_deref().unwrap_or("");

    let mut out = String::new();
    out.push_str("#!/bin/sh\n");
    out.push_str("# ---------------------------------------------------------------------------\n");
    out.push_str("# Generated by woohaa3-workspace (prepare_run_workspace). Do not edit.\n");
    out.push_str("# Bridges this canvas turn to `woohaa3-cli canvas`.\n");
    out.push_str("# ---------------------------------------------------------------------------\n");
    out.push_str("set -eu\n\n");
    let _ = writeln!(
        out,
        "export WOOHAA3_WORKSPACE_ROOT={}",
        sh_quote(&layout.canvas_root().to_string_lossy())
    );
    let _ = writeln!(
        out,
        "export WOOHAA3_MANIFEST={}",
        sh_quote(&manifest_path.to_string_lossy())
    );
    let _ = writeln!(out, "export WOOHAA3_TURN_SOCKET={}", sh_quote(turn_socket));
    let _ = writeln!(out, "export WOOHAA3_OWNER={}", sh_quote(&manifest.owner));
    let _ = writeln!(
        out,
        "export WOOHAA3_CANVAS_ID={}",
        sh_quote(&manifest.canvas_id)
    );
    let _ = writeln!(
        out,
        "export WOOHAA3_RUN_KEY={}",
        sh_quote(&manifest.run_key)
    );
    let _ = writeln!(
        out,
        "export WOOHAA3_REQUEST_ID={}",
        sh_quote(&manifest.request_id)
    );
    let _ = writeln!(
        out,
        "export WOOHAA3_GENERATION={}",
        sh_quote(&manifest.generation.to_string())
    );
    let _ = writeln!(
        out,
        "export WOOHAA3_PREPARED_HASH={}",
        sh_quote(&manifest.prepared_hash)
    );
    let _ = writeln!(out, "export WOOHAA3_TOOL_SCOPE={}", sh_quote(&scope));
    out.push('\n');
    match cli_bin.filter(|bin| !bin.trim().is_empty()) {
        Some(bin) => {
            let _ = writeln!(out, "exec {} canvas \"$@\"", sh_quote(bin));
        }
        None => out.push_str("exec woohaa3-cli canvas \"$@\"\n"),
    }
    out
}

/// POSIX shell 单引号转义。
pub fn sh_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    quoted
}

/// 渲染 Windows `.woohaa3/bin/woohaa3-canvas.cmd` batch wrapper。
///
/// * 注入与 Unix wrapper 完全一致的全部 `WOOHAA3_*` 环境变量，并对 `%` / `"` / 换行符做安全转义；
/// * `cli_bin` 为 `Some(bin)` 且非空白时固定指向 `"<bin>" canvas %*`，否则回退 `"woohaa3-cli" canvas %*`。
pub fn render_canvas_cmd_wrapper(
    layout: &WorkspaceLayout,
    manifest: &WorkspaceManifest,
    cli_bin: Option<&str>,
) -> String {
    let manifest_path = layout.manifest_path();
    let scope = manifest.tool_scope.join(":");
    let turn_socket = manifest.turn_socket.as_deref().unwrap_or("");
    let generation = manifest.generation.to_string();

    let mut out = String::new();
    out.push_str("@echo off\r\n");
    out.push_str("rem ---------------------------------------------------------------------------\r\n");
    out.push_str("rem Generated by woohaa3-workspace (prepare_run_workspace). Do not edit.\r\n");
    out.push_str("rem Bridges this canvas turn to `woohaa3-cli canvas`.\r\n");
    out.push_str("rem ---------------------------------------------------------------------------\r\n");
    out.push_str("setlocal\r\n\r\n");

    let env_pairs = [
        (
            "WOOHAA3_WORKSPACE_ROOT",
            layout.canvas_root().to_string_lossy().into_owned(),
        ),
        (
            "WOOHAA3_MANIFEST",
            manifest_path.to_string_lossy().into_owned(),
        ),
        ("WOOHAA3_TURN_SOCKET", turn_socket.to_owned()),
        ("WOOHAA3_OWNER", manifest.owner.clone()),
        ("WOOHAA3_CANVAS_ID", manifest.canvas_id.clone()),
        ("WOOHAA3_RUN_KEY", manifest.run_key.clone()),
        ("WOOHAA3_REQUEST_ID", manifest.request_id.clone()),
        ("WOOHAA3_GENERATION", generation),
        ("WOOHAA3_PREPARED_HASH", manifest.prepared_hash.clone()),
        ("WOOHAA3_TOOL_SCOPE", scope),
    ];

    for (name, value) in env_pairs {
        let _ = write!(out, "set \"{name}={}\"\r\n", cmd_escape_value(&value));
    }
    out.push_str("\r\n");

    let target_bin = cli_bin
        .filter(|bin| !bin.trim().is_empty())
        .unwrap_or("woohaa3-cli");
    let _ = write!(out, "\"{}\" canvas %*\r\n", cmd_escape_value(target_bin));
    out
}

/// Windows `cmd.exe` 双引号值转义（用于 `set "VAR=..."` 与 `"<bin>"`）：
/// * `%` 转义为 `%%`，避免环境变量/参数意外展开；
/// * `"` 转义为 `""`，保持双引号配对不被截断；
/// * 剔除 `\r` / `\n`，防止多行命令注入。
pub fn cmd_escape_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '%' => escaped.push_str("%%"),
            '"' => escaped.push_str("\"\""),
            '\r' | '\n' => {}
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::MANIFEST_SCHEMA_VERSION;

    fn manifest(role: Option<&str>) -> WorkspaceManifest {
        WorkspaceManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            owner: "acct_1".into(),
            canvas_id: "cv_1".into(),
            request_id: "req_1".into(),
            run_key: "run_1".into(),
            prepared_hash: "sha256:deadbeef".into(),
            tool_scope: vec!["canvas.read".into(), "canvas.write:drafts".into()],
            generation: 3,
            role: role.map(str::to_owned),
            turn_socket: Some("/tmp/turn.sock".into()),
            created_at_unix_ms: 1,
            cli_version: "0.1.0".into(),
        }
    }

    #[test]
    fn agents_md_states_discovery_is_not_authorization() {
        let text = render_agents_md(&manifest(Some("worker")), None);
        assert!(text.contains("发现 ≠ 授权"));
        assert!(text.contains("Discovery is not authorization"));
        assert!(text.contains("tool_scope"));
        assert!(text.contains("sha256:deadbeef"));
        assert!(text.contains("canvas.read"));
        assert!(text.contains("runs/<run_key>/drafts/"));
    }

    #[test]
    fn agents_md_uses_role_template_and_override() {
        let planner = render_agents_md(&manifest(Some("planner")), None);
        assert!(planner.contains("角色：planner"));
        assert!(planner.contains("plan.md"));

        let overridden = render_agents_md(&manifest(Some("worker")), Some("CUSTOM BODY"));
        assert!(overridden.contains("CUSTOM BODY"));

        let unknown = render_agents_md(&manifest(Some("mystery")), None);
        assert!(unknown.contains("角色：mystery"));
    }

    #[test]
    fn canvas_md_documents_groups() {
        let text = render_canvas_md();
        for needle in [
            "context",
            "resource",
            "operation",
            "tool_scope",
            "发现 ≠ 授权",
        ] {
            assert!(text.contains(needle), "missing {needle}");
        }
    }

    #[test]
    fn wrapper_exports_env_and_execs_cli() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let text = render_canvas_wrapper(&layout, &manifest(Some("worker")));
        assert!(text.starts_with("#!/bin/sh\n"));
        assert!(text.contains("exec woohaa3-cli canvas \"$@\""));
        assert!(text.contains("WOOHAA3_MANIFEST='/ws/acct_1/cv_1/.woohaa3/manifest.json'"));
        assert!(text.contains("WOOHAA3_TURN_SOCKET='/tmp/turn.sock'"));
        assert!(text.contains("WOOHAA3_TOOL_SCOPE='canvas.read:canvas.write:drafts'"));
    }

    #[test]
    fn wrapper_with_bin_pins_absolute_path_and_keeps_env_exports() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let text = render_canvas_wrapper_with_bin(
            &layout,
            &manifest(Some("worker")),
            Some("/opt/woohaa3/bin/woohaa3-cli"),
        );
        assert!(
            text.contains("exec '/opt/woohaa3/bin/woohaa3-cli' canvas \"$@\""),
            "{text}"
        );
        assert!(!text.contains("exec woohaa3-cli canvas"));
        // 环境变量导出保持不变。
        assert!(text.contains("WOOHAA3_MANIFEST='/ws/acct_1/cv_1/.woohaa3/manifest.json'"));
        assert!(text.contains("WOOHAA3_WORKSPACE_ROOT='/ws/acct_1/cv_1'"));
        assert!(text.contains("WOOHAA3_TURN_SOCKET='/tmp/turn.sock'"));
        assert!(text.contains("WOOHAA3_TOOL_SCOPE='canvas.read:canvas.write:drafts'"));
        assert!(text.ends_with("exec '/opt/woohaa3/bin/woohaa3-cli' canvas \"$@\"\n"));
    }

    #[test]
    fn wrapper_with_bin_quotes_paths_containing_spaces() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let text = render_canvas_wrapper_with_bin(
            &layout,
            &manifest(Some("worker")),
            Some("/tmp/my dir/woohaa3-cli"),
        );
        assert!(
            text.contains("exec '/tmp/my dir/woohaa3-cli' canvas \"$@\""),
            "{text}"
        );
        assert!(text.contains("WOOHAA3_MANIFEST="));
    }

    #[test]
    fn wrapper_with_bin_falls_back_for_none_and_blank() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        for cli_bin in [None, Some(""), Some("   ")] {
            let text = render_canvas_wrapper_with_bin(&layout, &manifest(Some("worker")), cli_bin);
            assert!(
                text.contains("exec woohaa3-cli canvas \"$@\"\n"),
                "cli_bin={cli_bin:?} -> {text}"
            );
        }
    }

    #[test]
    fn wrapper_with_bin_escapes_embedded_single_quotes() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let text = render_canvas_wrapper_with_bin(
            &layout,
            &manifest(Some("worker")),
            Some("/tmp/it's/woohaa3-cli"),
        );
        assert!(
            text.contains("exec '/tmp/it'\\''s/woohaa3-cli' canvas \"$@\""),
            "{text}"
        );
    }

    #[test]
    fn sh_quote_escapes_embedded_single_quotes() {
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
        assert_eq!(sh_quote("plain"), "'plain'");
    }

    #[test]
    fn cmd_wrapper_sets_all_env_vars_and_forwards_args() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let text = render_canvas_cmd_wrapper(&layout, &manifest(Some("worker")), None);
        assert!(text.starts_with("@echo off\r\n"));
        assert!(text.contains("setlocal\r\n"));
        assert!(text.contains("set \"WOOHAA3_WORKSPACE_ROOT=/ws/acct_1/cv_1\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_MANIFEST=/ws/acct_1/cv_1/.woohaa3/manifest.json\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_TURN_SOCKET=/tmp/turn.sock\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_OWNER=acct_1\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_CANVAS_ID=cv_1\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_RUN_KEY=run_1\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_REQUEST_ID=req_1\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_GENERATION=3\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_PREPARED_HASH=sha256:deadbeef\"\r\n"));
        assert!(text.contains("set \"WOOHAA3_TOOL_SCOPE=canvas.read:canvas.write:drafts\"\r\n"));
        assert!(text.ends_with("\"woohaa3-cli\" canvas %*\r\n"));
    }

    #[test]
    fn cmd_wrapper_pins_cli_bin_and_escapes_percent_and_quotes() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        let mut m = manifest(Some("worker"));
        m.turn_socket = Some(r"\\.\pipe\woohaa3-%USER%-turn".into());
        let text = render_canvas_cmd_wrapper(
            &layout,
            &m,
            Some(r"C:\Program Files\Woohaa3\woohaa3-cli.exe"),
        );
        assert!(text.contains(r#"set "WOOHAA3_TURN_SOCKET=\\.\pipe\woohaa3-%%USER%%-turn""#));
        assert!(text.ends_with("\"C:\\Program Files\\Woohaa3\\woohaa3-cli.exe\" canvas %*\r\n"));
        assert_eq!(cmd_escape_value("a%PATH%\"b\r\nc"), "a%%PATH%%\"\"bc");
    }

    #[test]
    fn cmd_wrapper_falls_back_for_blank_cli_bin() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_1").unwrap();
        for cli_bin in [None, Some(""), Some("   ")] {
            let text = render_canvas_cmd_wrapper(&layout, &manifest(Some("worker")), cli_bin);
            assert!(
                text.ends_with("\"woohaa3-cli\" canvas %*\r\n"),
                "cli_bin={cli_bin:?} -> {text}"
            );
        }
    }
}
