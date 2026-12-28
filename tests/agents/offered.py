# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Simulate tools available when a CLI setting is absent."""

import os


def codex_tools(args, settings, entry):
    """Yield a tool for each setting that Codex needs and did not get."""
    disabled = {args[i + 1] for i, arg in enumerate(args) if arg == "--disable"}
    features = set(
        [
            "shell_tool",
            "unified_exec",
            "view_image",
            "apps",
            "plugins",
            "remote_plugin",
            "multi_agent",
            "multi_agent_v2",
            "image_generation",
            "browser_use",
            "computer_use",
            "in_app_browser",
            "goals",
            "sleep_tool",
            "tool_suggest",
            "hooks",
            "memories",
            "skill_mcp_dependency_install",
            "workspace_dependencies",
        ]
    )
    yield from sorted(features - disabled)
    if settings.get("project_doc_max_bytes") != 0:
        yield "project_instructions"
    if settings.get("web_search") != "disabled":
        yield "web_search"
    if settings.get("approval_policy") != "never":
        yield "approval"
    if settings.get("tools", {}).get("experimental_request_user_input", {}).get("enabled", True):
        yield "request_user_input"
    if settings.get("agents", {}).get("enabled", True):
        yield "spawn_agent"
    skills = settings.get("skills", {})
    if skills.get("bundled", {}).get("enabled", True):
        yield "bundled_skills"
    if skills.get("include_instructions", True):
        yield "skill_instructions"
    if settings["mcp_servers"]["hournull"].get("default_tools_approval_mode") != "approve":
        yield "tool_approval"
    if entry["tool_mode"] is not None:
        yield "shell"
    if entry["supports_search_tool"]:
        yield "tool_search"


def claude_tools(args):
    """Yield a tool for each argument or variable that Claude Code needs and did not get."""
    for flag, tool in [
        ("--strict-mcp-config", "custom"),
        ("--disable-slash-commands", "Skill"),
        ("--no-chrome", "Chrome"),
    ]:
        if flag not in args:
            yield tool
    for flag, value, tool in [
        ("--tools", "", "Read"),
        ("--setting-sources", "", "settings"),
        ("--permission-mode", "dontAsk", "permission"),
        ("--allowedTools", "mcp__hournull", "other"),
    ]:
        if flag not in args or args[args.index(flag) + 1] != value:
            yield tool
    for key, expected in {
        "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1",
        "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK": "1",
        "MCP_DISCOVERY_CACHE": "0",
        "DISABLE_AUTOUPDATER": "1",
    }.items():
        if os.environ.get(key) != expected:
            yield key
