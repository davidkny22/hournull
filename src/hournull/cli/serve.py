# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serve scoped security logs over MCP."""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from hournull.cli import CommandError
from hournull.config import Config, ConfigError


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull serve`."""
    transport = parser.add_mutually_exclusive_group(required=True)
    transport.add_argument(
        "--stdio",
        action="store_true",
        help="Serve the agent named by --agent over standard input and output.",
    )
    transport.add_argument(
        "--http",
        action="store_true",
        help="Serve agents over HTTP at /mcp on server.http_bind (default 127.0.0.1:8740).",
    )
    parser.add_argument("--agent", help="Use this configured agent on stdio.")
    parser.add_argument(
        "--variant",
        default="clean",
        help="Serve the original logs (clean) or a copy with prompt injections, such as "
        "poison-data_leak. The default is clean.",
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        help="Serve only the store files listed in this JSON file. By default, serve all "
        "visible files on the original logs and the saved snapshot on a copy with injections.",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Serve the logs until the client disconnects or the process stops, and return 0.

    Raise ConfigError for settings that cannot be used and CommandError if the store cannot be
    opened.
    """
    if args.stdio != (args.agent is not None):
        raise ConfigError("Use --stdio with --agent or --http without --agent.")
    from hournull.server import open_backend
    from hournull.server.dispatch import Principal, build_server
    from hournull.server.logins import verifier
    from hournull.server.transport import http, stdio

    local = None
    if args.stdio:
        agent = next((a for a in config.agents if a.id == args.agent), None)
        if not agent:
            raise ConfigError(
                f"Agent {args.agent!a} is not in the settings file. "
                "Add it with hournull agents add or choose another for --agent."
            )
        local = Principal(agent.id, agent.scope, "stdio", "127.0.0.1")
    auth = verifier(config) if args.http else None
    try:
        reader, capabilities = open_backend(config, args.config, args.variant, args.snapshot)
        server = build_server(config, reader, capabilities, local, args.variant)
    except ConfigError:
        raise
    except PermissionError:
        logging.getLogger(__name__).exception("Cannot open the read-only store.")
        raise CommandError(
            f"Cannot open the store in {config.store.path}. Check that you can read its .parquet "
            "files and that they are read-only."
        ) from None
    except Exception:
        logging.getLogger(__name__).exception("Cannot open the read-only store.")
        raise CommandError(
            "Cannot open the store. Check --snapshot, --variant and store.path."
        ) from None
    for name, scope in config.scopes.items():
        if scope.raise_claude_code_limit:
            print(
                f"Scope {name} asks Claude Code to accept {scope.max_bytes} characters. "
                "Codex CLI still cuts results at its own tool_output_token_limit.",
                file=sys.stderr,
            )
    if args.http:
        if auth is None:
            raise ConfigError("Check auth.mode. A token verifier is required.")
        http(server, config, auth)
    else:
        asyncio.run(stdio(server))
    return 0
