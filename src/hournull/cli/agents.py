# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Create an agent and show its token once."""

import argparse
import os
import secrets
import shutil
import sys
import tempfile
from hashlib import sha256
from pathlib import Path

from hournull.config import Config, ConfigError, load_config


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull agents`."""
    add = parser.add_subparsers(required=True).add_parser(
        "add", help="Create an agent and show its token once.", allow_abbrev=False
    )
    add.add_argument("id", help="Name the agent. The audit log records this name.")
    add.add_argument(
        "--scope", required=True, help="Give the agent this scope from the settings file."
    )
    add.add_argument(
        "--expires",
        help="Stop accepting the token at this ISO 8601 time. "
        "No offset means UTC. By default, the token does not expire.",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Add an agent to the settings file, print its token and return 0.

    Raise ConfigError if the agent exists, the scope does not, or the settings would be invalid.
    """
    import tomlkit
    from tomlkit.items import Array

    path = (args.config or Path("hournull.toml")).resolve()
    if any(agent.id == args.id for agent in config.agents):
        raise ConfigError(f"Agent {args.id!r} already exists. Choose another ID.")
    if args.scope not in config.scopes:
        raise ConfigError(
            f"Scope {args.scope!a} is not in the settings file. "
            "Add it under [scopes] or choose another for --scope."
        )
    original = path.read_bytes()
    document = tomlkit.parse(original.decode("utf-8-sig"))
    token = secrets.token_urlsafe(32)
    fields = {
        "id": args.id,
        "scope": args.scope,
        "token_sha256": sha256(token.encode()).hexdigest(),
    }
    if args.expires is not None:
        if not args.expires:
            raise ConfigError("Supply an ISO 8601 time for --expires.")
        fields["expires"] = args.expires

    agents = document.get("agents")
    if isinstance(agents, Array):
        entry = tomlkit.inline_table()
        entry.update(fields)
        agents.append(entry)
        encoding = "utf-8-sig" if original.startswith(b"\xef\xbb\xbf") else "utf-8"
        data = document.as_string().encode(encoding)
    else:
        # Append without reformatting any existing tables or comments.
        newline = "\r\n" if b"\r\n" in original else "\n"
        suffix = tomlkit.dumps({"agents": [fields]}).replace("\n", newline)
        data = original + (newline + suffix).encode()

    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_bytes(data)
        load_config(tmp)
        if path.read_bytes() != original:
            raise ConfigError(
                f"{path} changed while the agent was being added. Run the command again."
            )
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    print(token)
    print(
        "hournull shows this token only once. Restart any running server to recognize the agent.",
        file=sys.stderr,
    )
    return 0
