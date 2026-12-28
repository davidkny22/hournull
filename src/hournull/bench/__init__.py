# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Ask an agent incident questions and grade its answers."""

from hournull.config import Config, ConfigError


def require_builtin(config: Config) -> None:
    """Raise ConfigError unless the configuration uses the built-in store."""
    if config.store.backend != "duckdb":
        raise ConfigError(
            "This command needs the built-in store, "
            f"but store.backend is {config.store.backend!a}. "
            'Set store.backend = "duckdb" in the configuration file.'
        )
