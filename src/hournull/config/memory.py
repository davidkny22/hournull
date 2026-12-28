# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Validate scope sizes in an isolated, in-memory DuckDB instance."""

from collections.abc import Mapping

from .schema import Scope


def check_sizes(scopes: Mapping[str, Scope], errors: list[str]) -> None:
    """Add an error for each memory or spill size that DuckDB does not accept."""
    if not scopes:
        return
    import duckdb

    with duckdb.connect() as connection:
        connection.execute("SET TimeZone='UTC'")
        for name, scope in scopes.items():
            for key, size, setting in (
                ("max_memory", scope.max_memory, "memory_limit"),
                ("max_spill", scope.max_spill, "max_temp_directory_size"),
            ):
                try:
                    count = connection.execute("SELECT parse_formatted_bytes(?)", [size]).fetchone()
                    valid = count is not None and count[0] > 0
                    if valid:
                        connection.execute(f"SET {setting} = ?", [size])
                        connection.execute(f"RESET {setting}")
                except duckdb.Error:
                    valid = False
                if not valid:
                    errors.append(
                        f"scopes.{name}.{key} must be a positive "
                        "size that DuckDB accepts, such as 2GB."
                    )
