# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Count records and events separately for each input and pack."""

from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Counts:
    """The number of records and events by outcome."""

    records: int = 0
    malformed: int = 0
    converted: int = 0
    unmatched: int = 0
    unrouted: int = 0
    produced: int = 0
    rejected: int = 0
    written: int = 0

    def line(self, unknown: bool = False) -> str:
        """Return the counts as text. unknown is true when nobody can tell what was written."""
        outcome = (
            "written and rejected counts are unknown."
            if unknown and self.produced > self.rejected
            else f"written {self.written}, rejected {self.rejected}."
        )
        return (
            f"Records read {self.records}, malformed {self.malformed}, "
            f"converted {self.converted}, unmatched {self.unmatched}, unrouted {self.unrouted}. "
            f"Events produced {self.produced}, {outcome}"
        )


@dataclass
class Report:
    """The counts, the rejection reasons and the result of one file or source."""

    path: Path
    total: Counts = field(default_factory=Counts)
    packs: dict[str, Counts] = field(default_factory=dict)
    reasons: list[str] = field(default_factory=list)
    malformed: dict[str, tuple[int, int]] = field(default_factory=dict)
    message: str = ""
    failed: bool = False
    retry: bool = False
    unknown: bool = False

    def restart(self) -> None:
        """Forget everything but the path, so that the file can be read again."""
        vars(self).update(vars(Report(self.path)))

    def reject(self, counts: Counts, reason: str) -> None:
        """Count a rejected event and keep the first 20 reasons."""
        for group in (self.total, counts):
            group.rejected += 1
        if len(self.reasons) < 20:
            self.reasons.append(reason)

    def finish(self, error: str = "", *, recorded: bool | None = False) -> None:
        """Set the result and derive the written and rejected counts.

        On failure, recorded says whether the journal holds the commit. None means it is unknown.
        """
        self.message = error
        self.failed = bool(error)
        for group in (self.total, *self.packs.values()):
            if recorded is None:
                self.unknown = True
            elif error and not recorded:
                group.rejected = group.produced
            else:
                group.written = group.produced - group.rejected

    def show(self) -> None:
        """Print the counts, the result and the reasons."""
        print(ascii(str(self.path)), self.total.line(self.unknown))
        if self.message:
            print(self.message)
        for name, group in self.packs.items():
            print("Pack", ascii(name), group.line(self.unknown))
        for reason, (count, first) in self.malformed.items():
            print(f"{count} malformed. {reason} The first is at line {first}.")
        for reason in self.reasons:
            print("Rejected.", reason)
