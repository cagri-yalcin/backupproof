"""What a check produces."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Level(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    why: str
    fix: str


RULES = {
    r.code: r
    for r in (
        Rule(
            "BP01", "The backup cannot be read to its end",
            "Everything after the damaged place is lost in a restore.",
            "Make a new backup now. Write to a temporary name and rename it only when the "
            "backup program ended with exit code 0; check the free space of the target.",
        ),
        Rule(
            "BP02", "The backup is empty",
            "The job ran and saved nothing.",
            "Check the path and the rights of the backup job, and that it stops on errors "
            "(in a shell script: set -euo pipefail).",
        ),
        Rule(
            "BP03", "The backup is too old",
            "Everything newer than this copy would be lost.",
            "Check whether the job still runs, and let somebody know when it does not.",
        ),
        Rule(
            "BP04", "The backup is much smaller than the ones before it",
            "A sudden drop usually means that a folder, a table or a disk was missing.",
            "Compare the list of files with an earlier backup before the earlier ones are deleted.",
        ),
        Rule(
            "BP05", "The database dump is not finished",
            "The dump program writes a last line when it is done, and that line is missing. "
            "The tables that come last are cut off or absent.",
            "Make a new dump and check the exit code of the dump program itself. In a pipe "
            "such as 'pg_dump | gzip' the shell reports only gzip unless pipefail is set.",
        ),
        Rule(
            "BP06", "A SQLite database in the backup is damaged",
            "SQLite itself reports the damage; queries on it will fail or give wrong answers.",
            "Do not copy a database file while a program uses it. Use "
            "sqlite3 app.db \".backup copy.db\" and save that copy.",
        ),
        Rule(
            "BP07", "The archive would write outside its folder",
            "A name such as ../../etc/cron.d/x overwrites files of the machine that restores it. "
            "Backup programs do not write such names by themselves.",
            "Find out who made this archive. Do not unpack it with old tools or as root.",
        ),
        Rule(
            "BP08", "Something that has to be in the backup is missing",
            "It cannot be restored from here.",
            "Add it to the backup job and make a new backup.",
        ),
        Rule(
            "BP09", "Files do not hold what their names say",
            "When documents, pictures and texts turn into unreadable data at the same time, "
            "ransomware has usually encrypted them before the backup was made.",
            "Do not overwrite older backups. Look at the files on the live machine, and keep the "
            "last copy in which they were readable.",
        ),
        Rule(
            "BP10", "The same file as the backup before",
            "Byte for byte equal: the job may be copying an old file again and again.",
            "Check that the step that creates the backup runs before the step that copies it.",
        ),
        Rule(
            "BP11", "A file in the backup differs from the original",
            "The content changed on its way into the backup.",
            "Make a new backup. If it happens again, check the disk and the memory.",
        ),
        Rule(
            "BP12", "The dump could not be restored without errors",
            "It was loaded into an empty database, and the database reported errors.",
            "Read the first error; the later ones often follow from it.",
        ),
        Rule(
            "BP13", "The dump needs users that are not in it",
            "Users and roles belong to the server, not to one database, so a dump does not hold "
            "them. On a new server the owners and rights would be missing.",
            "Save them too: pg_dumpall --globals-only",
        ),
        Rule(
            "BP14",
            "The dump gives commands to the program that restores it",
            "A line such as '\\! command' in a dump runs a program on the machine where psql reads "
            "it (CVE-2025-8714). It was switched off here; a plain psql would obey.",
            "Do not restore this dump. Find out where it comes from and who could change it.",
        ),
    )
}  # fmt: skip


@dataclass(frozen=True)
class Finding:
    code: str
    level: Level
    evidence: str

    @property
    def rule(self) -> Rule:
        return RULES[self.code]


@dataclass
class Report:
    path: str
    kind: str = "unknown"
    files: int = 0
    size: int = 0  # bytes read back, unpacked
    findings: list[Finding] = field(default_factory=list)
    done: list[str] = field(default_factory=list)
    #: What could not be checked. A report with an entry here never says "fine".
    unchecked: list[str] = field(default_factory=list)
    #: What the reader should know, without a judgement.
    notes: list[str] = field(default_factory=list)

    def add(self, code: str, level: Level, evidence: str) -> None:
        self.findings.append(Finding(code, level, evidence))

    @property
    def worst(self) -> Level | None:
        return max((f.level for f in self.findings), default=None)
