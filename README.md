# 🗄️ BackupProof

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/backupproof/tests.yml?branch=main&label=tests&logo=github)](https://github.com/cagri-yalcin/backupproof/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-0-success)
![license](https://img.shields.io/badge/license-MIT-blue)

**Reads a backup back and says whether it could be restored**, before the day you need it.
It finds archives that were cut off, database dumps that stopped half way, copies that are old,
empty or suddenly small, and folders that ransomware encrypted before the backup was made.

![gzip says both files are fine; BackupProof finds encrypted documents in one and an unfinished database dump in the other](docs/demo.png)

*Both files pass `gzip -t`. One holds 33 encrypted documents, the other a database dump that ends in the middle
of a table. The data is made up.*

## Use it

```bash
pip install git+https://github.com/cagri-yalcin/backupproof@v0.1.0

backupproof check /backups --max-age 26h         # a folder: the newest file of every series
backupproof check site.tar.gz --expect "*.jpg" --expect wp-config.php
backupproof check shop.sql.gz --expect orders    # a table that has to be there
```

Run it after the backup job, and let the exit code raise the alarm:

| Exit code | Meaning |
|---:|---|
| 0 | read to the last byte, nothing found |
| 1 | a problem of level `--fail-on` or worse (default: high) |
| 2 | wrong usage, or **something could not be checked**: never reported as fine |

`--format json` is for other programs. Nothing from an archive is written to a place the archive
chooses, and names from it cannot steer the terminal.

### The real proof: restore it

```bash
export BACKUPPROOF_RESTORE=postgresql://user:password@localhost/postgres
backupproof check shop.sql.gz
#   checked   restored into an empty database: 4 tables, 801 rows
```

The dump is loaded into a new database on that server, the rows of every table are counted and
compared, and the database is dropped. A dump may contain anything its author wanted, so use a
server that holds nothing else, and a user who is no superuser. Two traps are closed:

- A line `\! command` in a dump makes psql run a program on *your* machine
  ([CVE-2025-8714](https://www.postgresql.org/support/security/CVE-2025-8714/)). BackupProof
  switches such commands off and reports the attempt. A test first shows that plain psql obeys.
- A dump made with `pg_dump -C -c` begins with `DROP DATABASE`. Such a dump is not loaded.

### Is it the same as the original?

```bash
backupproof manifest /srv/data > data.sha256              # same format as sha256sum
backupproof check data.tar --manifest data.sha256         # later, anywhere
backupproof check data.tar.gz --compare /srv/data         # against the live files, now
```

`--compare` knows that life goes on: a file edited or created after the backup is counted and
not reported.

## What it finds

| | | Up to |
|---|---|---|
| BP01 | An archive that cannot be read to its end | critical |
| BP02 | Nothing in it, only zeros, or tables without a row | critical |
| BP03 | Older than `--max-age` | high |
| BP04 | Less than half the size of the ones before it | high |
| BP05 | A dump of PostgreSQL, MySQL, MariaDB or SQLite without its last line, or an error message saved as a dump | critical |
| BP06 | A damaged SQLite database inside | critical |
| BP07 | Names that lead outside the folder (`../../etc/cron.d/x`) | high |
| BP08 | Something expected is missing | critical |
| BP09 | Files that do not hold what their names say, as after ransomware | critical |
| BP10 | Byte for byte the same file as the backup before | low |
| BP11 | Files that differ from the original | critical |
| BP12 | Errors while restoring, or rows that got lost | high |
| BP13 | Owners that the dump does not contain (`pg_dump` never does) | medium |
| BP14 | Commands for the program that restores the dump | critical |

`backupproof rules` explains each one and how to fix it.

## How well does it work?

[`scripts/damage.py`](scripts/damage.py) damages real archives at random places, restores each one
with GNU tar or unzip, and compares the result with the original files. Only then it asks who noticed.

| Archive | Damage | Something was lost | noticed by | | with `--manifest` | false warnings |
|---|---|---:|---|---:|---:|---:|
| .tar | cut off | 299 of 300 | `tar -tf` 276 | BackupProof 299 | 299 | 1 |
| .tar | one byte changed | 283 of 300 | `tar -tf` 18 | BackupProof 18 | 283 | 1 |
| .tar.gz | cut off | 300 of 300 | `gzip -t` 300 | BackupProof 300 | 300 | 0 |
| .tar.gz | one byte changed | 300 of 300 | `gzip -t` 300 | BackupProof 300 | 300 | 0 |
| .tar.xz | cut off | 300 of 300 | `xz -t` 300 | BackupProof 300 | 300 | 0 |
| .tar.xz | one byte changed | 300 of 300 | `xz -t` 300 | BackupProof 300 | 300 | 0 |
| .zip | cut off | 300 of 300 | `unzip -tq` 300 | BackupProof 300 | 300 | 0 |
| .zip | one byte changed | 287 of 300 | `unzip -tq` 287 | BackupProof 287 | 287 | 3 |
| .sql.gz | dump program died | 300 of 300 | `gzip -t` 0 | BackupProof 300 | | |

What this says, and what it does not:

- **For a damaged gzip, xz or zip file the usual command is just as good.** If that is all you need, use it.
- **`gzip -t` cannot see that the program in front of it died.** It checks the wrapping, not the content.
- **A bare tar that ends between two files looks complete to `tar -tf`.** And a changed byte inside a file
  goes unnoticed by both, because tar keeps no checksum of the content. That is what `--manifest` is for.
- "False warnings" are damages after which this restore still gave every file.

The numbers move a little from run to run; [CI](https://github.com/cagri-yalcin/backupproof/actions) measures
them again on every push. The script also corrected BackupProof: at first it missed a zip that Python reads without complaint and
unzip cannot restore, because a zip describes each file twice and the two did not agree.

On every push the dumps of real PostgreSQL 16 and 18 and MySQL 8.4 servers are checked, cut and restored.

## Limits

- It cannot know what *should* have been backed up. Tell it with `--expect`, `--manifest` or `--compare`.
- BP09 looks at the first 4 KB of files with a known ending. A program that encrypts only the later part of
  a file, or changes endings completely, is not seen.
- `--restore` is for one PostgreSQL database. MySQL dumps are read to the end, not loaded.
- zstd, 7z, encrypted archives and the formats of backup programs such as restic, Borg or Veeam are not read:
  exit code 2. Those programs bring a check of their own.
- The age is the time of change of the file. A copy made later looks younger.

Developed with Claude (AI); every claim above is backed by a test or by a command you can run.

## License

MIT
