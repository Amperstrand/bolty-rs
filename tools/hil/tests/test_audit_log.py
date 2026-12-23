"""audit_log parser tolerance (#256): prose pollution + glued entries.

Fixture lines are verbatim from the 2026-10-19 shared-log evidence
(handoffs/evidence/h1-acr-20261019/) — the reader-table/labgrid-dump
pollution block and a real glued parallel-test line.
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hil.audit_log import entries_matching, iter_entries, stats  # noqa: E402

POLLUTED = """reader: ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 03 00
protocol: T=2
UID: 113522BA  SW=9000
EMPTY    atr=-                                        GemPC Twin m5stick MFRC522 00 00
PRESENT  atr=3B888001000000008081710079               ACS ACR1252 Dual Reader [ACR1252 Dual Reader PICC] 03 00
released place ref-acr1252
User    Host             Place             Changed
root    ai-legion        android-emulator  2026-10-19 13:25:25.234603
Reservation '5ITAV357WQ':
  owner: ai-legion/bolty-bench-acr-phase1
  token: 5ITAV357WQ
[1792412328802] EVENT  burn: starting — UID=041065fa967380, version=1, url=https://card.bolt.local/lnurl?p={picc:uid+ctr}&c={mac} [provenance=DerivedIssuer(1)][1792412328802] EVENT  burn: starting — UID=041065fa967380, version=1, url=https://card.bolt.local/lnurl?p={picc:ctr}&c={mac} [provenance=DerivedIssuer(1)]
[1792412328803] EVENT  burn: SUCCESS — K1-K4 + K0 installed (DerivedIssuer(1)) [provenance=DerivedIssuer(1)]
[1792415197050] GET_UID
[1792415197050] GET_UID OK   uid=04C474FA967380
"""


def _write(tmp_path):
    p = tmp_path / "audit.log"
    p.write_text(POLLUTED)
    return p


def test_prose_pollution_yields_no_entries(tmp_path):
    p = _write(tmp_path)
    texts = [t for _, t in iter_entries(p)]
    assert all("GemPC" not in t for t in texts)
    assert all("Reservation" not in t for t in texts)
    assert all("android-emulator" not in t for t in texts)


def test_glued_line_splits_into_two_entries(tmp_path):
    p = _write(tmp_path)
    burns = entries_matching(p, "burn: starting")
    assert len(burns) == 2, f"glued parallel burst must parse as 2 entries: {burns}"
    assert burns[0][0] == burns[1][0] == 1792412328802
    # the two glued variants differ in the URL template
    assert "{picc:uid+ctr}" in burns[0][1]
    assert "{picc:ctr}" in burns[1][1]


def test_entries_in_order_and_counted(tmp_path):
    p = _write(tmp_path)
    all_entries = list(iter_entries(p))
    assert [ts for ts, _ in all_entries] == [
        1792412328802,
        1792412328802,
        1792412328803,
        1792415197050,
        1792415197050,
    ]
    s = stats(p)
    assert s["entries"] == 5
    assert s["prose_lines"] == 11  # reader table + labgrid dump block


def test_clean_log_parses_unchanged(tmp_path):
    p = tmp_path / "clean.log"
    p.write_text(
        "[1793455528345] GET_UID\n"
        "[1793455528345] GET_UID OK   uid=04C474FA967380\n"
    )
    assert stats(p) == {"entries": 2, "prose_lines": 0}
    assert entries_matching(p, "04c474fa967380")


# --- the writer side of #256 -------------------------------------------------
#
# c75c633 made this reader tolerate prose; the prose itself came from
# something redirecting session output into the shared log (the
# 2026-10-19 evidence: reader tables, labgrid dumps, a reservation dump).
# No file of the repository does that — the search that showed so is on
# the issue — and this test is the guard that keeps it true: any file
# that names the shared audit log as the target of a redirect or a tee
# fails here. A shell redirect cannot produce audit-format lines; it can
# only pour whatever a command prints into the forensic record.
#
# The log's designed writers are untouched by construction: audit.rs's
# LoggingTransport and nucula_cycle's _audit() format their own
# [epoch-ms] lines through the file API, and the #272 emulator
# (tools/hil/tests/audit_appender.py) appends byte-realistic audit lines
# the same way. None of them is a redirect, and the log is multi-writer
# by design (the reader's own docstring says so).

SHARED_LOG = "/tmp/bolty-audit.log"

_ESCAPED = re.escape(SHARED_LOG)
_REDIRECT = re.compile(
    r">>\s*" + _ESCAPED +               # cmd >> the log
    r"|(?<![>=\-])>\s*" + _ESCAPED +    # cmd > / 2> / &> (not =>, ->, >=)
    r"|\btee\s+(?:-a\s+)?" + _ESCAPED   # cmd | tee [-a] the log
)

# Generated state and caches are not scripts; everything else is scanned,
# vendor included — a redirect recipe anywhere in the tree pollutes equally.
_SKIP_DIRS = {".git", "target", "__pycache__", ".pytest_cache", "results"}
_MAX_BYTES = 1 << 20  # the guard reads text, not blobs


def test_no_repository_file_redirects_into_the_shared_audit_log():
    root = Path(__file__).resolve().parents[3]
    offenders = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or _SKIP_DIRS & set(path.parts):
            continue
        if path.stat().st_size > _MAX_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        m = _REDIRECT.search(text)
        if m:
            offenders.append(f"{path.relative_to(root)}: …{m.group(0)}…")
    assert not offenders, (
        "a file of this repository names the shared audit log as an output "
        "of a redirect — issue #256's pollution vector (reader tables, "
        f"labgrid dumps): {offenders}"
    )
