"""conftest hardening unit tests (ccid-firmware-rs port 2026-10-12).

Two rules ported from the sibling project, locked here as pure-logic
regression tests:

1. Path resolution helpers must never raise at pytest collection time —
   `candidate.exists()` + `read_bytes()` can raise EACCES (not just ENOENT)
   against root-owned target dirs on hosted runners (54524aa).
2. Labgrid place inheritance (fe17ea5): an "already acquired by this
   identity" outcome is success and must not be released at teardown —
   exercised on the bench tomorrow; here we lock the state-key wiring.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

HIL_DIR = Path(__file__).resolve().parent.parent


def _load_conftest():
    spec = importlib.util.spec_from_file_location("bolty_hil_conftest", HIL_DIR / "conftest.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_fw_sha256_never_raises_on_unreadable_paths(tmp_path, monkeypatch):
    conftest = _load_conftest()
    monkeypatch.setattr(conftest, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        Path, "home", staticmethod(lambda: tmp_path / "nohome"),
    )
    # Neither the release binary nor the backup exists / is readable.
    assert conftest._fw_sha256() == "unknown"


def test_fw_sha256_reads_the_binary_when_present(tmp_path, monkeypatch):
    conftest = _load_conftest()
    target_dir = tmp_path / "target" / "xtensa-esp32-espidf" / "release"
    target_dir.mkdir(parents=True)
    (target_dir / "bolty-esp32").write_bytes(b"dry-build")
    monkeypatch.setattr(conftest, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        Path, "home", staticmethod(lambda: tmp_path / "nohome"),
    )
    digest = conftest._fw_sha256()
    assert len(digest) == 16
    assert int(digest, 16) != 0


def test_place_state_keys_are_distinct():
    conftest = _load_conftest()
    # Two separate stash keys: acquired ≠ inherited. A collision here would
    # make teardown release a place an enclosing session still owns.
    assert conftest.LG_ACQUIRED_KEY != conftest.LG_INHERITED_KEY
    assert isinstance(conftest.LG_ACQUIRED_KEY, pytest.StashKey)
    assert isinstance(conftest.LG_INHERITED_KEY, pytest.StashKey)


def test_lg_acquire_inherits_already_acquired(monkeypatch):
    conftest = _load_conftest()

    class FakeSession:
        def __init__(self):
            self.stash = {}

    class InheritResult:
        returncode = 1
        stderr = "Error: You have already acquired this place"

    monkeypatch.setattr(conftest, "_lg_client", lambda *a, **k: InheritResult())
    session = FakeSession()
    assert conftest._lg_acquire_or_exit(session) is True
    assert session.stash.get(conftest.LG_INHERITED_KEY) is True


def test_lg_acquire_refuses_other_holder(monkeypatch):
    conftest = _load_conftest()

    class HeldResult:
        returncode = 1
        stderr = "Error: place is acquired by someone else"

    class FakePytestExit(Exception):
        pass

    def fake_exit(msg, returncode=None):
        raise FakePytestExit(msg)

    monkeypatch.setattr(conftest, "_lg_client", lambda *a, **k: HeldResult())
    monkeypatch.setattr(conftest.pytest, "exit", staticmethod(fake_exit))
    with pytest.raises(FakePytestExit):
        conftest._lg_acquire_or_exit(type("S", (), {"stash": {}})())


# ── B32 ACR check-in probe (2026-10-19) ────────────────────────────────


def test_acr_probe_isolated_parses_json(monkeypatch):
    from hil import acr_probe

    class OkRun:
        returncode = 0
        stdout = '{"state": "ok", "detail": "ATR 3b8180018080"}\n'
        stderr = ""

    monkeypatch.setattr(acr_probe.subprocess, "run", lambda *a, **k: OkRun())
    assert acr_probe.probe_isolated() == {
        "state": "ok", "detail": "ATR 3b8180018080",
    }


def test_acr_probe_isolated_timeout_is_the_wedge_signature(monkeypatch):
    import subprocess as sp

    from hil import acr_probe

    def hang(*a, **k):
        raise sp.TimeoutExpired(cmd="probe", timeout=25)

    monkeypatch.setattr(acr_probe.subprocess, "run", hang)
    result = acr_probe.probe_isolated()
    assert result["state"] == "wedge"
    assert "bulk pipe" in result["detail"]


def test_coupled_card_uid_skips_on_checkin_wedge():
    conftest = _load_conftest()
    reason = conftest._wedge_skip_reason("wedge")
    assert reason is not None and "B32" in reason
    assert conftest._wedge_skip_reason("ok") is None
    assert conftest._wedge_skip_reason("absent") is None
    assert conftest._wedge_skip_reason("no-service") is None


def test_pcscd_reader_wrapper_releases_reader_before_bench(monkeypatch):
    conftest = _load_conftest()
    if conftest.PcscdDomainHeldError is None:
        pytest.skip("tollgate-lab predates the pcscd domain lock")
    order = []

    class FakeBench:
        def release(self):
            order.append("bench")

    class FakeReader:
        holder = {"project": "x"}

        def release(self):
            order.append("reader")

    monkeypatch.setattr(conftest, "acquire_pcscd_reader", lambda **k: FakeReader())
    wrapped = conftest._wrap_pcscd_reader(FakeBench())
    wrapped.release()
    assert order == ["reader", "bench"]


def test_pcscd_reader_wrapper_loud_refusal_no_bench_leak(monkeypatch):
    conftest = _load_conftest()
    if conftest.PcscdDomainHeldError is None:
        pytest.skip("tollgate-lab predates the pcscd domain lock")

    class FakeBench:
        released = False

        def release(self):
            self.released = True

    def held(**k):
        raise conftest.PcscdDomainHeldError(
            holder={"role": "disturbance", "project": "flash-lane"}
        )

    class FakeExit(Exception):
        pass

    def fake_exit(msg, returncode=None):
        raise FakeExit(msg)

    monkeypatch.setattr(conftest, "acquire_pcscd_reader", held)
    monkeypatch.setattr(conftest.pytest, "exit", staticmethod(fake_exit))
    bench = FakeBench()
    with pytest.raises(FakeExit, match="flash-lane"):
        conftest._wrap_pcscd_reader(bench)
    assert bench.released


def test_pcscd_reader_wrapper_passthrough_when_unavailable(monkeypatch):
    conftest = _load_conftest()
    monkeypatch.setattr(conftest, "acquire_pcscd_reader", None)
    inner = object()
    assert conftest._wrap_pcscd_reader(inner) is inner


# ── #127 ACR-only place decoupling ─────────────────────────────────────


class _OptConfig:
    """Minimal config stub: getoption backed by a dict."""

    def __init__(self, opts):
        self._opts = opts

    def getoption(self, name, default=None):
        return self._opts.get(name, default)


def test_lg_place_resolution_order(monkeypatch):
    """#127: --lg-place beats BOLTY_LG_PLACE beats the full-rig default."""
    conftest = _load_conftest()
    monkeypatch.delenv("BOLTY_LG_PLACE", raising=False)
    assert conftest._lg_place(None) == "bolty-rig"
    assert conftest._lg_place(_OptConfig({})) == "bolty-rig"
    monkeypatch.setenv("BOLTY_LG_PLACE", "ref-acr1252")
    assert conftest._lg_place(None) == "ref-acr1252"
    assert conftest._lg_place(_OptConfig({})) == "ref-acr1252"
    assert (
        conftest._lg_place(_OptConfig({"lg_place": "bolty-rig"})) == "bolty-rig"
    ), "explicit --lg-place must beat the env default"


def test_lg_acquire_uses_and_stashes_configured_place(monkeypatch):
    """#127: the resolved place is what gets acquired AND what teardown
    will release — acquire/release must never split across places."""
    conftest = _load_conftest()

    calls = []

    class OkResult:
        returncode = 0
        stderr = ""

    def fake_client(place, *args, **kwargs):
        calls.append((place, args))
        return OkResult()

    monkeypatch.setattr(conftest, "_lg_client", fake_client)
    monkeypatch.delenv("BOLTY_LG_PLACE", raising=False)
    session = type(
        "S", (), {"stash": {}, "config": _OptConfig({"lg_place": "ref-acr1252"})}
    )()
    assert conftest._lg_acquire_or_exit(session) is False
    assert calls == [("ref-acr1252", ("acquire",))]
    assert session.stash.get(conftest.LG_PLACE_KEY) == "ref-acr1252"


def test_lg_release_uses_stashed_place(monkeypatch):
    conftest = _load_conftest()

    calls = []

    class OkResult:
        returncode = 0

    def fake_client(place, *args, **kwargs):
        calls.append((place, args))
        return OkResult()

    monkeypatch.setattr(conftest, "_lg_client", fake_client)
    session = type("S", (), {"stash": {conftest.LG_PLACE_KEY: "ref-acr1252"}})()
    conftest._lg_release_best_effort(session)
    assert calls == [("ref-acr1252", ("release",))]


def test_acr_only_place_constant_matches_makefile_leaf():
    """The leaf name must stay in lockstep with make test-hil's
    --lg-place=ref-acr1252 and labgrid-place.sh's ensure_place."""
    conftest = _load_conftest()
    assert conftest.LABGRID_PLACE_ACR_ONLY == "ref-acr1252"
    assert conftest.LABGRID_PLACE == "bolty-rig"


# ── B33 config audit (2026-10-25) ──────────────────────────────────────


def test_b33_parse_picc_param():
    from hil import acr_probe

    assert acr_probe.parse_picc_param([0x90, 0x3F]) == 0x3F
    assert acr_probe.parse_picc_param([0x90, 0xFF]) == 0xFF
    assert acr_probe.parse_picc_param([0x63, 0x00]) is None
    assert acr_probe.parse_picc_param([]) is None


def test_b33_parse_polling():
    from hil import acr_probe

    assert acr_probe.parse_polling([0xE1, 0x00, 0x00, 0x00, 0x01, 0x00]) == 0x00
    assert acr_probe.parse_polling([0xE1, 0x00, 0x00, 0x00, 0x01, 0x8B]) == 0x8B
    assert acr_probe.parse_polling([0xE1, 0x00, 0x00, 0x00, 0x02, 0x8B]) is None
    assert acr_probe.parse_polling(None) is None


def test_b33_audit_flags_the_incident_state():
    from hil import acr_probe

    ok, notes = acr_probe.audit_config(
        {"picc_param": 0x3F, "polling": 0x00}
    )
    assert not ok and "auto-poll OFF" in notes
    ok, _ = acr_probe.audit_config({"picc_param": 0xFF, "polling": 0x8B})
    assert ok
    ok, _ = acr_probe.audit_config({"picc_param": None, "polling": None})
    assert not ok


def test_b33_skip_reason_points_at_restore():
    conftest = _load_conftest()
    reason = conftest._wedge_skip_reason("cfg")
    assert reason is not None and "--restore" in reason and "B33" in reason
    assert conftest._wedge_skip_reason("ok") is None


# ── a2c #154 / #171 (476ac34): the proofs the fixes landed without ──
# The batch fixed both from review findings and proved them on the bench's
# host; neither had a test that would fail if the fix were undone.


def _load_conftest_with_tollgate_stub(tmp_path, monkeypatch, hardware):
    """The conftest loaded against a tollgate_lab stub that is first on
    sys.path: the bench-lock API is there, and the `.hardware` submodule is
    there or not. The host's own tollgate_lab, and whatever an earlier test
    imported, are set aside for the load and put back after it."""
    pkg = tmp_path / "stub" / "tollgate_lab"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(
        "class BenchLockHeldError(Exception):\n"
        "    pass\n"
        "\n"
        "\n"
        "def acquire_bench_lock(*args, **kwargs):\n"
        "    raise RuntimeError('stub: a test never gets this far')\n"
    )
    if hardware:
        (pkg / "hardware.py").write_text(
            "class PcscdDomainHeldError(Exception):\n"
            "    pass\n"
            "\n"
            "\n"
            "def acquire_pcscd_disturbance(*args, **kwargs):\n"
            "    raise RuntimeError('stub: a test never gets this far')\n"
            "\n"
            "\n"
            "def acquire_pcscd_reader(*args, **kwargs):\n"
            "    raise RuntimeError('stub: a test never gets this far')\n"
        )
    monkeypatch.syspath_prepend(str(tmp_path / "stub"))
    for name in [n for n in sys.modules
                 if n == "tollgate_lab" or n.startswith("tollgate_lab.")]:
        monkeypatch.delitem(sys.modules, name)
    return _load_conftest()


def test_a2c_171_missing_hardware_submodule_keeps_the_bench_lock(tmp_path, monkeypatch):
    # An installed-but-older tollgate_lab: the bench-lock API is there, the
    # .hardware submodule is not. One `except ImportError` over both imports
    # used to clear the bench lock with the submodule, and every hardware
    # test quietly degraded to place/flock-only (the #199 collision class).
    conftest = _load_conftest_with_tollgate_stub(tmp_path, monkeypatch, hardware=False)

    assert conftest._BENCH_LOCK_AVAILABLE is True
    assert conftest.acquire_bench_lock is not None
    assert conftest._PCSCD_DOMAIN_AVAILABLE is False
    assert conftest.acquire_pcscd_disturbance is None


def test_a2c_171_a_tollgate_lab_with_hardware_keeps_both(tmp_path, monkeypatch):
    # The control for the test above: this is what a full package gives, so
    # the stub is what the other test imported.
    conftest = _load_conftest_with_tollgate_stub(tmp_path, monkeypatch, hardware=True)

    assert conftest._BENCH_LOCK_AVAILABLE is True
    assert conftest._PCSCD_DOMAIN_AVAILABLE is True


def test_a2c_154_sessionfinish_survives_a_stalled_cancel_and_writes_the_ledger(
        tmp_path, monkeypatch, capsys):
    # A reservation's cancel that times out (a stalled coordinator) used to
    # escape sessionfinish and turn a finished run into a teardown failure
    # BEFORE the ledger was written. It is logged, and the ledger still lands.
    conftest = _load_conftest()
    monkeypatch.setattr(conftest, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(conftest, "LEDGER_PATH", tmp_path / "history.jsonl")

    calls = []

    def stalled(argv, **kwargs):
        calls.append(list(argv))
        raise subprocess.TimeoutExpired(cmd="labgrid-client", timeout=30)

    monkeypatch.setattr(conftest.subprocess, "run", stalled)

    class FakeConfig:
        def getoption(self, name, default=None):
            raise ValueError(f"no option {name}")  # no --alluredir: the stamp is a no-op

    class FakeSession:
        config = FakeConfig()

        def __init__(self):
            self.stash = {conftest.LG_RESERVE_TOKEN_KEY: "demotoken-deadbeefcafe"}
            self.hil_results = {}

    session = FakeSession()
    conftest.pytest_sessionfinish(session, 0)  # must not raise

    assert len(calls) == 1
    assert calls[0][:2] == ["labgrid-client", "-x"]
    assert calls[0][-2:] == ["cancel-reservation", "demotoken-deadbeefcafe"]
    assert "reservation cancel best-effort failed" in capsys.readouterr().err
    lines = (tmp_path / "history.jsonl").read_text().splitlines()
    assert [json.loads(line)["exit"] for line in lines] == [0]
