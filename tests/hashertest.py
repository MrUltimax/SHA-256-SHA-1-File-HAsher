import hashlib
import json
import logging
import re
from pathlib import Path

import pytest

import Hasher


def test_build_snapshot_includes_nested_files(tmp_path: Path) -> None:
    (tmp_path / "top.txt").write_text("top", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "inner.txt").write_text("inner", encoding="utf-8")

    snapshot = Hasher.build_snapshot(tmp_path)

    assert snapshot["nested/inner.txt"]["hash"] == hashlib.sha256(b"inner").hexdigest()
    assert snapshot["nested/inner.txt"]["size"] == len(b"inner")
    assert snapshot["top.txt"]["hash"] == hashlib.sha256(b"top").hexdigest()
    assert snapshot["top.txt"]["size"] == len(b"top")
    assert snapshot["top.txt"]["modified_time"].endswith("Z")


def test_build_snapshot_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Not a directory"):
        Hasher.build_snapshot(tmp_path / "missing")


def test_baseline_is_saved_as_json_and_excluded_from_snapshot(
    tmp_path: Path,
) -> None:
    target_dir = tmp_path / "data"
    target_dir.mkdir()
    (target_dir / "sample.txt").write_text("content", encoding="utf-8")
    snapshot = Hasher.build_snapshot(target_dir)
    key_path = tmp_path / "baseline.key"

    Hasher.save_baseline(target_dir, snapshot, key_path)

    baseline_path = target_dir / Hasher.BASELINE
    saved_baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert saved_baseline["files"] == snapshot
    assert isinstance(saved_baseline["hmac_sha256"], str)
    assert Hasher.load_baseline(target_dir, key_path) == snapshot
    assert Hasher.build_snapshot(target_dir) == saved_baseline["files"]


def test_compare_snapshots_classifies_all_change_types() -> None:
    changes = Hasher.compare_snapshots(
        {
            "kept.txt": {"hash": "new-hash", "size": 3, "modified_time": "new"},
            "added.txt": {"hash": "added-hash", "size": 5, "modified_time": "now"},
        },
        {
            "kept.txt": {"hash": "old-hash", "size": 3, "modified_time": "old"},
            "deleted.txt": {
                "hash": "deleted-hash",
                "size": 7,
                "modified_time": "before",
            },
        },
    )

    assert changes == {
        "added": ["added.txt"],
        "modified": ["kept.txt"],
        "deleted": ["deleted.txt"],
    }


def test_baseline_and_check_commands_report_added_modified_and_deleted(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    test_dir = tmp_path / "test"
    test_dir.mkdir()
    (test_dir / "modified.txt").write_text("before", encoding="utf-8")
    (test_dir / "deleted.txt").write_text("remove me", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    key_path = tmp_path / "baseline.key"

    assert Hasher.main(["baseline", "--key-file", str(key_path)]) == 0
    (test_dir / "added.txt").write_text("new", encoding="utf-8")
    (test_dir / "modified.txt").write_text("after", encoding="utf-8")
    (test_dir / "deleted.txt").unlink()

    assert Hasher.main(["check", "--key-file", str(key_path)]) == 0
    output = capsys.readouterr().out
    assert "Added files:\n  added.txt" in output
    assert "Modified files:\n  modified.txt" in output
    assert "Deleted files:\n  deleted.txt" in output
    assert "Size: 6 bytes -> 5 bytes" in output
    assert "Modified: " in output
    assert "Size: 3 bytes" in output


def test_metadata_only_change_is_reported_as_modified() -> None:
    current = {
        "file.txt": {
            "hash": "same-hash",
            "size": 4,
            "modified_time": "2026-01-01T00:00:01Z",
        }
    }
    baseline = {
        "file.txt": {
            "hash": "same-hash",
            "size": 4,
            "modified_time": "2026-01-01T00:00:00Z",
        }
    }

    assert Hasher.compare_snapshots(current, baseline)["modified"] == ["file.txt"]


def test_check_command_reports_missing_baseline(tmp_path: Path, capsys) -> None:
    assert Hasher.main(["check", str(tmp_path)]) == 1
    assert "Error:" in capsys.readouterr().err


def test_hash_only_baseline_remains_supported(tmp_path: Path) -> None:
    target_dir = tmp_path / "data"
    target_dir.mkdir()
    (target_dir / "sample.txt").write_text("legacy", encoding="utf-8")
    key_path = tmp_path / "baseline.key"
    Hasher.save_baseline(
        target_dir,
        {"sample.txt": hashlib.sha256(b"legacy").hexdigest()},
        key_path,
    )

    assert Hasher.check_baseline(target_dir, key_path) == {
        "added": [],
        "modified": [],
        "deleted": [],
    }


def test_baseline_hmac_detects_tampering(tmp_path: Path) -> None:
    target_dir = tmp_path / "data"
    target_dir.mkdir()
    key_path = tmp_path / "baseline.key"
    Hasher.save_baseline(target_dir, {"sample.txt": "original"}, key_path)
    baseline_path = target_dir / Hasher.BASELINE
    signed_baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    signed_baseline["files"]["sample.txt"] = "tampered"
    baseline_path.write_text(json.dumps(signed_baseline), encoding="utf-8")

    with pytest.raises(ValueError, match="HMAC verification failed"):
        Hasher.load_baseline(target_dir, key_path)


def test_unsigned_baseline_must_be_recreated(tmp_path: Path) -> None:
    target_dir = tmp_path / "data"
    target_dir.mkdir()
    (target_dir / Hasher.BASELINE).write_text(
        json.dumps({"sample.txt": "legacy-hash"}), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Unsigned or invalid baseline format"):
        Hasher.load_baseline(target_dir, tmp_path / "baseline.key")


def test_baseline_rejects_key_inside_target(tmp_path: Path) -> None:
    target_dir = tmp_path / "data"
    target_dir.mkdir()

    with pytest.raises(ValueError, match="outside the baseline folder"):
        Hasher.save_baseline(
            target_dir, {"sample.txt": "hash"}, target_dir / "baseline.key"
        )


def test_legacy_file_hash_command_is_preserved(tmp_path: Path, capsys) -> None:
    file_path = tmp_path / "sample.txt"
    file_path.write_text("legacy", encoding="utf-8")

    assert Hasher.main([str(file_path)]) == 0
    assert hashlib.sha256(b"legacy").hexdigest() in capsys.readouterr().out


def test_watch_snapshot_honors_ignore_patterns(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("keep", encoding="utf-8")
    (tmp_path / "skip.tmp").write_text("temporary", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("git data", encoding="utf-8")

    snapshot = Hasher.build_watch_snapshot(
        tmp_path, ["*.tmp", ".git"], logging.getLogger("test-watch")
    )

    assert set(snapshot) == {"keep.txt"}


def test_watch_snapshot_continues_after_disappearing_and_unreadable_files(
    tmp_path: Path, monkeypatch, caplog
) -> None:
    (tmp_path / "disappearing.txt").write_text("gone", encoding="utf-8")
    (tmp_path / "unreadable.txt").write_text("denied", encoding="utf-8")
    (tmp_path / "readable.txt").write_text("read", encoding="utf-8")
    previous_unreadable = {
        "hash": "previous-hash",
        "size": 6,
        "modified_time": "previous-time",
    }
    original_hash_file = Hasher.hash_file

    def hash_file(path: Path, algorithm: str) -> str:
        if path.name == "disappearing.txt":
            path.unlink()
            raise FileNotFoundError(path)
        if path.name == "unreadable.txt":
            raise PermissionError(path)
        return original_hash_file(path, algorithm)

    monkeypatch.setattr(Hasher, "hash_file", hash_file)
    logger = logging.getLogger("test-watch-errors")

    snapshot = Hasher.build_watch_snapshot(
        tmp_path,
        [],
        logger,
        previous={"unreadable.txt": previous_unreadable},
    )

    assert "disappearing.txt" not in snapshot
    assert snapshot["unreadable.txt"] == previous_unreadable
    assert "readable.txt" in snapshot
    assert "File disappeared while scanning" in caplog.text
    assert "Permission denied while scanning" in caplog.text


def test_watch_command_logs_changes_and_stops_on_keyboard_interrupt(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    target_dir = tmp_path
    config_path = tmp_path / "watch.json"
    config_path.write_text('{"ignore_patterns": []}', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    sleep_calls = 0

    def sleep_and_change(interval: float) -> None:
        nonlocal sleep_calls
        assert interval == pytest.approx(0.1)
        sleep_calls += 1
        if sleep_calls == 1:
            (target_dir / "new.txt").write_text("new", encoding="utf-8")
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(Hasher.time, "sleep", sleep_and_change)

    result = Hasher.main(
        [
            "watch",
            str(target_dir),
            "--interval",
            "0.1",
            "--config",
            str(config_path),
        ]
    )

    output = capsys.readouterr().out
    log = (tmp_path / "filewatch.log").read_text(encoding="utf-8")
    assert result == 0
    assert "[CHANGE] Added: new.txt" in output
    assert "Monitoring stopped." in output
    assert re.search(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", log)
    assert "INFO Added: new.txt" in log


def test_watch_reports_tampered_baseline_and_keeps_running(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    target_dir = tmp_path / "watched"
    target_dir.mkdir()
    (target_dir / "sample.txt").write_text("before", encoding="utf-8")
    config_path = tmp_path / "watch.json"
    config_path.write_text('{"ignore_patterns": []}', encoding="utf-8")
    key_path = tmp_path / "baseline.key"
    Hasher.save_baseline(
        target_dir,
        Hasher.build_snapshot(target_dir),
        key_path,
    )
    monkeypatch.chdir(tmp_path)
    sleep_calls = 0

    def sleep_and_tamper(interval: float) -> None:
        nonlocal sleep_calls
        assert interval == pytest.approx(0.1)
        sleep_calls += 1
        if sleep_calls == 1:
            baseline_path = target_dir / Hasher.BASELINE
            signed_baseline = json.loads(
                baseline_path.read_text(encoding="utf-8")
            )
            signed_baseline["files"]["sample.txt"]["hash"] = "tampered"
            baseline_path.write_text(
                json.dumps(signed_baseline), encoding="utf-8"
            )
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(Hasher.time, "sleep", sleep_and_tamper)

    result = Hasher.main(
        [
            "watch",
            str(target_dir),
            "--interval",
            "0.1",
            "--config",
            str(config_path),
            "--key-file",
            str(key_path),
        ]
    )

    output = capsys.readouterr().out
    log = (tmp_path / "filewatch.log").read_text(encoding="utf-8")
    assert result == 0
    assert "[TAMPER] Baseline integrity verification failed" in output
    assert "Monitoring stopped." in output
    assert "Baseline integrity verification failed" in log
