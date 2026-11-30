import hashlib
import json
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
    (tmp_path / "sample.txt").write_text("content", encoding="utf-8")
    snapshot = Hasher.build_snapshot(tmp_path)

    Hasher.save_baseline(tmp_path, snapshot)

    baseline_path = tmp_path / Hasher.BASELINE
    assert json.loads(baseline_path.read_text(encoding="utf-8")) == snapshot
    assert Hasher.build_snapshot(tmp_path) == json.loads(
        baseline_path.read_text(encoding="utf-8")
    )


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

    assert Hasher.main(["baseline"]) == 0
    (test_dir / "added.txt").write_text("new", encoding="utf-8")
    (test_dir / "modified.txt").write_text("after", encoding="utf-8")
    (test_dir / "deleted.txt").unlink()

    assert Hasher.main(["check"]) == 0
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
    (tmp_path / "sample.txt").write_text("legacy", encoding="utf-8")
    (tmp_path / Hasher.BASELINE).write_text(
        json.dumps({"sample.txt": hashlib.sha256(b"legacy").hexdigest()}),
        encoding="utf-8",
    )

    assert Hasher.check_baseline(tmp_path) == {
        "added": [],
        "modified": [],
        "deleted": [],
    }


def test_legacy_file_hash_command_is_preserved(tmp_path: Path, capsys) -> None:
    file_path = tmp_path / "sample.txt"
    file_path.write_text("legacy", encoding="utf-8")

    assert Hasher.main([str(file_path)]) == 0
    assert hashlib.sha256(b"legacy").hexdigest() in capsys.readouterr().out
