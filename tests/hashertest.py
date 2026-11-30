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

    assert snapshot == {
        "nested/inner.txt": hashlib.sha256(b"inner").hexdigest(),
        "top.txt": hashlib.sha256(b"top").hexdigest(),
    }


def test_build_snapshot_rejects_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Not a directory"):
        Hasher.build_snapshot(tmp_path / "missing")


def test_baseline_is_saved_as_json_and_excluded_from_snapshot(
    tmp_path: Path,
) -> None:
    (tmp_path / "sample.txt").write_text("content", encoding="utf-8")

    Hasher.save_baseline(tmp_path, Hasher.build_snapshot(tmp_path))

    baseline_path = tmp_path / Hasher.BASELINE
    assert json.loads(baseline_path.read_text(encoding="utf-8")) == {
        "sample.txt": hashlib.sha256(b"content").hexdigest()
    }
    assert Hasher.build_snapshot(tmp_path) == json.loads(
        baseline_path.read_text(encoding="utf-8")
    )


def test_compare_snapshots_classifies_all_change_types() -> None:
    changes = Hasher.compare_snapshots(
        {"kept.txt": "new-hash", "added.txt": "added-hash"},
        {"kept.txt": "old-hash", "deleted.txt": "deleted-hash"},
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


def test_check_command_reports_missing_baseline(tmp_path: Path, capsys) -> None:
    assert Hasher.main(["check", str(tmp_path)]) == 1
    assert "Error:" in capsys.readouterr().err


def test_legacy_file_hash_command_is_preserved(tmp_path: Path, capsys) -> None:
    file_path = tmp_path / "sample.txt"
    file_path.write_text("legacy", encoding="utf-8")

    assert Hasher.main([str(file_path)]) == 0
    assert hashlib.sha256(b"legacy").hexdigest() in capsys.readouterr().out
