from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from federation import keygen


def test_keygen_creates_key_file(monkeypatch, tmp_data_dir: Path) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["federation.keygen", "--entity", "test-entity", "--data-dir", str(tmp_data_dir)],
    )
    keygen.main()
    assert (tmp_data_dir / "test-entity.pem").exists()


def test_keygen_idempotent(monkeypatch, tmp_data_dir: Path) -> None:
    monkeypatch.setattr(
        sys,
        "argv",
        ["federation.keygen", "--entity", "idempotent-entity", "--data-dir", str(tmp_data_dir)],
    )
    keygen.main()
    pem_path = tmp_data_dir / "idempotent-entity.pem"
    first_bytes = pem_path.read_bytes()
    keygen.main()
    second_bytes = pem_path.read_bytes()
    assert second_bytes == first_bytes


def test_keygen_cli_via_subprocess(tmp_data_dir: Path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-um",
            "federation.keygen",
            "--entity",
            "cli-test",
            "--data-dir",
            str(tmp_data_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_data_dir / "cli-test.pem").exists()
