import importlib.util
import shutil
import subprocess
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_builder", ROOT / "tools/build_release.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


def test_public_repository_rebuilds(tmp_path):
    target = tmp_path / "release"
    builder.build(ROOT, target)
    assert (target / "README.md").is_file()
    assert (target / ".gitignore").is_file()
    with zipfile.ZipFile(target.with_suffix(".zip")) as archive:
        assert not any("__pycache__" in n or n.endswith(".db") for n in archive.namelist())
    builder.build(target, tmp_path / "second-release")


def test_ignore_policy(tmp_path):
    shutil.copyfile(ROOT / ".gitignore", tmp_path / ".gitignore")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    ignored = [
        ".venv/bin/python",
        "data/private.db",
        "x.db-wal",
        "x.jsonl",
        ".env",
        "ssh_host_rsa_key",
        "synthetic-demo/events.json",
        ".streamlit/secrets.toml",
        "__pycache__/x.pyc",
    ]
    public = [
        "honeymind/evidence.py",
        "tests/test_shell.py",
        "README.md",
        ".github/workflows/ci.yml",
        "docs/assets/01-honeymind-overview.png",
        ".env.example",
    ]
    for name in ignored + public:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        result = subprocess.run(["git", "check-ignore", "-q", name], cwd=tmp_path, check=False)
        assert result.returncode == (0 if name in ignored else 1), name
