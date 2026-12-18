"""Allowlisted source archive. Refuses existing destinations."""

import argparse
import hashlib
import shutil
import zipfile
from pathlib import Path

TOP = (
    "README.md",
    ".gitignore",
    "PORTFOLIO.md",
    "NOTICE.md",
    "VALIDATION.md",
    "pyproject.toml",
    "requirements.txt",
    "main.py",
    "dashboard.py",
    "timeline_dashboard.py",
    "Dockerfile",
    "compose.yaml",
    ".dockerignore",
    ".github/workflows/ci.yml",
)


def build(source, target):
    paths = [source / name for name in TOP]
    if (source / "RELEASE_README.md").is_file():
        paths[0] = source / "RELEASE_README.md"
    if (source / "LICENSE").is_file():
        paths.append(source / "LICENSE")
    for name in (
        "honeymind-banner.svg",
        "honeymind-logo.png",
        "honeymind-social-preview.png",
        "01-honeymind-overview.png",
        "02-honeymind-incident-timeline.png",
        "03-honeymind-evidence-review.png",
        "04-honeymind-architecture.png",
    ):
        asset = source / "docs/assets" / name
        if asset.is_file():
            paths.append(asset)
    for folder in ("honeymind", "tests", "eval"):
        paths.extend(sorted((source / folder).rglob("*.py")))
    paths.extend([source / "honeymind/report/template.html", source / "tools/build_release.py"])
    target.mkdir(mode=0o700)
    for path in paths:
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise ValueError("symlink in release")
        relative = path.relative_to(source)
        content = path.read_bytes()
        if (
            b"/home/" + b"levi" in content
            or b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----" in content
            or b"-----BEGIN " + b"RSA PRIVATE KEY-----" in content
        ):
            raise ValueError(f"private release content: {relative}")
        destination = target / ("README.md" if relative.name == "RELEASE_README.md" else relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)
    archive = target.with_suffix(".zip")
    with zipfile.ZipFile(archive, "x", compression=zipfile.ZIP_DEFLATED) as output:
        for path in sorted(target.rglob("*")):
            if path.is_file():
                output.write(path, path.relative_to(target))
    archive.with_suffix(".zip.sha256").write_text(
        hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n"
    )
    print(f"Copied {len(paths)} allowlisted files; archive SHA-256 written.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    build(Path(__file__).resolve().parents[1], args.destination)
