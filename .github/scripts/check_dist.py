"""核对构建产物，防止开发文件进入发布包。"""

import argparse
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path, nargs="?", default=Path("dist"))
directory = parser.parse_args().directory
if not directory.is_dir():
    raise SystemExit(f"Distribution directory does not exist: {directory}")

# 与 MANIFEST.in 的 prune、exclude 和 global-exclude 规则对应。
forbidden = {
    ".venv", "venv", "env", "ENV", ".pytest_cache", "htmlcov", ".coverage", "__pycache__", ".DS_Store",
    "openspec", "tests", "samples", ".github", "agent-rules", "agent-references", "AGENTS.md",
}
formats = set()
for artifact in sorted(directory.iterdir()):
    if artifact.suffix == ".whl":
        with zipfile.ZipFile(artifact) as package:
            names = package.namelist()
        formats.add("wheel")
    elif artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact) as package:
            names = package.getnames()
        formats.add("sdist")
    elif artifact.name == ".gitignore":
        continue
    else:
        raise SystemExit(f"Unexpected distribution: {artifact}")
    for name in names:
        member = PurePosixPath(name)
        if forbidden.intersection(member.parts) or member.match("*.py[cod]"):
            raise SystemExit(f"Forbidden member in {artifact}: {name}")
if formats != {"sdist", "wheel"}:
    raise SystemExit("Expected both a wheel and a source distribution")
