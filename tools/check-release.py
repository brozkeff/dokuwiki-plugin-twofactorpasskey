# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Verify the release archive against the files used to build it.

Run with uv run --no-project tools/check-release.py. Requires the PHP CLI on
PATH, the inputs listed in tools/release-files.txt, and the archive and
checksum in dist/.
"""

import hashlib
import subprocess
import sys
import tarfile
from io import BufferedReader
from pathlib import Path
from typing import cast

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    subprocess.run(["php", "tools/check-release-dates.php"], cwd=ROOT, check=True)
    expected: dict[str, Path] = {}
    for entry in (ROOT / "tools/release-files.txt").read_text().splitlines():
        path = ROOT / entry
        if not path.exists():
            raise ValueError(f"Missing build input: {entry}")
        files = path.rglob("*") if path.is_dir() else [path]
        for file in files:
            if file.is_symlink():
                raise ValueError(f"Symlink in build inputs: {file}")
            if file.is_file():
                relative = file.relative_to(ROOT).as_posix().removeprefix("dist/")
                name = "twofactorpasskey/" + relative
                if name in expected:
                    raise ValueError(f"Duplicate build input: {name}")
                expected[name] = file

    archive = ROOT / "dist/twofactorpasskey.tar.gz"
    with tarfile.open(archive, "r:gz") as tar:
        seen: set[str] = set()
        for member in tar:
            expected_mode = 0o755 if member.isdir() else 0o644
            if member.uid != 0 or member.gid != 0 or member.mode != expected_mode:
                raise ValueError(
                    f"Unsafe archive ownership or mode: {member.name} "
                    f"({member.uid}:{member.gid} {member.mode:o})"
                )
            if member.isdir():
                continue
            if (
                not member.isfile()
                or member.name not in expected
                or member.name in seen
            ):
                raise ValueError(
                    f"Unexpected or duplicate archive entry: {member.name}"
                )
            seen.add(member.name)
            stream = tar.extractfile(member)
            if stream is None:
                raise ValueError(f"Cannot read archive entry: {member.name}")
            # TarFile uses a buffered reader for regular members.
            with (
                cast(BufferedReader, stream) as archived,
                expected[member.name].open("rb") as source,
            ):
                archived_digest = hashlib.file_digest(archived, "sha256").digest()
                source_digest = hashlib.file_digest(source, "sha256").digest()
            if archived_digest != source_digest:
                raise ValueError(f"Archive differs from build input: {member.name}")
        missing = expected.keys() - seen
        if missing:
            raise ValueError(
                f"Files missing from archive: {', '.join(sorted(missing))}"
            )
    checksum_file = ROOT / "dist/twofactorpasskey.tar.gz.sha256"
    expected_checksum = (
        f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n"
    )
    if checksum_file.read_text() != expected_checksum:
        raise ValueError("Archive checksum is missing or incorrect")
    print("Release archive matches its build inputs and checksum.")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        tarfile.TarError,
        subprocess.CalledProcessError,
    ) as error:
        print(f"Release verification failed: {error}", file=sys.stderr)
        sys.exit(1)
