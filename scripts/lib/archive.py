"""Build portable archives with stable ownership, timestamps, modes and order."""
import argparse
import gzip
import hashlib
import os
import shutil
import tarfile
import time
import zipfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("root", type=Path)
parser.add_argument("archives", nargs="+", type=Path)
parser.add_argument("--package", help="include the named directory and emit a checksum")
args = parser.parse_args()
epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "315532800"))  # ZIP starts in 1980.
if not 0 <= epoch <= 0xFFFFFFFF:
    parser.error("SOURCE_DATE_EPOCH must fit a gzip timestamp")
zip_time = time.gmtime(max(epoch, 315532800))[:6]

base = args.root / args.package if args.package else args.root
paths = [base] if args.package else []
paths.extend(sorted(base.rglob("*")))
entries = []
for path in paths:
    if path.name == ".DS_Store" or path.name.startswith("._"):
        continue
    if path.is_symlink() or not (path.is_file() or path.is_dir()):
        parser.error(f"unsupported release entry: {path}")
    name = path.relative_to(args.root).as_posix()
    mode = 0o755 if path.is_dir() or os.access(path, os.X_OK) else 0o644
    entries.append((path, name, mode))

for archive in args.archives:
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive, "x") as output:
            for path, name, mode in entries:
                if path.is_dir():
                    continue
                info = zipfile.ZipInfo(name, zip_time)
                info.external_attr = (0o100000 | mode) << 16
                info.compress_type = zipfile.ZIP_DEFLATED
                with path.open("rb") as src, output.open(info, "w") as dst:
                    shutil.copyfileobj(src, dst)
    else:
        with archive.open("xb") as raw, gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=epoch, compresslevel=6
        ) as stream, tarfile.open(fileobj=stream, mode="w|") as output:
            for path, name, mode in entries:
                info = tarfile.TarInfo(name)
                info.mtime, info.mode = epoch, mode
                if path.is_dir():
                    info.type = tarfile.DIRTYPE
                    output.addfile(info)
                else:
                    info.size = path.stat().st_size
                    with path.open("rb") as src:
                        output.addfile(info, src)
    if args.package:
        digest = hashlib.sha256()
        with archive.open("rb") as src:
            for block in iter(lambda: src.read(1 << 20), b""):
                digest.update(block)
        Path(f"{archive}.sha256").write_text(f"{digest.hexdigest()}  {archive.name}\n")
