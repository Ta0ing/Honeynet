#!/usr/bin/env python3
"""Pull encrypted snapshots over pinned SSH. Verify the seal before a recovery drill."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

SNAPSHOT = r"honeynet-(\d{8}T\d{12}Z)"
FILES = ("SNAPSHOT", "SHA256SUMS", "mysql.sql.gz", "state.tar.gz")
MAX_BYTES = 8 << 30


def require(condition, message):
    if not condition:
        raise ValueError(message)


def private(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "expected a private path owned by this user (0700 directory or 0600 file)")


def digest(stream, length=None):
    checksum = hashlib.sha256()
    while length is None or length:
        block = stream.read((1 << 20) if length is None else min(1 << 20, length))
        if not block:
            require(length is None, "truncated snapshot member")
            break
        checksum.update(block)
        if length is not None:
            length -= len(block)
    return checksum.hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return digest(stream)


@contextmanager
def decrypted(identity, path):
    # Native age identities only. No key material or plaintext in argv, environment or logs.
    private(identity)
    with subprocess.Popen(["age", "-d", "-i", identity.absolute(), path.absolute()], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        with process.stdout as stream:
            yield stream
            # age authenticates the final block even after tar has seen its end marker.
            for block in iter(lambda: stream.read(65536), b""):
                require(len(block) % 512 == 0 and not block.strip(b"\0"), "invalid archive trailer")
        require(process.wait(timeout=30) == 0, "age authentication failed")


def inspect_archive(identity, path):
    private(path)
    require(0 < path.stat().st_size <= MAX_BYTES, "empty or oversized snapshot")
    # The exporter emits four ordinary ustar records. Read exactly their
    # lengths, with no extension headers, links or prefetch past the trailer.
    with decrypted(identity, path) as stream:
        hashes = {}
        for expected in FILES:
            header = stream.read(512)
            item = tarfile.TarInfo.frombuf(header, "ascii", "strict")
            require(header[257:263] == b"ustar\0" and item.name == expected and
                    item.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                    0 < item.size <= (4096 if expected in FILES[:2] else MAX_BYTES),
                    "invalid snapshot member")
            if expected == "SNAPSHOT":
                marker = stream.read(item.size)
                match = re.fullmatch(r"honeynet-(?:native|portable)-v1 " + SNAPSHOT + r"\n", marker.decode("ascii"))
                require(match, "invalid snapshot marker")
                date = datetime.strptime(match[1], "%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)
                name = "honeynet-" + match[1]
                hashes[expected] = hashlib.sha256(marker).hexdigest()
            elif expected == "SHA256SUMS":
                manifest = stream.read(item.size)
            else:
                hashes[expected] = digest(stream, item.size)
            padding = -item.size % 512
            require(stream.read(padding) == bytes(padding), "invalid archive padding")
        require(stream.read(1024) == bytes(1024), "missing archive terminator")
        require(manifest == "".join(f"{value}  {key}\n" for key, value in hashes.items()).encode(),
                "snapshot manifest mismatch")
    return name, date, hashes


def publish(source, destination):
    # Both paths are on the same filesystem. link is atomic and never overwrites an older copy.
    with source.open("rb") as stream:
        os.fsync(stream.fileno())
    os.link(source, destination)
    fd = os.open(destination.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def check_seal(identity, path):
    # age encrypts to a public key. Pin the authenticated SSH transfer separately from the vault.
    private(path)
    require(re.fullmatch(SNAPSHOT + r"\.tar\.age", path.name), "invalid backup filename")
    receipts = identity.parent / "receipts"
    receipt = receipts / (path.name + ".sha256")
    private(receipts, True)
    private(receipt)
    require(receipt.stat().st_size < 128 and receipt.read_text() == file_hash(path) + "\n",
            "ciphertext does not match the original SSH transfer")
    name, _, hashes = inspect_archive(identity, path)
    require(path.name == name + ".tar.age", "snapshot name mismatch")
    return hashes


def archive_copy(identity, vault, temporary, hours):
    name, date, hashes = inspect_archive(identity, temporary)
    age = (datetime.now(timezone.utc) - date).total_seconds()
    require(-300 <= age <= hours * 3600, "stale snapshot or clock skew")
    target = vault / (name + ".tar.age")
    receipts = identity.parent / "receipts"
    receipts.mkdir(mode=0o700, exist_ok=True)
    private(receipts, True)
    # The remote exporter always offers its latest snapshot. A recently
    # restored source may serve an older, still-fresh snapshot. Report it.
    seal = receipts / (target.name + ".sha256")
    for prior in receipts.iterdir():
        if re.fullmatch(SNAPSHOT + r"\.tar\.age\.sha256", prior.name):
            require(prior.name <= seal.name, "source snapshot predates a sealed transfer")
    if target.exists():
        require(check_seal(identity, target) == hashes, "snapshot name reused for different data")
        return target
    with tempfile.NamedTemporaryFile(dir=receipts, mode="w") as receipt:
        receipt.write(file_hash(temporary) + "\n")
        receipt.flush()
        try:
            publish(temporary, target)
            publish(Path(receipt.name), seal)
        except BaseException:
            for candidate, original in ((target, temporary), (seal, Path(receipt.name))):
                if candidate.exists() and candidate.samefile(original):
                    candidate.unlink()
            raise
    return target


def pull(args):
    require(re.fullmatch(r"(?:[\w.]+@)?[a-zA-Z0-9:][a-zA-Z0-9.:-]*", args.host), "invalid SSH target")
    private(args.vault, True)
    private(args.known_hosts)
    require(1 <= args.max_age_hours <= 168, "age limit must be 1 to 168 hours")
    command = ["ssh", "-T", "-F", "/dev/null", "-oStrictHostKeyChecking=yes",
               "-oUserKnownHostsFile=" + str(args.known_hosts.resolve()), "-oGlobalKnownHostsFile=none",
               "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oConnectTimeout=15",
               "-oServerAliveInterval=20", "-oServerAliveCountMax=3"]
    if args.control:
        command += ["-S", str(args.control), "-oBatchMode=yes"]
    command += [args.host, "/usr/local/libexec/honeynet/export-backup.sh"]
    with tempfile.NamedTemporaryFile(dir=args.vault, prefix=".partial-") as temporary:
        with subprocess.Popen(command, stdout=subprocess.PIPE) as ssh:
            with ssh.stdout as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    require(temporary.tell() + len(block) <= MAX_BYTES, "transfer too large")
                    temporary.write(block)
            require(ssh.wait(timeout=30) == 0, "encrypted SSH export failed")
        temporary.flush()
        return archive_copy(args.identity, args.vault, Path(temporary.name), args.max_age_hours)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", type=Path, required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    transfer = commands.add_parser("pull")
    transfer.add_argument("host")
    transfer.add_argument("--known-hosts", type=Path, required=True)
    transfer.add_argument("--vault", type=Path, required=True)
    transfer.add_argument("--control", type=Path, help="existing pinned SSH control socket")
    transfer.add_argument("--max-age-hours", type=int, default=36)
    for name in ("verify", "drill"):
        action = commands.add_parser(name)
        action.add_argument("archive", type=Path)
        if name == "drill":
            action.add_argument("--package", type=Path, required=True)
            action.add_argument("--sha256", required=True, help="independently trusted Linux release SHA-256")
            action.add_argument("--check-agent", action="store_true",
                                help="reconnect the built-in Agent and check fresh listener receipts in the isolated copy")
    args = parser.parse_args()
    private(args.identity)
    private(args.identity.parent, True)
    vault = args.vault if args.action == "pull" else args.archive.parent
    require(vault.resolve() not in args.identity.resolve().parents, "keep identities outside the vault")
    if args.action == "pull":
        args.archive = pull(args)
    if args.action != "drill":
        check_seal(args.identity, args.archive)
        print(f"PASS encrypted {args.action} {args.archive.name}")
        return
    # Re-open only the private, verified copy for the second decryption.
    # The vault may be a removable disk or otherwise change during a drill.
    private(args.archive)
    require(args.archive.stat().st_size <= MAX_BYTES, "oversized snapshot")
    with tempfile.TemporaryDirectory(dir=args.identity.parent) as work:
        sealed = Path(work) / args.archive.name
        shutil.copyfile(args.archive, sealed)
        check_seal(args.identity, sealed)
        package = Path(work) / args.package.name
        require(re.fullmatch(r"honeynet-server-[0-9][0-9A-Za-z.+_-]+-linux-(?:amd64|arm64)\.tar\.gz", package.name)
                and re.fullmatch("[a-f0-9]{64}", args.sha256)
                and stat.S_ISREG(args.package.lstat().st_mode) and 0 < args.package.stat().st_size <= MAX_BYTES,
                "invalid release")
        shutil.copyfile(args.package, package)
        require(file_hash(package) == args.sha256, "release checksum mismatch")
        print(f"PASS encrypted verify {sealed.name}", flush=True)
        script = Path(__file__).resolve().with_name("offsite-drill.sh")
        with decrypted(args.identity, sealed) as stream:
            command = [script, package.resolve()]
            if args.check_agent:
                command.append("--check-agent")
            subprocess.run(command, stdin=stream, check=True, timeout=600)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        # Never render untrusted archive paths or decrypted input on failure.
        message = str(error) if type(error) is ValueError else type(error).__name__
        sys.exit(f"Offsite check failed ({message})")
