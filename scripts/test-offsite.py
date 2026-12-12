"""Local CLI tests with temporary age keys, synthetic snapshots and no network."""
from datetime import datetime, timedelta, timezone
import gzip
from hashlib import sha256
import io
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("offsite.py")
SECRET = b"synthetic-secret"


def pack(files, state_type=tarfile.REGTYPE):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files:
            item = tarfile.TarInfo(name)
            item.mode = 0o600
            item.size = len(data)
            if name == "state.tar.gz" and state_type != tarfile.REGTYPE:
                item.type, item.linkname = state_type, "../synthetic-secret"
            archive.addfile(item, io.BytesIO(data))
    return output.getvalue()


def snapshot(name, data=SECRET, bad_manifest=False, state_type=tarfile.REGTYPE, extra=()):
    marker = f"honeynet-native-v1 {name}\n".encode()
    dump = gzip.compress(data, mtime=0)
    state = gzip.compress(pack([("etc/honeynet/server.yaml", SECRET)]), mtime=0)
    files = [("SNAPSHOT", marker), ("mysql.sql.gz", dump), ("state.tar.gz", state)]
    manifest = "".join(f"{sha256(blob).hexdigest()}  {key}\n" for key, blob in files).encode()
    if bad_manifest:
        manifest = b"0" * 64 + manifest[64:]
    files.insert(1, ("SHA256SUMS", manifest))
    return pack([*files, *extra], state_type)


class OffsiteTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="test-offsite-")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.keys, self.vault = self.root / "keys", self.root / "vault"
        self.keys.mkdir(0o700)
        self.vault.mkdir(0o700)
        self.identity = self.keys / "identity"
        self.hosts = self.root / "known_hosts"
        self.hosts.touch(mode=0o600)
        # No system SSH, agent, Docker, or user configuration in the child environment.
        self.env = {"PATH": str(self.root), "HOME": str(self.root), "TMPDIR": str(self.root)}
        for tool in ("age", "age-keygen"):
            binary = shutil.which(tool)
            self.assertIsNotNone(binary, f"Install {tool} on PATH")
            (self.root / tool).symlink_to(Path(binary).resolve())
        ssh = self.root / "ssh"
        ssh.write_text("""#!/bin/sh
set -eu
case "$*" in
  *-oStrictHostKeyChecking=yes*"-oUserKnownHostsFile=$HOME/known_hosts"*"fixture.invalid /usr/local/libexec/honeynet/export-backup.sh") ;;
  *) exit 2 ;;
esac
/bin/cat "$HOME/response.age"
exit "$SSH_STATUS"
""")
        ssh.chmod(0o700)
        self.call("age-keygen", "-o", self.identity)
        self.recipient = self.call("age-keygen", "-y", self.identity).stdout.decode().strip()
        self.now = datetime.now(timezone.utc)
        self.name = self.now.strftime("honeynet-%Y%m%dT%H%M%S%fZ")
        self.target = self.vault / (self.name + ".tar.age")
        self.receipt = self.keys / "receipts" / (self.target.name + ".sha256")

    def call(self, *args, data=b"", check=True):
        return subprocess.run(args, input=data, cwd=self.root, env=self.env,
                              capture_output=True, check=check, timeout=20)

    def encrypt(self, plain):
        return self.call("age", "-e", "-r", self.recipient, data=plain).stdout

    def cli(self, *args, ok=True, identity=None):
        result = self.call(sys.executable, "-I", SCRIPT, "--identity", identity or self.identity,
                           *args, check=False)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        if ok:
            self.assertIn(b"PASS encrypted", result.stdout)
        else:
            self.assertIn(b"Offsite check failed", result.stderr)
            self.assertNotIn(b"PASS", result.stdout)

    def pull(self, ciphertext, ok=True, status=0):
        (self.root / "response.age").write_bytes(ciphertext)
        self.env["SSH_STATUS"] = str(status)
        self.cli("pull", "fixture.invalid", "--known-hosts", self.hosts, "--vault", self.vault, ok=ok)

    def test_pull_verify_and_collision(self):
        first = self.encrypt(snapshot(self.name))
        self.pull(first)
        self.cli("verify", self.target)
        self.pull(self.encrypt(snapshot(self.name)))  # Different ciphertext, same logical backup.
        self.pull(self.encrypt(snapshot(self.name, data=b"changed")), ok=False)
        self.assertEqual(list(self.vault.iterdir()), [self.target])
        self.assertEqual(self.target.read_bytes(), first)
        self.assertEqual(self.receipt.read_text(), sha256(first).hexdigest() + "\n")
        for path in (self.target, self.receipt):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_verify_identity_and_seal(self):
        self.pull(self.encrypt(snapshot(self.name)))
        other = self.keys / "other"
        self.call("age-keygen", "-o", other)
        self.cli("verify", self.target, identity=other, ok=False)
        first = self.target.read_bytes()
        self.target.write_bytes(self.encrypt(snapshot(self.name)))
        self.cli("verify", self.target, ok=False)
        self.target.write_bytes(first)
        self.receipt.unlink()
        self.cli("verify", self.target, ok=False)

    def test_pulled_snapshots_cannot_regress(self):
        previous = (self.now - timedelta(hours=1)).strftime("honeynet-%Y%m%dT%H%M%S%fZ")
        old = self.encrypt(snapshot(previous))
        self.pull(old)
        self.pull(self.encrypt(snapshot(self.name)))
        self.pull(old, ok=False)
        self.cli("verify", self.vault / (previous + ".tar.age"))
        self.cli("verify", self.target)

    def test_reject_unverified_release_before_drill(self):
        self.pull(self.encrypt(snapshot(self.name)))
        package = self.root / "honeynet-server-1.0-linux-amd64.tar.gz"
        package.write_bytes(b"modified")
        self.cli("drill", self.target, "--package", package, "--sha256", "0"*64, ok=False)
        self.assertEqual(set(self.keys.iterdir()), {self.identity, self.receipt.parent})

    def test_receipt_failure_then_retry(self):
        ciphertext = self.encrypt(snapshot(self.name))
        self.receipt.parent.mkdir(0o700)
        self.receipt.touch(mode=0o600)
        self.receipt.write_bytes(b"existing receipt")
        self.pull(ciphertext, ok=False)
        self.assertEqual(self.receipt.read_bytes(), b"existing receipt")
        self.assertEqual(list(self.vault.iterdir()), [])
        self.receipt.unlink()

        # Fail the final directory sync after both links exist.
        fsync = os.fsync

        def fail_sync(fd):
            if os.path.samestat(os.fstat(fd), self.receipt.parent.stat()):
                raise OSError("receipt sync failed")
            fsync(fd)

        temporary = self.root / "response.age"
        temporary.chmod(0o600)
        archive_copy = runpy.run_path(str(SCRIPT))["archive_copy"]
        with patch.dict(os.environ, self.env, clear=True), patch("os.fsync", fail_sync):
            with self.assertRaisesRegex(OSError, "receipt sync failed"):
                archive_copy(self.identity, self.vault, temporary, 36)
        self.assertEqual(list(self.vault.iterdir()), [])
        self.assertEqual(list(self.receipt.parent.iterdir()), [])
        self.pull(ciphertext)
        self.cli("verify", self.target)

    def test_rejected_transfers_leave_no_files(self):
        # Let tar finish in the first age chunk, then corrupt the authenticated final chunk.
        plain = snapshot(self.name)
        valid = self.encrypt(plain.ljust(70 * 1024, b"\0"))
        end = 8 * tarfile.BLOCKSIZE  # Four single-block files plus four headers.
        stale = (self.now - timedelta(days=2)).strftime("honeynet-%Y%m%dT%H%M%S%fZ")
        for label, ciphertext in (
            ("ssh failure", valid),
            ("tampered", valid[:-1] + bytes([valid[-1] ^ 1])),
            ("truncated", valid[:-1]),
            ("stale", self.encrypt(snapshot(stale))),
            ("manifest", self.encrypt(snapshot(self.name, bad_manifest=True))),
            ("symlink", self.encrypt(snapshot(self.name, state_type=tarfile.SYMTYPE))),
            ("hardlink", self.encrypt(snapshot(self.name, state_type=tarfile.LNKTYPE))),
            ("bad padding", self.encrypt(plain[:1023] + b"!" + plain[1024:])),
            ("missing terminator", self.encrypt(plain[:end])),
            ("short terminator", self.encrypt(plain[:end + tarfile.BLOCKSIZE])),
            ("nonzero trailer", self.encrypt(plain[:-1] + b"!")),
            ("partial trailer", self.encrypt(plain[:-1])),
            ("extra member", self.encrypt(snapshot(self.name, extra=[("../synthetic-secret", SECRET)]))),
        ):
            with self.subTest(label):
                self.pull(ciphertext, ok=False, status=7 if label == "ssh failure" else 0)
                self.assertEqual(list(self.vault.iterdir()), [])
                self.assertEqual(list((self.keys / "receipts").glob("*")), [])


if __name__ == "__main__":
    unittest.main()
