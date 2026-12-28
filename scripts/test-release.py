"""Exercise release entry points and inspect artifacts without running an installer."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.0.0-release-check"


def check_release_docs():
    """Exercise the shared staging and archive steps without Go, npm or a network."""
    excluded = "2026-12-12-intel-readiness.md"
    reviews = {"sample/docs/reviews/" + p.name for p in (ROOT / "docs/reviews").glob("*.md")}
    # A source archive already omits this file.
    reviews.discard("sample/docs/reviews/" + excluded)
    for platform, version, ref in (("linux", VERSION, "master"), ("darwin", VERSION, "master"), ("windows", "0.0.0", "v0.0.0")):
        with tempfile.TemporaryDirectory(prefix="release docs ") as tmp:
            subprocess.run(["sh", "-ec", """
                SCRIPT_DIR=$1 OUTPUT=$2 TARGET_OS=$3 VERSION=$4
                . "$SCRIPT_DIR/lib/release.sh"
                WORK=$OUTPUT/work NAME=sample
                mkdir -p "$WORK/$NAME"
                copy_release_docs "$WORK/$NAME"
                publish_release
            """, "check-docs", ROOT / "scripts", tmp, platform, version], check=True)
            windows = platform == "windows"
            archive = Path(tmp) / ("sample.zip" if windows else "sample.tar.gz")
            with (zipfile.ZipFile(archive) if windows else tarfile.open(archive)) as package:
                names = package.namelist() if windows else package.getnames()

                def read(name):
                    with (package.open(name) if windows else package.extractfile(name)) as stream:
                        return stream.read()

                actual = {n for n in names if n.startswith("sample/docs/reviews/") and n.endswith(".md")}
                if actual != reviews or any(excluded in n for n in names):
                    raise ValueError("Unexpected packaged reviews")
                for doc in ("README.en.md", "README.zh-TW.md"):
                    if (ROOT / doc).is_file() and f"sample/{doc}" not in names:
                        raise ValueError(f"Missing packaged doc: {doc}")
                for image in (ROOT / "docs/screenshots").glob("*.png"):
                    if read("sample/docs/screenshots/" + image.name) != image.read_bytes():
                        raise ValueError("Changed packaged screenshot")
                pages = {n: read(n).decode("utf-8") for n in names if n.endswith(".md")}
                if any(excluded in text for text in pages.values()):
                    raise ValueError("Excluded review still linked from packaged documentation")
                if "导出时间发生倒退时保留原库。" not in pages["sample/docs/guide.md"]:
                    raise ValueError("Missing surrounding guide text")
                for zh_doc in ("软件安装指南.md", "用户手册.md", "产品白皮书.md"):
                    doc_key = f"sample/docs/{zh_doc}"
                    if doc_key not in pages or not pages[doc_key].strip():
                        raise ValueError(f"Missing packaged doc: {doc_key}")
                if "情报库区分格式可读" not in pages["sample/docs/reviews/2026-12-12-honeynet.md"]:
                    raise ValueError("Missing surrounding review text")
                terminal = pages["sample/docs/reviews/2026-12-12-simulated-terminal.md"]
                if f"github.com/Ta0ing/Honeynet/blob/{ref}/internal/" not in terminal:
                    raise ValueError("Incorrect source link in packaged documentation")
                if read("sample/VERSION").decode("utf-8").strip() != version:
                    raise ValueError("Packaged VERSION mismatch")
                verify_checksums(names, "sample/", read)


def verify_checksums(names, prefix, read):
    sums_name = prefix + "SHA256SUMS"
    if sums_name not in names:
        raise ValueError(f"Missing {sums_name}")
    seen = 0
    for line in read(sums_name).decode("utf-8").splitlines():
        if not line:
            continue
        expected, rel = line.split("  ", 1)
        actual = hashlib.sha256(read(prefix + rel)).hexdigest()
        if actual != expected:
            raise ValueError(f"SHA256SUMS mismatch for {rel}")
        seen += 1
    if seen == 0:
        raise ValueError("Empty SHA256SUMS")


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            value.update(block)
    return value.hexdigest()


def verify_binary(path, platform, arch):
    # go version -m reads metadata without executing the cross-compiled file.
    info = subprocess.check_output(["go", "version", "-m", path], text=True)
    for setting in ("GOOS=" + platform, "GOARCH=" + arch, "CGO_ENABLED=0", "-trimpath=true"):
        if "\tbuild\t" + setting + "\n" not in info:
            raise ValueError(f"{path.name}: missing {setting}")


def check_package(work, kind, platform, arch):
    script = "build-agent-release.sh" if kind == "agent" else "build-release.sh"
    args = [VERSION, platform, arch]
    if kind == "server-only":
        args.append(kind)
    subprocess.run([ROOT / "scripts" / script, *args], cwd=ROOT, check=True)
    windows = platform == "windows"
    basename = f"honeynet-{kind}-{VERSION}-{platform}-{arch}"
    archive = work / (basename + (".zip" if windows else ".tar.gz"))
    if Path(f"{archive}.sha256").read_text() != f"{digest(archive)}  {archive.name}\n":
        raise ValueError(f"Invalid SHA-256 for {archive.name}")

    exe, ext = (".exe", ".ps1") if windows else ("", ".sh")
    binaries = {}
    required = ["VERSION", "SHA256SUMS", "LICENSE", "THIRD_PARTY_NOTICES.md", "SECURITY.md", "CHANGELOG.md", "README.md",
                "README.en.md", "README.zh-TW.md",
                "docs/guide.md", "docs/软件安装指南.md", "docs/用户手册.md", "docs/产品白皮书.md",
                "docs/reviews/2026-12-13-model.md",
                "docs/reviews/2026-12-21-traffic-steering-and-domains.md",
                "docs/reviews/2026-12-21-v030-evolution.md",
                "docs/screenshots/overview.png"]
    if platform == "linux" and kind != "server-only":
        required += ["deploy/systemd/honeynet-edge-agent.service",
                     "deploy/systemd/honeynet-decoy.service", "deploy/systemd/40-decoy-local.conf"]
    if kind != "agent":
        required += ["web/dist/index.html", "configs/server.example.yaml", "scripts/install-server" + ext,
                     "docs/reviews/2026-12-12-production-ops.md", "docs/reviews/2026-12-12-backup.md",
                     "docs/reviews/2026-12-12-honeynet.md", "docs/reviews/2026-12-12-offsite.md",
                     "docs/reviews/2026-12-12-ai-interaction.md", "docs/reviews/2026-12-12-soar-integration.md",
                     "docs/reviews/2026-12-12-chat.md", "docs/reviews/2026-12-12-simulated-terminal.md",
                     "docs/reviews/2026-12-12-honeynet-interactions.md"]
        binaries["bin/honeynet-server" + exe] = (platform, arch)
        if not windows:
            required += ["scripts/uninstall-server.sh", "scripts/one-click-deploy.sh", "scripts/lib/network.sh", "deploy/systemd/honeynet-server.service",
                         "deploy/systemd/honeynet-pi.service", "deploy/systemd/20-pi-local.conf",
                         "deploy/clickhouse/init/bootstrap.sh", "scripts/install-clickhouse.sh",
                         "scripts/migrate-clickhouse.sh", "scripts/smoke-clickhouse.sh", "scripts/check-migration.sh",
                         "scripts/uninstall-clickhouse.sh",
                         "migrations/clickhouse/001_security_events.sql",
                         "migrations/clickhouse/002_event_rollups.sql",
                         "migrations/clickhouse/003_correlation_columns.sql",
                         "scripts/backup-honeynet.sh", "scripts/verify-backup.sh",
                         "scripts/export-backup.sh", "scripts/offsite.py", "scripts/offsite-drill.sh",
                         "deploy/systemd/honeynet-backup.service", "deploy/systemd/honeynet-backup.timer",
                         "deploy/systemd/honeynet-verify-backup.service", "deploy/systemd/honeynet-verify-backup.timer",
                         "deploy/grafana/honeynet-overview.json",
                         "deploy/prometheus/honeynet-alerts.rules.yml",
                         "deploy/prometheus/honeynet-alerts.test.yml"]
    if kind == "server" and not windows:
        required += ["scripts/check-first-boot.py"]
    if kind == "server-only":
        required.append("SERVER_ONLY")
    else:
        required.append("templates/web/services/config.json")
        binaries["bin/honeynet-agent" + exe] = (platform, arch)
        if not windows:
            binaries["bin/honeynet-agent-guard"] = (platform, arch)
        if kind == "agent":
            if platform == "darwin":
                required += ["scripts/install-agent-darwin.sh", "deploy/launchd/com.honeynet.agent.plist"]
            elif platform == "linux":
                required += ["scripts/install-agent.sh", "deploy/systemd/honeynet-node-agent.service"]
            else:
                required.append("scripts/install-agent" + ext)
        else:
            required += ["downloads/honeypot-templates-server" + suffix for suffix in (".zip", ".tar.gz")]
            for target in ("386", "amd64", "arm", "arm64", "loong64"):
                for name in ("agent", "agent-guard"):
                    binaries[f"downloads/honeynet-{name}-linux-{target}"] = ("linux", target)
            for target in ("amd64", "arm64"):
                for name in ("agent", "agent-guard"):
                    binaries[f"downloads/honeynet-{name}-darwin-{target}"] = ("darwin", target)
            for target in ("386", "amd64", "arm64"):
                binaries[f"downloads/honeynet-agent-windows-{target}.exe"] = ("windows", target)

    with (zipfile.ZipFile(archive) if windows else tarfile.open(archive)) as package:
        names = package.namelist() if windows else package.getnames()
        members = {name[len(basename) + 1:] for name in names if name.startswith(basename + "/")}
        missing = (set(required) | set(binaries)) - members
        if missing:
            raise ValueError(f"{archive.name} incomplete: {sorted(missing)}")
        page = f"{basename}/docs/reviews/2026-12-12-simulated-terminal.md"
        with (package.open(page) if windows else package.extractfile(page)) as stream:
            text = stream.read().decode("utf-8")
            if "](../../internal/" in text or "github.com/Ta0ing/Honeynet/blob/master/internal/" not in text:
                raise ValueError("Packaged documentation must link to the omitted source files")
        if any(name.startswith(("output/", "geoip/", "data/", "backups/")) or
               name.lower().endswith((".req", ".pem", ".key", ".db", ".ipdb", ".env", ".gguf", ".log", ".pcap"))
               for name in members):
            raise ValueError("Private data or generated evidence in package")
        with (package.open(f"{basename}/VERSION") if windows else package.extractfile(f"{basename}/VERSION")) as stream:
            if stream.read().decode("utf-8").strip() != VERSION:
                raise ValueError("Packaged VERSION mismatch")
        verify_checksums(set(names), basename + "/", lambda n: (package.open(n) if windows else package.extractfile(n)).read())
        if kind == "server-only" and any(name.startswith(("bin/honeynet-agent", "templates/", "downloads/")) for name in members):
            raise ValueError("Agent assets in a server-only build")
        if windows and package.testzip() is not None:
            raise ValueError("ZIP integrity check failed")
        if not windows:
            for name in binaries.keys() | {path for path in required if path.endswith((".sh", ".py"))}:
                if not package.getmember(f"{basename}/{name}").mode & 0o111:
                    raise ValueError(f"Missing executable mode: {name}")
        for name, (target_os, target_arch) in binaries.items():
            key = f"{basename}/{name}"
            with (package.open(key) if windows else package.extractfile(key)) as stream:
                scratch = work / "binary"
                scratch.write_bytes(stream.read())
            verify_binary(scratch, target_os, target_arch)
    print(f"Verified {archive.name} ({len(binaries)} binaries)", flush=True)
    return digest(archive)


def check_defaults():
    for name in ("configs/server.example.yaml", "scripts/install-server.sh", "scripts/install-server.ps1"):
        content = (ROOT / name).read_text()
        if not re.search(r'(?m)^(?:\s*echo ")?ai:"?\n(?:\s*echo ")?  enabled: false"?$', content):
            raise ValueError(f"AI analysis is not disabled in {name}")
        if "  send_raw_packet: false" not in content:
            raise ValueError(f"Raw packet sharing is not disabled in {name}")
        if "mcp_enabled: false" not in content:
            raise ValueError(f"MCP is not disabled by default in {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--docs-only", action="store_true", help="check packaged documentation offline")
    args = parser.parse_args()
    check_release_docs()
    if args.docs_only:
        raise SystemExit(0)
    check_defaults()
    with tempfile.TemporaryDirectory(prefix="honeynet release ") as temp:
        work = Path(temp).resolve()
        os.environ["HONEYPOT_RELEASE_DIR"] = str(work)
        for args in (["bad/path"], ["a" * 65], [VERSION, "windows", "arm64"]):
            result = subprocess.run([ROOT / "scripts/build-release.sh", *args], cwd=ROOT)
            if result.returncode != 2 or any(work.iterdir()):
                raise ValueError(f"Invalid release arguments accepted: {args}")
        check_package(work, "server", "linux", "amd64")
        check_package(work, "server-only", "windows", "amd64")
        check_package(work, "agent", "linux", "arm64")
        check_package(work, "agent", "darwin", "arm64")
        check_package(work, "agent", "windows", "arm64")
        first = check_package(work, "agent", "windows", "amd64")
        if first != check_package(work, "agent", "windows", "amd64"):
            raise ValueError("Repeated Windows Agent builds are not byte-identical")
        if list(work.glob(".honeynet-build.*")):
            raise ValueError("Release left staging files behind")
