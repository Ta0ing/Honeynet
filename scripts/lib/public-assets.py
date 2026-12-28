"""Stage only reviewed, portable public assets. Do not copy local captures."""
import argparse
import json
import re
import shutil
import struct
import subprocess
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED_REVIEW = "2026-12-12-intel-readiness.md"
SCREENS = (
    "overview",
    "steering-waf",
    "steering-waf-snippets",
    "steering-darkip",
    "steering-pbr-commands",
    "steering-bgp",
    "network-domains",
    "coverage-scopes",
    "agent-health",
    "node-onboarding",
    "pots-matrix",
    "instances",
    "host-personas",
    "decoys",
    "canary-causal-graph",
    "service-preview",
    "templates",
    "web-persona-portal",
    "alerts-incidents",
    "attack-episodes",
    "attack-events",
    "event-evidence",
    "artifact-vault",
    "interaction-timeline",
    "attack-sources",
    "credentials",
    "reports",
    "scan-awareness",
    "pi-review",
    "monitor",
)

MAX_TEMPLATE_FILE_BYTES = 10 * 1024 * 1024
MAX_TEMPLATE_PACK_BYTES = 150 * 1024 * 1024
FORBIDDEN_TEMPLATE_PATH_RE = re.compile(
    r"(?i)(?:^|/)\.env(?:$|\.(?!example$))|\.(?:agekey|key|pem|p12|pfx|db|ipdb|gguf|log|req|pcap|pcapng|har)$"
)
HEADER_NAME_RE = re.compile(r"[A-Za-z0-9_-]+")
RETIRED_TEMPLATE_MARKERS = ("Last reporting interval", "Document register", "AvailableDocument")
BANNED_TEMPLATE_BEACONS = (
    "pv.sohu.com",
    "zhugeio",
    "hm.baidu.com/hm.js",
    "saved from url=",
)


def require(condition, reason):
    if not condition:
        raise SystemExit("Public package check failed: " + reason)


def validate_res_metadata(relative, raw):
    """Ensure .res files are strict UTF-8 JSON objects with safe headers and relative Locations."""
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SystemExit(f"Public package check failed: invalid UTF-8 JSON in {relative}: {exc}")
    require(isinstance(meta, dict) and len(meta) > 0,
            "response metadata must be a non-empty JSON object: " + relative)
    for key, value in meta.items():
        require(isinstance(key, str) and bool(HEADER_NAME_RE.fullmatch(key)),
                f"invalid response header name in {relative}: {key!r}")
        if key.lower() == "status-code":
            if isinstance(value, int) and not isinstance(value, bool):
                code = value
            elif isinstance(value, str) and value.isdigit():
                code = int(value)
            else:
                require(False, f"invalid status-code in {relative}: {value!r}")
            require(200 <= code <= 599, f"out-of-range status-code in {relative}: {code}")
            continue
        require(isinstance(value, str) and "\r" not in value and "\n" not in value and "\x00" not in value,
                f"unsafe header value in {relative}: {key}")
        if key.lower() == "location":
            loc = value.strip()
            require(loc.startswith("/") and not loc.startswith("//") and "://" not in loc,
                    f"non-relative Location header in {relative}: {value}")


def validate_template_text(relative, raw):
    """Decode text safely and reject retired dummy placeholders or banned phone-home beacons."""
    text = raw.decode("utf-8", errors="ignore")
    require(not any(marker in text for marker in RETIRED_TEMPLATE_MARKERS),
            "retired placeholder marker in template: " + relative)
    lowered = text.lower()
    require(not any(beacon in lowered for beacon in BANNED_TEMPLATE_BEACONS),
            "banned phone-home beacon or capture comment in template: " + relative)


def templates():
    root = ROOT / "honeypot-templates-server/services"
    config_path = root / "config.json"
    require(config_path.is_file() and not config_path.is_symlink(), "missing web template config.json")
    manifest = json.loads(config_path.read_text(encoding="utf-8"))
    require(isinstance(manifest, dict) and len(manifest) == 68 and "router-cmcc" in manifest, "template inventory")

    active_services = set()
    for name, entry in manifest.items():
        require(
            re.fullmatch(r"[a-z0-9-]+", name)
            and isinstance(entry, dict)
            and set(entry) == {"root", "index", "https"}
            and entry["root"] == "root"
            and entry["https"] is True
            and entry["index"] in ("index.html", "index.htm", "index.jsp", "core/auth/login/index.html"),
            "unexpected template configuration",
        )
        service_dir = root / name
        if name == "router-cmcc":  # Reserved catalog entry without a local template directory.
            require(not service_dir.exists() and not service_dir.is_symlink(),
                    "reserved router-cmcc must not have a directory on disk")
        else:
            active_services.add(name)
            index_path = service_dir / entry["root"] / entry["index"]
            require(service_dir.is_dir() and not service_dir.is_symlink(),
                    "missing template directory: " + name)
            require(index_path.is_file() and not index_path.is_symlink(),
                    "missing template entrypoint: " + name)
    require(len(active_services) == 67, "expected 67 active template directories")

    for top in sorted(root.iterdir()):
        require(not top.is_symlink(), "symlink in web templates: " + top.name)
        if top.name == "config.json":
            continue
        require(top.is_dir() and top.name in active_services,
                "unexpected top-level directory in web templates: " + top.name)

    total_bytes = config_path.stat().st_size
    yield config_path

    for path in sorted(root.rglob("*")):
        rel_path = path.relative_to(root)
        relative = rel_path.as_posix()
        parts = rel_path.parts
        require(not path.is_symlink(), "symlink in web templates: " + relative)
        require(not any(p in {".DS_Store", "._.DS_Store", "WEB-INF", "META-INF"} or p.startswith("._") for p in parts),
                "forbidden metadata or WEB-INF entry in web templates: " + relative)
        if path.is_dir():
            require(parts[0] in active_services, "unexpected template directory: " + relative)
            if len(parts) >= 2:
                require(parts[1] == "root", "template assets must reside under root/: " + relative)
            continue
        if relative == "config.json":
            continue
        require(len(parts) >= 3 and parts[0] in active_services and parts[1] == "root",
                "unscoped web asset outside service root: " + relative)
        require(path.name != "meta.json" and not FORBIDDEN_TEMPLATE_PATH_RE.search(relative),
                "forbidden crawler or private file in web templates: " + relative)

        raw = path.read_bytes()
        size = len(raw)
        require(size < MAX_TEMPLATE_FILE_BYTES, f"oversized web asset ({size} bytes): " + relative)
        total_bytes += size
        require(total_bytes < MAX_TEMPLATE_PACK_BYTES, "web template pack exceeds 150 MiB limit")
        require(raw[:2] != b"MZ", "Win32 PE executable in web templates: " + relative)

        if relative.endswith(".res"):
            validate_res_metadata(relative, raw)
        validate_template_text(relative, raw)
        yield path


def screenshots():
    for name in SCREENS:
        path = ROOT / "docs/screenshots" / (name + ".png")
        require(path.is_file() and not path.is_symlink(), "missing screenshot")
        raw = path.read_bytes()
        require(raw[:8] == b"\x89PNG\r\n\x1a\n", "invalid screenshot")
        pos, chunks = 8, []
        while pos + 12 <= len(raw):
            length, kind = struct.unpack_from(">I4s", raw, pos)
            chunks.append(kind)
            pos += 12 + length
        require(pos == len(raw) and chunks[:1] == [b"IHDR"] and chunks[-1:] == [b"IEND"]
                and set(chunks[1:-1]) == {b"IDAT"}, "PNG metadata or trailing content")
        yield path


def link_sources(stage, version):
    """Keep local documentation offline and link omitted source files to GitHub."""
    require(not (stage / "docs/reviews" / EXCLUDED_REVIEW).exists(), "excluded review in package")
    ref = "v" + version if re.fullmatch(r"\d+\.\d+\.\d+", version) else "master"
    for page in stage.rglob("*.md"):
        if not page.is_file() or page.relative_to(stage).parts[:3] == ("templates", "web", "services"):
            continue

        def resolve(match):
            target = (page.parent / match[1]).resolve()
            relative = target.relative_to(stage)
            if target.exists():
                return match[0]
            source = ROOT / relative
            require(source.exists(), "broken reference in " + page.name)
            kind = "tree" if source.is_dir() else "blob"
            return f"](https://github.com/Ta0ing/Honeynet/{kind}/{ref}/{quote(relative.as_posix())}"

        # An excluded review must never fall back to a GitHub source link.
        text = page.read_text(encoding="utf-8")
        require(EXCLUDED_REVIEW not in text, "reference to excluded review in " + page.name)
        linked = re.sub(r"\]\(([^:\s#)]+)(?=[)#])", resolve, text)
        if text != linked:
            page.write_text(linked, encoding="utf-8")


def check_index():
    files = [f for f in subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0") if f]
    file_set = set(files)
    forbidden = re.compile(r"(?i)^(?:releases|output|backups|data|downloads|cve-rules-decrypted/Template)/"
                           r"|(?:^|/)\.env(?:$|\.(?!example$))|\.(?:agekey|key|pem|p12|pfx|db|ipdb|gguf|log|req|pcap|har)$")
    require(not any(forbidden.search(f) for f in files), "private file or generated output in Git index")
    review = "docs/reviews/" + EXCLUDED_REVIEW
    attr = subprocess.check_output(["git", "check-attr", "-z", "export-ignore", "--", review], cwd=ROOT)
    require(attr.split(b"\0")[2] == b"set", "missing source archive exclusion")
    expected = {p.relative_to(ROOT).as_posix() for p in screenshots()}
    require(expected == {p for p in file_set if p.startswith("docs/screenshots/")}, "screenshot inventory")
    expected_templates = {p.relative_to(ROOT).as_posix() for p in templates()}
    require(expected_templates == {p for p in file_set if p.startswith("honeypot-templates-server/")},
            "untracked or stale template in Git index")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["templates", "screenshots", "index", "docs"])
    parser.add_argument("destination", type=Path, nargs="?")
    parser.add_argument("--version")
    args = parser.parse_args()
    if args.mode == "docs":
        require(args.destination and args.version, "documentation needs a staging directory and version")
        link_sources(args.destination.resolve(), args.version)
        return
    if args.mode == "index":
        check_index()
        return
    paths = list(templates() if args.mode == "templates" else screenshots())
    if args.destination:
        base = ROOT / "honeypot-templates-server" if args.mode == "templates" else ROOT
        for path in paths:
            dest = args.destination / path.relative_to(base)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)


if __name__ == "__main__":
    main()
