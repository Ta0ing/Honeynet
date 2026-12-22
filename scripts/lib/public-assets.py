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
    "attack-events",
    "event-evidence",
    "artifact-vault",
    "interaction-timeline",
    "attack-sources",
    "scan-awareness",
    "pi-review",
    "monitor",
)
EXTRA_ROUTES = {
    "isport/root/index.html.res",
    "isport/root/service/logon？path=overview",
    "isport/root/service/logon？path=overview.res",
    "isport/root/service/POST__generateVerifyCode/index.html",
    "isport/root/service/POST__generateVerifyCode/index.html.res",
    "phpadmin/root/js/codemirror/lib/codemirror.css？v=4.6.6",
    "phpadmin/root/js/codemirror/lib/codemirror.css？v=4.6.6.res",
    "jspspy/root/index.jsp.res",
}


FORBIDDEN_TEMPLATE_RE = re.compile(
    r"(?i)\b(?:https?|wss?|ftp|file|mailto|javascript|vbscript):|"
    r"(?:src|href|action)\s*=\s*[\"']?\s*//|"
    r"<\s*(?:script|iframe|object|embed|applet|base)\b|"
    r"<\s*meta[^>]+http-equiv|"
    r"\bon[a-z]+\s*=|"
    r"@import\b|"
    r"url\s*\(\s*[\"']?\s*(?:https?:|wss?:|ftp:|file:|javascript:|vbscript:|//)"
)
TEMPLATE_ATTR_RE = re.compile(
    r"""(?is)(?<![a-z0-9_-])(?:src|href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
RETIRED_TEMPLATE_MARKERS = ("Last reporting interval", "Document register", "AvailableDocument")


def require(condition, reason):
    if not condition:
        raise SystemExit("Public package check failed: " + reason)


def validate_template_content(relative, text):
    """Reject external links, active scripting/embedding, non-local attrs, and retired dummy markers."""
    require(not FORBIDDEN_TEMPLATE_RE.search(text), "external or active content in template: " + relative)
    for attr in TEMPLATE_ATTR_RE.finditer(text):
        val = next(group for group in attr.groups() if group is not None).strip()
        local_ok = (val.startswith("/") and not val.startswith("//")) or val.startswith("#")
        svg_data_ok = val.lower().startswith("data:image/svg+xml")
        require(local_ok or svg_data_ok, "non-local attribute target in template: " + relative)
    require(not any(marker in text for marker in RETIRED_TEMPLATE_MARKERS),
            "retired placeholder marker in template: " + relative)


def templates():
    root = ROOT / "honeypot-templates-server/services"
    manifest = json.loads((root / "config.json").read_bytes())
    expected = {"config.json"} | EXTRA_ROUTES
    for name, entry in manifest.items():
        require(re.fullmatch(r"[a-z0-9-]+", name) and set(entry) == {"root", "index", "https"}
                and entry["root"] == "root" and entry["https"] is True
                and entry["index"] in ("index.html", "index.htm", "index.jsp", "core/auth/login/index.html"),
                "unexpected template configuration")
        if name != "router-cmcc":  # Reserved catalog entry without a local template.
            expected.add(name + "/root/" + entry["index"])
    require(len(manifest) == 68 and "router-cmcc" in manifest, "template inventory")
    for path in root.rglob("*"):
        require(not path.is_symlink(), "symlink in web templates")
        if path.is_dir() or path.name in {".DS_Store", "._.DS_Store"}:
            continue
        require(path.relative_to(root).as_posix() in expected, "unreviewed web asset")
    for relative in sorted(expected):
        path = root / relative
        require(path.is_file() and path.stat().st_size < 32768, "missing or oversized web asset")
        text = path.read_text(encoding="utf-8")
        validate_template_content(relative, text)
        if relative.endswith(".res"):
            for k, v in json.loads(text).items():
                require((k, v) in {("Status-Code", 302), ("Location", "/service/logon?path=overview"),
                                    ("Content-Type", "application/json"), ("Content-Type", "text/html; charset=utf-8"),
                                    ("Content-Type", "text/css; charset=utf-8")}, "unreviewed response metadata")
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
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    forbidden = re.compile(r"(?i)^(?:releases|output|backups|data|downloads|cve-rules-decrypted/Template)/"
                           r"|(?:^|/)\.env(?:$|\.(?!example$))|\.(?:agekey|key|pem|p12|pfx|db|ipdb|gguf|log|req|pcap|har)$")
    require(not any(forbidden.search(f) for f in files), "private file or generated output in Git index")
    review = "docs/reviews/" + EXCLUDED_REVIEW
    attr = subprocess.check_output(["git", "check-attr", "-z", "export-ignore", "--", review], cwd=ROOT)
    require(attr.split(b"\0")[2] == b"set", "missing source archive exclusion")
    expected = {p.relative_to(ROOT).as_posix() for p in screenshots()}
    require(expected == {p for p in files if p.startswith("docs/screenshots/")}, "screenshot inventory")
    require(all(p.relative_to(ROOT).as_posix() in files for p in templates()), "untracked template")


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
