#!/usr/bin/env python3
"""Verify a fresh or upgraded Linux TLS installation with --local-builtin --skip-clickhouse."""
import argparse
from datetime import datetime
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time

NODE = "00000000-0000-4000-8000-000000000001"
PORTS = {"http": 18080, "ssh": 18022, "telnet": 18023, "redis": 24379, "mysql": 21306}
UNITS = ("honeynet-server.service", "honeynet-agent.service")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def service_ids():
    ids = []
    for unit in UNITS:
        fields = subprocess.check_output([
            "systemctl", "show", "-p", "ActiveState,UnitFileState,InvocationID,MainPID,NRestarts", unit
        ], timeout=5, text=True)
        values = dict(line.split("=", 1) for line in fields.splitlines())
        require(values["ActiveState"] == "active" and values["UnitFileState"] == "enabled"
                and int(values["MainPID"]) > 0 and values["InvocationID"], f"{unit} not active and enabled")
        ids.append(values)
    return ids


def request(context, port, path, token=None, login=None):
    # Never follow redirects, use environment proxies or include a response in errors.
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=8)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        body = json.dumps(login) if login else None
        conn.request("POST" if login else "GET", path, body, headers)
        resp = conn.getresponse()
        require(resp.status == 200, f"{path} returned HTTP {resp.status}")
        return json.loads(resp.read(4 << 20))["data"]
    finally:
        conn.close()


def inventory_digest(pots):
    """Bind an upgrade to exact instance IDs and settings. Never export the settings."""
    items = pots["items"]
    require(pots["total"] == len(items) > 0 and len({p["id"] for p in items}) == len(items),
            "incomplete or duplicate inventory")
    stable = [{k: p[k] for k in ("id", "node_id", "name", "service_code", "port", "desired_status", "config")}
              for p in sorted(items, key=lambda p: p["id"])]
    return hashlib.sha256(json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_inventory(get):
    items = []
    page = 1
    while True:
        data = get(f"pots?node_id={NODE}&page_size=200&page={page}")
        if page == 1:
            total = data["total"]
        require(data["total"] == total and total >= 1 and data["items"], "inventory changed during check")
        items.extend(data["items"])
        require(len(items) <= total, "unexpected inventory length")
        if len(items) == total:
            return dict(total=total, items=items)
        page += 1


def save_baseline(path, digest):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(digest + "\n")


def validate(node, pots, pipeline, snapshot, version, baseline=None, expect_decoy_model=False):
    require(node["status"] == "online" and node["version"] == version
            and node["health"]["state"] == "healthy", "node not healthy or wrong version")
    if expect_decoy_model:
        caps = node.get("capabilities") or []
        require(isinstance(caps, list) and all(isinstance(c, str) for c in caps)
                and [c for c in caps if c.startswith("decoy.model.")] == ["decoy.model.configured"],
                "interaction model configuration unverified")
    require(node["pot_sync_status"] == "synced" and node["pot_revision"] > 0
            and node["pot_revision"] == node["pot_applied_revision"], "configuration pending")
    rules = pipeline["agent_rules"]
    require(rules["rule_count"] > 0 and pipeline["server_rules"]["rule_count"] > 0
            and node["detection_rule_count"] == rules["rule_count"]
            and str(node["detection_rule_revision"]) == rules["revision_text"]
            and node["detection_rule_status"] == "synced" and node.get("detection_rule_digest"),
            "rule distribution incomplete")
    if baseline is None:
        require(pots["total"] == len(pots["items"]) == len(PORTS)
                and {p["service_code"]: p["port"] for p in pots["items"]} == PORTS,
                "unexpected built-in inventory")
    else:
        require(inventory_digest(pots) == baseline, "instance inventory or settings changed")
    for pot in pots["items"]:
        require(pot["node_id"] == NODE and pot["desired_status"] == pot["actual_status"]
                and (pot["desired_status"] == "running" or
                     (baseline is not None and pot["desired_status"] == "stopped"))
                and (baseline is not None or pot["config"].get("bind") == "127.0.0.1")
                and all(pot["config"].get(key, False) is False
                        for key in ("ai_defense", "ai_interaction", "ai_chat", "ai_terminal")),
                "unexpected listener or AI state")
    require(snapshot["nodes"] == snapshot["coverage"]["confirmed"] == 1
            and snapshot["delivery"]["unknown"] == snapshot["delivery"]["attention"] == 0,
            "unverified coverage or delivery")
    return datetime.fromisoformat(node["health"]["observed_at"].replace("Z", "+00:00"))


def verify_model_settings(ai, expect_local_pi=False):
    require(ai.get("enabled") is False and ai.get("send_raw_packet") is False,
            "unexpected AI analysis or raw packet setting")
    require(ai.get("pi_enabled") is expect_local_pi, "unexpected Pi setting")
    if expect_local_pi:
        require(ai.get("pi_local_only") is True and ai.get("pi_configured") is True,
                "expected a configured local-only Pi provider")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--user", default="admin")
    parser.add_argument("--console-port", type=int, default=443)
    parser.add_argument("--agent-port", type=int, default=8443)
    parser.add_argument("--ca", default="/var/lib/honeynet/pki/ca.crt")
    parser.add_argument("--expect-local-pi", action="store_true",
                        help="verify an existing local-only Pi provider during an upgrade")
    parser.add_argument("--expect-decoy-model", action="store_true",
                        help="require an Agent configuration report without invoking a model")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--capture", type=Path, help="save pre-upgrade inventory digest to a new file")
    mode.add_argument("--baseline", type=Path, help="verify unchanged pre-upgrade inventory and settings")
    args = parser.parse_args()
    if args.expect_local_pi and not (args.capture or args.baseline):
        parser.error("--expect-local-pi is only valid for upgrades")
    expected = None
    if args.baseline:
        expected = args.baseline.read_text().strip()
        require(re.fullmatch("[0-9a-f]{64}", expected), "invalid baseline")
    context = ssl.create_default_context(cafile=args.ca)
    initial = service_ids()
    for port in (args.console_port, args.agent_port):
        data = request(context, port, "/healthz")
        require(data["status"] == "ok" and data["version"] == args.version
                and data["mysql"]["healthy"] is True and data["analytics"]["enabled"] is False
                and data["analytics"]["mode"] == "compatibility", f"unexpected health on {port}")

    password = getpass.getpass() if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
    require(password, "password required via stdin")
    token = request(context, args.console_port, "/api/v1/auth/login",
                    login={"username": args.user, "password": password})["token"]
    del password

    def get(path):
        return request(context, args.console_port, "/api/v1/" + path, token)

    for path in ("dashboard/summary", "dashboard/insights", "operations/followups",
                 "operations/coverage-scopes", "incidents", "asset-markers"):
        get(path)
    verify_model_settings(get("ai/status"), args.expect_local_pi)

    deadline = time.monotonic() + 125
    first = None
    reason = "waiting for a subsequent heartbeat"
    while time.monotonic() < deadline:
        node = get("nodes/" + NODE)["node"]
        pots = read_inventory(get)
        if args.capture and expected is None:
            expected = inventory_digest(pots)
        pipeline = get("detection/pipeline/status")
        snapshot = get("operations/posture")["snapshot"]
        require(initial == service_ids(), "service restarted during verification")
        try:
            observed = validate(node, pots, pipeline, snapshot, args.version, expected, args.expect_decoy_model)
        except RuntimeError as exc:
            reason, first = str(exc), None
        else:
            if first is None:
                first = (observed, time.monotonic())
            if observed > first[0] and time.monotonic() - first[1] >= 30:
                if args.capture:
                    save_baseline(args.capture, expected)
                inventory = "5 loopback listeners" if expected is None else f"{pots['total']} verified instances"
                print(f"PASS {args.version}: TLS, MySQL, console, stable services, heartbeats, "
                      f"{inventory}, config r{node['pot_revision']}, "
                      f"agent/server rules {node['detection_rule_count']}/{pipeline['server_rules']['rule_count']}, "
                      f"analysis, raw forwarding and AI defense off, Pi {'local only' if args.expect_local_pi else 'off'}")
                return
            reason = "no subsequent stable heartbeat"
        time.sleep(5)
    raise RuntimeError(reason)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, http.client.HTTPException,
            ValueError, AttributeError, KeyError, TypeError) as error:
        sys.exit("FAIL " + (str(error) if isinstance(error, RuntimeError) else type(error).__name__))
