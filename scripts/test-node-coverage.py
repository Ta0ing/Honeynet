"""Two disposable Linux agents, distinct IPs and one real management plane on a private Docker network."""
from contextlib import ExitStack
from datetime import datetime, timedelta
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "mysql:8.4"
SCOPES = "/operations/coverage-scopes"


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def docker(*args, data=None, env=None):
    result = subprocess.run(["docker", *args], text=True, input=data, capture_output=True,
                            env={**os.environ, **(env or {})}, timeout=90)
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed: {result.stderr.strip()[:150]}")
    return result.stdout.strip()


def until(check, reason, timeout=75, interval=1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():
            return
        time.sleep(interval)
    raise RuntimeError(reason)


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def start_agent(worker):
    docker("exec", "-d", worker, "sh", "-ec",
           'umask 077; echo "$$" > /agent.pid; exec /agent --config /agent.json')


def stop_agent(worker):
    # Signal only our executable in this disposable worker, preserving its IP and state.
    docker("exec", worker, "sh", "-ec",
           'pid=$(cat /agent.pid); test "$pid" -gt 1; test "/proc/$pid/exe" -ef /agent; kill -TERM "$pid"')
    until(lambda: docker("exec", worker, "sh", "-c",
                         'test ! -e "/proc/$(cat /agent.pid)/exe" && echo exited || :') == "exited",
          "Agent did not exit", timeout=10)


def main():
    require(docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").startswith("unix://")
            and os.getenv("DOCKER_HOST", "unix://").startswith("unix://"), "use a local Docker socket")
    arch = docker("image", "inspect", "--format", "{{.Architecture}}", IMAGE)
    with ExitStack() as cleanup:
        work = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
        for binary in ("server", "agent"):
            subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                            "-o", work / binary, "./cmd/" + binary], cwd=ROOT, check=True,
                           env={**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0",
                                "GOPROXY": "off", "GONOPROXY": "none"})
        network = "honeynet-fixture-" + secrets.token_hex(6)
        docker("network", "create", "--internal", network)
        cleanup.callback(docker, "network", "rm", network)
        spec = json.loads(docker("network", "inspect", network))[0]
        subnet = ipaddress.ip_network(spec["IPAM"]["Config"][0]["Subnet"])
        require(spec["Internal"] and subnet.is_private and subnet.version == 4, "expected isolated IPv4 subnet")

        def container(*args, env=None):
            cid = docker("run", "--pull=never", "--network", network, "-e", "NO_PROXY=*", "-e", "no_proxy=*",
                         "-d", *args, env=env)
            cleanup.callback(docker, "rm", "-fv", cid)
            address = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cid)
            require(ipaddress.ip_address(address) in subnet, "unexpected container address")
            return cid, address

        password = secrets.token_hex(20)
        user = secrets.token_hex(20)
        server, host = container("--tmpfs", "/var/lib/mysql", "-e", "MYSQL_RANDOM_ROOT_PASSWORD=yes",
                                 "-e", "MYSQL_USER=fixture", "-e", "MYSQL_DATABASE=fixture", "-e", "MYSQL_PASSWORD",
                                 IMAGE, env={"MYSQL_PASSWORD": password})
        workers = [container("--entrypoint", "sleep", IMAGE, "infinity") for _ in range(2)]
        url = f"https://{host}:9443"
        docker("cp", str(work / "server"), server + ":/server")
        docker("cp", str(ROOT / "cve-rules-decrypted/Yara"), server + ":/rules")
        until(lambda: docker("exec", server, "sh", "-c",
                            'MYSQL_PWD="$MYSQL_PASSWORD" mysql -h127.0.0.1 -ufixture fixture -Ns -e "SELECT 1" 2>/dev/null || :') == "1",
              "MySQL did not start")
        env = dict(HONEYPOT_DATABASE_DSN=f"fixture:{password}@tcp(127.0.0.1:3306)/fixture?parseTime=true&charset=utf8mb4",
                   HONEYPOT_ADDR=":9443", HONEYPOT_TLS_ENABLED="true", HONEYPOT_PUBLIC_URL=url,
                   HONEYPOT_AGENT_ADDR=":8443", HONEYPOT_AGENT_PUBLIC_URL=f"https://{host}:8443",
                   HONEYPOT_PKI_DIR="/pki", HONEYPOT_ADMIN_PASSWORD=user, HONEYPOT_JWT_SECRET=secrets.token_hex(32),
                   HONEYPOT_DETECTION_RULES_DIR="/rules", GIN_MODE="release")
        docker("exec", "-d", *(arg for name in env for arg in ("-e", name)), server, "/server", env=env)
        until(lambda: docker("exec", server, "sh", "-c",
                            "curl -qfsS --max-time 2 --cacert /pki/ca.crt https://127.0.0.1:9443/healthz 2>/dev/null || :"),
              "console did not start")
        token = ""

        def api(path, payload=None):
            config = 'header = "Content-Type: application/json"\n'
            if token:
                config += f'header = "Authorization: Bearer {token}"\n'
            if payload is not None:
                config += "data = " + json.dumps(json.dumps(payload)) + "\n"
            body = docker("exec", "-i", server, "curl", "-qsS", "--max-time", "6", "--cacert", "/pki/ca.crt",
                          "--config", "-", url + "/api/v1" + path, data=config)
            result = json.loads(body)
            require("data" in result, f"{path} returned {result.get('code')}")
            return result["data"]

        token = api("/auth/login", dict(username="admin", password=user))["token"]
        require(not api("/ai/status")["enabled"], "AI unexpectedly enabled")
        require(api("/nodes")["local_enrollment"] is False, "internal gateway labeled as loopback")
        scope = api(SCOPES, dict(name="Two sites", cidr=str(subnet), addresses=[ip for _, ip in workers]))
        path = SCOPES + "/" + scope["id"]

        def covered(count):
            data = api(path)
            return data["scope"]["confirmed"] == count and data["listeners"]["explicit"] == count

        def briefing(count):
            report = api("/operations/pi/snapshot", dict(objective="coverage"))
            metrics = {m["label"]: m["value"] for m in report["records"][0]["metrics"]}
            require(metrics["授权业务 IP（去重）"] == 2 and metrics["已确认覆盖 IP"] == count
                    and metrics["待核实业务 IP"] == 2 - count, "briefing disagrees with confirmed inventory")
            require(all(ip not in str(report) for _, ip in workers), "raw IP in aggregate briefing")
            return report["run_id"]

        require(covered(0), "unassigned IPs counted as covered")
        briefing(0)
        node_ids, pots = [], []
        for i, (worker, address) in enumerate(workers):
            created = api("/nodes", dict(name=f"site-{i}", ip=address, os="linux", arch=arch))
            node = created["node"]["id"]
            node_ids.append(node)
            cfg = dict(server_url=url, node_id=node, agent_url=created["agent_url"], state_dir="/state",
                       registration_token=created["registration_token"], ca_sha256=created["ca_sha256"])
            docker("cp", str(work / "agent"), worker + ":/agent")
            docker("exec", "-i", worker, "sh", "-c", "umask 077; cat > /agent.json", data=json.dumps(cfg))
            start_agent(worker)
            until(lambda: api("/nodes/" + node)["node"]["status"] == "online", "agent enrollment failed")
            pot = api("/pots", dict(node_id=node, name=f"service-{i}", service_code="http", port=18080,
                                   desired_status="running", config=dict(bind=address)))
            for flag in ("ai_defense", "ai_interaction", "ai_chat", "ai_terminal"):
                require(not pot["config"].get(flag), "unexpected " + flag)
            pots.append(pot["id"])
        until(lambda: covered(2), "expected two converged IPs")
        briefing(2)

        def exercise(i, phase):
            address = workers[i][1]
            marker = f"/fixture-{phase}-{i}"
            status = docker("exec", server, "curl", "-qsS", "--max-time", "4", "-o", "/dev/null",
                            "-w", "%{http_code}", f"http://{address}:18080{marker}")
            require(status == "200", "fixture did not answer")

            def attributed():
                rows = [e for e in api("/events?event_type=web.request")["items"] if e["payload"].get("path") == marker]
                if not rows:
                    return False
                event = rows[0]
                require(len(rows) == 1 and event["node_id"] == node_ids[i] and event["pot_id"] == pots[i]
                        and event["dst_ip"] == event["observed_dst_ip"] == address and event["dst_port"] == 18080,
                        "HTTP event duplicated or attributed to another node, service or address")
                return True

            until(attributed, f"missing {phase} HTTP event for site-{i}", timeout=30)

        for i in range(2):
            exercise(i, "initial")
        until(lambda: all(api("/nodes/" + node)["event_count"] >= 1 for node in node_ids),
              "an agent did not deliver an event")
        print("PASS two private IPs, two mTLS enrollments, explicit listeners, HTTP 200 and event delivery")
        api("/pots/" + pots[0] + "/stop", {})
        until(lambda: covered(1), "stopped service still covered")
        gaps = api(path + "?view=gaps")
        require(gaps["total"] == 1 and gaps["items"][0]["ip"] == workers[0][1], "wrong gap")
        followups = "/operations/followups"
        task = api(followups, dict(topic="coverage", run_id=briefing(1)))
        task_path = followups + "/" + task["id"]
        api("/pots/" + pots[0] + "/start", {})
        until(lambda: covered(2), "service did not recover")
        require(api(path + "?view=gaps")["total"] == 0, "stale gap")
        briefing(2)
        api(task_path + "/check", {})
        review = next(item for item in api(followups)["items"] if item["id"] == task["id"])
        require(review["source"] == "snapshot" and review["change"] == "decreased" and review["checks"] == 1,
                "follow-up did not confirm improved coverage")
        closed = api(task_path + "/finish", dict(checks=review["checks"], outcome="verified"))
        require(closed["outcome"] == "verified", "follow-up outcome not recorded")
        print("PASS inventory and snapshot 0/2 -> 2/2 -> 1/2 -> 2/2, closed follow-up, no published ports")

        def inventory(disconnected, renewed_after=None):
            data = api(path)
            rows = {row["ip"]: row for row in data["items"]}
            listeners = data["listeners"]
            require(data["scope"]["count"] == data["total"] == len(rows) == 2 and
                    data["scope"]["confirmed"] == listeners["explicit"] == 2 - int(disconnected) and
                    listeners["unverified"] == int(disconnected), "wrong confirmed or unverified count")
            for i, (_, address) in enumerate(workers):
                row = rows[address]
                require(row["node_id"] == node_ids[i], "address moved to another node")
                if disconnected and i == 1:
                    require(row["status"] == "offline" and not row.get("matches") and not row.get("observed_at"),
                            "disconnected address retained evidence")
                else:
                    require(row["status"] == "confirmed" and row["matches"] == 1, "missing active listener")
                    observed = timestamp(row["observed_at"])
                    require(timedelta() <= timestamp(data["observed_at"]) - observed < timedelta(seconds=90),
                            "expired listener evidence")
                    if renewed_after and i == 1:
                        require(observed > renewed_after, "restored coverage used old evidence")

        # Keep site-0 serving. Stop the site-1 Agent process, leaving desired state untouched.
        inventory(False)
        detail = "/nodes/" + node_ids[1]
        baseline = api(detail)
        prior = baseline["node"]
        expiry = timestamp(prior["health"]["expires_at"])
        grace = timestamp(baseline["server_time"]) + timedelta(seconds=45)
        require(expiry - timestamp(prior["health"]["observed_at"]) == timedelta(seconds=90),
                "unexpected observation validity period")
        require(prior["certificate_serial"] and prior["health"]["state"] == "healthy",
                "site-1 lacks a healthy enrolled identity")
        started = time.monotonic()
        stop_agent(workers[1][0])
        until(lambda: api(detail)["node"]["health"]["reason"] == "offline",
              "disconnected Agent still healthy", timeout=12)
        require(api(detail)["node"]["status"] == "online", "missing reconnect grace period")
        inventory(True)
        gaps = api(path + "?view=gaps")
        require(gaps["total"] == 1 and gaps["items"][0]["ip"] == workers[1][1],
                "offline address attributed to the wrong site")
        briefing(1)
        exercise(0, "peer-offline")
        print("PASS during reconnect grace: only site-1 lost coverage, site-0 HTTP and event delivery active", flush=True)

        def disconnected():
            snapshot = api(detail)
            node = snapshot["node"]
            require(node["health"]["reason"] == "offline" and node["health"]["state"] == "unknown"
                    and node["delivery"] is None and not node["can_recheck"], "reused stale session evidence")
            inventory(True)
            if node["status"] != "offline":
                return False
            now = timestamp(snapshot["server_time"])
            require(now >= grace, "presence marked offline before grace elapsed")
            return now >= expiry

        until(disconnected, "offline state or prior observation expiry missing", timeout=110, interval=3)
        briefing(1)
        print(f"PASS offline after grace and past heartbeat expiry ({time.monotonic()-started:.1f}s), 1/2 covered", flush=True)
        restart = time.monotonic()
        start_agent(workers[1][0])
        until(lambda: covered(2), "Agent did not restore coverage after restart")
        current = api(detail)["node"]
        require(api("/nodes")["total"] == 2 and current["id"] == prior["id"] and
                current["certificate_serial"] == prior["certificate_serial"], "Agent identity changed")
        require(current["status"] == "online" and current["health"]["state"] == "healthy"
                and current["pot_sync_status"] == current["detection_rule_status"] == "synced"
                and current["pot_applied_revision"] == current["pot_revision"] == prior["pot_revision"]
                and current["detection_rule_digest"] == prior["detection_rule_digest"]
                and min(timestamp(current["health"]["observed_at"]), timestamp(current["pot_synced_at"]),
                        timestamp(current["detection_rule_synced_at"])) > expiry, "reused pre-restart receipts")
        inventory(False, renewed_after=expiry)
        require(api(path + "?view=gaps")["total"] == 0, "stale gap after restart")
        briefing(2)
        for i in range(2):
            exercise(i, "recovered")
        print(f"PASS original node, mTLS certificate, rules and targets, fresh receipts and both HTTP events "
              f"({time.monotonic()-restart:.1f}s), 2/2 -> 1/2 -> 2/2")


if __name__ == "__main__":
    main()
