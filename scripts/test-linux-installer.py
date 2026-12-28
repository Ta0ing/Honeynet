"""Run the installer against disposable files and test doubles, without sudo."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parent
# The restricted PATH has no real service, account, network or owner tools.
STUB = r'''#!/bin/sh
set -eu
case "${0##*/}" in
  id) echo 0 ;;
  getent|curl|groupadd|useradd|chgrp) exit 0 ;;
  chown) echo "chown $*" >> "$FIXTURE/chown-log"; exit 0 ;;
  hostname) echo 127.0.0.1 ;;
  systemctl)
    echo "$*" >> "$FIXTURE/commands"
    case "$1" in
      show)
        if [ "$UNIT" = absent ]; then echo LoadState=not-found
        else echo LoadState=loaded; echo "ExecStart=/bin/agent --config $FIXTURE/etc/honeynet/$UNIT.json"
        fi ;;
      is-active)
        if [ "${2:-}" = "--quiet" ] && [ "${3:-}" = honeynet-server.service ] && [ -f "$FIXTURE/server-active" ]; then exit 0; fi
        if [ "${2:-}" = "--quiet" ] && [ "${3:-}" = honeynet-agent.service ] && [ -f "$FIXTURE/agent-active" ]; then exit 0; fi
        exit 1 ;;
      is-enabled) exit 1 ;;
      stop)
        if [ "${2:-}" = honeynet-server.service ]; then
          rm -f "$FIXTURE/server-active"
          if [ "${REVERSE_STOP_AGENT:-no}" = yes ]; then rm -f "$FIXTURE/agent-active"; fi
        elif [ "${2:-}" = honeynet-agent.service ]; then
          rm -f "$FIXTURE/agent-active"
        fi ;;
      start)
        if [ "$2" = honeynet-server.service ]; then
          cp "$FIXTURE/etc/honeynet/server.yaml" "$FIXTURE/seeded"
          if [ "$FAIL" = yes ]; then exit 1; fi
          : > "$FIXTURE/server-active"
        elif [ "$2" = honeynet-agent.service ]; then
          if [ "${AGENT_FAIL:-no}" = yes ]; then exit 1; fi
          : > "$FIXTURE/agent-active"
        fi ;;
    esac ;;
  install)
    directory=no
    mode=
    owner=
    group=
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -d) directory=yes; shift ;;
        -m) mode=$2; shift 2 ;;
        -o) owner=$2; shift 2 ;;
        -g) group=$2; shift 2 ;;
        *) break ;;
      esac
    done
    if [ "$directory" = yes ]; then
      mkdir -p "$@"
      for dir in "$@"; do
        [ -z "$mode" ] || chmod "$mode" "$dir"
        echo "install -d m=${mode:-} o=${owner:-} g=${group:-} $dir" >> "$FIXTURE/install-log"
      done
    else cp "$1" "$2"; chmod "$mode" "$2"
    fi ;;
  ln) shift; exec "$FIXTURE/tools/link" "$@" ;;
  stat)
    if [ "$(uname)" = Darwin ]; then statmode=$(realstat -f '%Lp:%l' "$3")
    else statmode=$(realstat -c '%a:%h' "$3"); fi
    echo "0:$statmode" ;;
  mysqldump)
    echo "mysqldump $*" >> "$FIXTURE/gate-log"
    if [ "${DUMP_FAIL:-no}" = yes ]; then
      echo "mysqldump: Got error: 1045: Access denied password=supersecret" >&2
      exit 1
    fi
    if [ "${DUMP_INVALID:-no}" = yes ]; then
      echo "-- truncated dump without core tables"
      exit 0
    fi
    cat <<'SQL'
CREATE TABLE `users` (`id` int PRIMARY KEY);
CREATE TABLE `nodes` (`id` int PRIMARY KEY);
CREATE TABLE `pot_instances` (`id` int PRIMARY KEY);
CREATE TABLE `events` (`id` int PRIMARY KEY);
CREATE TABLE `alerts` (`id` int PRIMARY KEY);
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;
SQL
    ;;
  *) exit 1 ;;
esac
'''


def write(path, contents="", mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contents)
    path.chmod(mode)


def exercise(root):
    tools, package = root / "tools", root / "package"
    tools.mkdir()
    for command in "awk cat chmod cp cut date df dirname du find grep gzip mkdir mktemp mv od rm sed sha256sum sleep sort tar tr uname wc".split():
        (tools / command).symlink_to(shutil.which(command))
    for alias, command in (("realstat", "stat"), ("link", "ln")):
        (tools / alias).symlink_to(shutil.which(command))
    for command in "id getent chown curl groupadd useradd chgrp hostname systemctl install ln stat mysqldump".split():
        write(tools / command, STUB, 0o755)

    # Rewrite only the temporary copy. The shipped script accepts no root override.
    mounts = root / "mountinfo"
    write(mounts)

    def prepare(script):
        source = (SCRIPTS / script).read_text()
        source = source.replace("/proc/self/mountinfo", str(mounts))
        for prefix in ("/opt/honeynet", "/etc/honeynet", "/etc/systemd", "/etc/clickhouse-server", "/var/lib/honeynet", "/var/backups/honeynet", "/var/tmp", "/usr/local/libexec/honeynet"):
            source = source.replace(prefix, str(root) + prefix)
        path = package / "scripts" / script
        write(path, source, 0o755)
        return path

    entry = prepare("install-server.sh")
    agent = prepare("install-agent.sh")
    write(package / "scripts/lib/network.sh", (SCRIPTS / "lib/network.sh").read_text())
    snapshot_name = "honeynet-20261225T120000000000Z"
    gate_log = root / "gate-log"
    write(package / "scripts/check-migration.sh", f'''#!/bin/sh
echo "check-migration $*" >> "$FIXTURE/gate-log"
if [ "${{CHECK_MODE:-ok}}" = "block" ]; then
  printf 'BLOCK\\tv033_test\\t1\\n'
  exit 0
fi
if [ "${{CHECK_MODE:-ok}}" = "fail" ]; then
  exit 1
fi
printf 'OK\\tv033_new_tables\\t0\\n'
''', 0o755)
    write(package / "scripts/backup-honeynet.sh", f'''#!/bin/sh
echo "backup-honeynet" >> "$FIXTURE/gate-log"
if [ "${{BACKUP_MODE:-ok}}" = "fail" ]; then
  exit 1
fi
echo "PASS backup {snapshot_name}"
''', 0o755)
    write(package / "scripts/verify-backup.sh", '''#!/bin/sh
echo "verify-backup $*" >> "$FIXTURE/gate-log"
if [ "${VERIFY_MODE:-ok}" = "fail" ]; then
  exit 1
fi
echo "PASS isolated restore and re-export $1"
''', 0o755)
    for name in ("bin/honeynet-server", "bin/honeynet-agent-guard", "web/dist/index.html",
                 "templates/web/services/config.json", "deploy/systemd/honeynet-server.service", "rules/builtin/check"):
        write(package / name)
    write(package / "bin/honeynet-agent", '#!/bin/sh\necho "$*" >> "$FIXTURE/agent-args"\nwhile [ "$#" -gt 0 ]; do if [ "$1" = "--config" ]; then echo "{}" > "$2"; shift 2; else shift; fi; done\n', 0o755)
    (root / "var/tmp").mkdir(parents=True)
    config = root / "etc/honeynet"
    unit = root / "etc/systemd/system/honeynet-agent.service"
    commands = root / "commands"
    install_log = root / "install-log"
    chown_log = root / "chown-log"
    agent_args = root / "agent-args"
    recovery = config / ".server-bootstrap"
    service = package / "deploy/systemd/honeynet-agent.service"
    state_ledger = root / "var/lib/honeynet/install-state.json"

    def run(*args, unit="absent", fail=False, error=None, standalone=False, check_mode="ok", backup_mode="ok", verify_mode="ok", dump_fail=False, dump_invalid=False, reverse_stop_agent=False, agent_fail=False, stable_seconds="0", extra_path=None, skip_ch=True, include_dsn=True):
        write(commands)
        write(gate_log)
        write(install_log)
        write(chown_log)
        write(agent_args)
        path_val = f"{extra_path}:{tools}" if extra_path else str(tools)
        env = dict(PATH=path_val, FIXTURE=str(root), UNIT=unit, FAIL="yes" if fail else "no",
                   CHECK_MODE=check_mode, BACKUP_MODE=backup_mode, VERIFY_MODE=verify_mode,
                   DUMP_FAIL="yes" if dump_fail else "no", DUMP_INVALID="yes" if dump_invalid else "no",
                   REVERSE_STOP_AGENT="yes" if reverse_stop_agent else "no",
                   AGENT_FAIL="yes" if agent_fail else "no",
                   HONEYNET_READY_STABLE_SECONDS=str(stable_seconds),
                   LC_ALL="C")
        flags = [entry, "--mysql-dsn", "fixture"] if include_dsn else [entry]
        if skip_ch:
            flags.insert(1, "--skip-clickhouse")
        if standalone:
            flags = [agent, "--server", "fixture", "--agent-url", "fixture", "--ca-sha256", "fixture",
                     "--node-id", "fixture", "--token", "fixture", "--no-start"]
        result = subprocess.run([shutil.which("dash") or "/bin/sh", *flags, *args],
                                cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        if (result.returncode != 0) != bool(error) or (error and error not in result.stdout):
            raise RuntimeError(f"installer returned {result.returncode}: {result.stdout}")
        return result.stdout

    run(error="Incomplete built-in Agent package")
    assert not commands.read_text()
    write(service, f"ExecStart=/bin/agent --config {config}/builtin-agent.json\n")
    run(unit="agent", error="Cannot establish ownership")
    assert "stop " not in commands.read_text() and not config.exists()
    standalone = config / "agent.json"
    write(standalone, "standalone")
    run(error="Cannot establish ownership")
    write(unit, "standalone unit")
    run("--server-only", unit="agent", fail=True, error="retained for retry")
    assert "honeynet-agent.service" not in commands.read_text()
    assert unit.read_text() == "standalone unit" and standalone.read_text() == "standalone"
    recovery.unlink()
    unit.unlink()
    standalone.unlink()
    orphan = root / "var/lib/honeynet-agent/pending-events.json"
    write(orphan, "[]")
    run(error="Cannot establish ownership")
    orphan.unlink()

    output = run("--local-builtin", fail=True, error="retained for retry")
    seeded = (root / "seeded").read_text()
    assert "seed_local_only: true" in seeded and "ai:\n  enabled: false" in seeded
    assert f"vault:\n  dir: '{root}/var/lib/honeynet/vault'" in seeded
    assert f"ingest:\n  wal_dir: '{root}/var/lib/honeynet/ingest-wal'" in seeded
    assert f"web_bundles:\n  dir: '{root}/var/lib/honeynet/web-bundles'" in seeded
    ilog = install_log.read_text()
    for subdir in ("vault", "ingest-wal", "web-bundles"):
        assert f"install -d m=0700 o=honeynet g=honeynet {root}/var/lib/honeynet/{subdir}" in ilog
        assert (root / "var/lib/honeynet" / subdir).is_dir()
    assert not (config / "server.yaml").exists() and recovery.stat().st_mode & 0o777 == 0o600
    credentials = recovery.read_text()
    assert all(secret not in output for secret in credentials.splitlines()[2:5])
    os.link(recovery, root / "another-link")
    run(error="unsafe first-install")
    (root / "another-link").unlink()
    recovery.chmod(0o644)
    run(error="unsafe first-install")
    recovery.unlink()
    recovery.symlink_to(root / "seeded")
    run(error="unsafe first-install")
    recovery.unlink()
    write(recovery, "unknown\n", 0o600)
    run(error="unsafe first-install")
    write(recovery, credentials, 0o600)
    output = run("--admin-password", "different")
    scrubbed_after_retry = (config / "server.yaml").read_text()
    initial_creds = config / ".initial-admin-credentials"
    assert not recovery.exists()
    assert "admin_password: ''" in scrubbed_after_retry
    assert (config / "server.yaml").stat().st_mode & 0o777 == 0o640
    assert initial_creds.is_file() and initial_creds.stat().st_mode & 0o777 == 0o600
    assert all(secret not in output for secret in credentials.splitlines()[2:5])
    assert credentials.splitlines()[2] not in scrubbed_after_retry
    assert credentials.splitlines()[2] in initial_creds.read_text()
    initial_creds.unlink()
    seeded = scrubbed_after_retry

    # Staging must fail before the first stop. An interrupted switch, however,
    # restores both the original templates and the original downloads.
    prefix = root / "opt/honeynet"
    template = Path("templates/web/services/config.json")
    download = Path("downloads/agent")
    write(prefix / download, "old")
    write(prefix / "downloads/private", "keep", 0o600)
    write(package / template, "updated")
    write(package / download, "updated", 0o600)
    for linked in (prefix, prefix / "templates", prefix / "templates/web"):
        outside = root / "external"
        linked.rename(outside)
        linked.symlink_to(outside, target_is_directory=True)
        run(unit="builtin-agent", error="linked runtime path")
        assert "stop " not in commands.read_text() and (prefix / template).read_text() == ""
        linked.unlink()
        outside.rename(linked)
    for mount in (prefix, prefix / "templates/web/services"):
        write(mounts, f"42 21 8:1 / {mount} rw - ext4 /dev/fixture rw\n")
        run(unit="builtin-agent", error="mounted runtime tree")
        assert "stop " not in commands.read_text()
    write(mounts, f"42 21 8:1 / {prefix}-other rw - ext4 /dev/fixture rw\n")
    invalid = package / "downloads/nested"
    invalid.mkdir()
    run(unit="builtin-agent", error="native services were not stopped")
    assert "stop " not in commands.read_text() and not list(prefix.glob(".honeynet-assets.*"))
    assert (prefix / template).read_text() == "" and (prefix / download).read_text() == "old"
    invalid.rmdir()
    installed_ipip = root / "var/lib/honeynet/ipip.ipdb"
    write(installed_ipip, "customer")
    write(package / "geoip/ipip.ipdb", "sample")
    run("--ipip-db", str(package / "geoip/ipip.ipdb"), unit="builtin-agent", fail=True, error="restoring the previous")
    assert installed_ipip.read_text() == "customer"
    assert (prefix / template).read_text() == "" and (prefix / download).read_text() == "old"
    assert not list(prefix.glob(".honeynet-assets.*"))
    run("--no-start", unit="builtin-agent")
    assert installed_ipip.read_text() == "customer"
    assert (config / "server.yaml").read_text() == seeded and "start " not in commands.read_text()
    assert (prefix / template).read_text() == (prefix / download).read_text() == "updated"
    assert (prefix / download).stat().st_mode & 0o777 == 0o644
    assert (prefix / "downloads/private").read_text() == "keep"
    assert (prefix / "downloads/private").stat().st_mode & 0o777 == 0o600
    assert commands.read_text().count("daemon-reload") == 1
    assert "enable --no-reload honeynet-server.service" in commands.read_text()
    assert "enable --no-reload honeynet-agent.service" in commands.read_text()
    assert not list(prefix.glob(".honeynet-assets.*"))
    # Verify persistent 0600 8-phase install-state ledger and mandatory pre-upgrade gate ordering.
    assert state_ledger.stat().st_mode & 0o777 == 0o600
    ledger = json.loads(state_ledger.read_text())
    expected_phases = {
        "verify-archive", "preflight", "pre-upgrade-check", "pre-upgrade-backup",
        "clickhouse-runtime", "stage-files", "converge-services", "post-boot-verify",
    }
    assert set(ledger["phases"].keys()) == expected_phases
    assert ledger["phases"]["pre-upgrade-check"] == "completed"
    assert ledger["phases"]["pre-upgrade-backup"] == "completed"
    assert ledger["phases"]["stage-files"] == "completed"
    assert ledger["phases"]["post-boot-verify"] == "completed"
    assert ledger["last_backup_snapshot"] == snapshot_name
    gates = gate_log.read_text().splitlines()
    assert gates[0].startswith("check-migration ")
    assert gates[1] == "backup-honeynet"
    assert gates[2] == f"verify-backup --check-only {snapshot_name}"

    # Fail-closed upgrade checks: migration BLOCK, backup failure, verify failure, or missing script
    # must all abort BEFORE stopping services or modifying /opt/honeynet.
    write(package / template, "must-not-stage")
    run("--no-start", unit="builtin-agent", check_mode="block", error="returned BLOCK")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    run("--no-start", unit="builtin-agent", check_mode="fail", error="migration check blocked upgrade")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    run("--no-start", unit="builtin-agent", backup_mode="fail", error="backup failed")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    run("--no-start", unit="builtin-agent", verify_mode="fail", error="backup verification failed")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    saved_check = (package / "scripts/check-migration.sh").read_text()
    (package / "scripts/check-migration.sh").unlink()
    run("--no-start", unit="builtin-agent", error="missing or not executable")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    write(package / "scripts/check-migration.sh", saved_check, 0o755)
    write(package / template, "updated")

    # Atomic swap removes stale Vite bundles & deleted rules, and upgrades refresh
    # /usr/local/libexec/honeynet scripts + backup/verify-backup units while keeping offsite creds.
    libexec = root / "usr/local/libexec/honeynet"
    write(prefix / "web/dist/assets/stale.js", "old-bundle")
    write(prefix / "rules/builtin/stale.yar", "old-rule")
    write(libexec / "backup-honeynet.sh", "old-backup-script", 0o700)
    write(libexec / "age", "operator-age", 0o700)
    write(libexec / "recipient.txt", "operator-recipient", 0o600)
    write(package / "scripts/export-backup.sh", "#!/bin/sh\nexit 0\n", 0o755)
    write(package / "deploy/systemd/honeynet-backup.service", "[Unit]\nDescription=new\n")
    write(package / "deploy/systemd/honeynet-backup.timer", "[Unit]\nDescription=new-timer\n")
    write(package / "deploy/systemd/honeynet-verify-backup.service", "[Unit]\nDescription=new-verify\n")
    write(package / "deploy/systemd/honeynet-verify-backup.timer", "[Unit]\nDescription=new-verify-timer\n")
    run("--no-start", unit="builtin-agent")
    assert not (prefix / "web/dist/assets/stale.js").exists()
    assert not (prefix / "rules/builtin/stale.yar").exists()
    assert (libexec / "backup-honeynet.sh").read_text() == (package / "scripts/backup-honeynet.sh").read_text()
    assert (libexec / "export-backup.sh").is_file()
    assert (libexec / "age").read_text() == "operator-age"
    assert (libexec / "recipient.txt").read_text() == "operator-recipient"
    assert (unit.parent / "honeynet-backup.service").read_text() == "[Unit]\nDescription=new\n"
    assert (unit.parent / "honeynet-backup.timer").read_text() == "[Unit]\nDescription=new-timer\n"
    assert (unit.parent / "honeynet-verify-backup.service").read_text() == "[Unit]\nDescription=new-verify\n"
    assert (unit.parent / "honeynet-verify-backup.timer").read_text() == "[Unit]\nDescription=new-verify-timer\n"
    assert (libexec.stat().st_mode & 0o777) == 0o700
    no_start_cmds = commands.read_text()
    assert no_start_cmds.count("daemon-reload") == 1
    assert "enable --no-reload honeynet-backup.timer" in no_start_cmds
    assert "enable --no-reload honeynet-verify-backup.timer" in no_start_cmds
    assert "start " not in no_start_cmds
    assert no_start_cmds.index("enable --no-reload honeynet-verify-backup.timer") < no_start_cmds.index("daemon-reload")
    # START_SERVICES=1 starts both backup timers and prints executive summary fields.
    summary_out = run(unit="builtin-agent")
    start_cmds = commands.read_text()
    assert start_cmds.count("daemon-reload") == 1
    assert "start honeynet-backup.timer" in start_cmds
    assert "start honeynet-verify-backup.timer" in start_cmds
    for marker in ("Honeynet Deployment Summary", "ClickHouse Mode:", "Backup Timer:", "Verify-Backup Timer:", "Metrics Endpoint:", "Firewall Ports:"):
        assert marker in summary_out, f"missing summary marker {marker!r}: {summary_out}"
    # Verify rollback restores previous libexec scripts and stale backup/verify-backup units too.
    write(package / "scripts/export-backup.sh", "#!/bin/sh\necho changed\n", 0o755)
    write(package / "deploy/systemd/honeynet-backup.service", "[Unit]\nDescription=bad\n")
    write(package / "deploy/systemd/honeynet-verify-backup.service", "[Unit]\nDescription=bad-verify\n")
    write(package / "deploy/systemd/honeynet-verify-backup.timer", "[Unit]\nDescription=bad-verify-timer\n")
    write(root / "server-active")
    run(unit="builtin-agent", fail=True, error="Rollback warning")
    (root / "server-active").unlink(missing_ok=True)
    assert (libexec / "export-backup.sh").read_text() == "#!/bin/sh\nexit 0\n"
    assert (unit.parent / "honeynet-backup.service").read_text() == "[Unit]\nDescription=new\n"
    assert (unit.parent / "honeynet-verify-backup.service").read_text() == "[Unit]\nDescription=new-verify\n"
    assert (unit.parent / "honeynet-verify-backup.timer").read_text() == "[Unit]\nDescription=new-verify-timer\n"

    # Regression test: --server-only upgrade with co-located built-in Agent restarts
    # honeynet-agent.service if stopping server stopped it (and on rollback), and
    # verifies it in post-boot-verify.
    write(config / "builtin-agent.json", "{}\n")
    write(unit, f"ExecStart=/bin/agent --config {config}/builtin-agent.json\n")
    write(root / "server-active")
    write(root / "agent-active")
    run("--server-only", unit="builtin-agent", reverse_stop_agent=True)
    cmd_lines = commands.read_text().splitlines()
    assert "start honeynet-agent.service" in cmd_lines, cmd_lines
    assert (root / "agent-active").exists()
    # Failing Agent restart fails post-boot-verify and triggers rollback.
    write(root / "server-active")
    write(root / "agent-active")
    run("--server-only", unit="builtin-agent", reverse_stop_agent=True, agent_fail=True,
        error="Rollback warning: failed to confirm honeynet-agent.service is active.")
    # Successful rollback restores both server and co-located built-in Agent.
    write(root / "server-active")
    write(root / "agent-active")
    run("--server-only", unit="builtin-agent", reverse_stop_agent=True, fail=True, error="restoring the previous")
    assert (root / "agent-active").exists()
    # Leave server/agent marker state clean before subsequent tests.
    (root / "server-active").unlink(missing_ok=True)
    (root / "agent-active").unlink(missing_ok=True)

    # --server-only upgrade with TCP MySQL DSN and no backup-honeynet.sh uses portable mysqldump backup.
    saved_backup = (package / "scripts/backup-honeynet.sh").read_text()
    saved_verify = (package / "scripts/verify-backup.sh").read_text()
    (package / "scripts/backup-honeynet.sh").unlink()
    (package / "scripts/verify-backup.sh").unlink()
    backup_store = root / "var/backups/honeynet"
    write(package / template, "must-not-stage-tcp")
    err_out = run("--server-only", "--no-start", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/customdb",
                  unit="agent", dump_fail=True, error="mysqldump failed")
    assert "supersecret" not in err_out and "[REDACTED]" in err_out
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    run("--server-only", "--no-start", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/customdb",
        unit="agent", dump_invalid=True, error="missing core tables or dump footer")
    assert "stop " not in commands.read_text() and (prefix / template).read_text() == "updated"
    run("--server-only", "--no-start", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/customdb", unit="agent")
    tcp_ledger = json.loads(state_ledger.read_text())
    tcp_snap = backup_store / tcp_ledger["last_backup_snapshot"]
    assert tcp_snap.is_dir() and tcp_snap.stat().st_mode & 0o777 == 0o700
    for name in ("SNAPSHOT", "mysql.sql.gz", "state.tar.gz", "SHA256SUMS"):
        f = tcp_snap / name
        assert f.is_file() and f.stat().st_size > 0 and f.stat().st_mode & 0o777 == 0o600
    assert "s3cret" not in gate_log.read_text()
    assert "--set-gtid-purged=OFF" in gate_log.read_text()
    assert "--order-by-primary" in gate_log.read_text()
    assert "--max-allowed-packet=128M" in gate_log.read_text()
    assert "--databases customdb" in gate_log.read_text()
    # Verify YAML '' unescaping and ?params stripping in fallback DB name.
    orig_yaml = (config / "server.yaml").read_text()
    write(config / "server.yaml", orig_yaml.replace(
        "dsn: 'fixture'",
        "dsn: 'hn''user:p''ass@tcp(127.0.0.1:3306)/customdb?charset=utf8mb4'",
    ))
    run("--server-only", "--no-start", unit="agent", include_dsn=False)
    assert "--databases customdb" in gate_log.read_text() and "p'ass" not in gate_log.read_text()
    write(config / "server.yaml", "database:\n  dsn: 'plaindb?charset=utf8mb4'\n")
    run("--server-only", "--no-start", unit="agent", include_dsn=False, error="missing or not executable")
    assert "check-migration mysql --database=plaindb" in gate_log.read_text()
    write(config / "server.yaml", orig_yaml)
    write(package / "scripts/backup-honeynet.sh", saved_backup, 0o755)
    write(package / "scripts/verify-backup.sh", saved_verify, 0o755)
    write(package / template, "updated")

    # Verify vault/master.key and built-in agent PKI/unit/drop-ins are included in
    # portable backup without giant *.hnv blobs or segmented queue files, matching
    # backup-honeynet.sh's valid_snapshot contract.
    vault_dir = root / "var/lib/honeynet/vault"
    vault_key = vault_dir / "master.key"
    vault_blob = vault_dir / "ab/cd/deadbeef.hnv"
    server_pki = root / "var/lib/honeynet/pki"
    added_server_pki = []
    for fn in ("ca.crt", "ca.key", "server.crt", "server.key"):
        p = server_pki / fn
        if not p.exists():
            write(p, f"synthetic-{fn}\n", 0o600 if fn.endswith(".key") else 0o644)
            added_server_pki.append(p)
    agent_state_dir = root / "var/lib/honeynet-agent"
    agent_pki = agent_state_dir / "pki"
    agent_seg = agent_state_dir / "segments/0001.seg"
    srv_dropin = root / "etc/systemd/system/honeynet-server.service.d/30-le.conf"
    agt_dropin = root / "etc/systemd/system/honeynet-agent.service.d/40-decoy-local.conf"
    prev_builtin_cfg = (config / "builtin-agent.json").read_text() if (config / "builtin-agent.json").exists() else None
    prev_unit = unit.read_text() if unit.exists() else None
    write(vault_key, "synthetic-master-key", 0o600)
    write(vault_blob, "giant-blob-bytes", 0o600)
    write(config / "builtin-agent.json", "{}\n", 0o600)
    write(agent_pki / "ca.crt", "ca-pem\n", 0o644)
    write(agent_pki / "client.crt", "client-pem\n", 0o644)
    write(agent_pki / "client.key", "client-key\n", 0o600)
    write(agent_seg, "queue-bytes", 0o600)
    write(unit, "[Unit]\nDescription=agent\n", 0o644)
    write(srv_dropin, "[Service]\n", 0o644)
    write(agt_dropin, "[Service]\n", 0o644)
    (package / "scripts/backup-honeynet.sh").unlink()
    (package / "scripts/verify-backup.sh").unlink()
    run("--server-only", "--no-start", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/customdb", unit="agent")
    v_ledger = json.loads(state_ledger.read_text())
    v_snap = backup_store / v_ledger["last_backup_snapshot"]
    with tarfile.open(v_snap / "state.tar.gz") as tf:
        members = tf.getnames()
    for expected_suffix in (
        "vault/master.key",
        "etc/honeynet/builtin-agent.json",
        "var/lib/honeynet-agent/pki/ca.crt",
        "var/lib/honeynet-agent/pki/client.crt",
        "var/lib/honeynet-agent/pki/client.key",
        "etc/systemd/system/honeynet-agent.service",
        "etc/systemd/system/honeynet-server.service.d/30-le.conf",
        "etc/systemd/system/honeynet-agent.service.d/40-decoy-local.conf",
    ):
        assert any(m.endswith(expected_suffix) for m in members), f"missing {expected_suffix} in {members}"
    assert not any(m.endswith(".hnv") for m in members), f"vault blob leaked into backup: {members}"
    assert not any("/segments/" in m or m.endswith(".seg") for m in members), f"agent segment leaked into backup: {members}"
    # Validate the normalized portable snapshot directly with backup-honeynet.sh valid_snapshot.
    import hashlib as _hashlib
    norm_snap = root / "verify-portable-snap" / v_snap.name
    norm_snap.mkdir(parents=True, mode=0o700)
    shutil.copy2(v_snap / "SNAPSHOT", norm_snap / "SNAPSHOT")
    shutil.copy2(v_snap / "mysql.sql.gz", norm_snap / "mysql.sql.gz")
    prefix_strip = str(root).lstrip("/") + "/"
    with tarfile.open(v_snap / "state.tar.gz", "r:gz") as src_tf, tarfile.open(norm_snap / "state.tar.gz", "w:gz") as dst_tf:
        for info in src_tf.getmembers():
            data = src_tf.extractfile(info) if info.isfile() else None
            if info.name.startswith(prefix_strip):
                info.name = info.name[len(prefix_strip):]
            dst_tf.addfile(info, data)
    os.chmod(norm_snap / "state.tar.gz", 0o600)
    sums = "".join(
        f"{_hashlib.sha256((norm_snap / fn).read_bytes()).hexdigest()}  {fn}\n"
        for fn in ("SNAPSHOT", "mysql.sql.gz", "state.tar.gz")
    )
    write(norm_snap / "SHA256SUMS", sums, 0o600)
    vchk_script = '''set -euo pipefail
source "$1"
if [[ $(uname -s) == Darwin ]]; then
  stat() {
    if [[ ${1:-} == -c ]]; then
      local fmt=$2 target=$3 mode
      mode=$(/usr/bin/stat -f %Lp "$target")
      if [[ $fmt == %u:%g:%a ]]; then echo "0:0:$mode"; else echo "0:0:$mode:1"; fi
    else
      /usr/bin/stat "$@"
    fi
  }
fi
if ! command -v sha256sum >/dev/null 2>&1; then
  sha256sum() { shasum -a 256 "$@"; }
fi
valid_snapshot "$2" "$3" || { echo "FAILED: valid_snapshot (ls=$(ls -la "$2"))"; exit 1; }
check_archives "$2" || { echo "FAILED: check_archives"; exit 1; }
'''
    vchk = subprocess.run([
        "bash", "-c", vchk_script,
        "_", str(SCRIPTS / "backup-honeynet.sh"), str(norm_snap), norm_snap.name,
    ], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert vchk.returncode == 0, f"portable snapshot failed valid_snapshot/check_archives: {vchk.stdout}"
    vault_key.unlink()
    run("--server-only", "--no-start", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/customdb",
        unit="agent", error="without master.key")
    assert "stop " not in commands.read_text()
    write(package / "scripts/backup-honeynet.sh", saved_backup, 0o755)
    write(package / "scripts/verify-backup.sh", saved_verify, 0o755)
    shutil.rmtree(vault_dir)
    shutil.rmtree(agent_state_dir)
    shutil.rmtree(srv_dropin.parent)
    shutil.rmtree(agt_dropin.parent)
    shutil.rmtree(norm_snap.parent)
    if prev_builtin_cfg is None:
        (config / "builtin-agent.json").unlink()
    else:
        write(config / "builtin-agent.json", prev_builtin_cfg, 0o600)
    if prev_unit is None:
        unit.unlink()
    else:
        write(unit, prev_unit, 0o644)
    for p in added_server_pki:
        p.unlink()

    # Verify VERSION + SHA256SUMS verification records real version and rejects tampering.
    import hashlib
    write(package / "VERSION", "1.0.0-fixture\n")
    sum_lines = []
    for rel in ("VERSION", "bin/honeynet-server", "web/dist/index.html"):
        digest = hashlib.sha256((package / rel).read_bytes()).hexdigest()
        sum_lines.append(f"{digest}  {rel}\n")
    write(package / "SHA256SUMS", "".join(sum_lines))
    t_start = time.monotonic()
    run("--no-start", unit="builtin-agent")
    assert json.loads(state_ledger.read_text())["installed_version"] == "1.0.0-fixture"
    # Verify continuous readiness stability window (2s).
    run(unit="builtin-agent", stable_seconds="2")
    assert time.monotonic() - t_start >= 1.9
    saved_web = (package / "web/dist/index.html").read_text()
    write(package / "web/dist/index.html", "tampered")
    run("--no-start", unit="builtin-agent", error="checksum verification failed")
    assert "stop " not in commands.read_text()
    write(package / "web/dist/index.html", saved_web)
    (package / "SHA256SUMS").unlink()
    (package / "VERSION").unlink()

    # Verify --clickhouse-mode auto prefers native clickhouse-server without Docker,
    # and fails with clear guidance when neither native ClickHouse nor Docker exists.
    for mig in ("001_security_events.sql", "002_event_rollups.sql", "003_correlation_columns.sql"):
        write(package / "migrations/clickhouse" / mig, "-- sql\n")
    write(package / "deploy/clickhouse/init/bootstrap.sh", "#!/bin/sh\nexit 0\n", 0o755)
    for ch_script in ("migrate-clickhouse.sh", "smoke-clickhouse.sh", "uninstall-clickhouse.sh"):
        write(package / "scripts" / ch_script, "#!/bin/sh\nexit 0\n", 0o755)
    write(package / "scripts/install-clickhouse.sh", '#!/bin/sh\necho "ch $*" >> "$FIXTURE/gate-log"\n', 0o755)
    run("--no-start", unit="builtin-agent", skip_ch=False, error="No ClickHouse runtime detected")
    # --clickhouse-mode optional gracefully falls back to skip without failing.
    opt_out = run("--no-start", "--clickhouse-mode", "optional", unit="builtin-agent", skip_ch=False)
    assert "falling back to --clickhouse-mode skip" in opt_out
    assert "ClickHouse Mode: skip" in opt_out
    native_tools = root / "native-ch-tools"
    native_tools.mkdir()
    write(native_tools / "clickhouse-server", "#!/bin/sh\nexit 0\n", 0o755)
    write(native_tools / "clickhouse-client", "#!/bin/sh\nexit 0\n", 0o755)
    run("--no-start", unit="builtin-agent", skip_ch=False, extra_path=native_tools)
    assert "ch --clickhouse-mode native" in gate_log.read_text()

    run("--no-start", "--ipip-db", str(package / "geoip/ipip.ipdb"), unit="builtin-agent")
    assert installed_ipip.read_text() == "sample"
    run("--server-only", unit="agent", fail=True, error="restoring the previous")
    assert not [ln for ln in commands.read_text().splitlines() if "honeynet-agent.service" in ln and not ln.startswith("show ")]
    assert (config / "server.yaml").read_text() == seeded and not recovery.exists()
    write(package / "deploy/systemd/honeynet-node-agent.service", "standalone unit")
    run(standalone=True, error="Server host detected")
    assert not commands.read_text() and (config / "server.yaml").read_text() == seeded
    (config / "builtin-agent.json").unlink()
    write(standalone, "unrelated")
    run(standalone=True, error="Server host detected")
    assert not commands.read_text() and standalone.read_text() == "unrelated"
    standalone.unlink()
    unit.unlink()
    run(standalone=True, error="Server host detected")
    (config / "server.yaml").unlink()
    (unit.parent / "honeynet-server.service").unlink()
    run(standalone=True)
    run(standalone=True)
    assert unit.read_text() == "standalone unit" and standalone.is_file()
    run("--server-only", "--no-start", unit="agent")
    server_only = (config / "server.yaml").read_text()
    assert not recovery.exists() and "honeynet-agent.service" not in commands.read_text()
    # --no-start keeps bootstrap admin_password in server.yaml until first start seeds DB.
    assert "admin_password: ''" not in server_only
    run(standalone=True)
    assert (config / "server.yaml").read_text() == server_only

    # Regression test: fresh install with explicit --admin-password + START_SERVICES=1
    # scrubs auth.admin_password from server.yaml without creating .initial-admin-credentials.
    (config / "server.yaml").unlink()
    (config / ".initial-admin-credentials").unlink(missing_ok=True)
    explicit_pw = "ExplicitBootstrap!2026"
    write(chown_log)
    out_explicit = run("--server-only", "--admin-password", explicit_pw)
    explicit_yaml = (config / "server.yaml").read_text()
    assert "admin_password: ''" in explicit_yaml and explicit_pw not in explicit_yaml
    assert explicit_pw not in out_explicit
    assert not (config / ".initial-admin-credentials").exists()
    assert (config / "server.yaml").stat().st_mode & 0o777 == 0o640
    assert any("root:honeynet" in ln for ln in chown_log.read_text().splitlines())

    # Regression test: upgrade with non-empty auth.admin_password in server.yaml scrubs it
    # only when an enabled admin user is verified in MySQL (or login succeeds), and keeps it
    # untouched when verification fails.
    stale_pw = "LegacyPlaintext!2026"
    write(config / "server.yaml", explicit_yaml.replace("admin_password: ''", f"admin_password: '{stale_pw}'"), 0o640)
    fail_tools = root / "fail-verify-tools"
    fail_tools.mkdir()
    write(fail_tools / "curl", '#!/bin/sh\ncase "$*" in */api/v1/auth/login*) exit 22 ;; esac\nexit 0\n', 0o755)
    up_warn = run("--server-only", unit="agent", extra_path=fail_tools)
    assert f"admin_password: '{stale_pw}'" in (config / "server.yaml").read_text()
    assert "leaving auth.admin_password unchanged" in up_warn
    ok_mysql_tools = root / "ok-mysql-tools"
    ok_mysql_tools.mkdir()
    write(ok_mysql_tools / "mysql", '#!/bin/sh\necho "mysql $*" >> "$FIXTURE/gate-log"\necho 1\n', 0o755)
    write(ok_mysql_tools / "curl", '#!/bin/sh\ncase "$*" in */api/v1/auth/login*) exit 22 ;; esac\nexit 0\n', 0o755)
    run("--server-only", "--mysql-dsn", "hnuser:s3cret@tcp(127.0.0.1:3306)/honeynet", unit="agent", extra_path=ok_mysql_tools)
    upgraded_yaml = (config / "server.yaml").read_text()
    assert "SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1" in gate_log.read_text()
    assert "s3cret" not in gate_log.read_text()
    assert "admin_password: ''" in upgraded_yaml and stale_pw not in upgraded_yaml
    assert (config / "server.yaml").stat().st_mode & 0o777 == 0o640

    # Verify --role edge_lite skips templates/web, installs honeynet-edge-agent.service,
    # leaves /etc/honeynet permissions untouched, and writes config to 0700 honeynet-edge dir.
    write(package / "deploy/systemd/honeynet-edge-agent.service", "edge unit")
    (package / "templates/web/services/config.json").unlink()
    config.chmod(0o750)
    run("--role", "edge_lite", standalone=True)
    assert unit.read_text() == "edge unit"
    assert config.stat().st_mode & 0o777 == 0o750
    for line in chown_log.read_text().splitlines():
        assert not line.endswith(f" {config}"), f"edge_lite modified /etc/honeynet ownership: {line}"
    edge_cfg_dir = root / "etc/honeynet-edge"
    assert edge_cfg_dir.is_dir() and edge_cfg_dir.stat().st_mode & 0o777 == 0o700
    assert (edge_cfg_dir / "agent.json").is_file()
    edge_ilog = install_log.read_text()
    assert f"install -d m=0700 o=honeynet-edge g=honeynet-edge {edge_cfg_dir}" in edge_ilog
    assert f"install -d m=0755 o=honeynet-edge g=honeynet-edge {root}/opt/honeynet-agent/bin" in edge_ilog
    assert f"install -d m=0755 o=root g=root {root}/opt/honeynet-agent/libexec" in edge_ilog
    a_args = agent_args.read_text()
    assert f"--config {edge_cfg_dir}/agent.json" in a_args
    assert "--role edge_lite" in a_args and "--template-root" not in a_args
    run("--role", "bogus", standalone=True, error="Invalid --role")

    # Verify native ClickHouse access_management drop-in creation (idempotent).
    real_ch = prepare("install-clickhouse.sh")
    users_d = root / "etc/clickhouse-server/users.d"
    users_d.mkdir(parents=True)
    ch_env_file = root / "etc/honeynet/ch-test.env"
    ch_analytics = root / "etc/honeynet/ch-test.yaml"
    ch_tools = root / "native-ch-run"
    ch_tools.mkdir()
    write(ch_tools / "clickhouse-server", "#!/bin/sh\nexit 0\n", 0o755)
    write(ch_tools / "clickhouse-client", "#!/bin/sh\nexit 0\n", 0o755)
    write(ch_tools / "bash", "#!/bin/sh\nexit 0\n", 0o755)
    ch_run_env = dict(PATH=f"{ch_tools}:{tools}", FIXTURE=str(root), UNIT="absent", FAIL="no", LC_ALL="C")
    res = subprocess.run([shutil.which("dash") or "/bin/sh", real_ch, "--clickhouse-mode", "native",
                          "--env-file", ch_env_file, "--analytics-config", ch_analytics, "--skip-smoke"],
                         cwd=root, env=ch_run_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert res.returncode == 0, res.stdout
    dropin = users_d / "90-honeynet-access.xml"
    assert dropin.is_file() and "<access_management>1</access_management>" in dropin.read_text()

    # Verify shipped systemd units and scripts carry G-01 / G-10 / Wave 9 invariants.
    srv_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-server.service").read_text()
    srv_after = [ln for ln in srv_unit.splitlines() if ln.startswith("After=")][0]
    assert "docker.service" not in srv_after
    assert "mysql.service" in srv_after and "mariadb.service" in srv_after and "clickhouse-server.service" in srv_after
    assert "StartLimitIntervalSec=0" in srv_unit.split("[Service]")[0]
    assert "LimitNOFILE=65536" in srv_unit and "TimeoutStopSec=30s" in srv_unit and "MemoryMax=1G" in srv_unit
    assert "ProtectSystem=strict" in srv_unit and "ReadWritePaths=/var/lib/honeynet" in srv_unit
    agt_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-agent.service").read_text()
    assert "Requires=honeynet-server.service" not in agt_unit
    assert "Wants=network-online.target honeynet-server.service" in agt_unit
    assert "StartLimitIntervalSec=0" in agt_unit.split("[Service]")[0]
    assert "LimitNOFILE=65536" in agt_unit and "TimeoutStopSec=30s" in agt_unit and "MemoryMax=512M" in agt_unit
    assert "ReadWritePaths=/etc/honeynet /var/lib/honeynet-agent /opt/honeynet/agent/bin" in agt_unit
    assert "InaccessiblePaths=-/etc/honeynet/server.yaml" in agt_unit
    bkp_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-backup.service").read_text()
    assert "After=network-online.target mysql.service mariadb.service" in bkp_unit
    assert "Restart=" not in bkp_unit and "RestartSec=" not in bkp_unit
    assert "PrivateNetwork=yes" not in bkp_unit
    assert "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" in bkp_unit
    assert "NoNewPrivileges=yes" in bkp_unit and "ProtectSystem=strict" in bkp_unit
    assert "PrivateTmp=yes" in bkp_unit and "PrivateDevices=yes" in bkp_unit
    assert "ProtectHome=yes" in bkp_unit and "ReadWritePaths=/var/backups/honeynet" in bkp_unit
    assert "MemoryHigh=256M" in bkp_unit and "MemoryMax=512M" in bkp_unit
    node_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-node-agent.service").read_text()
    assert "StartLimitIntervalSec=0" in node_unit.split("[Service]")[0]
    assert "LimitNOFILE=65536" in node_unit and "TimeoutStopSec=30s" in node_unit and "MemoryMax=512M" in node_unit
    assert "ReadWritePaths=/etc/honeynet /var/lib/honeynet-agent /opt/honeynet-agent/bin" in node_unit
    assert "InaccessiblePaths=-/etc/honeynet/server.yaml" in node_unit
    vfy_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-verify-backup.service").read_text()
    assert "MemoryHigh=576M" in vfy_unit and "MemoryMax=768M" in vfy_unit
    assert "ReadWritePaths=/var/backups/honeynet /var/lib/honeynet" in vfy_unit
    edge_unit = (SCRIPTS.parent / "deploy/systemd/honeynet-edge-agent.service").read_text()
    assert "StartLimitIntervalSec=0" in edge_unit.split("[Service]")[0]
    assert "LimitNOFILE=65536" in edge_unit and "TimeoutStopSec=30s" in edge_unit and "MemoryMax=256M" in edge_unit
    assert "/opt/honeynet-agent/libexec/honeynet-agent-guard /opt/honeynet-agent/bin/honeynet-agent" in edge_unit
    assert "--config /etc/honeynet-edge/agent.json --state-dir /var/lib/honeynet-agent" in edge_unit
    assert "ReadWritePaths=/var/lib/honeynet-agent /etc/honeynet-edge /opt/honeynet-agent/bin" in edge_unit
    mig_script = (SCRIPTS / "check-migration.sh").read_text()
    assert "uniqExact(version)=3" in mig_script and "version IN (1,2,3)" in mig_script and "episode_id" in mig_script
    bkp_script = (SCRIPTS / "backup-honeynet.sh").read_text()
    assert "var/lib/honeynet/vault/master.key" in bkp_script
    assert "honeynet-portable-v1" in bkp_script and "optional_agent_files" in bkp_script
    assert "backup-status.json" in bkp_script and "write_backup_status" in bkp_script
    assert "configure_paths_from_server_yaml" in bkp_script
    assert "var/lib/honeynet/web-bundles" in bkp_script
    assert "BACKUP_MAX_VAULT_MIB" in bkp_script and "BACKUP_INCLUDE_VAULT_BLOBS" in bkp_script
    for grp in ("dark_ip_leases", "bgp_peers", "network_domains", "canary_breadcrumbs", "response_policies", "security_reports", "report_schedules"):
        assert grp in bkp_script, f"missing table {grp} in backup-honeynet.sh"
    vfy_script = (SCRIPTS / "verify-backup.sh").read_text()
    assert "verify-status.json" in vfy_script and "write_verify_status" in vfy_script
    assert "id -u mysql" in vfy_script and "command -v mysqld" in vfy_script
    # Exercise write_verify_status atomically on full ok, check-only ok (preserving full timestamp), and failure.
    vstatus_dir = root / "verify-status-test"
    vstatus_pub = root / "verify-status-pub"
    vstatus_dir.mkdir(mode=0o700)
    vstatus_pub.mkdir(mode=0o750)
    vstatus_script = '''set -euo pipefail
export VERIFY_STATUS_FILE=$2/verify-status.json
export VERIFY_STATUS_PUBLIC_FILE=$3/verify-status.json
source "$1"
if [[ $(uname -s) == Darwin ]]; then
  mv() {
    if [[ ${1:-} == -fT ]]; then shift; command mv -f "$@"; else command mv "$@"; fi
  }
fi
write_verify_status ok honeynet-20261227T010203000000Z full
write_verify_status ok honeynet-20261227T020203000000Z check-only
write_verify_status failed "restore failed password=top-secret-pw" full
'''
    vres = subprocess.run([
        "bash", "-c", vstatus_script, "_", str(SCRIPTS / "verify-backup.sh"), str(vstatus_dir), str(vstatus_pub),
    ], env=dict(os.environ, LC_ALL="C"), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert vres.returncode == 0, vres.stdout
    vstatus_path = vstatus_dir / "verify-status.json"
    vpub_path = vstatus_pub / "verify-status.json"
    assert vstatus_path.is_file() and vstatus_path.stat().st_mode & 0o777 == 0o600
    assert vpub_path.is_file() and vpub_path.stat().st_mode & 0o777 == 0o640
    vdoc = json.loads(vstatus_path.read_text())
    vpdoc = json.loads(vpub_path.read_text())
    assert "top-secret-pw" not in vstatus_path.read_text() and "[REDACTED]" in vdoc["error"]
    assert vdoc["status"] == "failed" and vdoc["mode"] == "full"
    assert vdoc["last_success_epoch"] > 0 and vdoc["last_failure_epoch"] >= vdoc["last_success_epoch"]
    assert vdoc["last_snapshot"] == "honeynet-20261227T020203000000Z"
    assert vpdoc["error"] == "" and vpdoc["last_success_epoch"] == vdoc["last_success_epoch"]
    # Exercise write_backup_status atomically on success and failure (preserving last_success
    # and redacting db_pass from recorded errors).
    status_dir = root / "status-test"
    status_dir.mkdir(mode=0o700)
    status_script = '''set -euo pipefail
source "$1"
store=$2
status_file=$store/backup-status.json
db_proto=tcp
db_pass=super-secret-pw
if [[ $(uname -s) == Darwin ]]; then
  mv() {
    if [[ ${1:-} == -fT ]]; then shift; command mv -f "$@"; else command mv "$@"; fi
  }
fi
write_backup_status ok honeynet-20261227T010203000000Z
write_backup_status failed "connect failed password=super-secret-pw"
'''
    res = subprocess.run([
        "bash", "-c", status_script, "_", str(SCRIPTS / "backup-honeynet.sh"), str(status_dir),
    ], env=dict(os.environ, LC_ALL="C"), text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert res.returncode == 0, res.stdout
    status_path = status_dir / "backup-status.json"
    assert status_path.is_file() and status_path.stat().st_mode & 0o777 == 0o600
    status_raw = status_path.read_text()
    assert "super-secret-pw" not in status_raw
    status_doc = json.loads(status_raw)
    assert status_doc["status"] == "failed"
    assert status_doc["last_snapshot"] == "honeynet-20261227T010203000000Z"
    assert status_doc["last_success_epoch"] > 0 and status_doc["last_failure_epoch"] >= status_doc["last_success_epoch"]
    assert status_doc["db_proto"] == "tcp"
    assert "[REDACTED]" in status_doc["error"]

    # Smoke-check one-click-deploy.sh --help, --dry-run, and colliding-port rejection.
    ocd = SCRIPTS / "one-click-deploy.sh"
    assert os.access(ocd, os.X_OK), "scripts/one-click-deploy.sh must be executable"
    help_res = subprocess.run(["sh", str(ocd), "--help"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert help_res.returncode == 0 and "--clickhouse-mode" in help_res.stdout, help_res.stdout
    dry_res = subprocess.run(["sh", str(ocd), "--dry-run", "--yes"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert dry_res.returncode == 0 and "Dry-run complete." in dry_res.stdout, dry_res.stdout
    col_res = subprocess.run(["sh", str(ocd), "--dry-run", "--yes", "--listen", ":8443", "--agent-listen", "127.0.0.1:8443"],
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert col_res.returncode == 2 and "cannot use the same port" in col_res.stdout, col_res.stdout
    ocd_src = ocd.read_text()
    assert "mysql_tcp_responsive" in ocd_src and "mysql_socket_responsive" in ocd_src
    assert "if port_in_use 3306;" not in ocd_src

    # Smoke-check uninstall-server.sh (executable, --help, --dry-run, preserve vs --purge-data).
    uninst = SCRIPTS / "uninstall-server.sh"
    assert os.access(uninst, os.X_OK), "scripts/uninstall-server.sh must be executable"
    un_help = subprocess.run(["sh", str(uninst), "--help"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert un_help.returncode == 0 and "--purge-data" in un_help.stdout and "--dry-run" in un_help.stdout, un_help.stdout
    un_dry = subprocess.run(["sh", str(uninst), "--dry-run", "--yes"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert un_dry.returncode == 0 and "Dry-run complete." in un_dry.stdout, un_dry.stdout
    for svc in ("honeynet-server", "honeynet-agent", "honeynet-edge-agent", "honeynet-decoy", "honeynet-pi", "honeynet-backup.timer", "honeynet-verify-backup.timer"):
        assert svc in un_dry.stdout, f"missing {svc} in uninstall dry-run output"
    # Run rewritten disposable copy to prove default preserves data dirs and --purge-data removes them.
    un_root = root / "uninstall-fixture"
    un_src = uninst.read_text()
    for prefix in ("/opt/honeynet", "/usr/local/libexec/honeynet", "/etc/systemd/system", "/var/lib/honeynet", "/var/backups/honeynet", "/etc/honeynet"):
        un_src = un_src.replace(prefix, str(un_root) + prefix)
    # Keep protected-path guard matching rewritten roots only for exact root system dirs.
    un_copy = un_root / "uninstall-server.sh"
    write(un_copy, un_src, 0o755)
    for d in ("opt/honeynet/bin", "usr/local/libexec/honeynet", "etc/systemd/system", "var/lib/honeynet/vault",
              "var/lib/honeynet-agent", "var/backups/honeynet", "etc/honeynet", "etc/honeynet-edge"):
        (un_root / d).mkdir(parents=True, exist_ok=True)
    write(un_root / "etc/systemd/system/honeynet-server.service", "[Unit]\n")
    write(un_root / "var/lib/honeynet/vault/master.key", "k")
    write(un_root / "var/backups/honeynet/keep", "b")
    write(un_root / "etc/honeynet/server.yaml", "s")
    un_env = dict(PATH=str(tools), FIXTURE=str(root), UNIT="absent", FAIL="no", LC_ALL="C")
    un_shell = shutil.which("dash") or "/bin/sh"
    res_keep = subprocess.run([un_shell, str(un_copy), "--yes"], cwd=un_root, env=un_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert res_keep.returncode == 0, res_keep.stdout
    assert not (un_root / "opt/honeynet").exists()
    assert not (un_root / "usr/local/libexec/honeynet").exists()
    assert not (un_root / "etc/systemd/system/honeynet-server.service").exists()
    assert (un_root / "var/lib/honeynet/vault/master.key").is_file()
    assert (un_root / "var/backups/honeynet/keep").is_file()
    assert (un_root / "etc/honeynet/server.yaml").is_file()
    res_purge = subprocess.run([un_shell, str(un_copy), "--purge-data", "--yes"], cwd=un_root, env=un_env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
    assert res_purge.returncode == 0, res_purge.stdout
    for p in ("var/lib/honeynet", "var/lib/honeynet-agent", "var/backups/honeynet", "etc/honeynet", "etc/honeynet-edge"):
        assert not (un_root / p).exists(), f"{p} was not purged under --purge-data"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="honeynet-installer-", dir="/tmp") as work:
        exercise(Path(work))
    print("Linux installer ownership, rollback and protected first-start retry passed")
