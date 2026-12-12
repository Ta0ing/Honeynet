"""Run the installer against disposable files and test doubles, without sudo."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

SCRIPTS = Path(__file__).resolve().parent
# The restricted PATH has no real service, account, network or owner tools.
STUB = r'''#!/bin/sh
set -eu
case "${0##*/}" in
  id) echo 0 ;;
  getent|chown|curl) exit 0 ;;
  hostname) echo 127.0.0.1 ;;
  systemctl)
    echo "$*" >> "$FIXTURE/commands"
    case "$1" in
      show)
        if [ "$UNIT" = absent ]; then echo LoadState=not-found
        else echo LoadState=loaded; echo "ExecStart=/bin/agent --config $FIXTURE/etc/honeynet/$UNIT.json"
        fi ;;
      is-active|is-enabled) exit 1 ;;
      start)
        if [ "$2" = honeynet-server.service ]; then
          cp "$FIXTURE/etc/honeynet/server.yaml" "$FIXTURE/seeded"
          if [ "$FAIL" = yes ]; then exit 1; fi
        fi ;;
    esac ;;
  install)
    directory=no
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -d) directory=yes; shift ;;
        -m) mode=$2; shift 2 ;;
        -o|-g) shift 2 ;;
        *) break ;;
      esac
    done
    if [ "$directory" = yes ]; then mkdir -p "$@"
    else cp "$1" "$2"; chmod "$mode" "$2"
    fi ;;
  ln) shift; exec "$FIXTURE/tools/link" "$@" ;;
  stat)
    if [ "$(uname)" = Darwin ]; then statmode=$(realstat -f '%Lp:%l' "$3")
    else statmode=$(realstat -c '%a:%h' "$3"); fi
    echo "0:$statmode" ;;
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
    for command in "awk cat chmod cp dirname find grep mkdir mktemp mv od rm sed tr uname".split():
        (tools / command).symlink_to(shutil.which(command))
    for alias, command in (("realstat", "stat"), ("link", "ln")):
        (tools / alias).symlink_to(shutil.which(command))
    for command in "id getent chown curl hostname systemctl install ln stat".split():
        write(tools / command, STUB, 0o755)

    # Rewrite only the temporary copy. The shipped script accepts no root override.
    def prepare(script):
        source = (SCRIPTS / script).read_text()
        for prefix in ("/opt/honeynet", "/etc/honeynet", "/etc/systemd", "/var/lib/honeynet", "/var/tmp"):
            source = source.replace(prefix, str(root) + prefix)
        path = package / "scripts" / script
        write(path, source, 0o755)
        return path

    entry = prepare("install-server.sh")
    agent = prepare("install-agent.sh")
    write(package / "scripts/lib/network.sh", (SCRIPTS / "lib/network.sh").read_text())
    for name in ("bin/honeynet-server", "bin/honeynet-agent-guard", "web/dist/index.html",
                 "templates/web/services/config.json", "deploy/systemd/honeynet-server.service", "rules/builtin/check"):
        write(package / name)
    write(package / "bin/honeynet-agent", '#!/bin/sh\necho "{}" > "$2"\n', 0o755)
    (root / "var/tmp").mkdir(parents=True)
    config = root / "etc/honeynet"
    unit = root / "etc/systemd/system/honeynet-agent.service"
    commands = root / "commands"
    recovery = config / ".server-bootstrap"
    service = package / "deploy/systemd/honeynet-agent.service"

    def run(*args, unit="absent", fail=False, error=None, standalone=False):
        write(commands)
        env = dict(PATH=str(tools), FIXTURE=str(root), UNIT=unit, FAIL="yes" if fail else "no", LC_ALL="C")
        flags = [entry, "--skip-clickhouse", "--mysql-dsn", "fixture"]
        if standalone:
            flags = [agent, "--server", "fixture", "--agent-url", "fixture", "--ca-sha256", "fixture",
                     "--node-id", "fixture", "--token", "fixture", "--no-start"]
        result = subprocess.run([shutil.which("dash") or "/bin/sh", *flags, *args],
                                cwd=root, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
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
    assert not recovery.exists() and (config / "server.yaml").read_text() == seeded
    assert all(secret not in output for secret in credentials.splitlines()[2:5])
    run("--no-start", unit="builtin-agent")
    assert (config / "server.yaml").read_text() == seeded and "start " not in commands.read_text()
    run("--server-only", unit="agent", fail=True, error="restoring the previous")
    assert "honeynet-agent.service" not in commands.read_text()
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
    run(standalone=True)
    assert (config / "server.yaml").read_text() == server_only


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="honeynet-installer-", dir="/tmp") as work:
        exercise(Path(work))
    print("Linux installer ownership, rollback and protected first-start retry passed")
