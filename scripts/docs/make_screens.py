#!/usr/bin/env python3
"""Terminal captures of the real KalimeraWG operator programs on demo data.

The interface images of the documentation are made from these captures:
scripts/docs/make_screen_images.py turns them into assets/screen-*.svg.

One command regenerates every capture. It needs Linux with user namespaces
(``unshare``), no root, and the Python environment of the test suite:

    python -B scripts/docs/make_screens.py

Captures go to a scratch folder (/tmp/kalimera-screens, or KALIMERA_SCREENS_OUT);
the ones the images use are then copied to scripts/docs/captures.

What it does, in order:

1. Re-executes itself in a private user + mount + network namespace
   (``unshare --user --map-root-user --mount --net``). Inside it the process is
   "root" only for itself. A tmpfs is mounted on ./work, /run, /usr/local, /root
   and /sys/class/net, an overlay (upper layer in ./work) on /etc and /var/lib, a
   fake file on /proc/uptime, and the repository is bound read-only. There is no
   network at all, so no program can reach a real server. Nothing outside this
   folder is written to a real disk, and ./work is empty again when the run ends.
2. Builds the demo cascade inside that fake root: settings rendered from the
   role templates, state produced by the programs' own code (see README.md here).
3. Runs each program in a pseudo-terminal of a fixed size and stores the bytes
   it printed, ANSI colour sequences included, as ``NN-name.ansi``.

Every "driver" below loads a program of the repository (a plain file, or a Jinja
template rendered the way the test suite renders it), stops the clock at the
demo moment and calls the program's own ``main()``. Two drivers call a part of
the installer instead: the screen of a running deploy step and the dialog of the
first login to a new server (their docstrings say what stands in for Ansible and
for the server). A screen of several commands is a session of a real shell.
"""

from __future__ import annotations

import calendar
import fcntl
import itertools
import json
import os
import pty
import random
import re
import select
import shlex
import struct
import subprocess
import sys
import termios
import time
import uuid
from pathlib import Path

REPO = Path(os.environ.get("KALIMERA_REPO") or Path(__file__).resolve().parents[2])
# Captures are written outside the repository: inside the namespace it is read-only.
HERE = Path(os.environ.get("KALIMERA_SCREENS_OUT", "/tmp/kalimera-screens"))
CAPTURES = Path(__file__).resolve().parent / "captures"
WORK = HERE / "work"
PYTHON = sys.executable
SELF = str(Path(__file__).resolve())


def at(text: str) -> int:
    return calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M:%S"))


# The moment every screen is taken at, and its day. The demo cascade runs the release named in
# DEMO_VERSION, so its whole timeline lies after the day that release came out.
DEMO_DAY = "2027-01-13"
DEMO_NOW = at(f"{DEMO_DAY} 14:05:00")
NOW = int(os.environ.get("KALIMERA_SCREENS_NOW", DEMO_NOW))
DEMO_VERSION = "4.1.0"
# KALIMERA_SCREENS_ONLY=04-devices,09-bucket takes only these captures (while a screen is being
# worked on); nothing is copied to scripts/docs/captures then.
ONLY = frozenset(filter(None, os.environ.get("KALIMERA_SCREENS_ONLY", "").split(",")))
WIDE, NARROW = 100, 60
TERMINAL_ROWS = 50
MAX_LINES = 45

# Demo cascade. Addresses: documentation ranges only; tunnels: the ranges of the test suite.
ENTRY_HOST = "192.0.2.10"
EXIT_HOST = "198.51.100.20"
STANDBY_HOST = "198.51.100.40"
THIRD_HOST = "203.0.113.60"
FRONT_HOST = "203.0.113.30"
ORIGIN_DOMAIN = "origin.example.com"
CDN_DOMAIN = "cdn.example.net"
# Spare CDN and the emergency channel through an S3 bucket: both are connected in the demo cascade.
SPARE_CDN_DOMAIN = "cdn2.example.net"
BUCKET_ENDPOINT = "https://storage.example.com"
BUCKET_REGION = "region-1"
BUCKET_NAME = "demo-bucket"
BUCKET_FOLDER = "assets/1a2b3c4d"
BUCKET_KEY_ID = "DEMOKEYID0001"
BUCKET_SECRET = "demo-not-a-secret"
SSH_PORT = 56777
TRANSIT_PORT = 443
# Server of the demo cascade -> (section of cascade-check, address, role, name of its path).
SERVERS = {
    "entry": ("ENTRY", ENTRY_HOST, "entry", ""),
    "exit": ("EXIT", EXIT_HOST, "exit", "primary"),
    "exit2": ("EXIT2", STANDBY_HOST, "exit", "standby"),
    "exit3": ("EXIT3", THIRD_HOST, "exit", "third"),
    "front": ("FRONT", FRONT_HOST, "front", ""),
}
# TCP connection time to the SSH port, as the fake network answers it (milliseconds).
SSH_MS = {EXIT_HOST: 41, STANDBY_HOST: 38, THIRD_HOST: 47, FRONT_HOST: 43, ENTRY_HOST: 44}

# Timeline of the demo cascade (UTC). Every module the screens show as switched on by a command
# has its operation here: the spare CDN and the channel through the bucket are among them.
OPERATIONS = (
    # start, arguments of kalimera-deploy, seconds, outcome, does the inventory change
    ("2027-01-05 09:14:22", ["--resume", "--enable-standby-exit"], 16 * 60 + 41, "ok", True),
    ("2027-01-06 18:02:10", ["--resume", "--enable-exit-warp"], 8 * 60 + 12, "ok", True),
    ("2027-01-08 10:47:03", ["--resume", "--enable-telegram"], 5 * 60 + 2, "ok", True),
    ("2027-01-09 07:31:45", ["--resume", "--update-sing-box"], 6 * 60 + 38, "ok", False),
    ("2027-01-10 12:08:51", ["--resume", "--enable-spare-cdn"], 7 * 60 + 26, "ok", True),
    ("2027-01-10 15:40:17", ["--resume", "--enable-bucket-channel"], 9 * 60 + 3, "ok", True),
    ("2027-01-11 16:20:09", ["--resume", "--enable-third-exit"], 48, "interrupted", None),
    ("2027-01-11 16:22:30", ["--resume", "--enable-third-exit"], 19 * 60 + 7, "ok", True),
    ("2027-01-12 11:52:18", ["--resume", "--enable-fastest-path"], 10 * 60 + 52, "ok", True),
)
LAST_APPLY_START = at(OPERATIONS[-1][0])
LAST_APPLY_END = LAST_APPLY_START + OPERATIONS[-1][2]
# The path selector started anew after the last deploy; the full check ran four minutes ago.
SELECTOR_START = DEMO_NOW - 26 * 3600
FULL_CHECK = DEMO_NOW - 240
ENTRY_UPTIME = 6 * 86400 + 3 * 3600 + 1260

CONTROLLER_REPO = Path("/root/KalimeraWG")
CONTROLLER_STATE = Path("/root/.local/share/awg-iac/production")
CONTROLLER_VAULT_PASSWORD = Path("/root/.config/awg-iac/production-vault.pass")
EXIT_PATH_CONFIG = Path("/etc/kalimera-exit-path/config.json")
SERVER_STATE = Path("/var/lib/kalimera-demo")


# --------------------------------------------------------------------------
# Namespace, environment, frozen clock
# --------------------------------------------------------------------------

def enter_namespace() -> int | None:
    """Run the rest inside a private user, mount and network namespace; None - already inside."""
    if os.environ.get("KALIMERA_SCREENS_STAGE") == "inside":
        return None
    HERE.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, KALIMERA_SCREENS_STAGE="inside", PYTHONDONTWRITEBYTECODE="1")
    for name in ("KALIMERA_SCREENS_NOW", "KALIMERA_DEMO_VARIANT", "KALIMERA_DEMO_SERVER", "NO_COLOR",
                 "KALIMERA_REPORT_STYLE"):
        environment.pop(name, None)
    code = subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "--net",
                           PYTHON, "-B", SELF, *sys.argv[1:]], env=environment).returncode
    # The tmpfs that was mounted on ./work is gone with the namespace: the folder is empty.
    try:
        WORK.rmdir()
    except OSError:
        pass
    if code == 0 and not ONLY:
        publish()
    return code


def publish() -> None:
    """Copy the captures the documentation images are made from into the repository."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from make_screen_images import SCREENS as images  # noqa: PLC0415

    CAPTURES.mkdir(exist_ok=True)
    for capture_name, _command, _label in images.values():
        for suffix in (".ansi", ".narrow.ansi"):
            (CAPTURES / f"{capture_name}{suffix}").write_bytes((HERE / f"{capture_name}{suffix}").read_bytes())


def sh(*argv: str) -> None:
    subprocess.run(list(argv), check=True)


def put(path: Path | str, text: str, moment: float | None = None, mode: int | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mode is not None:
        path.chmod(mode)
    if moment is not None:
        os.utime(path, (moment, moment))
    return path


def prepare_mounts() -> None:
    """The fake root: everything the programs read and write lives in memory."""
    WORK.mkdir(exist_ok=True)
    sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", str(WORK))
    for name in ("bin", "tmp", "pycache", "programs", "overlay/etc/up", "overlay/etc/work",
                 "overlay/var/up", "overlay/var/work"):
        (WORK / name).mkdir(parents=True)
    for path in ("/run", "/usr/local", "/root", "/sys/class/net"):
        sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", path)
    for lower, name in (("/etc", "etc"), ("/var/lib", "var")):
        sh("mount", "-t", "overlay", "overlay", "-o",
           f"lowerdir={lower},upperdir={WORK}/overlay/{name}/up,workdir={WORK}/overlay/{name}/work", lower)
    # Folders of this machine that the overlay shows as foreign (owned by its real
    # root) cannot take new files: the demo gets empty ones in their place.
    for path in ("/etc/unbound", "/etc/systemd", "/etc/fail2ban"):
        if os.path.isdir(path):
            sh("mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", path)
    put(WORK / "uptime", f"{ENTRY_UPTIME}.42 {ENTRY_UPTIME * 2}.10\n")
    sh("mount", "--bind", str(WORK / "uptime"), "/proc/uptime")
    # The repository cannot be written from here, whatever a program tries.
    sh("mount", "--bind", str(REPO), str(REPO))
    sh("mount", "-o", "remount,bind,ro", str(REPO))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=False)
    for name in ("sbin", "libexec", "etc/xray"):
        Path("/usr/local", name).mkdir(parents=True)


def base_environment() -> dict:
    """Environment of every program run: no setting of the user leaks into the captures."""
    return {
        "PATH": f"{WORK / 'bin'}:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "TMPDIR": str(WORK / "tmp"),
        "TZ": "UTC",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "xterm-256color",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPYCACHEPREFIX": str(WORK / "pycache"),
        "PYTHONHASHSEED": "0",
        "KALIMERA_SCREENS_STAGE": "inside",
        "KALIMERA_REPO": str(REPO),
        "KALIMERA_SCREENS_OUT": str(HERE),
    }


CLOCK = [float(NOW)]


def freeze_clock(now: float | None = None) -> None:
    """Make the wall clock of this process stand still (set_clock moves it).

    The programs read time.time(); nothing in their code is changed. Durations
    measured with time.monotonic() keep running.
    """
    if now is not None:
        CLOCK[0] = float(now)
    if getattr(time, "kalimera_frozen", False):
        return
    real_gmtime, real_localtime, real_strftime = time.gmtime, time.localtime, time.strftime
    time.time = lambda: CLOCK[0]
    time.time_ns = lambda: int(CLOCK[0]) * 1_000_000_000
    time.gmtime = lambda seconds=None: real_gmtime(CLOCK[0] if seconds is None else seconds)
    time.localtime = lambda seconds=None: real_localtime(CLOCK[0] if seconds is None else seconds)
    time.strftime = lambda fmt, moment=None: real_strftime(fmt, real_localtime(CLOCK[0]) if moment is None else moment)
    time.kalimera_frozen = True


def driver_command(name: str, *arguments: str) -> list:
    return [PYTHON, "-B", SELF, "--driver", name, *arguments]


def install_wrapper(path: Path | str, driver: str, *arguments: str) -> None:
    """A program at the path the other programs call it by: starts the driver of the real program."""
    command = " ".join(shlex.quote(part) for part in driver_command(driver, *arguments))
    put(path, f'#!/bin/sh\nexec {command} "$@"\n', mode=0o755)


def tests_on_path() -> None:
    for directory in (REPO / "tests", REPO / "scripts" / "lib"):
        if str(directory) not in sys.path:
            sys.path.insert(0, str(directory))


def silently(function, *arguments, **options):
    """Run a setup step of a program without its output (it may print links and profiles)."""
    import contextlib
    import io

    out, err = io.StringIO(), io.StringIO()
    out.buffer = io.BytesIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = function(*arguments, **options)
        except SystemExit as stop:
            code = stop.code
    if code not in (None, 0):
        raise RuntimeError(f"{getattr(function, '__name__', function)}: code {code}\n{out.getvalue()}\n{err.getvalue()}")
    return code


# --------------------------------------------------------------------------
# Pseudo-terminal capture
# --------------------------------------------------------------------------

def capture(argv: list, columns: int, keys: list | None = None, rows: int = TERMINAL_ROWS, timeout: float = 600,
            extra: dict | None = None, hang_up: bool = False, prompt: str = "") -> tuple[int, bytes]:
    """Run argv in a pseudo-terminal of the given size; return (exit code, bytes printed).

    keys - what a person types, one entry each time the program goes quiet;
    hang_up - close the terminal when the program waits for input and no keys are left;
    prompt - the text the output ends with when the program waits for input (the prompt of a
    shell): a key is typed only then, however long the command before it was silent.
    """
    environment = dict(base_environment(), COLUMNS=str(columns), LINES=str(rows), **(extra or {}))
    pid, master = pty.fork()
    if pid == 0:
        fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        os.execvpe(argv[0], argv, environment)
    output = b""
    pending = list(keys or [])
    deadline = time.monotonic() + timeout
    quiet_since = time.monotonic()
    interactive = bool(pending) or hang_up
    while True:
        if time.monotonic() > deadline:
            os.kill(pid, 9)
            raise RuntimeError(f"timeout: {argv}")
        ready, _write, _error = select.select([master], [], [], 0.1)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            quiet_since = time.monotonic()
            continue
        # The program printed something and has been quiet for a while: it waits for input.
        if prompt and not plain(output[-200:]).endswith(prompt):
            continue
        if interactive and output and time.monotonic() - quiet_since > (0.5 if prompt else 1.5):
            if pending:
                os.write(master, pending.pop(0).encode("utf-8"))
                quiet_since = time.monotonic()
            elif hang_up and time.monotonic() - quiet_since > 4:
                break
    os.close(master)
    _pid, status = os.waitpid(pid, 0)
    # The terminal line discipline turns "\n" into "\r\n"; the files keep "\n".
    return os.waitstatus_to_exitcode(status), output.replace(b"\r\n", b"\n")


# --------------------------------------------------------------------------
# Controller: project folder, inventory, revisions and the operations journal
# --------------------------------------------------------------------------

DEMO_HOSTS = f"""all:
  children:
    entry:
      hosts:
        entry-managed: {{ansible_host: {ENTRY_HOST}, ansible_port: {SSH_PORT}}}
    exit:
      hosts:
        exit-managed: {{ansible_host: {EXIT_HOST}, ansible_port: {SSH_PORT}}}
        exit-standby-managed: {{ansible_host: {STANDBY_HOST}, ansible_port: {SSH_PORT}}}
        exit-third-managed: {{ansible_host: {THIRD_HOST}, ansible_port: {SSH_PORT}}}
    front:
      hosts:
        front-managed: {{ansible_host: {FRONT_HOST}, ansible_port: {SSH_PORT}}}
"""


def render_revision_mark(variables: dict) -> str:
    """Revision mark of a server: playbooks/tasks/revision-mark.json.j2, as site.yml writes it."""
    import jinja2

    environment = jinja2.Environment(undefined=jinja2.StrictUndefined)
    environment.filters["regex_replace"] = lambda value, pattern, replacement="": re.sub(pattern, replacement, str(value))
    environment.filters["to_json"] = lambda value: json.dumps(value, ensure_ascii=False)
    template = (REPO / "playbooks" / "tasks" / "revision-mark.json.j2").read_text(encoding="utf-8")
    return environment.from_string(template).render(**variables) + "\n"


def revision_file(server: str, behind: bool = False) -> Path:
    if server == "entry":
        return Path("/etc/kalimera/revision.json")
    return SERVER_STATE / server / ("revision-behind.json" if behind else "revision.json")


def driver_controller_setup(_arguments: list) -> int:
    """The journal and the revisions are written by scripts/lib/cascade_state.py itself."""
    tests_on_path()
    import cascade_state

    production = CONTROLLER_REPO / "inventory" / "production"
    put(CONTROLLER_REPO / "VERSION", DEMO_VERSION + "\n")
    put(CONTROLLER_REPO / "deploy", "#!/bin/sh\n# demo: stands for the installer of the project\n", mode=0o755)
    put(production / "hosts.yml", DEMO_HOSTS)
    main_yml = put(production / "group_vars" / "all" / "main.yml", "# demo inventory\nawg_auto_reboot_enabled: true\n")
    put(production / "group_vars" / "all" / "vault.yml", "$ANSIBLE_VAULT;1.1;AES256\n" + "00" * 40 + "\n")
    put(CONTROLLER_VAULT_PASSWORD, "demo-not-a-password\n", mode=0o600)
    moment = [0.0]
    cascade_state.clock = lambda: moment[0]
    numbers = itertools.count(1)
    cascade_state.uuid.uuid4 = lambda: uuid.UUID(int=next(numbers))
    marks = []
    for start, arguments, seconds, outcome, changes in OPERATIONS:
        started = at(start)
        if changes:
            # The flag edits the inventory: the next full apply gets a new revision.
            with main_yml.open("a", encoding="utf-8") as handle:
                handle.write(f"# {' '.join(arguments[1:])}\n")
        moment[0] = started
        operation = cascade_state.Operation()
        operation.begin(["--repo-root", str(CONTROLLER_REPO), *arguments], CONTROLLER_REPO, production, CONTROLLER_STATE)
        if changes is not None:
            revision = operation.revision()
            marks.append(cascade_state.extra_vars(revision, operation.run, started + 20))
            moment[0] = started + seconds - 4
            operation.site_applied(revision)
        moment[0] = started + seconds
        operation.finish(outcome)
    # What site.yml leaves on every server: the mark of the last apply. One more
    # copy for the third EXIT holds the previous revision (the "behind" captures).
    for server in SERVERS:
        put(revision_file(server), render_revision_mark(marks[-1]), moment=LAST_APPLY_END - 5)
    put(revision_file("exit3", behind=True), render_revision_mark(marks[-2]),
        moment=at(OPERATIONS[-2][0]) + OPERATIONS[-2][2] - 5)
    print(marks[-1]["kalimera_revision_id"], marks[-2]["kalimera_revision_id"])
    return 0


def driver_deploy(arguments: list) -> int:
    """kalimera-deploy: scripts/lib/interactive_deploy.py started the way ./deploy starts it."""
    import runpy

    freeze_clock()
    script = REPO / "scripts" / "lib" / "interactive_deploy.py"
    sys.path.insert(0, str(script.parent))
    sys.argv = [str(script), "--repo-root", str(CONTROLLER_REPO), *arguments]
    runpy.run_path(str(script), run_name="__main__")
    return 0


# --------------------------------------------------------------------------
# exit-path: settings from the role template, state from the program's own rules
# --------------------------------------------------------------------------

def exit_path_document() -> dict:
    """Settings of the path selector: roles/entry_exit_path/templates/config.json.j2 with role defaults."""
    tests_on_path()
    import yaml
    from test_fallback_transport import render

    role = REPO / "roles" / "entry_exit_path"
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text(encoding="utf-8"))
    variables = dict(
        {key: value for key, value in defaults.items() if "{{" not in str(value)},
        entry_exit_interface="awg3", entry_exit_tunnel_address="10.77.0.2/32", awg3_peer_tunnel_address="10.77.0.1",
        entry_standby_exit_interface="awg4", entry_standby_exit_tunnel_address="10.78.0.2/32",
        entry_standby_exit_peer_tunnel_address="10.78.0.1",
        entry_third_exit_enabled=True, entry_third_exit_interface="awg5",
        entry_third_exit_tunnel_address="10.79.0.2/32", entry_third_exit_peer_tunnel_address="10.79.0.1",
        security_interserver_peer_ipv4=EXIT_HOST, entry_exit_endpoint=f"{EXIT_HOST}:{TRANSIT_PORT}",
        entry_standby_exit_public_ipv4=STANDBY_HOST, entry_standby_exit_endpoint=f"{STANDBY_HOST}:{TRANSIT_PORT}",
        entry_third_exit_public_ipv4=THIRD_HOST, entry_third_exit_endpoint=f"{THIRD_HOST}:{TRANSIT_PORT}",
        entry_exit_persistent_keepalive=25, entry_standby_exit_persistent_keepalive=25,
        entry_third_exit_persistent_keepalive=25,
        entry_exit_table=100,
        # Demo cascade: fastest path on, WARP exit on, Telegram on; everything else - role defaults.
        entry_exit_path_fastest=True, exit_warp_enabled=True, awg_telegram_monitor_enabled=True,
        # Demo data instead of the real check addresses and the real speed-test address.
        entry_exit_path_probe_targets=[["192.0.2.1", 443], ["198.51.100.1", 443], ["203.0.113.1", 443]],
        entry_exit_path_speed_url="https://speed.example.net/__down?bytes={bytes}",
    )
    return json.loads(render(role / "templates" / "config.json.j2", **variables))


def driver_exit_path_sim(_arguments: list) -> int:
    """The selector itself produces its state: tick() runs every 10 s on fake probes and fake speed tests."""
    tests_on_path()
    from test_fastest_path import FastColdCase
    from test_fastest_speed import SpeedMocks
    from test_fastest_works import WorksCommands
    from test_standby_exit import PRIMARY, STANDBY, selector
    from test_three_paths import THIRD

    class Demo(WorksCommands, SpeedMocks, FastColdCase):
        def runTest(self) -> None:  # the harness classes are unittest cases; none of their tests run
            pass

    demo = Demo("runTest")
    demo.setUp()
    document = exit_path_document()
    put(EXIT_PATH_CONFIG, json.dumps(document, ensure_ascii=False, indent=2) + "\n")
    demo.document = document
    demo.cfg = selector.Config(document)
    demo.install_speed()
    for name in (PRIMARY, STANDBY, THIRD):
        demo.passes.setdefault((name, "awg"), True)

    # What the fake probes and speed tests answer: three healthy servers of different speed.
    latency = {PRIMARY: 0.046, STANDBY: 0.038, THIRD: 0.031}
    mbit = {PRIMARY: 372.0, STANDBY: 518.0, THIRD: 664.0}
    dice = random.Random(20261216)
    demo.now = SELECTOR_START
    state: dict = {}
    while demo.now < DEMO_NOW:
        for name in (PRIMARY, STANDBY, THIRD):
            demo.latency[name] = latency[name] * dice.uniform(0.94, 1.08)
            demo.mbit[name] = round(mbit[name] * dice.uniform(0.93, 1.05), 1)
        state = demo.step()
    print(json.dumps({"active": state["active"], "reason": state.get("reason")}, ensure_ascii=False))
    return 0


def driver_exit_path(arguments: list) -> int:
    """exit-path: roles/entry_exit_path/files/kalimera-exit-path.py run as the installed program."""
    import runpy

    freeze_clock()
    script = REPO / "roles" / "entry_exit_path" / "files" / "kalimera-exit-path.py"
    sys.argv = ["exit-path", *arguments]
    runpy.run_path(str(script), run_name="__main__")
    return 0


# --------------------------------------------------------------------------
# kalimera-status (ENTRY): template rendered as tests/test_status_screen.py renders it
# --------------------------------------------------------------------------

def status_variables() -> dict:
    return dict(
        terminal_summary_entry_host=ENTRY_HOST, terminal_summary_exit_host=EXIT_HOST,
        terminal_summary_front_host=FRONT_HOST, terminal_summary_front_origin_domain=ORIGIN_DOMAIN,
        terminal_summary_front_cdn_domain=CDN_DOMAIN,
        # The role reads the VERSION file of the project: here - the temporary one.
        terminal_summary_release=(CONTROLLER_REPO / "VERSION").read_text(encoding="utf-8").strip(),
        terminal_summary_standby_exit_host=STANDBY_HOST, terminal_summary_standby_exit_ssh_port=SSH_PORT,
        terminal_summary_third_exit_host=THIRD_HOST, terminal_summary_third_exit_interface="awg5",
        terminal_summary_third_exit_ssh_port=SSH_PORT, terminal_summary_third_exit=True,
        entry_third_exit_enabled=True, terminal_summary_fastest_path=True, entry_exit_path_fastest=True,
        terminal_summary_legacy_available=False, terminal_summary_proxy_configured=False,
        entry_ru_proxy_enabled=False, entry_soax_auto_enabled=False, transit_tls_enabled=False,
        exit_reverse_probe_enabled=False, exit_warp_enabled=True, awg_telegram_monitor_enabled=True,
        # What roles/terminal/tasks/main.yml takes from the settings of the FRONT (FRONT_FEATURES).
        terminal_summary_spare_cdn=True, terminal_summary_bucket_channel=True,
        entry_dns_dot_upstreams_resolved=[{"address": "198.51.100.53@853#dns.example.net"}],
        entry_dns_doh_server="192.0.2.53", entry_dns_doh_tls_name="dns.example.com",
        runtime_secrets_controller_vault_password_path=str(CONTROLLER_VAULT_PASSWORD),
        runtime_secrets_controller_client_state_path=str(CONTROLLER_STATE / "clients"),
        groups={"entry": ["entry-managed"], "exit": ["exit-managed", "exit-standby-managed", "exit-third-managed"],
                "front": ["front-managed"]},
    )


def driver_status(arguments: list) -> int:
    tests_on_path()
    import test_status_screen as status

    freeze_clock()
    program: dict = {"__name__": "kalimera_status"}
    exec(compile(status.render("entry", **status_variables()), "/usr/local/sbin/kalimera-status", "exec"), program)
    # Two answers of the machine itself are replaced, as the test suite does: the
    # load, memory and disk of this computer, and the SSH ports of servers that do not exist.
    program["resource_facts"] = lambda: {"load": 0.18, "cores": 2, "memory": 37, "disk": 21}
    program["tcp_probe"] = lambda host, port, timeout=2.5: {
        "state": "up", "ms": SSH_MS[host], "checked": program["utc_clock"]()}
    sys.argv = ["kalimera-status", *arguments]
    return program["main"]()


# --------------------------------------------------------------------------
# cascade-check and kalimera-report: rendered as tests/test_cascade_check.py renders them
# --------------------------------------------------------------------------

def report_variables(server: str, behind: bool = False) -> dict:
    _segment, _host, role, path = SERVERS[server]
    values = dict(
        awg_node_role=role,
        awg_memory_vmstat_path=str(SERVER_STATE / "vmstat"), awg_memory_meminfo_path=str(SERVER_STATE / "meminfo"),
        awg_watchdog_sysfs_dir=str(SERVER_STATE / "watchdog0"),
        awg_telegram_monitor_enabled=True, exit_warp_enabled=True,
        kalimera_revision_path=str(revision_file(server, behind)),
        kalimera_revision_attempt_path=str(revision_file(server).with_name("revision-attempt.json")),
    )
    if server == "entry":
        values.update(entry_client_listen_address="10.66.66.1", entry_exit_interface="awg3",
                      entry_standby_exit_enabled=True, entry_third_exit_enabled=True, entry_dns_ru_dot_active=True)
    else:
        values.update(kalimera_updates_state_dir=str(SERVER_STATE / server / "updates"))
    if role == "exit":
        values.update(exit_standby=path != "primary", exit_path_name=path)
    if role == "front":
        values.update(front_entry_address=ENTRY_HOST, front_entry_reality_port=443)
    return values


def cascade_check_variables() -> dict:
    return dict(
        cascade_check_report_path="/usr/local/sbin/kalimera-report",
        cascade_check_key_path="/etc/kalimera/cascade-check/id_ed25519",
        cascade_check_known_hosts_path="/etc/kalimera/cascade-check/known_hosts",
        cascade_check_user="kalimera-report",
        cascade_check_exit_host=EXIT_HOST, cascade_check_exit_port=SSH_PORT,
        cascade_check_standby_present=True, cascade_check_standby_host=STANDBY_HOST,
        cascade_check_standby_port=SSH_PORT,
        cascade_check_third_present=True, cascade_check_third_host=THIRD_HOST, cascade_check_third_port=SSH_PORT,
        cascade_check_front_present=True, cascade_check_front_host=FRONT_HOST, cascade_check_front_port=SSH_PORT,
        cascade_check_cdn_enabled=True, cascade_check_cdn_domain=CDN_DOMAIN,
    )


def install_shell_programs() -> None:
    tests_on_path()
    import test_cascade_check as cascade

    put("/usr/local/sbin/cascade-check", cascade.render(cascade.CASCADE, **cascade_check_variables()), mode=0o755)
    put("/usr/local/sbin/kalimera-report", cascade.render(cascade.REPORT, **report_variables("entry")), mode=0o755)
    for server in SERVERS:
        if server != "entry":
            put(WORK / "programs" / server / "kalimera-report",
                cascade.render(cascade.REPORT, **report_variables(server)), mode=0o755)
    put(WORK / "programs" / "exit3" / "kalimera-report-behind",
        cascade.render(cascade.REPORT, **report_variables("exit3", behind=True)), mode=0o755)
    put("/etc/kalimera/cascade-check/id_ed25519", "demo: not a key\n", mode=0o600)
    put("/etc/kalimera/cascade-check/known_hosts", "")


# Results of awg-health and server-audit on each server: a short subset of the
# real check names (roles/health/templates/awg-health.sh.j2,
# roles/operations/templates/server-audit.sh.j2). The checks themselves do not run.
HEALTH_ROWS = {
    "entry": ("модуль AmneziaWG", "UFW активен", "SSH активен", "служба клиентского AWG", "клиентский интерфейс AWG",
              "служба AWG до EXIT сервера", "служба AWG до резервного EXIT", "служба AWG до третьего EXIT",
              "таймер переключателя путей EXIT", "служба маршрутизации", "служба dnsmasq", "служба Unbound",
              "основной DNS по UDP", "клиентский DNS по UDP", "правило policy routing для mark 0x1",
              "цепочка маршрутизации ENTRY сервера", "клиенты AWG изолированы друг от друга",
              "отдельная служба backend FRONT активна"),
    "exit": ("модуль AmneziaWG", "UFW активен", "SSH активен", "служба AWG EXIT сервера", "интерфейс AWG EXIT сервера",
             "ограниченный NAT EXIT сервера", "изоляция клиентов EXIT сервера", "таймер сторожа WARP",
             "программа и настройки сторожа WARP установлены"),
    "front": ("UFW активен", "SSH активен", "служба Xray-core FRONT-релея", "служба Nginx FRONT-релея",
              "реестр VLESS-пользователей согласован с Xray", "TLS endpoint CDN доступен",
              "аплинк packet-up через CDN доходит до Xray (GET без тела)", "REALITY-порт ENTRY доступен с FRONT"),
}
AUDIT_ROWS = ("секретные конфигурации имеют права 0600/0400", "пороговое хранилище runtime-секретов исправно",
              "усиленная конфигурация SSH применяется", "root SSH полностью отключён",
              "целостность управляемых файлов подтверждена")


def install_fake_commands() -> None:
    """Fake commands and system files: what the servers of the demo cascade "answer"."""
    fake = WORK / "bin"
    state = WORK / "tmp" / "virtual-ms"
    # date: the frozen clock for shell programs. "+%s%N" also counts the time
    # that the fake TCP connections "took".
    put(fake / "date", f"""#!/bin/sh
now="${{KALIMERA_SCREENS_NOW:-{DEMO_NOW}}}"
for argument in "$@"; do
    case "$argument" in -d|-d*|--date=*) exec /usr/bin/date "$@" ;; esac
done
last=''
for argument in "$@"; do last="$argument"; done
if [ "$last" = '+%s%N' ]; then
    printf '%s000000\\n' "$(( now * 1000 + $(cat {state} 2>/dev/null || echo 0) ))"
else
    exec /usr/bin/date -d "@$now" "$@"
fi
""", mode=0o755)
    answers = "\n".join(f"        {host}) ms={ms} ;;" for host, ms in SSH_MS.items())
    put(fake / "timeout", f"""#!/bin/sh
# timeout N COMMAND...: the TCP port test of cascade-check and kalimera-report
# gets the answer of the demo network; any other command simply runs.
shift
if [ "$1" = bash ] && [ "$2" = -c ] && [ "${{3#*/dev/tcp/}}" != "$3" ]; then
    case "$4" in
{answers}
        *) exit 1 ;;
    esac
    echo "$(( $(cat {state} 2>/dev/null || echo 0) + ms ))" > {state}
    exit 0
fi
exec "$@"
""", mode=0o755)
    hosts = "\n".join(f"    {host}) server={name} ;;" for name, (_s, host, _r, _p) in SERVERS.items() if name != "entry")
    put(fake / "ssh", f"""#!/bin/sh
# ssh ... kalimera-report@HOST: the server's own kalimera-report runs, as its key allows.
target=''
for argument in "$@"; do
    case "$argument" in *@*) target="${{argument#*@}}" ;; esac
done
case "$target" in
{hosts}
    *) echo "ssh: connect to host $target: No route to host" >&2; exit 255 ;;
esac
program={WORK}/programs/$server/kalimera-report
if [ "$server" = exit3 ] && [ "${{KALIMERA_DEMO_VARIANT:-}}" = behind ]; then
    program=$program-behind
fi
KALIMERA_DEMO_SERVER=$server exec bash "$program" --tsv
""", mode=0o755)
    put(fake / "curl", f"""#!{PYTHON} -B
# curl: answers of the demo network for the checks of kalimera-report and cascade-check.
import os
import sys

arguments = sys.argv[1:]
form = interface = url = ""
index = 0
while index < len(arguments):
    argument = arguments[index]
    if argument in ("-w", "--interface", "-o", "--max-time"):
        if argument == "-w":
            form = arguments[index + 1]
        if argument == "--interface":
            interface = arguments[index + 1]
        index += 2
        continue
    if not argument.startswith("-"):
        url = argument
    index += 1
server = os.environ.get("KALIMERA_DEMO_SERVER", "entry")
table = {{
    ("entry", "awg3", "https://example.com/"): ("200", 0.004212, 0.050391, 0.121064, 0.213847),
    ("entry", "awg4", "https://example.com/"): ("200", 0.003987, 0.042155, 0.106732, 0.187305),
    ("entry", "awg5", "https://example.com/"): ("200", 0.003641, 0.034872, 0.091418, 0.162954),
    ("entry", "", "https://yandex.ru/"): ("200", 0.003105, 0.009284, 0.031577, 0.087216),
    ("entry", "", "https://{CDN_DOMAIN}/"): ("200", 0.012406, 0.031618, 0.074951, 0.118733),
    ("entry", "", "http://{CDN_DOMAIN}/"): ("301", 0.002214, 0.020563, 0.0, 0.041029),
    ("exit", "", "https://example.com/"): ("200", 0.004377, 0.019246, 0.061083, 0.142618),
    ("exit2", "", "https://example.com/"): ("200", 0.005021, 0.022694, 0.066370, 0.151492),
    ("exit3", "", "https://example.com/"): ("200", 0.004108, 0.016835, 0.052746, 0.128307),
}}
answer = table.get((server, interface, url))
if answer is None:
    sys.exit(7)
code, lookup, connect, tls, total = answer
redirect = "https://{CDN_DOMAIN}/" if code == "301" else ""
for key, value in (("%{{http_code}}", code), ("%{{time_namelookup}}", f"{{lookup:.6f}}"),
                   ("%{{time_connect}}", f"{{connect:.6f}}"), ("%{{time_appconnect}}", f"{{tls:.6f}}"),
                   ("%{{time_total}}", f"{{total:.6f}}"), ("%{{redirect_url}}", redirect)):
    form = form.replace(key, value)
sys.stdout.write(form)
""", mode=0o755)
    put(fake / "dig", """#!/bin/sh
# dig: one A record and the query time, in the shape kalimera-report reads.
name=''
port=53
previous=''
for argument in "$@"; do
    [ "$previous" = -p ] && port="$argument"
    case "$argument" in +*|@*|-p|A) ;; *) [ "$previous" = -p ] || name="$argument" ;; esac
    previous="$argument"
done
case "$name:$port" in
    yandex.ru:*) address=198.51.100.77; ms=4 ;;
    example.com:53) address=192.0.2.80; ms=12 ;;
    *) address=192.0.2.80; ms=1 ;;
esac
printf '%s.\\t300\\tIN\\tA\\t%s\\n;; Query time: %s msec\\n' "$name" "$address" "$ms"
""", mode=0o755)
    put(fake / "systemctl", f"""#!/bin/sh
# systemctl: every service of the demo cascade is active, no unit has failed. The two units of
# the emergency channel through the bucket are started and stopped by kalimera-bucket: their
# state is kept, so "is-active" answers what "enable --now" and "disable --now" left.
for unit in "$@"; do :; done
case "$unit" in
    kalimera-bucket.service|kalimera-bucket-watch.timer)
        case "$1" in
            enable) mkdir -p {DEMO_UNITS} && : > {DEMO_UNITS}/$unit ;;
            disable) rm -f {DEMO_UNITS}/$unit ;;
            is-active) [ -e {DEMO_UNITS}/$unit ] || exit 3 ;;
        esac
        exit 0 ;;
esac
case "$1" in
    is-active)
        case "$unit" in awg-quick@awg-old.service) exit 3 ;; esac
        exit 0 ;;
esac
exit 0
""", mode=0o755)
    put(fake / "ufw", "#!/bin/sh\necho 'Status: active'\n", mode=0o755)
    put(fake / "sshd", "#!/bin/sh\nprintf 'pubkeyauthentication yes\\npasswordauthentication no\\n"
                       "kbdinteractiveauthentication no\\n'\n", mode=0o755)
    # awg show all latest-handshakes: five clients of the main profile and two of
    # mobile; the "keys" are labels, the status screen only counts the lines.
    ages = (("awg0", "phone", 35), ("awg0", "laptop", 80), ("awg0", "tablet", 4200), ("awg0", "tv", 150),
            ("awg0", "router", 20), ("awg-mobile", "phone", 60), ("awg-mobile", "tablet", 90000))
    lines = "\n".join(f'printf "%s\\t%s\\t%s\\n" {interface} DEMO-KEY-{name} "$(( now - {age} ))"'
                      for interface, name, age in ages)
    put(fake / "awg", f"""#!/bin/sh
now="${{KALIMERA_SCREENS_NOW:-{DEMO_NOW}}}"
[ "$1 $2 $3" = "show all latest-handshakes" ] || exit 1
{lines}
""", mode=0o755)
    unit = "\x1f"
    put("/usr/local/sbin/self-heal", f"""#!/bin/sh
[ "$1" = --report ] || exit 2
printf 'OK{unit}самовосстановление: за 7 дней сбоев не было{unit}{unit}\\n'
""", mode=0o755)
    put("/usr/local/sbin/exit-warp", f"""#!/bin/sh
[ "$1 $2" = "status --report" ] || exit 2
printf 'OK{unit}выход в интернет: через WARP{unit}без перерыва 6 дн{unit}\\n'
""", mode=0o755)
    put("/usr/local/sbin/awg-telegram-monitor", "#!/bin/sh\nexit 0\n", mode=0o755)
    for program, rows in (("awg-health", None), ("server-audit", AUDIT_ROWS)):
        cases = "\n".join(
            f"    {role}) cat >>\"$KALIMERA_REPORT_RESULTS\" <<'ROWS'\n"
            + "".join(f"OK\t{label}\t\n" for label in (rows or HEALTH_ROWS[role])) + "ROWS\n    ;;"
            for role in ("entry", "exit", "front"))
        put(Path("/usr/local/sbin", program), f"""#!/bin/sh
# {program}: every check passed; the names are real check names of the program.
[ -n "${{KALIMERA_REPORT_RESULTS:-}}" ] || exit 0
case "${{KALIMERA_DEMO_SERVER:-entry}}" in exit*) role=exit ;; front) role=front ;; *) role=entry ;; esac
case "$role" in
{cases}
esac
exit 0
""", mode=0o755)
    # System files the status screen and the reports read.
    for interface, mtu in (("awg0", 1368), ("awg3", 1368), ("awg4", 1368), ("awg5", 1368), ("awg-mobile", 1368)):
        put(f"/sys/class/net/{interface}/mtu", f"{mtu}\n")
    put("/var/lib/awg-iac/mtu.yml", "shared_outer_pmtu: 1500\ntransit_mtu: 1368\nclient_mtu: 1368\n")
    put("/etc/unbound/unbound.conf.d/90-awg-dot.conf",
        "forward-zone:\n  name: \".\"\n  forward-tls-upstream: yes\n"
        "  forward-addr: 198.51.100.53@853#dns.example.net\n  forward-addr: 203.0.113.53@853#dns.example.org\n")
    put("/etc/unbound/unbound.conf.d/91-awg-ru-dot.conf",
        "forward-zone:\n  name: \"ru.\"\n  forward-tls-upstream: yes\n  forward-addr: 192.0.2.53@853#dns.example.com\n")
    put("/etc/systemd/journald.conf.d/zz-kalimerawg-no-logs.conf", "[Journal]\nStorage=volatile\nForwardToSyslog=no\n")
    put("/etc/systemd/coredump.conf.d/90-kalimerawg-no-storage.conf", "[Coredump]\nStorage=none\nProcessSizeMax=0\n")
    put("/etc/fail2ban/fail2ban.local", "[DEFAULT]\nlogtarget = SYSTEMD-JOURNAL\ndbfile = :memory:\n")
    put("/run/kalimera-updates/state", f"#checked\t{DEMO_DAY} 06:10 UTC\nOK\tkernel\tядро актуально\t\n")
    put(SERVER_STATE / "front" / "updates" / "state",
        f"#checked\t{DEMO_DAY} 06:12 UTC\n"
        f"OK\tcert\tсертификат {ORIGIN_DOMAIN} действует до 2027-03-20\t\n")
    put(SERVER_STATE / "vmstat", "oom_kill 0\n")
    put(SERVER_STATE / "meminfo", "MemTotal:        2014208 kB\nMemAvailable:    1402880 kB\n")
    for name, value in (("identity", "Software Watchdog"), ("state", "active"), ("timeout", "30")):
        put(SERVER_STATE / "watchdog0" / name, value + "\n")


def install_programs() -> None:
    install_wrapper("/usr/local/sbin/exit-path", "exit-path")
    install_wrapper("/usr/local/sbin/kalimera-status", "status")
    install_wrapper("/usr/local/sbin/kalimera-deploy", "deploy")
    install_wrapper("/usr/local/sbin/vless-user", "vless")
    install_wrapper("/usr/local/sbin/kalimera-bucket", "bucket")
    put("/usr/local/sbin/kalimera", f'#!/bin/sh\nexec {shlex.quote(PYTHON)} -B '
        f'{shlex.quote(str(REPO / "roles/terminal/files/kalimera-menu.py"))} "$@"\n', mode=0o755)
    # The administrator gateway of a real server checks the command and runs it as
    # root. Here it only passes the command on.
    gateway = """#!/bin/sh
case "$1" in
    kalimera-status|exit-path|cascade-check|vless-user|kalimera-deploy) program="$1"; shift; exec "/usr/local/sbin/$program" "$@" ;;
    kalimera-on) shift 2; program="$1"; shift; exec "/usr/local/sbin/$program" "$@" ;;
esac
echo "demo gateway: the command is not part of the demo: $*" >&2
exit 126
"""
    put("/usr/local/libexec/kalimera-admin-command", gateway, mode=0o755)
    put("/usr/local/libexec/kalimera-admin-password", gateway, mode=0o755)
    put("/usr/local/libexec/kalimera-remote", "#!/bin/sh\n[ \"$1\" = classify ] && echo view\n", mode=0o755)
    install_shell_programs()
    install_fake_commands()
    install_updates_program()


# --------------------------------------------------------------------------
# vless-user (FRONT): rendered and wired as tests/test_vless_*.py and
# tests/test_subscription_delivery.py do
# --------------------------------------------------------------------------

VLESS_PATHS = {
    "USERS_FILE": "/usr/local/etc/xray/users.json",
    "SETTINGS_FILE": "/usr/local/etc/xray/client-settings.json",
    "ACTIVE_CONFIG": "/usr/local/etc/xray/config.json",
    "LOCK_FILE": "/run/kalimera-vless-user.lock",
    "CLIENT_DIRECT_FILE": "/usr/local/etc/xray/client-direct.json",
    "LEDGER_FILE": "/usr/local/etc/xray/vless-exports.json",
    "DEVICE_DIRECT_FILE": "/usr/local/etc/xray/vless-direct.json",
    "RESERVES_FILE": "/usr/local/etc/xray/vless-reserves.json",
    "SUBSCRIPTION_TOKENS_FILE": "/usr/local/etc/xray/vless-subscriptions.json",
    "PROFILE_SETS_FILE": "/usr/local/etc/xray/vless-profile-sets.json",
    "SUBSCRIPTION_DIR": "/run/kalimera-front-subscription",
    "SUBSCRIPTION_OPEN_DIR": "/run/kalimera-front-subscription-open",
    "SUBSCRIPTION_SEEN_DIR": "/run/kalimera-front-subscription-seen",
    "SUBSCRIPTION_SEEN_SOCKET": "/run/kalimera-front-subscription-seen.sock",
    "EXPORT_DIR": "/run/kalimera-vless-exports",
    "BUCKET_CONFIG": "/usr/local/etc/xray/bucket.json",
    "BUCKET_WINDOW_FILE": "/usr/local/etc/xray/bucket-window.json",
    "DOMAIN_ORDER_FILE": "/usr/local/etc/xray/vless-domains.json",
}
# The demo FRONT has a spare CDN and the emergency channel through an S3 bucket (cold reserve,
# switched on by a command: front_bucket_wake keeps the role default).
FRONT_FEATURES = {
    "front_spare_cdn_domains": [SPARE_CDN_DOMAIN],
    "front_bucket_enabled": True, "front_bucket_active": True,
    "front_bucket_endpoint": BUCKET_ENDPOINT, "front_bucket_region": BUCKET_REGION,
    "front_bucket_name": BUCKET_NAME, "front_bucket_folder": BUCKET_FOLDER,
    "front_bucket_key_id": BUCKET_KEY_ID, "front_bucket_secret": BUCKET_SECRET,
}
BUCKET_STATE = Path("/var/lib/kalimera-bucket/state.json")
# Units the demo systemctl keeps the state of: started and stopped by kalimera-bucket.
DEMO_UNITS = Path("/run/kalimera-demo-units")
# Since when the receiver of download marks listens: the last deploy restarted it.
SEEN_SINCE = LAST_APPLY_END - 70
VLESS_USERS = (("phone", "cdn"), ("laptop", "cdn"), ("tablet", "cdn"), ("tv", "direct"), ("router", "cdn"))


def vless_program() -> tuple[dict, dict, dict]:
    """(program, settings of the FRONT, receiver of download marks)."""
    tests_on_path()
    import test_front_xhttp_uplink as uplink

    values = uplink.context(front_direct_domain=ORIGIN_DOMAIN, front_cdn_domain=CDN_DOMAIN,
                            front_origin_domain=ORIGIN_DOMAIN, front_tunnel_subscription_active=True,
                            front_entry_address=ENTRY_HOST, front_entry_reality_dest="example.org",
                            **FRONT_FEATURES)
    program: dict = {"__name__": "vless_user"}
    exec(compile(uplink.render(uplink.MANAGER_TEMPLATE, values), "/usr/local/sbin/vless-user", "exec"), program)
    program.update({key: Path(value) for key, value in VLESS_PATHS.items()})
    receiver: dict = {"__name__": "subscription_seen"}
    template = REPO / "roles" / "front" / "templates" / "kalimera-front-subscription-seen.py.j2"
    exec(compile(uplink.render(template, {"front_tunnel_subscription_seen_dir": VLESS_PATHS["SUBSCRIPTION_SEEN_DIR"]}),
                 "kalimera-front-subscription-seen", "exec"), receiver)
    seen = Path(VLESS_PATHS["SUBSCRIPTION_SEEN_DIR"])

    def probe(tokens: dict, _settings: dict) -> None:
        # The program asks nginx for a subscription file and the receiver notes
        # the request. There is no nginx here: the receiver gets the note directly.
        if tokens:
            receiver["record"]("heartbeat", '"0-0"', int(time.time()), seen)

    def write_export(filename: str, payload: bytes) -> Path:
        path = Path(VLESS_PATHS["EXPORT_DIR"]) / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return path

    # What needs Xray, nginx, systemd or accounts of a real FRONT is replaced, as in the tests.
    program.update(restart_xray=lambda: None, sync_config=lambda users: True, persist_protected_state=lambda: None,
                   subscription_owner=lambda: (0, 0), watch_windows=lambda active: None, write_export=write_export,
                   probe_seen=probe, seen_since=lambda: SEEN_SINCE)
    return program, json.loads(uplink.render(uplink.CLIENT_TEMPLATE, values)), receiver


def demo_direct_list(extra: tuple = ()) -> dict:
    """The "direct from the phone" list as ENTRY sends it; demo domains only."""
    def entries(*names: str, match: str = "suffix") -> list:
        return [{"name": name, "match": match} for name in names]

    return {"schema": 1, "default": ["gov", "banks", "heavy", "custom"],
            "groups": {"gov": entries("gov.example.org"), "banks": entries("bank.example.com", "pay.example.net"),
                       "heavy": entries("video.example.net"), "custom": entries("intranet.example.org", *extra)}}


def driver_vless_setup(_arguments: list) -> int:
    freeze_clock(at("2027-01-07 10:00:00"))
    program, settings, receiver = vless_program()
    seen = Path(VLESS_PATHS["SUBSCRIPTION_SEEN_DIR"])
    seen.mkdir(parents=True, exist_ok=True)
    put(VLESS_PATHS["SETTINGS_FILE"], json.dumps(settings, ensure_ascii=False, indent=2) + "\n")
    put(VLESS_PATHS["USERS_FILE"], json.dumps({"schema": 1, "users": [
        {"name": name, "id": str(uuid.UUID(int=index)), "mode": mode}
        for index, (name, mode) in enumerate(VLESS_USERS, 1)]}, indent=2) + "\n")

    def command(*arguments: str) -> None:
        sys.argv = ["vless-user", *arguments]
        silently(program["main"])

    def users() -> list:
        return program["validate_state"](program["load_json"](program["USERS_FILE"]), settings)

    def fetched(name: str, moment: int) -> None:
        """nginx served the subscription file of the device: the receiver gets its syslog line."""
        token = program["load_tokens"]()[name]
        etag = program["file_etag"]((program["SUBSCRIPTION_DIR"] / token).stat())
        line = f"<190>Jan 13 12:00:00 kalimera_seen: GET /{token} 200 {etag} OK 0".encode("ascii")
        if not receiver["record"](*receiver["parse"](line), moment, seen):
            raise RuntimeError(f"download mark of {name} was not written")

    # The list from ENTRY, a profile for the router by hand, subscriptions for the rest.
    silently(program["receive_client_direct"], users(), seal=False,
             raw=json.dumps(demo_direct_list()).encode("utf-8"), settings=settings)
    command("export", "router")
    freeze_clock(SEEN_SINCE + 5)
    receiver["record"]("heartbeat", '"0-0"', int(time.time()), seen)
    freeze_clock(at(f"{DEMO_DAY} 09:20:00"))
    command("subscription", "phone", "laptop", "tablet", "tv")
    for name, moment in (("phone", "09:24:10"), ("laptop", "09:26:42"), ("tablet", "09:31:05"), ("tv", "09:40:30")):
        fetched(name, at(f"{DEMO_DAY} {moment}"))
    # ENTRY sends a changed list: every subscription file is rebuilt at 13:38.
    freeze_clock(at(f"{DEMO_DAY} 13:38:00"))
    silently(program["receive_client_direct"], users(), seal=False,
             raw=json.dumps(demo_direct_list(("wiki.example.org",))).encode("utf-8"), settings=settings)
    command("export", "router")
    for name, moment in (("phone", "13:41:17"), ("tablet", "13:47:52"), ("laptop", "13:52:08")):
        fetched(name, at(f"{DEMO_DAY} {moment}"))
    return 0


def driver_vless(arguments: list) -> int:
    freeze_clock()
    program, _settings, _receiver = vless_program()
    # The note "a test request was made less than a minute ago" carries the time of
    # the real clock: it is removed, so the frozen clock decides.
    (Path(VLESS_PATHS["SUBSCRIPTION_SEEN_DIR"]) / ".probe").unlink(missing_ok=True)
    sys.argv = ["vless-user", *arguments]
    return program["main"]()


def driver_bucket(arguments: list) -> int:
    """kalimera-bucket: roles/front/files/kalimera-bucket.py, the program vless-user bucket calls.

    Two things of a real FRONT are replaced, as tests/test_bucket_channel.py does. systemd: the
    demo systemctl keeps the state of the two units of the channel. The S3 storage: the imitation
    of the test suite (tests/s3_stand.py) is started empty on 127.0.0.1 for this one command, and
    the program's own S3 client talks to it; the storage named in the settings is never contacted.
    """
    import importlib.util

    tests_on_path()
    from s3_stand import Stand

    freeze_clock()
    spec = importlib.util.spec_from_file_location("kalimera_bucket", REPO / "roles/front/files/kalimera-bucket.py")
    program = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(program)
    program.SYSTEMCTL = str(WORK / "bin" / "systemctl")
    stands: list = []

    def storage(channel: object) -> object:
        item = channel.settings
        if not stands:
            stands.append(Stand(program.sign, bucket=item["bucket"], keys={item["key_id"]: item["secret"]}))
        return program.Bucket(stands[0].endpoint, item["region"], item["bucket"], item["key_id"], item["secret"])

    program.Channel.default_storage = storage
    try:
        return program.main(arguments)
    finally:
        for stand in stands:
            stand.close()


def reset_bucket_channel() -> None:
    """The emergency channel back to cold reserve, as after a deploy: no state, both units stopped."""
    BUCKET_STATE.unlink(missing_ok=True)
    for unit in DEMO_UNITS.glob("kalimera-bucket*"):
        unit.unlink()


# --------------------------------------------------------------------------
# kalimera-updates (EXIT): rendered and wired as tests/test_audit_owner_bucketdeps.py does
# --------------------------------------------------------------------------

UPDATES_PROGRAM = WORK / "programs" / "exit" / "kalimera-updates"
UPDATES_BIN = WORK / "updates" / "bin"
# What the package manager and the release pages of the demo network answer on an EXIT with the
# WARP exit. usque and wgcf: the versions pinned in roles/exit_warp/defaults/main.yml; one newer
# release of usque is out - the case the program reports as information, not as an update.
# AmneziaWG: a version in the form the packages for Ubuntu 24.04 carry (version, build time,
# commit, distribution), not the short form of the test stand.
UPDATES_KERNEL = "6.8.0-149-generic"
UPDATES_AMNEZIAWG = "1.0.0-0~202611131433+63ed35d~ubuntu24.04.1"
UPDATES_USQUE_LATEST = "5.0.0"
# Environment of the program on the stand; filled when the stand is built.
UPDATES_ENVIRONMENT: dict = {}


def install_updates_program() -> None:
    """kalimera-updates of an EXIT and the stand of the test suite around it.

    apt, dpkg, uname, curl and setpriv are the stand-ins of tests/test_kalimera_updates.py and
    tests/test_audit_owner_bucketdeps.py; usque is the stand-in that prints its version the way
    the real one does. The state goes to a folder of its own: the reports of the other screens
    do not read it.
    """
    tests_on_path()
    import test_audit_owner_bucketdeps as stand
    import test_kalimera_updates as updates
    import yaml

    libexec = WORK / "updates" / "libexec"
    files = {UPDATES_BIN / name: body for name, body in updates.FAKES.items()}
    files[UPDATES_BIN / "curl"] = stand.WARP_CURL
    files[UPDATES_BIN / "setpriv"] = stand.FAKE_SETPRIV
    files[libexec / "usque"] = stand.FAKE_USQUE
    # wgcf does not tell its version: kalimera-updates never starts it.
    files[libexec / "wgcf"] = "exit 64\n"
    for path, body in files.items():
        put(path, "#!/usr/bin/env bash\n" + body, mode=0o755)
    put(UPDATES_PROGRAM, stand.updates_script(
        "exit",
        kalimera_updates_state_dir=str(SERVER_STATE / "exit" / "updates-screen"),
        kalimera_updates_apt_lock_path=str(WORK / "updates" / "apt.lock"),
        kalimera_updates_usque_releases_api="https://releases.example.net/usque/latest",
        kalimera_updates_wgcf_releases_api="https://releases.example.net/wgcf/latest",
        exit_warp_masque_path=str(libexec / "usque"), exit_warp_wgcf_path=str(libexec / "wgcf"),
    ), mode=0o755)
    pinned = yaml.safe_load((REPO / "roles" / "exit_warp" / "defaults" / "main.yml").read_text(encoding="utf-8"))
    UPDATES_ENVIRONMENT.update({
        "PATH": f"{UPDATES_BIN}:{base_environment()['PATH']}",
        "FAKE_RUNNING_KERNEL": UPDATES_KERNEL, "FAKE_LATEST_KERNEL": UPDATES_KERNEL,
        "FAKE_INSTALLED_KERNEL": UPDATES_KERNEL,
        "FAKE_AWG_INSTALLED": UPDATES_AMNEZIAWG, "FAKE_AWG_CANDIDATE": UPDATES_AMNEZIAWG,
        "FAKE_USQUE_INSTALLED": "v" + pinned["exit_warp_masque_version"],
        "FAKE_USQUE_LATEST": "v" + UPDATES_USQUE_LATEST,
        "FAKE_WGCF_LATEST": "v" + pinned["exit_warp_wgcf_version"],
        "FAKE_OTHER_LATEST": "", "FAKE_APT_STDERR": "", "FAKE_PADDING": "",
        "FAKE_CURL_LOG": "/dev/null", "FAKE_USQUE_LOG": "/dev/null", "FAKE_SETPRIV_LOG": "/dev/null",
    })


# --------------------------------------------------------------------------
# kalimera-deploy: the screen of a running step and the first login to a new server
# --------------------------------------------------------------------------

# The step the screen is taken in: the first step, "apply:site.yml", of the last deploy of the
# journal (kalimera-deploy --resume --enable-fastest-path), this many seconds after its start.
DEPLOY_STEP_SECONDS = 6 * 60 + 12
DEPLOY_LOG_MARK = "7c1e"
DEPLOY_PLAYBOOK = REPO / "playbooks" / "site.yml"
# No Ansible runs and no server exists, so what the servers answered is demo data. For every play
# the step has reached: the second of the step it starts at and how many tasks one server of each
# inventory group has finished in it by the moment of the frame, as (done, skipped). The numbers
# are of the size of the playbook; they are not the count of a run. The plays themselves, their
# order and the servers of each are read from the playbook and from the demo inventory
# (deploy_plays): a play that is missing here, or that runs on other groups, stops the capture.
DEPLOY_PLAYS = {
    "Аудит AWG-инфраструктуры без изменения серверов": (1, {"entry": (8, 1), "exit": (8, 1), "front": (8, 1)}),
    "Подготовка APT на обоих серверах": (12, {"entry": (3, 6), "exit": (3, 6), "front": (3, 6)}),
    "Двустороннее согласование MTU между ENTRY и EXIT": (17, {"entry": (20, 1), "exit": (19, 2), "front": (0, 21)}),
    "Настройка ENTRY сервера": (31, {"entry": (668, 215)}),
    "Настройка EXIT сервера": (262, {"exit": (236, 66)}),
}
# The task the frame is taken at: (inventory group, role, task).
DEPLOY_TASK = ("exit", "exit", "Проверка: EXIT сервер - этап 3")
# The tasks that changed a server before that moment: what switching the fastest path on changes -
# the status screen that names the mode (on every server), the settings of the path selector and
# the settings file on ENTRY. (second of the step, inventory group, role, task). The role has to be
# one of the play of that group and the task one of the role that reports a result (deploy_task).
DEPLOY_CHANGES = (
    (41, "entry", "terminal", "Установка проверяемой сводки конфигурации KalimeraWG"),
    (200, "entry", "entry_exit_path", "Настройки переключателя путей EXIT"),
    (261, "entry", "settings", "Настройки сервера: запись значений конфигурации"),
    (277, "exit", "terminal", "Установка проверяемой сводки конфигурации KalimeraWG"),
)
# The share of the step that is done by then: a demo number in place of the one the plugin counts
# from its plan of the playbook.
DEPLOY_STEP_FRACTION = 0.58


def deploy_plays() -> list:
    """Plays of the step in the order Ansible runs them: (name, inventory groups, roles).

    Read from playbooks/site.yml itself, the playbooks it imports included, so the screen names
    the plays a deploy really goes through.
    """
    import yaml

    groups = list(yaml.safe_load(DEMO_HOSTS)["all"]["children"])

    def read(path: Path) -> list:
        found = []
        for play in yaml.safe_load(path.read_text(encoding="utf-8")):
            if "import_playbook" in play:
                found += read(path.parent / play["import_playbook"])
                continue
            hosts = play["hosts"]
            if hosts != "all" and hosts not in groups:
                raise RuntimeError(f"{path.name}: play {play['name']!r} runs on {hosts!r}, not on a group of the demo")
            roles = [item["role"] if isinstance(item, dict) else item for item in play.get("roles") or []]
            found.append((play["name"], groups if hosts == "all" else [hosts], roles))
        return found

    return read(DEPLOY_PLAYBOOK)


def deploy_task(role: str, name: str) -> str:
    """The name the callback plugin gives a task of a role, "role : task", after checking it is real.

    The task has to be in the task files of the role. A "meta" task and a block report no result
    of a server, so they cannot be shown as the current task or as a change.
    """
    import yaml

    def tasks(items: object) -> list:
        found = []
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict):
                found.append(item)
                for part in ("block", "rescue", "always"):
                    found += tasks(item.get(part))
        return found

    for path in sorted((REPO / "roles" / role / "tasks").glob("*.yml")):
        for item in tasks(yaml.safe_load(path.read_text(encoding="utf-8"))):
            if item.get("name") == name and not {"meta", "ansible.builtin.meta", "block"} & set(item):
                return f"{role} : {name}"
    raise RuntimeError(f"role {role!r} has no task {name!r} that reports a result")


def deploy_events() -> list:
    """Events of the callback plugin (scripts/callback_plugins/kalimera_progress.py) up to the frame.

    (second of the step, event), in the order of time. The plays, their order and the servers that
    answer in each come from the playbook and the demo inventory; the names of the tasks are checked
    against the roles; the outcome of the tasks is the demo data above.
    """
    import yaml

    inventory = yaml.safe_load(DEMO_HOSTS)["all"]["children"]
    servers = {group: list(inventory[group]["hosts"]) for group in inventory}
    plays = deploy_plays()
    current_group, current_role, current_name = DEPLOY_TASK
    # The step has reached the play of the task the frame is taken at: the plays up to it, all of them.
    count = next((number for number, (_name, groups, roles) in enumerate(plays, 1)
                  if current_group in groups and current_role in roles), 0)
    reached = plays[:count]
    if [name for name, _groups, _roles in reached] != list(DEPLOY_PLAYS):
        raise RuntimeError(f"DEPLOY_PLAYS is not the plays of {DEPLOY_PLAYBOOK.name} up to the task of the frame: "
                           f"{[name for name, _groups, _roles in reached]}")
    starts = [DEPLOY_PLAYS[name][0] for name, _groups, _roles in reached]
    if starts != sorted(set(starts)) or not starts[-1] < DEPLOY_STEP_SECONDS:
        raise RuntimeError("DEPLOY_PLAYS: the plays do not start one after another before the frame")
    changes = []
    for moment, group, role, name in DEPLOY_CHANGES:
        # The play that runs at this second has to run on the group and to hold the role.
        play, groups, roles = reached[max(number for number, start in enumerate(starts) if start <= moment)]
        if group not in groups or role not in roles or not moment < DEPLOY_STEP_SECONDS:
            raise RuntimeError(f"DEPLOY_CHANGES: {role} on {group} at second {moment} is outside the play {play!r}")
        changes.append((moment, play, group, deploy_task(role, name)))
    events: list = []
    for name, groups, _roles in reached:
        start, counts = DEPLOY_PLAYS[name]
        if sorted(counts) != sorted(groups):
            raise RuntimeError(f"DEPLOY_PLAYS: the play {name!r} runs on {groups}")
        events.append((start, {"e": "play", "name": name}))
        for group in groups:
            done, skipped = counts[group]
            changed = sum(1 for _moment, play, where, _task in changes if play == name and where == group)
            for host in servers[group]:
                events += [(start, {"e": "result", "host": host, "status": "ok"})] * (done - changed)
                events += [(start, {"e": "result", "host": host, "status": "skipped"})] * skipped
    for moment, _play, group, task in changes:
        events += [(moment, {"e": "result", "host": host, "status": "changed", "task": task})
                   for host in servers[group]]
    events.append((DEPLOY_STEP_SECONDS - 2, {"e": "task", "name": deploy_task(current_role, current_name)}))
    return sorted(events, key=lambda item: item[0])


def driver_deploy_step(_arguments: list) -> int:
    """The screen kalimera-deploy keeps on the terminal while a step runs: scripts/lib/deploy_progress.py.

    The installer repaints this block in place (LivePainter) from the events the callback plugin
    writes while ansible-playbook works. No Ansible runs here: the same StageView gets the events
    of deploy_events(), as tests/test_deploy_progress.py feeds it, and one frame is printed. The
    steps are the plan of "kalimera-deploy --resume", the percent and the time left are counted
    by estimate() from the expected length of the steps.
    """
    tests_on_path()
    freeze_clock(LAST_APPLY_START)
    import deploy_progress as progress
    import interactive_deploy as deploy

    progress.secrets.token_hex = lambda _size: DEPLOY_LOG_MARK
    plan = progress.DeployProgress(list(deploy.RESUME_STAGES), None)
    place = plan.begin(deploy.RESUME_STAGES[0])
    second = [0.0]
    # The journal of the step gets its name from the installer's own function.
    journals = progress.log_directory({})
    for stale in journals.glob("deploy-*.log"):
        stale.unlink()
    view = progress.StageView(
        [progress.stage_title(kind) for kind in plan.stages], 0, [None] * len(plan.stages),
        log_path=progress.new_log_file(journals), clock=lambda: second[0],
        wall=lambda form: time.strftime(form))
    for moment, event in deploy_events():
        second[0] = float(moment)
        freeze_clock(LAST_APPLY_START + moment)
        view.apply(dict(event))
    second[0] = float(DEPLOY_STEP_SECONDS)
    freeze_clock(LAST_APPLY_START + DEPLOY_STEP_SECONDS)
    value = progress.estimate(
        DEPLOY_STEP_FRACTION, second[0], before=float(place[progress.ENV_BEFORE]),
        budget=float(place[progress.ENV_BUDGET]), after=float(place[progress.ENV_AFTER]))
    view.apply({"e": "progress", "percent": value.percent, "elapsed": round(value.elapsed, 1),
                "remaining": round(value.remaining, 1)})
    size = os.get_terminal_size(sys.stdout.fileno())
    ui = progress.KalimeraUi(sys.stdout)
    # The same width and height the installer gives the screen (DeployProgress.run_stage).
    ui.width = max(48, min(100, size.columns - 1))
    ui.out(view.lines(ui, size.lines))
    return 0


# The key the owner logs in to the new server with, and the public half of the control key of the
# cascade the installer shows in its hint. Both are demo files: no server knows them.
OWNER_KEY = Path("/root/.ssh/hoster_ed25519")
CONTROL_PUBLIC_KEY = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoKeyDemoKeyDemoKeyDemoKeyDemoKeyDemoKeyD "
                      "awg-iac-production")


def driver_first_login(_arguments: list) -> int:
    """The installer's dialog for a new server that lets in by an SSH key only, as a user that is not root.

    enable_standby_exit() of scripts/lib/interactive_deploy.py - what "kalimera-deploy --resume
    --enable-standby-exit" does before its deploy - runs whole on the inventory of a cascade
    without a standby EXIT, the way tests/test_first_login_key.py runs it. Questions and answers
    go through the terminal; the key file is a real key made for this run. What needs the new
    server itself is replaced, as in that test: the login with the owner's key, the check of the
    control key, sudo, the route to the server, and the check that the address is a public one
    (documentation addresses are not).
    """
    import contextlib
    from unittest import mock

    tests_on_path()
    from test_standby_exit import InstallerCase, deploy

    class Demo(InstallerCase):
        def runTest(self) -> None:  # the harness class is a unittest case; none of its tests run
            pass

    demo = Demo("runTest")
    demo.setUp()
    # The inventory of the harness with the addresses of the demo cascade.
    hosts = deploy.load_yaml(demo.hosts_path)
    children = hosts["all"]["children"]
    children["exit"]["hosts"]["exit-managed"]["ansible_host"] = EXIT_HOST
    children["front"]["hosts"]["front-managed"]["ansible_host"] = FRONT_HOST
    deploy.yaml_write(demo.hosts_path, hosts)
    for path, values in (
        (demo.entry_path, {"security_interserver_peer_ipv4": EXIT_HOST, "front_public_ipv4": FRONT_HOST}),
        (demo.exit_path, {"security_interserver_peer_ipv4": ENTRY_HOST}),
    ):
        deploy.yaml_write(path, dict(deploy.load_yaml(path), **values))
    put(demo.home / ".ssh" / "awg-iac-production.pub", CONTROL_PUBLIC_KEY + "\n")
    OWNER_KEY.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for stale in (OWNER_KEY, Path(str(OWNER_KEY) + ".pub")):
        stale.unlink(missing_ok=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(OWNER_KEY)], check=True)
    server = {
        "require_public_endpoint": lambda _value, _label: None,
        "resolve_single_public_ipv4": lambda value, _label: value,
        "install_control_key": lambda *_arguments: (0, ""),
        "ssh_connection_works": lambda *_arguments: True,
        "passwordless_sudo_works": lambda *_arguments: False,
        "sudo_password_verdict": lambda *_arguments: ("ok", ""),
        "remote_observed_ssh_source_ipv4": lambda *_arguments: ENTRY_HOST,
        "probe_tcp_route": lambda *_arguments, **_options: dict(demo.CLEAN_ROUTE),
        "forget_ssh_host": lambda *_arguments, **_options: None,
    }
    try:
        with contextlib.ExitStack() as stack:
            for name, stand_in in server.items():
                stack.enter_context(mock.patch.object(deploy, name, stand_in))
            deploy.enable_standby_exit(demo.production, demo.vault_password)
    finally:
        demo.doCleanups()
    return 0


# --------------------------------------------------------------------------
# Building the demo cascade and taking the captures
# --------------------------------------------------------------------------

DRIVERS = {
    "controller-setup": driver_controller_setup,
    "deploy": driver_deploy,
    "exit-path-sim": driver_exit_path_sim,
    "exit-path": driver_exit_path,
    "status": driver_status,
    "vless-setup": driver_vless_setup,
    "vless": driver_vless,
    "bucket": driver_bucket,
    "deploy-step": driver_deploy_step,
    "first-login": driver_first_login,
}


def run_driver(name: str, *arguments: str, extra: dict | None = None) -> str:
    result = subprocess.run(driver_command(name, *arguments), env=dict(base_environment(), **(extra or {})),
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"{name} {arguments}: code {result.returncode}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def full_check(variant: str = "") -> None:
    """kalimera-status --cascade --refresh four minutes "ago": the real cascade-check fills the map's cache."""
    extra = {"KALIMERA_SCREENS_NOW": str(FULL_CHECK)}
    if variant:
        extra["KALIMERA_DEMO_VARIANT"] = variant
    run_driver("status", "--cascade", "--refresh", "--json", extra=extra)


def build() -> None:
    install_programs()
    print("controller:", run_driver("controller-setup").strip())
    print("exit-path:", run_driver("exit-path-sim").strip())
    run_driver("vless-setup")
    full_check()


ANSI = re.compile(rb"\x1b\[[0-9;]*[A-Za-z]")


def plain(line: bytes) -> str:
    return ANSI.sub(b"", line).decode("utf-8", "replace")


def window(lines: list, start: object, count: int, back: int = 0, until: str = "") -> tuple[int, int]:
    """(first, last) line numbers, from 1, of the part kept in a trimmed capture.

    start - line number, or text of the line the part begins with (its last
    occurrence: in a menu session the screen wanted is the last one printed);
    back - begin that many lines earlier; until - text of the first line that is
    already left out.
    """
    first = 1
    if isinstance(start, int):
        first = start
    elif start:
        found = [index for index, line in enumerate(lines, 1) if start in plain(line)]
        if not found:
            raise RuntimeError(f"no line with {start!r} in the capture")
        first = found[-1]
    first = max(1, first - back)
    last = min(len(lines), first + count - 1)
    if until:
        later = [index for index, line in enumerate(lines, 1) if index >= first and until in plain(line)]
        if later:
            last = min(last, later[0] - 1)
    return first, last


REPORT: list = []


def save(name: str, data: bytes, start: object = None, count: int = MAX_LINES, back: int = 0,
         until: str = "") -> None:
    """Write name.ansi; a capture that is cut also goes whole to name.full.ansi.

    Lines are never changed or reordered: a trimmed file is one contiguous part.
    """
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    total = len(lines)
    first, last = window(lines, start, count, back, until)
    note = ""
    full = HERE / f"{name}.full.ansi"
    if (first, last) != (1, total):
        full.write_bytes(b"\n".join(lines) + b"\n")
        note = f"lines {first}-{last} of {total}; whole output: {full.name}"
        lines = lines[first - 1:last]
    else:
        full.unlink(missing_ok=True)
    (HERE / f"{name}.ansi").write_bytes(b"\n".join(lines) + b"\n")
    REPORT.append((f"{name}.ansi", len(lines), max((len(plain(line)) for line in lines), default=0), note))


STATUS = "/usr/local/sbin/kalimera-status"
# kalimera-report checks the direct exit of ENTRY and the Russian DNS route with this name;
# it is part of the program text, not of the demo data.
HARDCODED_DOMAIN = "yandex.ru"
CHECK = "/usr/local/sbin/cascade-check"
MENU = "/usr/local/sbin/kalimera"
# A terminal session of several commands: a plain shell of root - the user the programs run as on
# this stand - with root's prompt sign "# " (the prompt of the servers ends with the same sign for
# root: roles/terminal/templates/kalimera-prompt.sh.j2). In the administrator's shell of a server
# a command that changes something first says that it needs the sudo password, and sudo asks for
# it (roles/terminal/templates/kalimera-shell-tools.sh.j2); root is not asked. The next command is
# typed when the prompt is back, and the terminal is closed at the last prompt.
SHELL = {"hang_up": True, "prompt": "# ", "extra": {"PS1": "# "}}
# name, command, options of capture(), options of save() at 100 columns, the same at 60 columns
# (None - no narrow capture). "start" - the line a trimmed capture begins with, "count" - its
# length; the counts end a trimmed capture at the end of a section or of a group of rows.
SCREENS = (
    ("01-menu", [MENU], {"hang_up": True}, {}, {"start": 2, "count": 44}),
    ("01-menu-servers", [MENU], {"hang_up": True, "keys": ["1\n"]},
     {"start": "меню › Серверы каскада"}, {"start": "меню › Серверы каскада"}),
    # At 60 columns the map is 60 lines long: the narrow capture ends with the servers and their
    # revisions; what follows them is on the narrow revisions screen (06).
    ("02-cascade-map", [STATUS, "--cascade"], {}, {}, {"until": "▌ УПРАВЛЕНИЕ"}),
    ("03-server-status", [STATUS], {}, {"count": 44}, {"count": 44}),
    ("03-server-status-login", [STATUS, "--login"], {}, {}, {}),
    ("04-devices", ["/usr/local/sbin/vless-user", "list"], {}, {}, {}),
    ("04-devices-status", ["/usr/local/sbin/vless-user", "status"], {}, {}, {}),
    ("05-paths", ["/usr/local/sbin/exit-path", "status"], {}, {"count": 45}, {"count": 46}),
    ("06-revisions", [STATUS, "--cascade"], {}, {"start": "▌ СЕРВЕРЫ"}, {"start": "▌ СЕРВЕРЫ"}),
    # The summary box of cascade-check alone is 59 lines. The trimmed capture holds the last
    # rows of the detailed report and the top of the box, and stops before the row that names
    # the real domain the program itself checks (HARDCODED_DOMAIN); the whole box is in *.full.ansi.
    ("07-diagnostics", [CHECK], {}, {"start": "cascade-check:", "back": 15, "until": HARDCODED_DOMAIN},
     {"start": "cascade-check:", "back": 1, "until": HARDCODED_DOMAIN}),
    ("07-diagnostics-rows", [CHECK], {}, {"count": 34}, None),
    ("08-journal", ["/usr/local/sbin/kalimera-deploy", "--journal"], {}, {}, {}),
    # One terminal session of root on FRONT: the channel in cold reserve, switched on for twelve
    # hours, its state while it works, switched off. The commands are typed into a real shell.
    ("09-bucket", ["/bin/sh"], dict(SHELL, before=reset_bucket_channel, keys=[
        "vless-user bucket\n", "vless-user bucket on --hours 12\n", "vless-user bucket\n", "vless-user bucket off\n",
    ]), {}, {}),
    ("10-features", [MENU], {"hang_up": True, "keys": ["8\n"]},
     {"start": "меню › Функции каскада"}, {"start": "меню › Функции каскада", "count": 48}),
    ("11-updates", [str(UPDATES_PROGRAM)], {"extra": UPDATES_ENVIRONMENT}, {}, {}),
    ("12-deploy-step", driver_command("deploy-step"), {}, {}, {}),
    # The answers of the owner: address of the new server, its user, both SSH ports as offered,
    # no password, the file of the key, the sudo password (typed hidden).
    # Every question of the installer ends with ": ": the next answer is typed only then. A line
    # the installer does not wrap goes on in the next row of the image, as a terminal shows it;
    # the narrow capture begins with the first question, without the introduction above it.
    ("13-first-login", driver_command("first-login"), {"prompt": ": ", "keys": [
        f"{STANDBY_HOST}\n", "ubuntu\n", "\n", "\n", "\n", "~/.ssh/hoster_ed25519\n", "demo sudo password\n",
    ]}, {"start": "РЕЗЕРВНЫЙ EXIT: ВТОРОЙ"}, {"start": "IP-адрес или DNS-имя"}),
)
# The same cascade with the third EXIT left on the previous revision (it "missed" the last deploy).
BEHIND = (
    ("06-revisions-behind", [STATUS, "--cascade"], {}, {"start": "▌ СЕРВЕРЫ"}, {"start": "▌ СЕРВЕРЫ"}),
    ("07-diagnostics-warn", [CHECK], {}, {"start": "Рекомендации:", "until": HARDCODED_DOMAIN},
     {"start": "cascade-check:", "back": 1, "until": HARDCODED_DOMAIN}),
)


def keep_fixtures() -> None:
    """Copies of the demo state the programs read, for inspection: nothing here is secret."""
    target = HERE / "fixtures"
    target.mkdir(exist_ok=True)
    for source, name in (
        (EXIT_PATH_CONFIG, "exit-path-config.json"),
        (Path("/run/kalimera-exit-path/state.json"), "exit-path-state.json"),
        (CONTROLLER_STATE / "journal.jsonl", "controller-journal.jsonl"),
        (CONTROLLER_STATE / "revision.json", "controller-revision.json"),
        (Path("/etc/kalimera/revision.json"), "entry-revision-mark.json"),
        (Path("/usr/local/sbin/cascade-check"), "cascade-check.rendered.sh"),
        (Path("/usr/local/sbin/kalimera-report"), "kalimera-report.entry.rendered.sh"),
    ):
        (target / name).write_bytes(source.read_bytes())
    rows = subprocess.run(["/usr/local/sbin/cascade-check", "--tsv"], env=base_environment(), capture_output=True)
    (target / "cascade-check-rows.tsv").write_bytes(rows.stdout)


def take(screens: tuple, extra: dict | None = None) -> None:
    for name, argv, options, wide, narrow in screens:
        if ONLY and name not in ONLY:
            continue
        options = dict(options)
        # "before" - what brings the demo state to the start of this screen, for each width anew;
        # "extra" - environment of this screen alone.
        before = options.pop("before", None)
        environment = dict(extra or {}, **options.pop("extra", {}))
        for columns, saving, suffix in ((WIDE, wide, ""), (NARROW, narrow, ".narrow")):
            if saving is None:
                continue
            if before is not None:
                before()
            _code, data = capture(argv, columns, extra=environment, **options)
            save(name + suffix, data, **saving)


def main() -> int:
    # Не из каталога репозитория: рядом с ansible.cfg на общедоступном диске Ansible
    # печатает предупреждение прямо в снимок.
    os.chdir("/")
    if sys.argv[1:2] == ["--driver"]:
        return DRIVERS[sys.argv[2]](sys.argv[3:]) or 0
    code = enter_namespace()
    if code is not None:
        return code
    prepare_mounts()
    build()
    take(SCREENS)
    full_check("behind")
    take(BEHIND, {"KALIMERA_DEMO_VARIANT": "behind"})
    if os.environ.get("KALIMERA_SCREENS_FIXTURES"):
        keep_fixtures()
    for name, count, widest, note in REPORT:
        print(f"{name:38} {count:4} lines, widest {widest:3}" + (f"  ({note})" if note else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
