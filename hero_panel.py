#!/usr/bin/env python3
"""Hero Cloud VPS Panel - one file, Python 3.8+, standard library only.

  Panel : python3 hero_panel.py serve --host 0.0.0.0 --port 6767
  Admin : HERO_ADMIN_USER=admin HERO_ADMIN_PASS=... python3 hero_panel.py create-admin
  Node  : python3 hero_panel.py agent --panel http://PANEL:6767 --token TOKEN
"""
import argparse
import base64
import collections
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import unquote, urlparse

APP = "Hero Cloud"
VERSION = "2.2.0"
THEMES = ("sunset", "ocean", "forest", "daylight")
DATA_DIR = os.environ.get("HERO_DATA", "/var/lib/hero-cloud")
DB_PATH = os.path.join(DATA_DIR, "hero.db")
VM_DIR = os.path.join(DATA_DIR, "vms")
IMG_DIR = os.path.join(DATA_DIR, "images")
MEDIA_DIR = os.path.join(DATA_DIR, "media")
RAW_URL = "https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main/hero_panel.py"
PREFIX = os.environ.get("HERO_PREFIX", "")  # testing only: redirects /etc and /opt
SESSION_TTL = 12 * 3600
NODE_TIMEOUT = 90
MAX_NODES = 20   # agent nodes per panel (the local node is not counted)
KINDS = ("kvm", "lxc", "docker")
KIND_LABEL = {"kvm": "KVM", "lxc": "LXC", "docker": "BDS (Docker)"}
VPS_ACTIONS = ("start", "stop", "restart", "kill", "delete", "status")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
BRIDGE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
DB = None

# ---------------------------------------------------------------- OS catalog
# kvm   = cloud image URL (qcow2) used with cloud-init
# lxc   = (download-template distro, release)
# docker= image reference
OS_CATALOG = [
    {"id": "ubuntu-2404", "name": "Ubuntu 24.04 LTS (Noble)",
     "kvm": "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
     "lxc": ("ubuntu", "noble"), "docker": "ubuntu:24.04"},
    {"id": "ubuntu-2204", "name": "Ubuntu 22.04 LTS (Jammy)",
     "kvm": "https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img",
     "lxc": ("ubuntu", "jammy"), "docker": "ubuntu:22.04"},
    {"id": "debian-12", "name": "Debian 12 (Bookworm)",
     "kvm": "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
     "lxc": ("debian", "bookworm"), "docker": "debian:12"},
    {"id": "debian-11", "name": "Debian 11 (Bullseye)",
     "kvm": "https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-genericcloud-amd64.qcow2",
     "lxc": ("debian", "bullseye"), "docker": "debian:11"},
    {"id": "almalinux-9", "name": "AlmaLinux 9",
     "kvm": "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2",
     "lxc": ("almalinux", "9"), "docker": "almalinux:9"},
    {"id": "rocky-9", "name": "Rocky Linux 9",
     "kvm": "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud.latest.x86_64.qcow2",
     "lxc": ("rockylinux", "9"), "docker": "rockylinux:9"},
    {"id": "alpine-320", "name": "Alpine 3.20",
     "lxc": ("alpine", "3.20"), "docker": "alpine:3.20"},
]
for _o in OS_CATALOG:
    _o["kinds"] = [k for k in KINDS if _o.get(k)]
OS_BY_ID = {o["id"]: o for o in OS_CATALOG}

# sshd: root + password login. The 00- drop-in is read first so cloud-init's
# 50-* files cannot override it.
SSH_FIX = ("mkdir -p /etc/ssh/sshd_config.d && "
           "printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\n' > /etc/ssh/sshd_config.d/00-hero.conf; "
           "sed -i -e 's/^#*PermitRootLogin.*/PermitRootLogin yes/' "
           "-e 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config 2>/dev/null; "
           "systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd 2>/dev/null "
           "|| rc-update add sshd default 2>/dev/null; "
           "systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null "
           "|| rc-service sshd restart 2>/dev/null; true")


# ---------------------------------------------------------------- helpers
class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code
        self.msg = msg


def now():
    return time.time()


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def rand_pw(n=18):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def hash_pw(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200000)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def check_pw(pw, stored):
    try:
        salt_b64, h = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt_b64), 200000)
        return hmac.compare_digest(base64.b64encode(dk).decode(), h)
    except Exception:
        return False


def clean_name(v):
    v = str(v or "").strip().lower()
    if not NAME_RE.match(v):
        raise ApiError(400, "name: 2-31 chars, starts with a letter, only a-z 0-9 and -")
    return v


def to_int(v, lo, hi, field):
    try:
        x = int(v)
    except (TypeError, ValueError):
        raise ApiError(400, f"{field} must be a number")
    if x < lo or x > hi:
        raise ApiError(400, f"{field} must be between {lo} and {hi}")
    return x


JOB_CTX = threading.local()   # per-thread sink that receives live job output lines
LOG_MAX = 30000              # characters kept per job log


def emit(line):
    sink = getattr(JOB_CTX, "sink", None)
    if sink:
        try:
            sink(str(line)[:400])
        except Exception:
            pass


# What the customer reads in the console before each step. Host commands, key files and paths stay out of it.
STEP_NAMES = {
    "curl": "Downloading the system image", "qemu-img create": "Creating the disk",
    "qemu-img resize": "Growing the disk", "cloud-localds": "Writing the first-boot settings",
    "genisoimage": "Writing the first-boot settings", "mkisofs": "Writing the first-boot settings",
    "virt-install": "Starting the virtual machine", "virsh start": "Powering on",
    "virsh shutdown": "Shutting down", "virsh reboot": "Restarting", "virsh destroy": "Forcing power off",
    "virsh undefine": "Removing the old virtual machine", "virsh setmem": "Setting memory",
    "virsh setmaxmem": "Setting the memory limit", "virsh setvcpus": "Setting vCPU",
    "lxc-create": "Creating the container", "lxc-start": "Powering on", "lxc-stop": "Shutting down",
    "lxc-destroy": "Removing the old container", "docker run": "Creating the BDS environment",
    "docker start": "Powering on", "docker stop": "Shutting down", "docker restart": "Restarting",
    "docker kill": "Forcing power off", "docker rm": "Removing the old environment",
    "docker update": "Applying the new limits",
}
MAX_OUTPUT = 8_000_000
QUIET_TOOLS = ("qemu-img", "cloud-localds", "genisoimage", "mkisofs")  # output only matters when they fail


def run(cmd, timeout=900, input_text=None):
    """Run a command with list args (never a shell). Streams each output line to the job console."""
    step = STEP_NAMES.get(" ".join(str(c) for c in cmd[:2])) or STEP_NAMES.get(str(cmd[0]))
    if step:
        emit("> " + step)
    quiet = cmd[0] in QUIET_TOOLS
    try:
        p = subprocess.Popen([str(c) for c in cmd], stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                             errors="replace", start_new_session=True)
    except FileNotFoundError:
        emit(f"{cmd[0]} is not installed on this node")
        return 127, f"{cmd[0]} is not installed on this node"
    fired = []

    def kill(why="timed out"):
        fired.append(why)
        try:
            os.killpg(p.pid, signal.SIGKILL)   # children too: one left running would hold the pipe open
        except OSError:
            p.kill()
    timer = threading.Timer(timeout, kill)
    timer.start()
    out, total = collections.deque(maxlen=4000), 0
    try:
        if input_text is not None:
            p.stdin.write(input_text)
            p.stdin.close()
        for line in iter(lambda: p.stdout.readline(65536), ""):
            out.append(line)
            total += len(line)
            if total > MAX_OUTPUT:
                kill("printed too much output and was stopped")
                break
            if not quiet:
                emit(line.rstrip("\n"))
        rc = p.wait()
        if quiet and rc != 0:
            emit("".join(out).strip())
    finally:
        timer.cancel()
    if fired:
        emit(f"{cmd[0]} {fired[0]}")
        return 124, f"{cmd[0]} {fired[0]}"
    return rc, "".join(out).strip()


class JobLog:
    """Batches output lines and hands them to a flush function (DB for local, HTTP for agents)."""

    def __init__(self, flush):
        self.flush, self.buf, self.last = flush, [], time.time()
        self.lock = threading.Lock()

    def add(self, line):
        with self.lock:
            self.buf.append(line)
            if len(self.buf) >= 25 or time.time() - self.last > 1.0:
                self._send()

    def tick(self):
        with self.lock:
            if self.buf and time.time() - self.last >= 1.0:
                self._send()

    def close(self):
        with self.lock:
            self._send()

    def _send(self):
        if self.buf:
            self.flush("\n".join(self.buf) + "\n")
            self.buf = []
        self.last = time.time()


def append_job_log(job_id, text):
    DB.q("UPDATE jobs SET log = substr(COALESCE(log,'') || ?, -?) WHERE id=?", (text, LOG_MAX, job_id))


def log(msg, level="info"):
    print(f"[{level}] {msg}", flush=True)
    if DB is not None:
        try:
            DB.q("INSERT INTO logs(level,msg,created) VALUES(?,?,?)", (level, msg[:500], now()))
        except Exception:
            pass


def http_json(url, method, body, headers):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode() or "{}")


# ---------------------------------------------------------------- database
class Database:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript("""
        CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT);
        CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE,
            name TEXT, pw TEXT, role TEXT, status TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS os_off(id TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, name TEXT UNIQUE, kind TEXT,
            token_hash TEXT, last_seen REAL DEFAULT 0, stats TEXT DEFAULT '{}', created REAL,
            bridge TEXT DEFAULT 'br0');
        CREATE TABLE IF NOT EXISTS vps(id TEXT PRIMARY KEY, name TEXT UNIQUE, node_id TEXT, kind TEXT,
            os TEXT, vcpu INTEGER, ram_mb INTEGER, disk_gb INTEGER, ip TEXT, root_pass TEXT,
            state TEXT, created REAL, note TEXT);
        CREATE TABLE IF NOT EXISTS ips(id INTEGER PRIMARY KEY, node_id TEXT, ip TEXT UNIQUE,
            gateway TEXT, prefix INTEGER, vps_id TEXT);
        CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, node_id TEXT, action TEXT, vps_id TEXT,
            payload TEXT, status TEXT, result TEXT, created REAL, updated REAL);
        CREATE TABLE IF NOT EXISTS wall(id INTEGER PRIMARY KEY, message TEXT, created REAL,
            by TEXT, targets TEXT);
        CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, level TEXT, msg TEXT, created REAL);
        CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, name TEXT, vcpu INTEGER, ram_mb INTEGER,
            disk_gb INTEGER, price TEXT, active INTEGER DEFAULT 1, created REAL);
        CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, subject TEXT,
            vps_id TEXT, status TEXT, created REAL, updated REAL);
        CREATE TABLE IF NOT EXISTS ticket_msgs(id INTEGER PRIMARY KEY, ticket_id INTEGER, author TEXT,
            staff INTEGER, body TEXT, created REAL);
        """)
        self.conn.commit()

    def q(self, sql, args=()):
        with self.lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    def all(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.all(sql, args)
        return rows[0] if rows else None


EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


def get_setting(k, default=""):
    row = DB.one("SELECT v FROM settings WHERE k=?", (k,))
    return row["v"] if row else default


def set_setting(k, v):
    DB.q("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))


BG_TYPES = {
    "jpg": ("image", "image/jpeg"), "jpeg": ("image", "image/jpeg"), "png": ("image", "image/png"),
    "webp": ("image", "image/webp"), "gif": ("image", "image/gif"),
    "mp4": ("video", "video/mp4"), "webm": ("video", "video/webm"),
}
BG_MAX = 40 * 1024 * 1024


def bg_sniff(data, ext):
    if ext in ("jpg", "jpeg"):
        return data[:3] == b"\xff\xd8\xff"
    if ext == "png":
        return data[:4] == b"\x89PNG"
    if ext == "gif":
        return data[:4] == b"GIF8"
    if ext == "webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    if ext == "mp4":
        return data[4:8] == b"ftyp"
    if ext == "webm":
        return data[:4] == b"\x1a\x45\xdf\xa3"
    return False


def public_info(full=False):
    fn = get_setting("bg_file", "")
    kind = get_setting("bg_kind", "none")
    d = {"name": get_setting("panel_name", "Hero Cloud"), "registration": get_setting("registration", "open"),
         "version": VERSION, "plans_only": get_setting("plans_only", "0") == "1", "theme": get_setting("theme", THEMES[0]),
         "bg": {"kind": kind if fn else "none", "url": ("/bg?v=" + fn) if fn else ""},
         "bg_opacity": int(get_setting("bg_opacity", "55") or 55),
         "ipv4_order_url": get_setting("ipv4_order_url", ""), "max_nodes": MAX_NODES,
         "lxc_customers": get_setting("lxc_customers", "0") == "1"}
    if full:
        d["max_vps"] = int(get_setting("max_vps", "10") or 0)
        d["registration_open"] = d["registration"] == "open"
    return d


def upsert_admin(user, pw):
    row = DB.one("SELECT id FROM users WHERE username=?", (user,))
    if row:
        DB.q("UPDATE users SET pw=?, role='admin', status='active' WHERE id=?", (hash_pw(pw), row["id"]))
    else:
        DB.q("INSERT INTO users(id,username,email,name,pw,role,status,created) VALUES(?,?,?,?,?,?,?,?)",
             (uuid.uuid4().hex[:12], user, None, user, hash_pw(pw), "admin", "active", now()))


def migrate():
    DB.q("INSERT OR IGNORE INTO settings(k,v) VALUES('panel_name','Hero Cloud')")
    DB.q("INSERT OR IGNORE INTO settings(k,v) VALUES('registration','open')")
    DB.q("INSERT OR IGNORE INTO settings(k,v) VALUES('max_vps','10')")
    DB.q("INSERT OR IGNORE INTO settings(k,v) VALUES('ipv4_order_url','')")
    cols = [r["name"] for r in DB.all("PRAGMA table_info(vps)")]
    if "owner" not in cols:
        DB.q("ALTER TABLE vps ADD COLUMN owner TEXT")
    if "expires_at" not in cols:
        # unix time when the validity ends; 0 means no end date (servers made before validity existed)
        DB.q("ALTER TABLE vps ADD COLUMN expires_at INTEGER DEFAULT 0")
    if "res" not in cols:
        # the name of the VM or container on the node. Old servers keep the name they were made with
        DB.q("ALTER TABLE vps ADD COLUMN res TEXT")
        DB.q("UPDATE vps SET res=name")
    if "suspended" not in cols:
        DB.q("ALTER TABLE vps ADD COLUMN suspended INTEGER DEFAULT 0")
    jcols = [r["name"] for r in DB.all("PRAGMA table_info(jobs)")]
    if "log" not in jcols:
        DB.q("ALTER TABLE jobs ADD COLUMN log TEXT DEFAULT ''")
    for a in DB.all("SELECT * FROM admins"):
        if not DB.one("SELECT id FROM users WHERE username=?", (a["username"],)):
            DB.q("INSERT INTO users(id,username,email,name,pw,role,status,created) VALUES(?,?,?,?,?,?,?,?)",
                 (uuid.uuid4().hex[:12], a["username"], None, a["username"], a["pw"], "admin", "active", now()))


def init_db():
    global DB
    for d in (DATA_DIR, VM_DIR, IMG_DIR, MEDIA_DIR):
        os.makedirs(d, exist_ok=True)
    DB = Database(DB_PATH)
    DB.q("INSERT OR IGNORE INTO nodes(id,name,kind,token_hash,last_seen,stats,created,bridge) "
         "VALUES('local','This server','local',NULL,0,'{}',?,'br0')", (now(),))
    migrate()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def recover_jobs():
    """Called when the panel service starts: jobs of this node that were running are gone."""
    DB.q("UPDATE jobs SET status='failed', result='interrupted by panel restart' "
         "WHERE status='running' AND node_id='local'")
    DB.q("""UPDATE vps SET state='error', note='interrupted by a panel restart. Reinstall or delete it'
            WHERE state='creating' AND node_id='local' AND NOT EXISTS
            (SELECT 1 FROM jobs j WHERE j.vps_id=vps.id AND j.status IN ('pending','running'))""")


# ---------------------------------------------------------------- node stats
def node_stats():
    mem = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                try:
                    mem[k.strip()] = int(v.split()[0])
                except (ValueError, IndexError):
                    pass
    except OSError:
        pass
    total = mem.get("MemTotal", 0) // 1024
    avail = mem.get("MemAvailable", 0) // 1024
    du = shutil.disk_usage(DATA_DIR if os.path.isdir(DATA_DIR) else "/")
    load = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    return {
        "hostname": socket.gethostname(), "cpus": os.cpu_count() or 1, "load": round(load, 2),
        "cpu_pct": host_cpu_pct(),
        "ram_total_mb": total, "ram_used_mb": max(total - avail, 0),
        "disk_total_gb": du.total // 2 ** 30, "disk_free_gb": du.free // 2 ** 30,
        "disk_used_gb": round((du.total - du.free) / 2 ** 30, 1),
        "kvm": bool(shutil.which("virsh")), "lxc": bool(shutil.which("lxc-create")),
        "docker": bool(shutil.which("docker")), "version": VERSION,
        "vms": vm_stats(),
    }


# live counters: each value is the previous sample, so the next one can compute a rate
_PREV = {"host": None, "cpu": {}, "disk": {}, "dom": {}}


def host_cpu_pct():
    try:
        with open("/proc/stat") as f:
            vals = [int(x) for x in f.readline().split()[1:9]]
    except (OSError, ValueError):
        return None
    idle, total = vals[3] + vals[4], sum(vals)
    prev, _PREV["host"] = _PREV["host"], (idle, total)
    if not prev or total <= prev[1]:
        return None
    return round(100.0 * (1 - (idle - prev[0]) / (total - prev[1])), 1)


def _rate(key, name, value, now_t):
    """cores used since the previous sample (value is cumulative seconds)."""
    prev = _PREV["cpu"].get(key + name)
    _PREV["cpu"][key + name] = (value, now_t)
    if not prev or now_t <= prev[1]:
        return None
    return round(max(0.0, (value - prev[0]) / (now_t - prev[1])), 3)


def _mem_parse(text):
    m = re.match(r"\s*([\d.]+)\s*([KMGT]?i?B|B)", text or "", re.I)
    if not m:
        return None
    mult = {"B": 1, "KB": 1e3, "KIB": 1024, "MB": 1e6, "MIB": 2 ** 20, "GB": 1e9, "GIB": 2 ** 30,
            "TB": 1e12, "TIB": 2 ** 40}.get(m.group(2).upper(), 1)
    return float(m.group(1)) * mult / 2 ** 20  # MB


def vm_stats():
    """Live numbers per server on this node: {name: {state, cores, ram_mb, disk_gb}}. Best effort."""
    out, t = {}, time.time()
    if shutil.which("virsh"):
        rc, names = run(["virsh", "list", "--all", "--name"], timeout=20)
        names = [n.strip() for n in names.splitlines() if n.strip()] if rc == 0 else []
        rc, txt = run(["virsh", "domstats", "--state", "--cpu-total", "--balloon", "--vcpu"], timeout=40) \
            if names else (1, "")
        doms = {}
        for block in txt.split("Domain: ")[1:]:
            name = block.split("\n", 1)[0].strip().strip("'\"")
            kv = dict(line.strip().split("=", 1) for line in block.splitlines() if "=" in line)
            doms[name] = kv
        for name in names:
            kv = doms.get(name, {})
            running = kv.get("state.state") == "1"
            if not running:
                out[name] = {"state": "stopped"}
                continue
            rss = kv.get("balloon.rss") or kv.get("balloon.current") or "0"
            ram_mb = round(int(rss) / 1024, 1)
            cores = _rate("kvm", name, int(kv.get("cpu.time", "0")) / 1e9, t)
            disk = None
            img = os.path.join(VM_DIR, name, "disk.qcow2")
            if os.path.exists(img):
                rc2, info = run(["qemu-img", "info", "--output=json", img], timeout=20)
                try:
                    disk = round(json.loads(info)["actual-size"] / 2 ** 30, 2)
                except (ValueError, KeyError):
                    disk = None
            out[name] = {"state": "running", "cores": cores, "ram_mb": ram_mb, "disk_gb": disk}
    if shutil.which("lxc-ls"):
        rc, txt = run(["lxc-ls", "--running", "-1"], timeout=20)
        for name in txt.split():
            base = next((p for p in ("/sys/fs/cgroup/lxc.payload." + name, "/sys/fs/cgroup/lxc/" + name)
                         if os.path.isdir(p)), None)
            if not base:
                continue
            try:
                with open(os.path.join(base, "memory.current")) as f:
                    ram_mb = round(int(f.read().strip()) / 2 ** 20, 1)
                with open(os.path.join(base, "cpu.stat")) as f:
                    usage = next(int(l.split()[1]) for l in f if l.startswith("usage_usec"))
            except (OSError, ValueError, StopIteration):
                continue
            # disk: du is slow, so it is cached for five minutes per server
            dkey = "disk-" + name
            cached = _PREV["disk"].get(dkey)
            if not cached or t - cached[1] > 300:
                rc2, du_out = run(["du", "-sx", "-B1", f"/var/lib/lxc/{name}/rootfs"], timeout=30)
                try:
                    cached = (int(du_out.split()[0]) / 2 ** 30, t)
                except (ValueError, IndexError):
                    cached = (None, t)
                _PREV["disk"][dkey] = cached
            out[name] = {"state": "running", "cores": _rate("lxc", name, usage / 1e6, t),
                         "ram_mb": ram_mb, "disk_gb": round(cached[0], 2) if cached[0] is not None else None}
    if shutil.which("docker"):
        rc, txt = run(["docker", "stats", "--no-stream", "--format", "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}"],
                      timeout=40)
        for line in txt.splitlines():
            parts = line.split("|")
            if len(parts) != 3:
                continue
            name = parts[0].strip()
            try:
                cores = float(parts[1].strip().rstrip("%")) / 100.0
            except ValueError:
                cores = None
            out[name] = {"state": "running", "cores": cores,
                         "ram_mb": _mem_parse(parts[2].split("/")[0]), "disk_gb": None}
    return out


# ---------------------------------------------------------------- KVM runner
def make_seed(seed, files):
    if shutil.which("cloud-localds"):
        cmd = ["cloud-localds"]
        if "network-config" in files:
            cmd += ["--network-config", files["network-config"]]
        return run(cmd + [seed, files["user-data"], files["meta-data"]])
    tool = shutil.which("genisoimage") or shutil.which("mkisofs")
    if not tool:
        return 1, "install cloud-image-utils (or genisoimage)"
    return run([tool, "-output", seed, "-volid", "cidata", "-joliet", "-rock"] + list(files.values()))


KEY_PATH = os.path.join(DATA_DIR, "keys", "panel_ed25519")


KEY_LOCK = threading.Lock()


def panel_pubkey():
    """The node's own SSH key. Its public half goes into every new KVM server so the panel can run APT for it."""
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    with KEY_LOCK:   # two servers built at the same moment must not both make the key
        if not os.path.exists(KEY_PATH):
            rc, out = run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-C", "hero-cloud", "-f", KEY_PATH])
            if rc != 0:
                return ""
    try:
        with open(KEY_PATH + ".pub") as f:
            return f.read().strip()
    except OSError:
        return ""


def ssh_argv(ip, remote):
    return ["ssh", "-i", KEY_PATH, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", f"root@{ip}", remote]


IMAGE_LOCKS = {}


def kvm_create(p):
    n = p["name"]
    if not p.get("kvm_url"):
        return False, "this OS has no KVM image"
    vm_dir = os.path.join(VM_DIR, n)
    os.makedirs(vm_dir, exist_ok=True)
    os.makedirs(IMG_DIR, exist_ok=True)
    base = os.path.join(IMG_DIR, p["os_id"] + ".qcow2")
    with IMAGE_LOCKS.setdefault(base, threading.Lock()):
      if not os.path.exists(base):
        rc, out = run(["curl", "-fsSL", "--retry", "3", "-o", base + ".part", p["kvm_url"]], timeout=3600)
        if rc != 0:
            return False, "image download failed: " + out[-300:]
        os.replace(base + ".part", base)
    disk = os.path.join(vm_dir, "disk.qcow2")
    rc, out = run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, disk, f"{p['disk_gb']}G"])
    if rc != 0:
        return False, "disk create failed: " + out[-300:]

    lines = [
        "#cloud-config",
        f"hostname: {p.get('hostname') or n}",
        "ssh_pwauth: true",
        "disable_root: false",
        "chpasswd: " + json.dumps({"expire": False, "list": [f"root:{p['root_pass']}"]}),
        "runcmd: " + json.dumps([["sh", "-c", SSH_FIX]]),
    ]
    pub = panel_pubkey()
    if pub:
        lines.append("ssh_authorized_keys: " + json.dumps([pub]))
    user_data = "\n".join(lines) + "\n"
    files = {
        "user-data": os.path.join(vm_dir, "user-data"),
        "meta-data": os.path.join(vm_dir, "meta-data"),
    }
    with open(files["user-data"], "w") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(user_data)
    with open(files["meta-data"], "w") as f:
        f.write(f"instance-id: {n}-{int(now())}\nlocal-hostname: {p.get('hostname') or n}\n")
    net_args = ["--network", "network=default,model=virtio"]
    if p.get("ip"):
        net = {"version": 2, "ethernets": {"nics": {
            "match": {"name": "e*"},
            "addresses": [f"{p['ip']}/{p['prefix']}"],
            "gateway4": p["gateway"],
            "nameservers": {"addresses": ["1.1.1.1", "8.8.8.8"]}}}}
        files["network-config"] = os.path.join(vm_dir, "network-config")
        with open(files["network-config"], "w") as f:
            f.write(json.dumps(net, indent=2))
        net_args = ["--network", f"bridge={p.get('bridge') or 'br0'},model=virtio"]

    seed = os.path.join(vm_dir, "seed.iso")
    rc, out = make_seed(seed, files)
    if rc != 0:
        return False, "cloud-init seed failed: " + out[-300:]
    # fast path: host CPU features, virtio disk with no host cache and native async I/O, discard support
    cmd = ["virt-install", "--name", n, "--memory", str(p["ram_mb"]), "--vcpus", str(p["vcpu"]),
           "--cpu", "host-passthrough",
           "--disk", f"path={disk},format=qcow2,bus=virtio,cache=none,io=native,discard=unmap",
           "--disk", f"path={seed},device=cdrom",
           "--import", "--osinfo", "detect=on,require=off", *net_args,
           "--graphics", "vnc,listen=127.0.0.1", "--noautoconsole", "--autostart"]
    rc, out = run(cmd, timeout=900)
    if rc != 0:
        return False, "virt-install failed: " + out[-400:]
    return True, f"KVM VM {p.get('hostname') or n} created and started"


# ---------------------------------------------------------------- LXC runner
def ssh_install_cmd(distro):
    if distro in ("ubuntu", "debian"):
        pkg = "export DEBIAN_FRONTEND=noninteractive; apt-get update -y && apt-get install -y openssh-server"
    elif distro in ("almalinux", "rockylinux", "centos"):
        pkg = "dnf install -y openssh-server"
    else:
        pkg = "apk add --no-cache openssh && ssh-keygen -A"
    return f"{pkg} && {SSH_FIX}"


def lxc_create(p):
    n = p["name"]
    rc, out = run(["lxc-create", "-n", n, "-t", "download", "--",
                   "-d", p["lxc_distro"], "-r", p["lxc_release"], "-a", "amd64"], timeout=1800)
    if rc != 0:
        return False, "lxc-create failed: " + out[-400:]
    lines = ["", "# hero-cloud limits",
             f"lxc.cgroup2.memory.max = {p['ram_mb'] * 1024 * 1024}",
             f"lxc.cgroup2.cpu.max = {p['vcpu'] * 100000} 100000",
             "lxc.cgroup2.pids.max = 4096",
             f"lxc.uts.name = {p.get('hostname') or n}"]
    if p.get("ip"):
        lines += [f"lxc.net.0.ipv4.address = {p['ip']}/{p['prefix']}",
                  f"lxc.net.0.ipv4.gateway = {p['gateway']}"]
    with open(f"/var/lib/lxc/{n}/config", "a") as f:
        f.write("\n".join(lines) + "\n")
    run(["lxc-start", "-n", n, "-d"])
    run(["lxc-wait", "-n", n, "-s", "RUNNING", "-t", "60"], timeout=90)
    rc_ssh, out_ssh = run(["lxc-attach", "-n", n, "--", "sh", "-c", ssh_install_cmd(p["lxc_distro"])],
                          timeout=1200)
    rc_pw, out_pw = run(["lxc-attach", "-n", n, "--", "chpasswd"], input_text=f"root:{p['root_pass']}\n")
    msg = "LXC container created and started"
    if rc_pw != 0:
        msg += " (password not set: " + out_pw[-150:] + ")"
    if rc_ssh != 0:
        msg += " (ssh setup failed: " + out_ssh[-150:] + ")"
    return True, msg


# ---------------------------------------------------------------- Docker (BDS) runner
def docker_create(p):
    n = p["name"]
    rc, out = run(["docker", "run", "-d", "--name", n, "--hostname", p.get("hostname") or n,
                   "--restart", "unless-stopped", "--pids-limit", "4096", "--security-opt", "no-new-privileges",
                   "--memory", f"{p['ram_mb']}m", "--memory-swap", f"{p['ram_mb']}m", "--cpus", str(p["vcpu"]),
                   p["docker_image"], "tail", "-f", "/dev/null"], timeout=1800)
    if rc != 0:
        return False, "docker run failed: " + out[-400:]
    rc2, out2 = run(["docker", "exec", "-i", n, "chpasswd"], input_text=f"root:{p['root_pass']}\n")
    if rc2 != 0:
        return True, "container started (password not set: " + out2[-150:] + ")"
    return True, "container started"


CREATORS = {"kvm": kvm_create, "lxc": lxc_create, "docker": docker_create}


# ---------------------------------------------------------------- VPS actions
def vps_action(p, action):
    kind, n = p["kind"], p["name"]
    if action == "delete":
        if kind == "kvm":
            run(["virsh", "destroy", n])
            rc, out = run(["virsh", "undefine", n])
            shutil.rmtree(os.path.join(VM_DIR, n), ignore_errors=True)
            return (rc in (0, 127) or "failed to get domain" in out.lower()), out or "deleted"
        if kind == "lxc":
            run(["lxc-stop", "-k", "-n", n])
            rc, out = run(["lxc-destroy", "-n", n])
            gone = rc in (0, 127) or "not defined" in out.lower() or "does not exist" in out.lower()
            return gone, out or "deleted"
        rc, out = run(["docker", "rm", "-f", n])
        return (rc in (0, 127) or "no such container" in out.lower()), out or "deleted"

    if kind == "kvm":
        if action == "start":
            run(["virsh", "autostart", n], timeout=30)
        if action == "stop" and p.get("enforce"):
            run(["virsh", "autostart", "--disable", n], timeout=30)
            run(["virsh", "shutdown", n], timeout=60)
            for _ in range(18):   # give the guest 90 seconds to shut down by itself
                rc, st = run(["virsh", "domstate", n], timeout=30)
                if rc != 0 or "running" not in st.lower():
                    break
                time.sleep(5)
            else:
                rc, out = run(["virsh", "destroy", n], timeout=60)
                return rc == 0, out or "forced off"
            return True, "stopped"
        cmd = {"start": ["virsh", "start", n], "stop": ["virsh", "shutdown", n],
               "kill": ["virsh", "destroy", n], "restart": ["virsh", "reboot", n],
               "status": ["virsh", "domstate", n]}[action]
    elif kind == "lxc":
        cmd = {"start": ["lxc-start", "-d", "-n", n], "stop": ["lxc-stop", "-n", n],
               "kill": ["lxc-stop", "-k", "-n", n], "restart": ["lxc-stop", "-r", "-n", n],
               "status": ["lxc-info", "-H", "-s", "-n", n]}[action]
    else:
        cmd = {"start": ["docker", "start", n], "stop": ["docker", "stop", n],
               "kill": ["docker", "kill", n], "restart": ["docker", "restart", n],
               "status": ["docker", "inspect", "-f", "{{.State.Status}}", n]}[action]
    rc, out = run(cmd, timeout=300)
    if action == "status":
        if rc != 0:
            return False, out
        return True, ("running" if "running" in out.lower() else "stopped")
    return rc == 0, out or "ok"


PKG_CMDS = {
    "apt": {"update": "export DEBIAN_FRONTEND=noninteractive; apt-get update",
            "upgrade": "export DEBIAN_FRONTEND=noninteractive; apt-get update && "
                       "apt-get -y -o Dpkg::Options::=--force-confold upgrade && apt-get -y autoremove"},
    "dnf": {"update": "dnf -y makecache", "upgrade": "dnf -y upgrade"},
    "apk": {"update": "apk update", "upgrade": "apk update && apk upgrade"},
}


def pkg_family(os_id):
    return {"ubuntu": "apt", "debian": "apt", "almalinux": "dnf", "rocky": "dnf",
            "alpine": "apk"}.get(str(os_id or "").split("-")[0])


def in_guest(p, cmd, input_text=None, timeout=1800):
    """Run a command inside a server: lxc-attach, docker exec, or SSH with the panel key for KVM."""
    kind, n = p["kind"], p["name"]
    if kind == "lxc":
        argv = ["lxc-attach", "-n", n, "--", "sh", "-c", cmd]
    elif kind == "docker":
        argv = ["docker", "exec", "-i", n, "sh", "-c", cmd]
    else:
        if not p.get("ip"):
            emit("this server has no dedicated IPv4 yet")
            return 1, "this server has no dedicated IPv4 yet"
        if not os.path.exists(KEY_PATH):
            emit("panel SSH key is missing on this node. Reinstall the server once to add it.")
            return 1, "panel SSH key is missing on this node"
        argv = ssh_argv(p["ip"], cmd)
    return run(argv, timeout=timeout, input_text=input_text)


def guest_pkg(p):
    fam, mode = pkg_family(p.get("os_id")), p.get("mode")
    if not fam or mode not in ("update", "upgrade"):
        return False, "this operating system is not supported for package updates"
    rc, out = in_guest(p, PKG_CMDS[fam][mode], timeout=3600)
    if rc == 0:
        return True, "package " + mode + " finished"
    return False, out[-400:] or f"exit code {rc}"


def guest_exec(p):
    """One command typed in the console, run inside the server as root (no TTY, no shell on the host)."""
    rc, out = in_guest(p, p["cmd"], timeout=300)
    emit(f"[exit {rc}]")
    return rc == 0, out


def guest_passwd(p):
    rc, out = in_guest(p, "chpasswd", input_text=f"root:{p['pw']}\n", timeout=120)
    return (rc == 0), (out or "root password changed") if rc == 0 else (out[-300:] or "password change failed")


def resize_vm(p):
    kind, n = p["kind"], p["name"]
    vcpu, ram, disk = int(p["vcpu"]), int(p["ram_mb"]), int(p["disk_gb"])
    old_vcpu, old_ram, old_disk = int(p["old_vcpu"]), int(p["old_ram_mb"]), int(p["old_disk_gb"])
    if kind == "kvm":
        kib = ram * 1024
        steps = [["virsh", "setmem", n, str(kib), "--config"],
                 ["virsh", "setmaxmem", n, str(kib), "--config"]] if ram < old_ram else \
                [["virsh", "setmaxmem", n, str(kib), "--config"],
                 ["virsh", "setmem", n, str(kib), "--config"]]
        steps += [["virsh", "setvcpus", n, str(vcpu), "--maximum", "--config"],
                  ["virsh", "setvcpus", n, str(vcpu), "--config"]] if vcpu > old_vcpu else \
                 [["virsh", "setvcpus", n, str(vcpu), "--config"],
                  ["virsh", "setvcpus", n, str(vcpu), "--maximum", "--config"]]
        for cmd in steps:
            rc, out = run(cmd, timeout=60)
            if rc != 0:
                return False, out[-300:] or "virsh failed"
        if disk > old_disk:
            rc, st = run(["virsh", "domstate", n], timeout=30)
            if "shut" not in st.lower():
                return False, "stop the server first, then grow the disk"
            rc, out = run(["qemu-img", "resize", os.path.join(VM_DIR, n, "disk.qcow2"), f"{disk}G"], timeout=600)
            if rc != 0:
                return False, "disk resize failed: " + out[-300:]
        return True, "KVM plan updated; CPU and memory apply after the next start"
    if kind == "lxc":
        path = f"/var/lib/lxc/{n}/config"
        with open(path) as f:
            keep = [l for l in f.read().splitlines()
                    if not l.startswith(("lxc.cgroup2.memory.max", "lxc.cgroup2.cpu.max"))]
        keep += [f"lxc.cgroup2.memory.max = {ram * 1024 * 1024}", f"lxc.cgroup2.cpu.max = {vcpu * 100000} 100000"]
        with open(path, "w") as f:
            f.write("\n".join(keep) + "\n")
        run(["lxc-cgroup", "-n", n, "memory.max", str(ram * 1024 * 1024)], timeout=20)
        run(["lxc-cgroup", "-n", n, "cpu.max", f"{vcpu * 100000} 100000"], timeout=20)
        return True, "LXC limits updated (disk is recorded on the panel for LXC)"
    rc, out = run(["docker", "update", "--memory", f"{ram}m", "--memory-swap", f"{ram}m",
                   "--cpus", str(vcpu), n], timeout=60)
    if rc != 0:
        return False, out[-300:] or "docker update failed"
    return True, "container limits updated (disk is recorded on the panel for BDS)"


def execute_job(job, flush=None):
    p = job.get("payload") or {}
    if isinstance(p, str):
        p = json.loads(p or "{}")
    a = job["action"]
    jl = JobLog(lambda text: flush(job["id"], text)) if flush else None
    JOB_CTX.sink = jl.add if jl else None
    stop = threading.Event()
    if jl:
        def ticker():
            while not stop.wait(1.0):
                jl.tick()
        threading.Thread(target=ticker, daemon=True).start()
    try:
        if a == "create":
            return CREATORS[p["kind"]](p)
        if a == "reinstall":
            vps_action({"kind": p["kind"], "name": p["name"]}, "delete")
            return CREATORS[p["kind"]](p)
        if a == "wall":
            rc, out = run(["wall"], timeout=60, input_text=p.get("message", "") + "\n")
            return rc == 0, out or "sent"
        if a == "resize":
            return resize_vm(p)
        if a == "apt":
            return guest_pkg(p)
        if a == "exec":
            return guest_exec(p)
        if a == "passwd":
            return guest_passwd(p)
        if a in VPS_ACTIONS:
            return vps_action(p, a)
        return False, "unknown action " + a
    except Exception as e:
        emit(f"{type(e).__name__}: {e}")
        return False, f"{type(e).__name__}: {e}"
    finally:
        stop.set()
        if jl:
            jl.close()
        JOB_CTX.sink = None


# ---------------------------------------------------------------- job queue
def enqueue(node_id, action, vps_id, payload):
    jid = uuid.uuid4().hex
    DB.q("INSERT INTO jobs(id,node_id,action,vps_id,payload,status,result,created,updated) "
         "VALUES(?,?,?,?,?,?,?,?,?)",
         (jid, node_id, action, vps_id, json.dumps(payload), "pending", "", now(), now()))
    return jid


def claim_jobs(node_id):
    with DB.lock:
        rows = DB.all("SELECT * FROM jobs WHERE node_id=? AND status='pending' ORDER BY created LIMIT 10",
                      (node_id,))
        for r in rows:
            DB.q("UPDATE jobs SET status='running', updated=? WHERE id=?", (now(), r["id"]))
    return [{"id": r["id"], "action": r["action"], "vps_id": r["vps_id"],
             "payload": json.loads(r["payload"] or "{}")} for r in rows]


def finish_job(job, ok, out):
    out = (out or "")[-4000:]
    DB.q("UPDATE jobs SET status=?, result=?, updated=? WHERE id=?",
         ("done" if ok else "failed", out, now(), job["id"]))
    a, vid = job["action"], job.get("vps_id")
    if vid and DB.one("SELECT id FROM vps WHERE id=?", (vid,)):
        if a == "reinstall":
            if ok:
                DB.q("UPDATE vps SET state='running', note='' WHERE id=?", (vid,))
            else:
                DB.q("UPDATE vps SET state='error', note=? WHERE id=?", (out[-300:], vid))
        elif a == "create":
            if ok:
                DB.q("UPDATE vps SET state='running', note='' WHERE id=?", (vid,))
            else:
                DB.q("UPDATE vps SET state='error', note=?, ip=NULL WHERE id=?", (out[-300:], vid))
                DB.q("UPDATE ips SET vps_id=NULL WHERE vps_id=?", (vid,))
        elif a == "delete":
            if ok:
                DB.q("UPDATE ips SET vps_id=NULL WHERE vps_id=?", (vid,))
                DB.q("DELETE FROM vps WHERE id=?", (vid,))
            else:
                DB.q("UPDATE vps SET note=? WHERE id=?", ("delete failed: " + out[-200:], vid))
        elif a == "resize" and ok:
            row = DB.one("SELECT payload FROM jobs WHERE id=?", (job["id"],))
            pl = json.loads(row["payload"] or "{}") if row else {}
            DB.q("UPDATE vps SET vcpu=?, ram_mb=?, disk_gb=?, note='' WHERE id=?",
                 (int(pl["vcpu"]), int(pl["ram_mb"]), int(pl["disk_gb"]), vid))
        elif a == "passwd" and ok:
            row = DB.one("SELECT payload FROM jobs WHERE id=?", (job["id"],))
            pl = json.loads(row["payload"] or "{}") if row else {}
            DB.q("UPDATE vps SET root_pass=?, note='' WHERE id=?", (pl.get("pw", ""), vid))
        elif a == "status":
            if ok and out in ("running", "stopped"):
                DB.q("UPDATE vps SET state=? WHERE id=?", (out, vid))
        elif a == "exec":
            pass  # console commands never change the server state
        elif ok and a in ("start", "restart"):
            DB.q("UPDATE vps SET state='running', note='' WHERE id=?", (vid,))
        elif ok and a in ("stop", "kill"):
            DB.q("UPDATE vps SET state='stopped', note='' WHERE id=?", (vid,))
        elif not ok:
            DB.q("UPDATE vps SET note=? WHERE id=?", (a + " failed: " + out[-200:], vid))
    log(f"job {a} {'ok' if ok else 'FAILED'}: {out[-160:]}", "info" if ok else "warn")


def expire_check():
    """Stop every running server whose validity has ended. Called by the local worker every 15 seconds."""
    rows = DB.all("""SELECT id, node_id, kind, name, res, suspended FROM vps WHERE state='running'
                     AND (suspended = 1 OR (expires_at > 0 AND expires_at < ?))
                     AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.vps_id = vps.id
                                     AND j.action = 'stop'
                                     AND (j.status IN ('pending','running') OR j.created > ?))""",
                  (int(now()), now() - 120))
    for r in rows:
        enqueue(r["node_id"], "stop", r["id"], {"kind": r["kind"], "name": host_name(r), "enforce": True})
        why = "suspended" if r["suspended"] else "validity ended"
        DB.q("UPDATE vps SET note=? WHERE id=?", (why + ", server stopped", r["id"]))
        log(f"{why}, stopping {r['name']}")


def local_worker():
    last_expiry = 0.0

    def work(job):
        ok, out = execute_job(job, append_job_log)
        finish_job(job, ok, out)
    pool = Dispatcher(work)
    while True:
        try:
            if time.time() - last_expiry >= 15:
                last_expiry = time.time()
                expire_check()
            for job in claim_jobs("local"):
                pool.submit(job)
        except Exception as e:
            log(f"local worker: {e}", "error")
        time.sleep(1)


# Jobs of different servers run side by side, so one long command never blocks everyone else.
# Jobs of one server run in order, except the power-off ones, which may interrupt.
class Dispatcher:
    LIMITS = {"create": "build", "reinstall": "build", "resize": "build", "exec": "guest", "apt": "guest",
              "passwd": "guest"}

    def __init__(self, work):
        self.work, self.queues, self.lock = work, {}, threading.Lock()
        self.gates = {"build": threading.Semaphore(3), "guest": threading.Semaphore(8)}

    def submit(self, job):
        vid = job.get("vps_id")
        if not vid or job["action"] in ("stop", "kill", "status"):
            threading.Thread(target=self._one, args=(job,), daemon=True).start()
            return
        with self.lock:
            q = self.queues.get(vid)
            if q is not None:
                q.append(job)
                return
            self.queues[vid] = collections.deque([job])
        threading.Thread(target=self._drain, args=(vid,), daemon=True).start()

    def _drain(self, vid):
        while True:
            with self.lock:
                if not self.queues[vid]:
                    del self.queues[vid]
                    return
                job = self.queues[vid].popleft()
            self._one(job)

    def _one(self, job):
        gate = self.gates.get(self.LIMITS.get(job["action"]))
        try:
            if gate:
                gate.acquire()
            try:
                self.work(job)
            finally:
                if gate:
                    gate.release()
        except Exception as e:
            log(f"job {job.get('action')}: {e}", "error")


# One hour of usage per server, kept in memory only: {(node_id, name): deque of (time, cores, ram_mb)}
USAGE = {}
USAGE_LOCK = threading.Lock()


def record_usage(node_id, stats):
    """Remember the live numbers of a heartbeat, so the panel can draw the last hour."""
    vms = stats.get("vms") if isinstance(stats, dict) else None
    vms = vms if isinstance(vms, dict) else {}
    t = int(now())
    num = (int, float)
    with USAGE_LOCK:
        for name, vm in list(vms.items())[:2000]:
            if not isinstance(vm, dict) or vm.get("state") != "running":
                continue
            c, ram = vm.get("cores"), vm.get("ram_mb")
            c = c if isinstance(c, num) else None
            ram = ram if isinstance(ram, num) else None
            if c is None and ram is None:
                continue
            USAGE.setdefault((node_id, str(name)[:64]), collections.deque(maxlen=240)).append((t, c, ram))
        for key in [k for k, d in USAGE.items() if d[-1][0] < t - 3600]:
            del USAGE[key]


def usage_history(v):
    """Points for the graphs: [time, cpu percent, ram percent], oldest first, last hour only."""
    since = max(now() - 3600, v.get("created") or 0)
    with USAGE_LOCK:
        pts = list(USAGE.get((v.get("node_id"), host_name(v)), ()))
    return [[t, None if c is None else round(min(100.0, c / max(1, v["vcpu"]) * 100), 1),
             None if ram is None else round(min(100.0, ram / max(1, v["ram_mb"]) * 100), 1)]
            for t, c, ram in pts if t >= since]


def host_name(v):
    return v.get("res") or v["name"]


def live_of(v, node_stats):
    vm = ((node_stats or {}).get("vms") or {}).get(host_name(v)) or {}
    cores = vm.get("cores")
    return {"state": vm.get("state", "unknown"),
            "cpu_pct": round(min(100.0, cores / max(1, v["vcpu"]) * 100), 1) if cores is not None else None,
            "ram_used_mb": vm.get("ram_mb"), "disk_used_gb": vm.get("disk_gb")}


def local_heartbeat():
    while True:
        try:
            st = node_stats()
            DB.q("UPDATE nodes SET last_seen=?, stats=? WHERE id='local'", (now(), json.dumps(st)))
            record_usage("local", st)
        except Exception as e:
            log(f"heartbeat: {e}", "warn")
        time.sleep(15)


# ---------------------------------------------------------------- panel logic
def node_online(n):
    return n["kind"] == "local" or (now() - (n["last_seen"] or 0)) < NODE_TIMEOUT


def need_node(nid):
    n = DB.one("SELECT * FROM nodes WHERE id=?", (nid,))
    if not n:
        raise ApiError(404, "node not found")
    return n


def node_api(n):
    try:
        stats = json.loads(n["stats"] or "{}")
    except ValueError:
        stats = {}
    cnt = DB.one("SELECT COUNT(*) AS c FROM vps WHERE node_id=?", (n["id"],))["c"]
    return {"id": n["id"], "name": n["name"], "kind": n["kind"], "online": node_online(n),
            "bridge": n["bridge"], "stats": stats, "vps": cnt,
            "last_seen": n["last_seen"]}


def join_cmd(panel_url, token):
    return (f"curl -fsSL {RAW_URL} -o /tmp/hero_panel.py && "
            f"sudo python3 /tmp/hero_panel.py install --agent --panel {panel_url} --token {token}")


ADMIN_PREFIXES = ("/api/ips", "/api/jobs", "/api/logs", "/api/users", "/api/sync", "/api/wall")


def is_admin_only(m, path):
    if path.startswith(ADMIN_PREFIXES) or path.startswith("/api/admin") or path == "/api/settings" \
            or path.startswith("/api/os/"):
        return True
    # changing a server's CPU, RAM or disk is an admin job (a customer cannot upgrade for free)
    if m == "POST" and re.fullmatch(r"/api/vps/[\w-]+/(resize|extend|suspend)", path):
        return True
    return path.startswith("/api/nodes") and m in ("POST", "DELETE")


def jobs_list(limit):
    return DB.all("""SELECT j.id, j.node_id, j.action, j.vps_id, j.status, j.result, j.created, j.updated,
                     n.name AS node_name, v.name AS vps_name
                     FROM jobs j LEFT JOIN nodes n ON n.id = j.node_id
                     LEFT JOIN vps v ON v.id = j.vps_id
                     ORDER BY j.created DESC LIMIT ?""", (limit,))


def overview(role, uid):
    if role != "admin":
        mine = DB.one("SELECT COUNT(*) AS c, SUM(CASE WHEN state='running' THEN 1 ELSE 0 END) AS r "
                      "FROM vps WHERE owner=?", (uid,))
        allnodes = DB.all("SELECT * FROM nodes")
        return {"role": "user", "nodes_total": len(allnodes),
                "nodes_online": sum(1 for n in allnodes if node_online(n)),
                "vps_total": mine["c"], "vps_running": mine["r"] or 0,
                "ips_free": 0, "jobs_pending": 0, "recent_jobs": [], "users_total": 0}
    nodes = DB.all("SELECT * FROM nodes")
    v = DB.one("SELECT COUNT(*) AS c, SUM(CASE WHEN state='running' THEN 1 ELSE 0 END) AS r FROM vps")
    return {
        "nodes_total": len(nodes), "nodes_online": sum(1 for n in nodes if node_online(n)),
        "vps_total": v["c"], "vps_running": v["r"] or 0,
        "ips_free": DB.one("SELECT COUNT(*) AS c FROM ips WHERE vps_id IS NULL")["c"],
        "jobs_pending": DB.one("SELECT COUNT(*) AS c FROM jobs WHERE status IN ('pending','running')")["c"],
        "recent_jobs": jobs_list(8),
        "users_total": DB.one("SELECT COUNT(*) AS c FROM users")["c"],
        "role": "admin",
    }


def os_id_for(name):
    return next((o["id"] for o in OS_CATALOG if o["name"] == name), "")


def build_payload(name, kind, o, vcpu, ram, disk, pw, ip, node):
    return {
        "name": name, "kind": kind, "os_id": o["id"], "kvm_url": o.get("kvm"),
        "lxc_distro": o["lxc"][0] if o.get("lxc") else None,
        "lxc_release": o["lxc"][1] if o.get("lxc") else None,
        "docker_image": o.get("docker"), "vcpu": vcpu, "ram_mb": ram, "disk_gb": disk,
        "root_pass": pw, "ip": ip["ip"] if ip else None, "prefix": ip["prefix"] if ip else None,
        "gateway": ip["gateway"] if ip else None, "bridge": node["bridge"],
    }


def admin_stats():
    day = now() - 86400

    def count(sql, args=()):
        return DB.one(sql, args)["c"] or 0
    states = {r["state"]: r["c"] for r in DB.all("SELECT state, COUNT(*) AS c FROM vps GROUP BY state")}
    kinds = {r["kind"]: r["c"] for r in DB.all("SELECT kind, COUNT(*) AS c FROM vps GROUP BY kind")}
    jobs = {r["status"]: r["c"] for r in DB.all(
        "SELECT status, COUNT(*) AS c FROM jobs WHERE created>? GROUP BY status", (day,))}
    nodes = DB.all("SELECT * FROM nodes")
    return {
        "users": count("SELECT COUNT(*) AS c FROM users"),
        "admins": count("SELECT COUNT(*) AS c FROM users WHERE role='admin'"),
        "suspended": count("SELECT COUNT(*) AS c FROM users WHERE status<>'active'"),
        "vps_total": sum(states.values()), "vps_states": states, "vps_kinds": kinds,
        "nodes_total": len(nodes), "nodes_online": sum(1 for n in nodes if node_online(n)),
        "ips_total": count("SELECT COUNT(*) AS c FROM ips"),
        "ips_used": count("SELECT COUNT(*) AS c FROM ips WHERE vps_id IS NOT NULL"),
        "jobs_24h": jobs, "errors_24h": count("SELECT COUNT(*) AS c FROM logs WHERE level='error' AND created>?", (day,)),
        "os_total": len(OS_CATALOG),
        "os_disabled": count("SELECT COUNT(*) AS c FROM os_off"),
        "registration": get_setting("registration", "open"),
        "tickets_open": count("SELECT COUNT(*) AS c FROM tickets WHERE status='open'"),
        "vps_suspended": count("SELECT COUNT(*) AS c FROM vps WHERE suspended=1"),
        "expiring": DB.all("""SELECT v.id, v.name, v.os, v.expires_at, u.username AS owner_name FROM vps v
            LEFT JOIN users u ON u.id = v.owner WHERE v.expires_at > 0 AND v.expires_at < ?
            ORDER BY v.expires_at LIMIT 8""", (int(now()) + 7 * 86400,)),
    }


def check_unlocked(vps, role):
    """A customer cannot use a server that an administrator suspended."""
    if role != "admin" and vps["suspended"]:
        raise ApiError(409, "this server is suspended. Contact support")


def set_suspended(vps, on, user):
    DB.q("UPDATE vps SET suspended=? WHERE id=?", (1 if on else 0, vps["id"]))
    if on and vps["state"] == "running":
        enqueue(vps["node_id"], "stop", vps["id"], {"kind": vps["kind"], "name": host_name(vps), "enforce": True})
    log(f"{user} {'suspended' if on else 'unsuspended'} {vps['name']}")


def extend_vps(vps, days, user):
    # extend from the current end date while it is still in the future, otherwise from now
    new_end = max(int(now()), int(vps["expires_at"] or 0)) + days * 86400
    DB.q("UPDATE vps SET expires_at=?, note=CASE WHEN note LIKE 'validity ended%' THEN '' ELSE note END "
         "WHERE id=?", (new_end, vps["id"]))
    log(f"{user} extended {vps['name']} by {days} days")
    return new_end


def clean_text(v, limit, label):
    t = str(v or "").replace("\x00", "").strip()
    if not t:
        raise ApiError(400, f"{label} is empty")
    if len(t) > limit:
        raise ApiError(400, f"{label} is too long (up to {limit} characters)")
    return t


def plan_fields(b):
    return (clean_text(b.get("name"), 40, "Plan name"), to_int(b.get("vcpu"), 1, 64, "vCPU"),
            to_int(b.get("ram_mb"), 256, 1048576, "RAM"), to_int(b.get("disk_gb"), 1, 2000, "Disk"),
            str(b.get("price") or "").strip()[:30], 1 if b.get("active", True) in (True, 1, "1", "on") else 0)


def notice():
    return {"on": get_setting("notice_on", "0") == "1", "level": get_setting("notice_level", "info"),
            "text": get_setting("notice_text", "")}


def vps_create(b, user, uid, is_admin=False):
    name = clean_name(b.get("name"))
    kind = str(b.get("kind", ""))
    if kind not in KINDS:
        raise ApiError(400, "type must be kvm, lxc or docker")
    node = need_node(str(b.get("node_id", "")))
    if not node_online(node):
        raise ApiError(409, "node is offline")
    o = OS_BY_ID.get(str(b.get("os_id", "")))
    if not o or kind not in o["kinds"]:
        raise ApiError(400, "this OS is not available for " + KIND_LABEL[kind])
    if DB.one("SELECT id FROM os_off WHERE id=?", (o["id"],)):
        raise ApiError(400, "this OS is disabled by the admin")
    try:
        caps = json.loads(node["stats"] or "{}")
    except ValueError:
        caps = {}
    if caps.get(kind) is False:
        raise ApiError(409, KIND_LABEL[kind] + " is not available on this node")
    if not is_admin:
        if kind == "lxc" and get_setting("lxc_customers", "0") != "1":
            raise ApiError(403, "LXC servers are created by the administrator only")
        if DB.one("SELECT id FROM vps WHERE owner=? AND suspended=1", (uid,)):
            raise ApiError(409, "your account has a suspended server. Contact support")
    if b.get("plan_id"):
        plan = DB.one("SELECT * FROM plans WHERE id=?", (str(b["plan_id"]),))
        if not plan or not (plan["active"] or is_admin):
            raise ApiError(400, "this plan is not available")
        vcpu, ram, disk = plan["vcpu"], plan["ram_mb"], plan["disk_gb"]
    elif not is_admin and get_setting("plans_only", "0") == "1":
        raise ApiError(400, "choose one of the plans")
    else:
        vcpu = to_int(b.get("vcpu", 1), 1, 64, "vCPU")
        ram = to_int(b.get("ram_mb", 1024), 256, 1048576, "RAM")
        disk = to_int(b.get("disk_gb", 20), 1, 2000, "Disk")
    days = to_int(b.get("days", 30), 1, 3650, "Validity")
    expires = int(now()) + days * 86400
    limit = int(get_setting("max_vps", "10") or 0)
    vid = uuid.uuid4().hex[:12]
    pw = rand_pw()
    res = "hc-" + vid
    with DB.lock:
        if limit and not is_admin and DB.one("SELECT COUNT(*) AS c FROM vps WHERE owner=?", (uid,))["c"] >= limit:
            raise ApiError(409, f"server limit reached ({limit} per account)")
        if DB.one("SELECT id FROM vps WHERE name=?", (name,)):
            raise ApiError(409, "VPS name already exists")
        ip = None
        if kind in ("kvm", "lxc"):
            # every KVM and LXC server gets its own dedicated IPv4, assigned automatically
            ip = DB.one("SELECT * FROM ips WHERE node_id=? AND vps_id IS NULL ORDER BY id LIMIT 1",
                        (node["id"],))
            if not ip:
                raise ApiError(409, "no free dedicated IPv4 on this node. Order one and add it under IPv4 pools")
            DB.q("UPDATE ips SET vps_id=? WHERE id=?", (vid, ip["id"]))
        DB.q("INSERT INTO vps(id,name,node_id,kind,os,vcpu,ram_mb,disk_gb,ip,root_pass,state,created,note,owner,expires_at,res) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (vid, name, node["id"], kind, o["name"], vcpu, ram, disk,
              ip["ip"] if ip else None, pw, "creating", now(), "", uid, expires, res))
    payload = {
        "name": res, "hostname": name, "kind": kind, "os_id": o["id"], "kvm_url": o.get("kvm"),
        "lxc_distro": o["lxc"][0] if o.get("lxc") else None,
        "lxc_release": o["lxc"][1] if o.get("lxc") else None,
        "docker_image": o.get("docker"), "vcpu": vcpu, "ram_mb": ram, "disk_gb": disk,
        "root_pass": pw, "ip": ip["ip"] if ip else None, "prefix": ip["prefix"] if ip else None,
        "gateway": ip["gateway"] if ip else None, "bridge": node["bridge"],
    }
    enqueue(node["id"], "create", vid, payload)
    log(f"{user} created VPS {name} ({KIND_LABEL[kind]}) on {node['name']} for {days} days")
    return {"id": vid, "name": name, "root_password": pw, "ip": ip["ip"] if ip else None,
            "expires_at": expires}


# ---------------------------------------------------------------- web UI
# Home-screen icons, so the panel can be added to a phone or desktop like an app.
APP_ICONS = {
    "192": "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",
    "512": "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",
}


def web_manifest():
    name = public_info().get("name") or "Hero Cloud"
    return {"name": name, "short_name": name[:12], "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#130e19", "theme_color": "#130e19",
            "icons": [{"src": "/icon-%s.png" % n, "sizes": "%sx%s" % (n, n), "type": "image/png",
                       "purpose": "any maskable"} for n in APP_ICONS]}


PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="sunset">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" href="/icon-192.png">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cdefs%3E%3ClinearGradient id='g' x2='1' y2='1'%3E%3Cstop stop-color='%23ff9254'/%3E%3Cstop offset='1' stop-color='%23ff4f8b'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='24' height='24' rx='7' fill='url(%23g)'/%3E%3Cpath fill='%232a0a16' d='M8 17a3.700 3.700 0 0 1-.5-7.400 4.900 4.900 0 0 1 9.300-.9A4.200 4.200 0 0 1 16 17z'/%3E%3C/svg%3E">
<meta name="theme-color" content="#130e19">
<title>Hero Cloud</title>
<style>
/* Embedded font, latin subset: Poppins (Indian Type Foundry, Jonny Pinhorn), SIL Open Font License 1.1, https://openfontlicense.org */
@font-face{font-family:"Hero Sans";font-weight:400;font-display:swap;src:url(data:font/woff2;base64,d09GMgABAAAAABv8AAwAAAAAOiQAAButAAQBBgAAAAAAAAAAAAAAAAAAAAAAAAAAGyAcMAZgAHQK4iTOIgE2AiQDhjgLgx4ABCAFgxoHIBuxLbOibo9aArL/OoEbQ9B/WClSRPigCLATxUaxmfuOj11iOAIKGvt+y7Gldxm0QgNYjPEopNzm3q+gXBqPXpxqhCSzPP/92P/W3gf3pKF6FqtkEqGQ8QqhkhhSJP+MWagQ3/X9v9eb/NmxaA6aIKV4rVSq5njKIS5QgfMfYIfn59ZDlDYSWmLkIuIv/ra/yr9gBYwabUEbXaAHF5zHjGouUu+80NOr9PvP+TqjZwXmSqEdlXeAa+JV6IFZTQ1yowIHyK9l6XQFiEsAtL7DbgqADsTNYM08VtTUNp9qccnamlgSDxmJfdc9mWdMKmz7R7zBpb9TmzSmF5voAqICoIfSNuH0ZHlKZ9lK1ukRfR8gqKMP1CpDHddfrXdtC/ZXo2OBzSH5SbYv5L9C3pDtAFDHLD+jHS4JKu5SIbRJl6LprgwWbRe1pSIMWUtHnTker/7s5+qFN3bbO2sjK8BkOQA/70UL2GMhR8yNW4gZJMiB9T+A2+aMIDZ/2qNQG0VOyfhoZKxlbxtTVhsHfV074H5ZkIcogb9GbnfJsVivuw/kOnBW7tkoMjZ7BbdF2izb0Ys9LvisLFIm5VjAhMaO9TYniZ2WvtHp/9xWbnpudm5+blFuVDdwsP88u89OzU3LzfpxWr/Wl+vcz6cMeUu/g1dSjMXgLRuZt4AfwP4zwJEXAMwOgPzF28Efx5cpMGpfayudE16nM7wadCSxRYC2lHDU63S8d1tFpOeMkUUt0gMiqDm37Swfxma5wS/Ja4EYaEDD3sDISK8c4GGdzEi60MwAr/nEQWCEtXMqs3HtA6RGHYpfBdn+KVXn/exG5JAWsD3+a77aCGGSAuOCULI5Ssm3VIRz8HeZIXp4BzTVyiNf0PeNmdpigwmrFryU5qnVfrRoH2+49YjZdsQ+8GGzI2nYpHWJtYA831H/gE7RhOcGUpWhVQOpyp6qtyJzEEIOr6PXZSyCPTmlKVgeESz2RCh0RiAZ5TMNiQJD75cHxEX4jEUcmyYink2SVKW+QyWvSaHAZV6nxYL7OE+DRIsbyhgKbZAIgj97L3UmngoMboVjt+gP+dAyqPS13IaaVGIt8RWc86t/bAnJowlNQil8DDXwPWsg2acyXJHCOrmmyluKqeNrAc2abT88R5zbHnsqQJLn9vbL7SrnNoZG22Btsn5gf/Nl2LUPwdAX5XdUJuRTq4+izZ5iTWJ4nO4oMYwyPiVSmdHtjq0Rp63bs7HQ5wkJM7g/gqtKo2wPeXVapnfB58GHc+9O8rusE34pYVQkHA+qvxhXMq5Z9FIxRUwHnzpGtIPslsGdc1g7IYzP0rA4ThGAFClsdONVET38Q2eANZ28qPh77dZPS0Im0i+mMlVbvBtDMj0bdJmI420tGOV1idlb9dM+XH5eR9/L6NTxb5d5hMR7F80ojN7rdayDNufRLD6DhQmMFvf9u8J/kqRtO0R25Xajan83qx0FxUeUyzEFUr3BX6P8gTCjeMHlqQA5eC4vcwilE2lJ0BJbr34NhXVHYSO1U008dcfOJmwzwLW0PGXDrhoMQb7XJy4hiJdcQUIgoZiiMKaMoiM5uKo+j9qwEedAJP0gf2dVRVT0yIUgVklFO7NK8MwFd0IpXArj/o16Kbo9B4pCrLthNqUdCtBKZsvKN/m0VNvFL6JXOMw8kq3fX6wMtI0yOgzN7hdn2FfxnMZS5jclvXRdcZ0B3equ9Y0kl7kW9bNbmJ/JVGM65TZ7n6j8j0s95pGRVCQUToKASSgEXrU4tWogK9FK1jWl3dTtIZQuOa1JvSqNOmoNrKoGokB1nQR66GrQOpJpIJm5Yi3WrBDGdGLnWFwPqxhZdp1a6HGE/ZLaHau2dZn2IrVwzV23Iw9TcZffk5j7o8ID6iA8Yf/uJv9IiFxqZTxVq46KUwlECWN3NqHcBsn3+lK68SX4EcZaJX8YhLFAVL9BXnLLx0OZ/CgmKzu2WsPRUFJSPClEbIk449DtBV3V/2LKObL0JAq/8nQo3/tXL0yJKK18lIFMB0FbHUlMExUjye+IPI+9lfld62teLxgUsLduvFbeI3ojWFgC6k5EDdyXoFUB0a0QjqWdBprSxrpm2KntAqRWbLUPLsA4VGurVkuj/RRIc40x5lm5SPR0Ge47xm/2tZPp9SNIbfdcvXlYZDq2gSHzCFgAxq72wEltTfn1Gsomj9WrEIWcwYBtkhYy956fLc2HEZ6L2fsunMtumTgS507NadTk86BEsZaSYKNB65xF0d5nCldFGLcdlBLUb98+AJJbgdPf1JbyDiOS95cIjoPsm8uE+xMoesv5u1P0d8kjzv8YQklB+mCA4qF+qDVFXXXQOsitOI7PobVh2kdWGvv5LK7Tvo1sFXu/52NLxVTacmHyIP/Efd7hNy72kYFX6g4ohXlHLM9xl5VoAZzpBLCPJ/fsnWEEwjcwV5bSsItPBFHqNoUjllO5JZoVjF9xI7WNh93K/USxIr/0JIvlUSpCKRON5GZKOOsGe6GSLubpnnmF/IPzm1tuZ4nrK808XY7TvUo+kYriRiHPSuRF79Ak8pmJZrdq/IE9S/Lm1GwJZZeo5mM0I9LvwTf4206JEbAyiLeRZVG+vWGjNO5sw4TTOwPJWjYvdSBYjUQuqmlxHjel9lm8K78Pcry9GWC3wminQmVtVeSdG0daspi6qvp5rL5ORW80WYpTlNgupXM4QmgqpaPXFaFj9TJnlxu3VJtVzxlpZkcnuefF9Gq75F90+hb/me0O/iHA4VWjhKsGT1KmV9x64AYX9B71kpY7sVpkre4zWqCpYFy+lpu8M410VcnZUdm30WdQZKn1wxAMR4dz1hpSkqv+PeQ/t4J5zGp2Dx2B5woO6O18q76PNoemiLd0nfeoqXSW5/jHihmhfDFLny9u5/N597lojKtBTAUYo6C3L8nQ5M85Iu9KAfG231jw+8Mok036nLj2PJk+3HEje0ledwkqmHey6/SGZJkEWkpi9opjxXjiqnKffBU+Ks7184Uzjjts3bTXn+7yC1su0qCT9k7p9M/oXHVu7aw5QdkxJ8+7KI/dc9hDwfPvq25Lr9pdsECfv086133m0/SrS/L6BK/nMz9w/jvVpxe7bfu+4YA/BuPW3eBavNsdTRW7n/PvPoRZrudKotXFFsUaGAZnfGMQaHzsutS/JJMMBWy1yNAQdo8zMUzmuEpPvNonYR3+RTzJmM9Si1unrWv4hvaU+slxnphAHo78AEqbDXqRiJ1SWemSKZasjzqzJXXg6gmESH5+A57Qmf/DqRuM3pbqDTVc9a5OAr4zD3R+oEDQiWKaKUq4nsrzipTGev3MX88U4XByUzGToSstVmWjCf8VlaQU5MRX3bmbCTX6DSvGl2/fvkxsLa25eauLVM01a6Qg/r2s5MtHplymx2h13uGjDWVV5d7ESFVD0a5t1ekV4UQvIEYTFUz6tl1bcASW4Apc60cPP/uDed2gd0eBaCl7GatQMts2caN6wsbZ9iJoKXspEyOZZ5+4CZm0CZjlj55anj7UPBy1jD4CAx2RFD6cAnTjnLHojKmDkzF25+RpdsDPipxdvow7OjoUObds+Z6HtltnzJYrISnQoM05Y44uhQDwZ88JCrtMJx+4usE7g6t6/StlYoFKLlWZx8jtsZGuOaHK2Y1Bk397R5tPa0e+EAPJ7K7KCqmfRDHRBXLH8nGiiWo3wqY6K6nK6kX18SF7jUktl8MwRx0Qh1KRNBS4OQK6VCgSqIUhByjeLfM8r/s4qAvuce6JvRG1jwdJfd5nEUcJzVQpxdXyYXpjvdgY7qkZ73BcNQlFOp1Hq9WZtXQtJdO6+T1wfEOzw7YYbA9UcySVc7sapbSaaiFS2Yzi98yKAH8knKg3v7tenU+QUxGbxyg3WlVanV0D/lo2fZkrvbdX+yFYsoJr4jHo1moKgmCVGFYGh28134c9kFhY3kJDkCYa/MSQwntvwpPFYrkMixawjJAEMkpZn513S2Uip6Z5bzo0IgiVq8HJxTBfYNL2xGxBfBQeVMXghtU183qblje8P9yJ21dtcVc01sWbzXfWWIwKtQlF5EYbrDTYtEC66PXz18+a3zx78xzU/q/xmvjHuQ3cxlOlOf1N+M7NiXjCPcHIGI8udkd2IMI18RQyvkAu4Vh5dKefLLZfsX0/NtS9z2TbGNBRV/sdEoqB852HTEesLp1a0BPRKry5ird05Nz8STx6CUed3cTq275q1azTTTVX5oC+XStXehR5p+yYmpq9evvG4IqeF18vWC0VqWlYJ4PGEtFIMKvYRaG7qeDFVhJza/nfw+G/hssNzzq8HV5wp/wLjLKMTjdXkORjo38pAgSyjiKQ6H0xmC0iGZdOZ0qy6Vl+2Tibo5NAO3/bA8rOo3t3or6m/rqiYN3tWghRNkPidrMJQE9RIrWS20f/bQL9tU2+nU50TwXYNHLQbN9RU2PfftDYNBodXVi3YmVP78o1CzsxneBQ/bf/qf97PVLPOj5LDR6PqIjf/6b6jYNGgevVzTqJUtkikbQbjZJ5LRJlRd+cpMoZqlnyeAu6coPR5dvldO2pqHDt3eX0RQbqigIgNBJFeQEeGkUpAQo4NBJFo+DISKw1XGGzh6tQdAyRSs0ixoIrOXwBGkWhmZJmrkuAgkPKX1S6KArIY4aH0bHPlejrsePQYf//3MXViNaVYdHjaF1pGQqK43Y5XXvlyX4JonsqK4Esyg9rWyBJh8ksaW+GVCoA6GbTEmx/h5UgZ0Nb09yFBWj0i7a5jc79nQoxv2f9QrAQzOtbuhRP93GbPWjbheCHBsMrWGsrRX5QwckDWfXZaPQLXS2djnJhY51x8mBBd2ihSgnzBTCkXgiexdWS+NYEn0gukYpVImrJO+L0TulkYwEHEbPZtiqi1N/ui9cHFUoen63g0IuGXqySTjFhuIiESneEmTD4c0R1OoJGzqjAgZGo2+kw6OnnjqIjNllbG1ulMj7SNtsIWD4SNxJ2hu9Du3s1AXdt9NpIxR7SIVIQnI/6NmkPaSt2IZsREEYfoZUHJ+6cGHqIPnJVHJq0a1IFoI18+U48Gv/Vk6Ej5aZZsEVr1p2FDXla3XEYTF13UO295kWGy8GJ/qnr7U46IC86jOy86uph0HvY812y5ftk7/vbQHuheZoZPF8tfdioA2WVUGebTAmH+TuDLoyrYqhaoFC2KqAe0x0eGTWTqFQTUR2BkOwyTbqZhCYF4MKrGr5M1SqDOs0mqKdNoVRU84dC6DO0qLnmuUGkUp6kKC6+gCFBCAtlNDxbpg31+qZZ/ff0bJ7WW+0PeGu0PB3zK/90U18woL2KQ11WbeqqRHWcO/muZ67K3WFzMNreT6IU3LGx+qAT5moZ//qna/v8fu1cmazbYoG65kr12lmQqE3tluNV2iKSrNwWp3EC7NPmUXRUoVYUuzzmMMKbwChuBq24ahOsP0ktbGkT62pXhVJszi/cPIna47Y0D4WFSmCzua7QjY9U+ZW34gM0VhiBnAyjwaqAzQ4rEX2GTuj34LnA1z56lWDtGBQDAu0HkdXq4H5WKiEFXVNU9BKzBQVdj9/89M3vvfs/dcVMGjMFHPrK9nkGKGMIARpb+GPqrTKFyWklfH7HKAbVDTjxTFmYvy0cForBCfy82U2qvAoYVNvvwrPAq4R2mbzbYoa7O6RabYcU7rJYVN1dMi1JZ8HTUImEippwZIoRR56CEAk1ZMD5l9XO8Nheli+f0tNhtAQNNdcCtOhXRFEtWBF0lbjCO2qEMOxj/cOZP+1UkSdty8EyFIM6wJ2EQBkbyfOwpFQW7VQB5ifJpDtILkNELyPL0BIuGkFjdWjZV3TylvzMfOkPQ8ocTQyerHCWcMGJp1DJpDJIY0TUMj2kUCuWoktXqQGlAIMatrgILFGIxgkjYifdYLAqlCaHFQ/STP13fI8LqjsfP6A0YQYKPH3vuv8Neo4UuDtuLLrhnn9z3k1Q03Oj/Yb37YlvT63suT7vundowtvTAKZg2r4iT038x7uFjpzoPwFWq8arW9WJKxNUjSpQtTk0xVqUiCb6cLBeLeXoSouNJdnx5gmJXhydJq8ZU0NT0HGJ3gnx5uwSY3GpjiPVq2Fcoi8RLbKGpoDTYXQBCv4TsAcUB1X+fBVAsKQ5c++ezpeTMyR8adqa1ozGc52fTs0w8iEwSPVJnOGfTZVeR5J+9oNOHcLYbUlQNviscR6GpyZh1vKaGqYSXAzXBhy8ixNgyxk1k494yq1WjxcBuUrk9M87SyzCjL5GEXr+0yIRw+OniirqWmMd5gyJQsiBIXneh0/Oiwb7MrxyBJzi/Tuw5MRLDu/owJaBT3iCf25suXmUyz150zWZLFzceprJHMKWrWSxOrBgY+cSydGYfcVXoas70B3Br/i9IzGSJfvZFQPe9s2pAHFQJjoXdSah81AQVawiYkkKV6nA1WKN0aC8Q2zGADb9IpT7SyjPb5Kz5FbJlJKV+Fahq9k2CHt41PHSjK3yfgnmBhqVWaBpfzcaxDJIKyFRDEKpVCsmAXrdyxkzXs2Y/soGX05f/on8aQL3PjPAmzM7nNbdlZUM7nCGKhQbWNuiK1zFS7TKFR63cuUSndu1WKe627P0W6x18Y1+JrtKLhdfP4unrtNPhczZRnQwLDo9GuLh/rpiniKv0yAgV4Y1qHFEogQzng97YN4/2aIJJISANdJVbCFEJAklbDZ8SEShmA2Wz/IOtqMc/sFRqGdQdf6tCnAPPUSXfwgD1jmURnVxOFS3tnG4JetmXG6uosGOKpXcGlZaUeWr6TjWbWUaPyfqJutpT8rz+2a2pZUmf4/k71AKGi5Ky6Ug0+n3arU+r46O1+mxVG15uT6VxRHhcVwFNnclHn+GA3pmH3ug+Vfz6NgjGgOWAelvQe5Wbgyt1paUm515KzVtoFiZA3G5bKmQUHQ8VssEM1fCDA5LzcXmpH4wJqrKKUWYfB7MpMCcxMys5LQ0bBaWVJqdnpb6T1bGN5AMPD/9sFH6sB0wCzBocIOHwS+RZIs4zhInzmZGFQqjw0oEcYY6TZ0hJ7l1VsTpnN3Y8hf4gCWjkogQk9HM9eV9lZb6VR5lDl8M0haxOsvhEpArIxrMOBrdhFMXg04ymvEYbMSvbTFbJCYQBWIuhy8iEsRiNlhf5B90tHZ8xqDvsxMUijjlLXJr1Nqt4aEWkgyWfVC2443vJal1sH4wAhyLGNinfq+jNmqri97oao9DELsQsXV+1NIX3dhClNhCvGQAm3iu1J4rufZzAtjGH/+R//PrAG7dlmzdGlgaHYJbVq37ci24D09Xn3ABurEmGE/f3Y5PbZ1z3FqXabu/YsJ7SdA/wW2qcZRsM9toowuaVqzt7V2xZmHnd2fNZ7/vBJ9v2NnIJ+L0tm1bt0M+gb47doIV+kF8OzyFnLewoeiCAFKVh3cR5ikmhJHTvhVXGYr6VRDLNwHMxVTT4chhODu0QM7YHLNgLXocXbPw5VN3oAeW8gWwTL0wbiHgrmhraZH58RQ1jkSUrD3YPmnGZ6LpcKoY4cJBu8NW540zuXL7KcT0YswJnz5DyiUUmEQ5yVl4KYW3anURSgbiNymsCwq6VleME5kYn/ina7v8XqiBf7FaF75fI5BlEo1LO2fJEKiKNTaEhOR1S5EWqbANdosIiL6EDFehcdoEv0yGtQVJ0gKNUO70YKZqWvy2OIoNnpoaaVwY5szVWTKvVxCY/jobVqzuVBp07XJpr8Uk65wjQ2bx0ZkeKdKDpbhn/tftbrL0YqnDr4rqzESKWywmu00ECsVIIDnFEqLHQKIAWrxH3fc/TZr/NF+zz3qDyQ9+yfdxcop5+ZSMHWKF9td8P3e6Mc+QkjUkvu/GJBb8Ic8xjAiSO7OfS8hTj/sB576plsITjc8SHJb3t6MvUFqze9Z+qCCnenW29S81w0uNS4wweLbpKgE/SiSO4glXScpXqamv0tN/TE39MR2krpGVTD2KHXWOn9yKoRksEryZ9WdpI6FCOnCs10zQAMqaDZpPNKDjUYX3SzFwjoR+RHR0yYovz62Pvwyhgi335XIqbd2qkNOovuDD9ZpVGgAKbr2Kg+fBJBDYmc5RUKwlaTFvgTFgQjqWTLxuxsZkP+IKZi2huGXNkdDE4Zg4eUus3h/beMoVi8VcoYlDYKzyc1ixrN+EJo712VhdnxKSVtxJjnxNSTwITRxei5MXY9WP1UyTCJlCJgLJCIRLxO1mIWWQvA0goYnDB+JkSKyOjW2McgqxeFdo4rBtrNrCnrtFyf/9AUwkfgzR70SvDbeTGEyRPCkeCU0cDoiTHWPVfmID7iRvKwMoQALEwgKCEpENc6Qh86zogklOKAdnFtPTAqJrUVj+vOuM4O1ldXsA1wPnWq6FW3852Hypq9HF7nPt8yImVX/WyQP6anYhvod38FVTdp4GyIe5nffugXjwFVEYtF7r2X41eP3KhtH49PE4YNef/cbQoMVLMHpAzdopwPcATJsK9BLrHfxe20woh/c1f5U8mXNkIiaRyuF9TZ7ors2C8COAqzAAICBXRV6HZaaXw/s7f2dKPgWvP0qdCcP72v1EymbTQgkDWEKXvcnN1iYGbEvc3TfdTWbz/iXExr4A+Ph+KgB8OcG4+e/Lfy8mTR9bCtiJAYH/+em7X14M+rMefZX/425w/mD2/uPsE9SUsQejYGB5rcfr78r6lUK7FOSy2lyWl6/xe4TN5fVfi3Hch8vH6G0hiEhRhajVILdVSVsoO4+y+fI6C69tlB7BJQGMi2XuA6Fm8jQFHOdXcPfKa4hmxoJTL9A0BjzyB80kgVOHafxG0ylKa6PJ2zTjpukZmpkCW4hmpsG2nKZq7GbL7z7q7jdj7kptHXxhU5uNkEMWdK2+HFLfVoX9RDgxYNT9sN1PUy/sfpe1sFFKxd2yiwX+WM+rwNRsiwPuXiMWSDIorU00CdxSK6Pd4JKlDE1KPjO+VK13RWluC6dA0OSkjQdH00OzL7FbiFsL13TCmqTjF1MhQjhSJw05523hLfguVTp/A/IvWvpMzlZZHWSPSk4QqX43uQtoajbTQ8RMMtlF6RlmXTKl3Yq6D6aXFDQeXE1+luvszJfiBi5Ggk39Jn7wej3z1z6S6AIqpNunUnGBG7xrCNBdmfbjmews0aBtSoRq1AJddrIT1gXUtb2G9lEBBDB0A3QXLKEbfcI02c8mxgFXD0Cmla0+krZlbtqlhbD225kqg2sxRAzYskGKj7gjz8Ie3APn/xKLtiUCeAfstyN9X5b533aZu9Pb5Vb+2q7QTlqmtEpqXLuIBnM0CatUpUUuCtLazGXesCGsJ1Aaru16zcdKkyjVxzhAbIq1qlK1xU04XCJEaXnsNOMgtnalMHburfwIAiLqEM+VislpVS/4TZljKXJqlR47RiGVpVnLZ5+ckpmcDle/ciKEdWgISO3dofFjkUpkNJLJ4TtiLY5qvY8C) format("woff2")}
@font-face{font-family:"Hero Sans";font-weight:500;font-display:swap;src:url(data:font/woff2;base64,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) format("woff2")}
@font-face{font-family:"Hero Sans";font-weight:700;font-display:swap;src:url(data:font/woff2;base64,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) format("woff2")}
/* Hero Cloud 2. One colour per resource: CPU, memory, disk, network. Four themes. */
:root,:root[data-theme=sunset]{
  --bg:#130e19;--side:#17111f;--panel:#1e1728;--raise:#2b2238;--well:#171120;--line:#2f2540;--line2:#4a3b5f;
  --text:#fcf8ff;--muted:#c0b4cf;--dim:#998bab;
  --a1:#ff9254;--a2:#ff4f8b;--on:#2a0a16;--acc:#ff9f73;
  --cpu:#ff7d9c;--ram:#b18cff;--disk:#ffbd4a;--net:#3fd6c0;
  --ok:#4fdc9b;--warn:#ffbd4a;--bad:#ff7a7a;--lift:0 1px 0 rgb(255 255 255 / .05) inset;
  --iso1:#4a3a63;--iso2:#2a2039;--iso3:#352849;--glow:.2;color-scheme:dark}
:root[data-theme=ocean]{
  --bg:#0a121b;--side:#0d1722;--panel:#13202e;--raise:#1d2e40;--well:#0e1925;--line:#213448;--line2:#35506b;
  --text:#f4faff;--muted:#afc1d2;--dim:#8399ae;
  --a1:#4dc0ff;--a2:#2fe0bf;--on:#03212b;--acc:#6fcbff;
  --cpu:#5cb8ff;--ram:#a99bff;--disk:#ffc35c;--net:#33dcc0;--iso1:#2f4a64;--iso2:#152636;--iso3:#1f3447;--glow:.16}
:root[data-theme=forest]{
  --bg:#0c1410;--side:#0f1914;--panel:#16231d;--raise:#21322a;--well:#111c17;--line:#263a31;--line2:#3b5648;
  --text:#f5fcf8;--muted:#b3c5bb;--dim:#879c90;
  --a1:#b4e64c;--a2:#2fcf90;--on:#0b2410;--acc:#9ee28a;
  --cpu:#7fe08a;--ram:#6fc6ff;--disk:#ffc95c;--net:#3cdcc4;--iso1:#35544a;--iso2:#182a22;--iso3:#233b31;--glow:.15}
:root[data-theme=daylight]{
  --bg:#f3f4f9;--side:#ffffff;--panel:#ffffff;--raise:#edeff6;--well:#f5f6fb;--line:#e4e7f0;--line2:#cdd3e2;
  --text:#181b29;--muted:#525a70;--dim:#697187;
  --a1:#ff8a4c;--a2:#ff4f8b;--on:#2a0a16;--acc:#c2325f;
  --cpu:#e23d6b;--ram:#7648e8;--disk:#c97a00;--net:#0b9384;
  --ok:#0c8a55;--warn:#a86400;--bad:#cf3340;--lift:0 1px 2px rgb(30 35 60 / .06),0 8px 24px -14px rgb(30 35 60 / .18);
  --iso1:#ffffff;--iso2:#c9cfe0;--iso3:#e2e6f1;--glow:.13;color-scheme:light}
:root{--grad:linear-gradient(120deg,var(--a1),var(--a2));--gold:var(--acc);--shade:.55;
  --body:"Hero Sans",system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",Arial,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:var(--bg);color:var(--text);font:400 14.5px/1.55 var(--body);-webkit-font-smoothing:antialiased}
body{overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;
  background:radial-gradient(900px 520px at 88% -12%,color-mix(in srgb,var(--a2) calc(var(--glow)*100%),transparent),transparent 70%),radial-gradient(800px 480px at 22% -18%,color-mix(in srgb,var(--a1) calc(var(--glow)*70%),transparent),transparent 70%)}
button,input,select,textarea{font:inherit;color:inherit}
b,strong,h1,h2,h3,h4{font-weight:700}
h1,h2,h3{text-wrap:balance}
p{text-wrap:pretty}
::selection{background:var(--a2);color:#fff}
:focus-visible{outline:2px solid var(--acc);outline-offset:3px}
main:focus-visible{outline:none}
code,.mono{font-family:var(--mono);font-size:.95em}
code{background:var(--well);padding:2px 7px;border-radius:6px}
.hidden{display:none!important}
.muted{color:var(--muted)}.dim{color:var(--dim)}.small{font-size:13px}.b{font-weight:500}
.grow{flex:1;min-width:0}
svg.i{width:19px;height:19px;flex:0 0 19px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
svg.i.sm{width:17px;height:17px;flex-basis:17px}
*{scrollbar-width:thin;scrollbar-color:var(--line2) transparent}

/* uploaded background */
#bg{position:fixed;inset:0;z-index:0;pointer-events:none;overflow:hidden}
#bg:empty{display:none}
#bg img,#bg video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
#bg::after{content:"";position:absolute;inset:0;background:var(--bg);opacity:calc(.45 + var(--shade) * .55)}
#auth,#app{position:relative;z-index:1}

/* brand */
.brand{display:flex;align-items:center;gap:12px;font-weight:700;font-size:18px;line-height:1.2;letter-spacing:-.01em}
.brand small{display:block;font-weight:400;font-size:12.5px;color:var(--dim);letter-spacing:0;margin-top:2px}
.logo-mark{width:42px;height:42px;flex:0 0 42px;display:grid;place-items:center;border-radius:13px;background:var(--grad);color:var(--on)}
.logo-mark svg{width:27px;height:27px;display:block}

/* ---------- sign-in ---------- */
#auth{min-height:100vh}
.stage{min-height:max(100vh,760px);display:grid;grid-template-rows:auto 1fr;padding:28px clamp(20px,5vw,76px) 40px;max-width:1500px;margin:0 auto}
.stage-top{display:flex;justify-content:space-between;align-items:center;gap:20px}
.stage-top nav{display:flex;gap:30px}
.stage-top nav a{color:var(--muted);text-decoration:none;font-weight:500}
.stage-top nav a:hover{color:var(--text)}
.stage-in{display:grid;grid-template-columns:minmax(0,1fr) minmax(350px,430px);gap:clamp(28px,6vw,100px);align-items:center;padding-top:16px}
.pitch h1{font-size:clamp(32px,3.5vw,52px);line-height:1.08;letter-spacing:-.035em;margin:0;max-width:16ch}
.pitch p{font-size:17px;line-height:1.6;color:var(--muted);max-width:46ch;margin:18px 0 0}
#art svg{display:block;width:100%;height:auto}
#art{display:block;width:100%;max-width:520px;height:auto;margin:14px 0 0}
.card{width:100%;background:var(--panel);border-radius:26px;padding:30px;box-shadow:var(--lift),0 40px 80px -40px rgb(0 0 0 / .6)}
.card h2{margin:0 0 4px;font-size:24px;letter-spacing:-.02em}
.card .sub{margin:0 0 22px;color:var(--muted)}
.tabs{display:grid;grid-template-columns:1fr 1fr;gap:4px;padding:5px;margin-bottom:26px;background:var(--well);border-radius:15px}
.tabs button{border:0;background:none;border-radius:11px;padding:11px 8px;cursor:pointer;color:var(--muted);font-weight:500}
.tabs button:hover{color:var(--text)}
.tabs button.on{color:var(--text);background:var(--raise)}
:root[data-theme=daylight] .tabs button.on{background:#fff;box-shadow:0 2px 6px rgb(30 35 60 / .12)}

/* fields */
.field{margin-bottom:17px}
.field>label,.lbl{display:block;font-size:13.5px;margin:0 0 7px;font-weight:500}
.hint{font-size:12.5px;color:var(--dim);margin-top:6px}
.inp{position:relative}
input[type=text],input[type=password],input[type=email],input[type=url],input[type=number],input[type=search],select,textarea{width:100%;min-height:46px;background:var(--well);border:1px solid var(--line2);border-radius:12px;padding:10px 14px;outline:none;transition:border-color .15s,box-shadow .15s}
input:hover,select:hover,textarea:hover{border-color:var(--dim)}
input:focus,select:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 4px color-mix(in srgb,var(--acc) 20%,transparent)}
input::placeholder,textarea::placeholder{color:var(--dim);opacity:1}
input[type=range]{padding:0;accent-color:var(--a2);height:24px;width:100%}
textarea{min-height:104px;resize:vertical}
select option{background:var(--panel);color:var(--text)}
.inp input{padding-right:50px}
.eye{position:absolute;right:5px;top:50%;transform:translateY(-50%);width:38px;height:36px;border:0;background:none;color:var(--dim);cursor:pointer;display:grid;place-items:center;border-radius:9px}
.eye:hover{color:var(--text)}
.err{display:none;margin:0 0 16px;padding:12px 14px;border-radius:12px;background:color-mix(in srgb,var(--bad) 15%,var(--panel));color:var(--bad);font-size:14px}
.err.show{display:block}
.meter{display:grid;grid-template-columns:repeat(4,1fr);gap:5px;margin-top:10px}
.meter i{height:5px;border-radius:3px;background:var(--line2);transition:background .3s}
.meter-txt{font-size:12.5px;color:var(--dim);margin-top:7px}

/* sign-in page, below the fold */
.landing{padding:64px clamp(20px,5vw,76px) 40px;display:grid;gap:104px;max-width:1500px;margin:0 auto}
.land-h{font-size:clamp(26px,3vw,40px);line-height:1.15;letter-spacing:-.03em;margin:0 0 14px;max-width:22ch}
.land-sub{color:var(--muted);font-size:16.5px;max-width:60ch;margin:0;line-height:1.65}
.split{display:grid;grid-template-columns:minmax(0,5fr) minmax(0,7fr);gap:clamp(28px,5vw,80px);align-items:center}
.demo-con{border-radius:20px;overflow:hidden;background:#0f0b14;color:#e8e0f2;font:13.5px/1.85 var(--mono);box-shadow:0 30px 70px -34px rgb(0 0 0 / .7)}
.demo-con header{padding:13px 22px;background:#1c1526;color:#b9adc9}
.demo-con pre{margin:0;padding:20px 22px;font:inherit;white-space:pre-wrap}
.demo-con em{font-style:normal;color:#ff9f73}
.demo-con i{font-style:normal;color:#4fdc9b}
.kinds{margin-top:30px}
.kinds th,.kinds td{padding:17px 18px 17px 0;font-size:15px;vertical-align:top}
.kinds thead th{font-size:19px;font-weight:700;color:var(--text)}
.kinds tbody th{color:var(--dim);font-weight:400;font-size:15px;white-space:nowrap}
.kinds tr:last-child th{border-bottom:0}
.kinds thead tr:last-child th{border-bottom:1px solid var(--line)}
.facts{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:32px clamp(28px,5vw,80px);margin:34px 0 0}
.facts dt{font-weight:700;font-size:17.5px;margin-bottom:6px}
.facts dd{margin:0;color:var(--muted);max-width:56ch}
.land-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:30px;margin:34px 0 0;padding:0;list-style:none;counter-reset:s}
.land-steps li{counter-increment:s}
.land-steps li::before{content:counter(s);display:grid;place-items:center;width:44px;height:44px;border-radius:14px;background:var(--grad);color:var(--on);font-weight:700;font-size:18px}
.land-steps h3{margin:16px 0 6px;font-size:17px}
.land-steps p{margin:0;color:var(--muted)}
.faq details{background:var(--panel);border-radius:16px;margin-top:10px;box-shadow:var(--lift)}
.faq summary{cursor:pointer;font-weight:500;font-size:16px;padding:18px 54px 18px 22px;list-style:none;position:relative}
.faq summary::-webkit-details-marker{display:none}
.faq summary::after{content:"+";position:absolute;right:22px;top:10px;font-size:26px;color:var(--acc);font-weight:400}
.faq details[open] summary::after{content:"\2013"}
.faq details p{color:var(--muted);margin:0;padding:0 22px 20px;max-width:75ch}
.land-foot{display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;color:var(--dim)}
.has-bg .landing{background:var(--bg);max-width:none}

/* ---------- buttons ---------- */
a.btn{text-decoration:none}
.btn{position:relative;overflow:hidden;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:44px;border:0;cursor:pointer;color:var(--on);font-weight:500;padding:9px 20px;border-radius:13px;background:var(--grad);transition:filter .15s,transform .1s,background .15s;white-space:nowrap;user-select:none}
.btn:hover{filter:brightness(1.08)}
.btn:active{transform:scale(.97)}
.btn:disabled{opacity:.42;cursor:not-allowed;transform:none;filter:none}
.btn.block{width:100%}
.btn.lg{min-height:50px;font-size:15.5px}
.btn.sm{min-height:36px;padding:5px 14px;font-size:13px;border-radius:11px}
.btn.ghost,.btn.soft,.btn.go,.btn.warn,.btn.danger{background:var(--raise);color:var(--text)}
.btn.ghost:hover,.btn.soft:hover,.btn.go:hover,.btn.warn:hover{filter:none;background:var(--line2)}
:root[data-theme=daylight] .btn.ghost:hover,:root[data-theme=daylight] .btn.go:hover,:root[data-theme=daylight] .btn.warn:hover{background:#e0e4ef}
.btn.go svg{color:var(--ok)}.btn.warn svg{color:var(--warn)}
.btn.danger{color:var(--bad);background:color-mix(in srgb,var(--bad) 14%,var(--panel))}
.btn.danger:hover{filter:none;background:color-mix(in srgb,var(--bad) 26%,var(--panel))}
.modal .btn.danger,#re-go{background:#e2404d;color:#fff}
.modal .btn.danger:hover,#re-go:hover:not(:disabled){background:#cc2f3c}
.ripple{position:absolute;border-radius:50%;background:rgb(255 255 255 / .35);transform:scale(0);animation:ripple .5s ease-out forwards;pointer-events:none}
@keyframes ripple{to{transform:scale(3);opacity:0}}
.icon-btn{width:38px;height:38px;display:inline-grid;place-items:center;border-radius:12px;border:0;background:var(--raise);cursor:pointer;color:var(--muted);padding:0;transition:background .15s,color .15s}
.icon-btn:hover:not(:disabled){color:var(--text);background:var(--line2)}
:root[data-theme=daylight] .icon-btn:hover:not(:disabled){background:#dde1ed}
.icon-btn.go:hover:not(:disabled){color:var(--ok)}.icon-btn.warn:hover:not(:disabled){color:var(--warn)}.icon-btn.bad:hover:not(:disabled){color:var(--bad)}
.icon-btn:disabled{opacity:.32;cursor:not-allowed}
.icon-btn svg{width:17px;height:17px}
.acts .icon-btn+.icon-btn{margin-left:6px}
.inline{display:flex;gap:8px;align-items:center}
.inline input{min-width:0;flex:1}

/* ---------- shell ---------- */
#app{display:grid;grid-template-columns:252px minmax(0,1fr);min-height:100vh}
.side{position:sticky;top:0;height:100vh;display:flex;flex-direction:column;padding:24px 16px 18px;gap:24px;background:var(--side);overflow:auto;z-index:50}
.side .brand{padding:0 8px}
.nav{display:flex;flex-direction:column;gap:3px}
.nav .sec{font-size:12.5px;color:var(--dim);margin:20px 14px 6px}
.nav .sec:first-child{margin-top:0}
.nav a{display:flex;align-items:center;gap:13px;min-height:44px;padding:8px 14px;border-radius:13px;color:var(--muted);text-decoration:none;font-weight:500;transition:background .15s,color .15s}
.nav a:hover{background:var(--raise);color:var(--text)}
.nav a.on{color:var(--text);background:color-mix(in srgb,var(--a2) 20%,var(--side))}
.nav a.on svg{color:var(--acc)}
@media (max-height:900px){.side .foot{position:static!important}}
.side .foot{margin-top:auto;position:sticky;bottom:0;flex-shrink:0;display:flex;align-items:center;gap:10px;padding:10px;border-radius:16px;background:var(--well)}
.me{display:flex;align-items:center;gap:11px;min-width:0;flex:1}
.avatar{width:40px;height:40px;flex:0 0 40px;border-radius:13px;display:grid;place-items:center;font-weight:700;font-size:17px;background:var(--grad);color:var(--on)}
.me .n{font-weight:500;line-height:1.3;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.side .me .pill{background:none;padding:0;color:var(--dim);font-size:12.5px;font-weight:400}
.main-wrap{min-width:0;display:flex;flex-direction:column}
.topbar{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:14px;min-height:68px;padding:10px 36px;background:color-mix(in srgb,var(--bg) 82%,transparent);backdrop-filter:blur(16px)}
.menu-btn{display:none}
.crumbs{display:flex;align-items:center;gap:9px;color:var(--dim);font-size:14px;min-width:0;overflow:hidden;white-space:nowrap}
.crumbs b{color:var(--text);font-weight:500;overflow:hidden;text-overflow:ellipsis}
.crumb-link{color:var(--muted);text-decoration:none}
.crumb-link:hover{color:var(--acc)}
.top-r{margin-left:auto;display:flex;align-items:center;gap:14px}
.live{display:inline-flex;align-items:center;gap:8px;font-size:13px;color:var(--muted)}
.live i{width:8px;height:8px;border-radius:50%;background:var(--ok);animation:pulse 2.4s ease-in-out infinite}
@keyframes pulse{50%{opacity:.35}}
main{padding:14px 36px 72px;min-width:0;width:100%;max-width:1480px;outline:none}
.dock,.scrim{display:none}

@media(max-height:960px) and (min-width:1001px){.side{padding:18px 14px 14px;gap:16px}.nav{gap:1px}.nav a{min-height:39px;padding:6px 14px}.nav .sec{margin:12px 14px 4px}}

/* theme choice */
.sw{display:inline-block;width:22px;height:22px;flex:0 0 22px;border-radius:8px}
.sw.sunset{background:linear-gradient(135deg,#1e1728 45%,#ff9254 46%,#ff4f8b)}
.sw.ocean{background:linear-gradient(135deg,#13202e 45%,#4dc0ff 46%,#2fe0bf)}
.sw.forest{background:linear-gradient(135deg,#16231d 45%,#b4e64c 46%,#2fcf90)}
.sw.daylight{background:linear-gradient(135deg,#fff 45%,#ff8a4c 46%,#ff4f8b);box-shadow:0 0 0 1px var(--line2)}
.themes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}
.themes button{display:flex;align-items:center;gap:11px;padding:12px 14px;border-radius:13px;border:1.500px solid var(--line2);background:var(--well);cursor:pointer;font-weight:500;text-align:left}
.themes button:hover{border-color:var(--dim)}
.themes button.on{border-color:var(--acc)}

/* ---------- page furniture ---------- */
.page-h{display:flex;align-items:center;justify-content:space-between;gap:18px;margin:6px 0 24px;flex-wrap:wrap}
.page-h h1,.hero-h h1{font-size:clamp(24px,2.4vw,31px);line-height:1.2;margin:0;letter-spacing:-.025em;overflow-wrap:anywhere}
.page-h .sub{color:var(--muted);margin-top:4px;max-width:70ch}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.hero-h{display:flex;align-items:center;gap:18px;min-width:0}
.hero-acts{display:flex;gap:10px;flex-wrap:wrap;margin-left:auto;align-items:center}
.sec-title{font-size:18px;font-weight:700;margin:32px 0 14px}
.hr{height:1px;background:var(--line);margin:18px 0}
.srv-hero{display:flex;align-items:center;justify-content:space-between;gap:20px;flex-wrap:wrap;margin:6px 0 22px}

/* dashboard welcome */
.welcome{position:relative;display:grid;grid-template-columns:minmax(0,1fr) 340px;align-items:center;border-radius:28px;background:var(--grad);color:var(--on);overflow:hidden;margin:6px 0 20px;min-height:232px}
.welcome::before{content:"";position:absolute;right:-70px;top:-150px;width:530px;height:530px;border-radius:50%;background:rgb(255 255 255 / .16)}
.welcome>div{position:relative;padding:34px 0 34px 38px}
.welcome h1{margin:0;font-size:clamp(26px,3vw,38px);line-height:1.15;letter-spacing:-.03em}
.welcome p{margin:10px 0 24px;font-size:16px;font-weight:500;max-width:44ch}
.welcome svg.art{position:relative;width:340px;height:auto;align-self:end;margin-bottom:-26px;--iso1:#fff;--iso2:#d9c7d6;--iso3:#f1e6ee}
.btn.ink{background:#1c1024;color:#fff}
.btn.ink:hover{filter:none;background:#33203f}
.btn.glass{background:rgb(255 255 255 / .34);color:var(--on)}
.btn.glass:hover{filter:none;background:rgb(255 255 255 / .5)}

.grid4,.grid3,.grid2,.gridn,.cols3{display:grid;gap:18px;align-items:start}
.grid4{grid-template-columns:repeat(4,minmax(0,1fr))}
.grid3{grid-template-columns:minmax(0,2fr) minmax(300px,1fr)}
.grid2{grid-template-columns:repeat(2,minmax(0,1fr))}
.gridn{grid-template-columns:repeat(auto-fill,minmax(290px,1fr))}
.stack{display:flex;flex-direction:column;gap:18px;min-width:0}
.row{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.spread{display:flex;align-items:center;justify-content:space-between;gap:12px}
@media(max-width:1180px){.grid3,.grid2{grid-template-columns:minmax(0,1fr)}}

/* panels and figures */
.panel{position:relative;border-radius:22px;padding:24px;min-width:0;background:var(--panel);box-shadow:var(--lift)}
.panel.flush{padding:0;overflow:hidden}
.panel-h{display:flex;align-items:center;gap:11px;margin:0 0 18px;min-width:0;flex-wrap:wrap}
.panel-h h4{margin:0;font-size:16.5px;flex:1;min-width:0;letter-spacing:-.01em}
.panel-h .r{margin-left:auto;display:flex;gap:8px;align-items:center}
.panel.flush .panel-h{padding:22px 24px 0!important}
.panel-h .ico{display:none}
.figs{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px}
.figs.t3{grid-template-columns:repeat(3,minmax(0,1fr))}
.stat{display:grid;grid-template-columns:auto minmax(0,1fr);column-gap:16px;align-items:center;padding:20px 22px}
.stat .l{display:contents;color:var(--muted);font-size:13.5px}
.stat .l svg.i{grid-row:1/4;width:50px;height:50px;padding:13px;border-radius:16px;color:var(--c,var(--cpu));background:color-mix(in srgb,var(--c,var(--cpu)) 16%,transparent)}
.stat .l span{color:var(--muted)}
.stat .v{font-weight:700;font-size:25px;line-height:1.25;letter-spacing:-.02em;grid-column:2;overflow-wrap:anywhere}
.stat .d{font-size:12.5px;color:var(--dim);grid-column:2}
:is(.figs,.grid4)>.stat:nth-child(4n+2){--c:var(--ram)}:is(.figs,.grid4)>.stat:nth-child(4n+3){--c:var(--disk)}:is(.figs,.grid4)>.stat:nth-child(4n){--c:var(--net)}
@media(max-width:1280px){.figs,.grid4{grid-template-columns:repeat(2,minmax(0,1fr))}}

/* ---------- live usage cards ---------- */
.uses{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:18px;margin-bottom:18px}
.use{display:flex;flex-direction:column;padding:22px 22px 0;overflow:hidden;min-height:226px}
.use-t{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.use .k{display:flex;align-items:center;gap:8px;color:var(--c);font-weight:500}
.use .v{font-weight:700;font-size:25px;letter-spacing:-.025em;line-height:1.3;margin-top:8px}
.use .now{color:var(--muted);font-size:13px;margin-top:2px}
.ring{position:relative;width:76px;height:76px;flex:0 0 76px}
.ring svg{width:76px;height:76px;transform:rotate(-90deg);display:block}
.ring circle{fill:none;stroke-width:8;stroke:color-mix(in srgb,var(--c) 18%,transparent)}
.ring circle+circle{stroke:var(--c);stroke-linecap:round;transition:stroke-dashoffset .8s}
.ring b{position:absolute;inset:0;display:grid;place-items:center;font-size:16px}
.use .graph{margin:auto -22px 0;height:74px;display:block;width:calc(100% + 44px)}
.use .foot-t{font-size:12.5px;color:var(--dim);margin-top:14px}
.use .cells{display:grid;grid-template-columns:repeat(20,1fr);gap:4px;margin:auto 0 24px}
.use .cells i{height:26px;border-radius:5px;background:color-mix(in srgb,var(--c) 16%,transparent)}
.use .cells i.f{background:var(--c)}
.use .idle{margin:auto 0 24px;color:var(--dim);font-size:13px}
.ip-card{border-radius:22px;padding:22px;background:var(--grad);color:var(--on);display:flex;flex-direction:column;min-height:226px}
.ip-card.none{background:var(--panel);color:var(--text);box-shadow:var(--lift)}
.ip-tag{display:inline-flex;align-items:center;gap:8px;font-weight:500}
.ip-addr{font-weight:700;font-size:clamp(20px,1.75vw,26px);letter-spacing:-.02em;margin-top:9px;line-height:1.3;word-break:break-all}
.ip-card .row{margin-top:auto;flex-wrap:nowrap}
.ip-card .btn.sm{padding:5px 12px}
@media(max-width:1280px){.uses{grid-template-columns:repeat(2,minmax(0,1fr))}}

/* login details */
.creds{display:grid;gap:10px}
.cred{display:flex;align-items:center;gap:10px;min-height:54px;padding:7px 8px 7px 16px;border-radius:14px;background:var(--well)}
.cred>span{flex:0 0 92px;color:var(--dim);font-size:13px}
.cred>b{flex:1;min-width:0;font:500 14px var(--mono);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.facts2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px 24px;margin:0}
.facts2 dt{font-size:12.5px;color:var(--dim)}
.facts2 dd{margin:2px 0 0;font-weight:500;overflow-wrap:anywhere}

/* ---------- server cards and rows ---------- */
.srv-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:18px}
.srv{display:grid;gap:18px;background:var(--panel);border-radius:22px;padding:22px;align-content:start;box-shadow:var(--lift)}
.srv-t{display:flex;gap:14px;align-items:center;min-width:0}
.srv-t a.n{color:var(--text);text-decoration:none;font-weight:700;font-size:17px;display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.srv-t a.n:hover{color:var(--acc)}
.mini{display:grid;gap:12px}
.mini .m{display:grid;grid-template-columns:62px minmax(0,1fr) auto;gap:12px;align-items:center;font-size:13px;color:var(--muted)}
.mini .m b{font-weight:500;color:var(--text);min-width:64px;text-align:right}
.mini .t{height:8px;border-radius:4px;background:color-mix(in srgb,var(--c) 17%,transparent);overflow:hidden}
.mini .t i{display:block;height:100%;border-radius:4px;background:var(--c);transition:width .8s}
.srv-ip{display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--well);border-radius:14px;padding:6px 6px 6px 16px;min-height:50px;font-weight:500}
.srv-b{display:flex;gap:8px;align-items:center;justify-content:space-between}
.srow{display:grid;grid-template-columns:minmax(190px,1.3fr) minmax(200px,1.2fr) 104px 18px;gap:22px;align-items:center;padding:16px 24px;color:var(--text);text-decoration:none;border-top:1px solid var(--line)}
.srow:first-child{border-top:0}
.srow:hover{background:color-mix(in srgb,var(--raise) 55%,transparent)}
.srow .srv-t b{display:block;font-weight:500;font-size:15.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.srow .mini{gap:7px}.srow .mini .t{height:6px}
.srow>svg{color:var(--dim)}

/* tables */
.tbl{overflow-x:auto}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:14px}
th,td{text-align:left;padding:14px 10px;border-bottom:1px solid var(--line);vertical-align:middle}
th{font-size:13px;color:var(--dim);font-weight:400;white-space:nowrap}
.panel.flush th:first-child,.panel.flush td:first-child{padding-left:24px}
.panel.flush th:last-child,.panel.flush td:last-child{padding-right:24px}
tr:last-child td{border-bottom:0}
#view tbody tr:hover td{background:color-mix(in srgb,var(--raise) 45%,transparent)}
td.acts{white-space:nowrap;text-align:right}
td a[style*="700"]{font-weight:500!important}

/* state, type, OS */
.pill{display:inline-flex;align-items:center;gap:7px;padding:5px 12px;border-radius:20px;font-size:12.5px;font-weight:500;background:var(--raise);color:var(--muted);white-space:nowrap}
.pill.ok::before,.pill.warn::before,.pill.bad::before,.pill.info::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;flex:0 0 7px}
.pill.ok{color:var(--ok);background:color-mix(in srgb,var(--ok) 14%,transparent)}
.pill.warn{color:var(--warn);background:color-mix(in srgb,var(--warn) 14%,transparent)}
.pill.bad{color:var(--bad);background:color-mix(in srgb,var(--bad) 14%,transparent)}
.pill.info,.pill.user{color:var(--ram);background:color-mix(in srgb,var(--ram) 14%,transparent)}
.pill.admin{color:var(--acc);background:color-mix(in srgb,var(--acc) 14%,transparent)}
.pill.sm{font-size:12px;padding:3px 10px}
.kind{--c:var(--muted);display:inline-flex;font-size:12px;font-weight:500;padding:3px 9px;border-radius:8px;background:color-mix(in srgb,var(--c) 15%,transparent);color:var(--c);white-space:nowrap}
.kind.kvm{--c:var(--cpu)}.kind.lxc{--c:var(--ram)}.kind.docker{--c:var(--net)}
.os-badge{--c:#475569;flex:0 0 48px;width:48px;height:48px;border-radius:15px;display:grid;place-items:center;background:var(--c);color:#fff;font-weight:700;font-size:14px}
.os-badge svg{width:56%;height:56%;fill:#fff;display:block}
.os-badge.lg{width:64px;height:64px;flex-basis:64px;border-radius:20px;font-size:18px}
.os-badge.sm{width:40px;height:40px;flex-basis:40px;border-radius:13px;font-size:12px}

.empty{display:flex;flex-direction:column;align-items:center;text-align:center;gap:10px;padding:46px 20px;color:var(--muted)}
.empty .ei svg{width:36px;height:36px;color:var(--dim)}
.loading{padding:80px;text-align:center;color:var(--dim)}

/* bars */
.bar{height:8px;border-radius:4px;background:color-mix(in srgb,var(--muted) 16%,transparent);overflow:hidden;margin-top:9px}
.bar i{display:block;height:100%;border-radius:4px;background:var(--ram);transition:width .8s}
.bar.ok i{background:var(--net)}.bar.warn i{background:var(--warn)}.bar.bad i{background:var(--bad)}
.bar i.alloc{background:var(--cpu)}
.metric{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-top:18px}
.metric b{display:block;font-size:17px}
.metric span{font-size:12.5px;color:var(--dim)}
.chart{display:grid;gap:15px}
.chart+.chart{margin-top:15px}
.chart .r{display:grid;grid-template-columns:118px minmax(0,1fr) 52px;gap:14px;align-items:center}
.chart .r .t{height:10px;border-radius:5px;background:color-mix(in srgb,var(--muted) 16%,transparent);overflow:hidden}
.chart .r .t i{display:block;height:100%;border-radius:5px;background:var(--grad);transition:width .8s}
.chart .r .n{text-align:right;font-weight:500}
.kv>div{display:flex;justify-content:space-between;align-items:center;gap:16px;min-height:46px;padding:8px 0;border-bottom:1px solid var(--line)}
.kv>div:last-child{border-bottom:0}
.kv span:first-child{color:var(--muted);flex:0 0 auto}
.kv>div>span:last-child{text-align:right;min-width:0;overflow-wrap:anywhere;font-weight:500}
.kv>div>span.pill.user:last-child{color:var(--ram)}.kv>div>span.pill.admin:last-child{color:var(--acc)}
.specs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}
.summary{display:flex;align-items:center;gap:15px;padding:14px;border-radius:18px;background:var(--well);min-width:0}
.summary .t{font-weight:500;font-size:15.5px}
.jobrow{display:flex;align-items:center;gap:14px;padding:11px 0;min-width:0}
.jobrow .ic{width:38px;height:38px;flex:0 0 38px;border-radius:12px;display:grid;place-items:center;background:color-mix(in srgb,currentColor 14%,transparent)}
.jobrow .ic svg{width:18px;height:18px}
.jobrow .grow b{display:block;font-weight:500}
.jobrow .grow span{display:block;color:var(--dim);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

/* plans, tickets, bulk */
.plans{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:18px}
.plan{background:var(--panel);border-radius:22px;padding:24px;box-shadow:var(--lift);display:grid;gap:14px}
.plan.off{opacity:.6}
.plan .pn{font-size:18px}
.plan .pp{font-size:24px;font-weight:700;letter-spacing:-.02em}
.plan .pp .dim{font-size:15px;font-weight:400;letter-spacing:0}
.plan ul{list-style:none;margin:0;padding:0;display:grid;gap:9px;color:var(--muted)}
.plan li{display:flex;gap:10px;align-items:center}
.plan li:nth-child(1) svg{color:var(--cpu)}.plan li:nth-child(2) svg{color:var(--ram)}.plan li:nth-child(3) svg{color:var(--disk)}
.pickplans{display:grid;grid-template-columns:repeat(auto-fill,minmax(165px,1fr));gap:12px}
.pick{display:grid;gap:5px;align-content:start;text-align:left;padding:16px;border-radius:17px;border:1.500px solid transparent;background:var(--well);cursor:pointer}
.pick:hover{border-color:var(--line2)}
.pick.on{border-color:var(--acc);background:color-mix(in srgb,var(--acc) 13%,var(--well))}
.pick b{font-size:16px}
.pick span{color:var(--muted);font-size:13px}
.pick em{font-style:normal;font-weight:700;color:var(--acc);margin-top:4px}
.trow{display:flex;align-items:center;gap:16px;padding:16px 24px;color:var(--text);text-decoration:none;border-top:1px solid var(--line)}
.trow:first-child{border-top:0}
.trow:hover{background:color-mix(in srgb,var(--raise) 55%,transparent)}
.trow b{display:block;font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.trow .tn{color:var(--dim);min-width:34px}
.trow>svg{color:var(--dim)}
.chat{display:grid;gap:14px;max-width:860px;margin-bottom:20px}
.msg{justify-self:start;max-width:min(640px,88%);background:var(--panel);border-radius:6px 20px 20px 20px;padding:14px 18px;box-shadow:var(--lift)}
.msg .small{color:var(--dim)}
.msg p{margin:4px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}
.msg.mine{justify-self:end;border-radius:20px 6px 20px 20px;background:color-mix(in srgb,var(--a2) 20%,var(--panel))}
.msg.mine .small{color:var(--muted)}
.notice{margin:6px 0 16px;font-size:14.5px}
.bulk{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap;margin-bottom:18px;padding:14px 20px}
.ck{width:44px}
.ck input,.check input{cursor:pointer}
.ck input{accent-color:var(--a2);width:18px;height:18px;margin:0;display:block}

/* notes */
.note{--c:var(--warn);display:flex;gap:12px;align-items:flex-start;padding:14px 16px;border-radius:15px;background:color-mix(in srgb,var(--c) 12%,transparent);color:var(--text);font-size:14px}
.note.info{--c:var(--ram)}.note.bad{--c:var(--bad)}.note.ok{--c:var(--ok)}
.note svg{width:19px;height:19px;flex:0 0 19px;margin-top:1px;color:var(--c)}
.livebar{flex:1;min-width:0}

/* choosing things */
.seg{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.seg button,.os,.chip,.check{border:1.500px solid transparent;background:var(--well);color:var(--text);cursor:pointer;transition:border-color .15s,background .15s}
.seg button{display:flex;align-items:center;gap:11px;min-height:60px;padding:12px 16px;border-radius:16px;font-weight:500;min-width:0;text-align:left}
.seg button svg{color:var(--acc)}
.os-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(236px,1fr));gap:12px}
.os{display:flex;align-items:center;gap:14px;padding:12px;border-radius:17px;text-align:left;width:100%;min-width:0;text-decoration:none}
.os.off{opacity:.5}
.os>span{min-width:0}
.os b{display:block;font-weight:500;line-height:1.3}
.os small{display:block;color:var(--dim);font-size:12.5px;margin-top:2px}
.seg button:hover,.os:hover,.chip:hover,.check:hover{border-color:var(--line2)}
.seg button.on,.os.on,.chip.on{border-color:var(--acc);background:color-mix(in srgb,var(--acc) 13%,var(--well))}
.check{display:inline-flex;align-items:center;gap:9px;padding:9px 14px;border-radius:12px;user-select:none;margin:0 8px 8px 0}
.check input{accent-color:var(--a2);width:17px;height:17px;margin:0}
.wallmsg{padding:16px 0;border-top:1px solid var(--line)}
.wallmsg p{margin:8px 0 0;white-space:pre-wrap;word-break:break-word}
.filters{display:flex;gap:9px;align-items:center;flex-wrap:wrap;margin-bottom:14px}
.filters select{width:auto;min-width:140px}
.chip{display:inline-flex;align-items:center;gap:8px;min-height:38px;padding:5px 15px;border-radius:12px;font-size:13.5px;font-weight:500}
.panel-h .chip{min-height:34px;padding:3px 13px}
.chip b{color:var(--dim);font-weight:400}
.chip.on b{color:var(--acc)}
.find{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:20px}
.find>div:first-child{flex:1 1 280px}
.find input{background:var(--panel);border-color:transparent;box-shadow:var(--lift)}
.find .filters{margin:0}
.find .chip{background:var(--panel)}
.find .chip.on{background:color-mix(in srgb,var(--acc) 13%,var(--panel))}
.tabbar{display:flex;gap:4px;padding:6px;background:var(--panel);border-radius:18px;margin:0 0 20px;overflow-x:auto;scrollbar-width:none;box-shadow:var(--lift)}
.tabbar a{display:inline-flex;align-items:center;gap:9px;min-height:42px;padding:0 16px;border-radius:13px;color:var(--muted);text-decoration:none;font-weight:500;white-space:nowrap}
.tabbar a:hover{color:var(--text)}
.tabbar a.on{color:var(--text);background:color-mix(in srgb,var(--a2) 20%,var(--panel))}
.tabbar a.on svg{color:var(--acc)}
.toggle{position:relative;display:inline-block;width:50px;height:29px;flex:0 0 50px;cursor:pointer}
.toggle input{position:absolute;opacity:0;width:0;height:0;margin:0}
.toggle span{position:absolute;inset:0;border-radius:15px;background:var(--line2);transition:background .2s}
.toggle span::after{content:"";position:absolute;left:4px;top:4px;width:21px;height:21px;border-radius:50%;background:#fff;transition:transform .2s;box-shadow:0 1px 3px rgb(0 0 0 / .3)}
.toggle input:checked+span{background:var(--grad)}
.toggle input:checked+span::after{transform:translateX(21px)}
.toggle input:focus-visible+span{outline:2px solid var(--acc);outline-offset:3px}

/* menus */
.pmenu{position:relative}
.pmenu>summary{list-style:none}
.pmenu>summary::-webkit-details-marker{display:none}
.pmenu-list{position:absolute;right:0;top:calc(100% + 8px);z-index:40;min-width:216px;padding:8px;display:grid;gap:2px;border-radius:18px;background:var(--raise);box-shadow:0 24px 60px -12px rgb(0 0 0 / .55)}
:root[data-theme=daylight] .pmenu-list{background:#fff;box-shadow:0 0 0 1px var(--line),0 24px 50px -16px rgb(30 35 60 / .35)}
.pm-item{display:flex;align-items:center;gap:12px;width:100%;min-height:44px;padding:8px 13px;border-radius:12px;border:0;background:none;color:var(--text);font-weight:500;text-align:left;cursor:pointer}
.pm-item:hover:not(:disabled){background:color-mix(in srgb,var(--muted) 16%,transparent)}
.pm-item:disabled{opacity:.4;cursor:not-allowed}
.pm-item.go svg{color:var(--ok)}.pm-item.warn svg{color:var(--warn)}.pm-item.bad svg{color:var(--bad)}
.pm-item .tick{margin-left:auto;color:var(--acc)}
.pw-row{display:inline-flex;gap:6px;align-items:center;justify-content:flex-end}

/* ---------- console: always dark ---------- */
.con,.con-raw-box{color:#e8e0f2;background:#0e0a13}
.con{border-radius:22px;overflow:hidden;box-shadow:0 30px 70px -40px rgb(0 0 0 / .8)}
.con-bar{display:flex;align-items:center;gap:14px;padding:13px 20px;background:#1b1425}
.con-dots{display:flex;gap:7px}
.con-dots i{width:11px;height:11px;border-radius:50%;background:#ff6b6b}
.con-dots i:nth-child(2){background:#ffbd4a}.con-dots i:nth-child(3){background:#4fdc9b}
.con-title{flex:1;min-width:0;font:13px var(--mono);color:#c9bdd8;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.con-bar .pill.ok{color:#4fdc9b;background:rgb(79 220 155 / .14)}
.con-body{overflow:auto;padding:14px 0;font:13.5px/1.75 var(--mono)}
.con-big .con-body{height:60vh;min-height:340px}
.con-tools{display:flex;gap:9px;flex-wrap:wrap;align-items:center;margin:0 0 16px}
.con-tools .btn[data-mode=update]{background:var(--grad);color:var(--on)}
.con-empty{padding:44px 20px;text-align:center;color:#9d8fb0}
.con-foot{display:flex;align-items:center;gap:10px;flex-wrap:wrap;min-height:58px;padding:9px 22px;background:#1b1425;font:14px var(--mono)}
.con-foot .muted{color:#b5a8c5}
.con-cursor::after{content:"";display:inline-block;width:8px;height:16px;background:#ff9f73;vertical-align:middle;animation:blink 1s steps(1) infinite}
.con-sep{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:4px 22px 8px;color:#b5a8c5}
.con-sep b{color:#4fdc9b;font-weight:400}
.con-raw{padding:1px 22px;white-space:pre-wrap;overflow-wrap:anywhere;color:#e2d9ee}
.con-raw.cmd{color:#b99bff;margin-top:6px}
.con-raw.ok{color:#4fdc9b}
.con-raw.bad,.con-raw.sys.bad{color:#ff8a8a}
.con-raw.prompt{color:#ff9f73;margin-top:8px}
.con-raw.sys{color:#6fd3ff}
.con-raw.dim{color:#9d8fb0}
.con-raw-box{max-height:60vh;overflow:auto;padding:14px 0;border-radius:16px;font:13px/1.7 var(--mono)}
.con-raw-box .con-raw{padding:0 18px}
.term-ps{color:#ff9f73;white-space:nowrap}
.con-foot .term-input{flex:1;width:auto;min-width:150px;min-height:38px;background:none;border:0;box-shadow:none;border-radius:0;color:#fff;font:inherit;caret-color:#ff9f73;padding:4px 0}
.con-foot:focus-within{box-shadow:inset 0 2px 0 #ff7a8a}
.term-wait{color:#ffbd4a;display:inline-flex;gap:8px;align-items:center}

/* logs */
.logline{font:12.5px/1.6 var(--mono);padding:10px 6px;border-bottom:1px solid var(--line);display:grid;grid-template-columns:176px 60px minmax(0,1fr);gap:12px}
.logline:last-child{border-bottom:0}
.logline .m{overflow-wrap:anywhere}
.lv-error{color:var(--bad)}.lv-warn{color:var(--warn)}.lv-info{color:var(--net)}

/* overlays */
#layer{position:fixed;inset:0;pointer-events:none;z-index:60}
.modal{position:fixed;inset:0;z-index:70;display:grid;place-items:center;padding:20px;background:rgb(10 6 16 / .66);backdrop-filter:blur(6px);overflow:auto}
.modal .box{width:100%;max-width:520px;padding:28px;border-radius:26px;background:var(--panel);box-shadow:0 40px 100px -20px rgb(0 0 0 / .7);animation:pop .18s ease-out}
.modal h3{margin:0;font-size:20px;line-height:1.3;display:flex;align-items:center;gap:10px}
.modal h3 svg.i{color:var(--acc)}
.modal .actions{display:flex;justify-content:flex-end;gap:10px;margin-top:26px;flex-wrap:wrap}
.secret{display:flex;align-items:center;gap:10px;background:var(--well);border-radius:15px;padding:12px 12px 12px 18px;margin:18px 0}
.secret code{flex:1;font-size:16px;background:none;padding:0;overflow:auto;white-space:nowrap}
.cmd:not(.con-raw){background:var(--well);border-radius:15px;padding:15px 17px;font:13px/1.65 var(--mono);word-break:break-all;margin:18px 0;white-space:pre-wrap}
.toast{position:fixed;right:24px;bottom:24px;z-index:90;max-width:min(420px,calc(100vw - 44px));padding:14px 20px;border-radius:16px;background:#fff;color:#1b1424;box-shadow:0 20px 50px -10px rgb(0 0 0 / .5);font-weight:500;display:flex;align-items:center;gap:11px;animation:pop .18s ease-out,out .3s ease 3.4s forwards}
.toast::before{content:"";width:10px;height:10px;flex:0 0 10px;border-radius:50%;background:#7648e8}
.toast.ok::before{background:#16a870}.toast.bad::before{background:#e14b55}.toast.warn::before{background:#e08a1e}
.bgprev{aspect-ratio:16/9;border-radius:17px;overflow:hidden;background:var(--well);display:grid;place-items:center;position:relative}
.bgprev img,.bgprev video{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}
@keyframes pop{from{opacity:0;transform:translateY(8px) scale(.98)}}
@keyframes out{to{opacity:0}}
@keyframes blink{50%{opacity:0}}
@keyframes shine{50%{opacity:.4}}
@keyframes hover{50%{transform:translateY(-7px)}}
.fl{animation:hover 5s ease-in-out infinite}.fl.b{animation-delay:-1.2s}.fl.c{animation-delay:-2.5s}.fl.d{animation-delay:-3.7s}
.blk{animation:pulse 2.6s ease-in-out infinite}.blk.b{animation-delay:-1.1s}.blk.c{animation-delay:-1.9s}

/* ---------- tablets and phones ---------- */
@media(max-width:1000px){
  .stage{min-height:0;padding:20px 18px 40px}
  .stage-top nav{display:none}
  .stage-in{grid-template-columns:1fr;gap:26px;padding-top:26px;justify-items:center}
  .pitch{width:100%;max-width:520px;text-align:center;display:grid;justify-items:center}
  .pitch p{font-size:15.5px;margin-top:12px}
  #art{order:-1;width:190px;margin:-14px 0 4px}
  .card{max-width:520px;padding:24px 22px}
  .landing{gap:72px;padding-top:40px}
  .split{grid-template-columns:minmax(0,1fr)}
  .land-steps{grid-template-columns:1fr 1fr}
  #app{grid-template-columns:minmax(0,1fr)}
  .side{position:fixed;left:0;top:0;bottom:0;width:min(290px,86vw);height:auto;transform:translateX(-102%);visibility:hidden;transition:transform .22s,visibility .22s}
  body.nav-open .side{transform:none;visibility:visible}
  body.nav-open .scrim{display:block;position:fixed;inset:0;z-index:45;background:rgb(10 6 16 / .6)}
  .menu-btn{display:inline-grid;flex:0 0 40px;width:40px;height:40px}
  .topbar{padding:8px 16px;min-height:60px}
  .live span{display:none}
  main{padding:6px 16px 112px}
  .dock{display:grid;grid-template-columns:repeat(4,1fr);position:fixed;left:12px;right:12px;bottom:calc(12px + env(safe-area-inset-bottom));z-index:35;background:var(--raise);border-radius:22px;padding:6px;box-shadow:0 20px 50px -10px rgb(0 0 0 / .6)}
  :root[data-theme=daylight] .dock{background:#fff;box-shadow:0 0 0 1px var(--line),0 16px 40px -14px rgb(30 35 60 / .4)}
  .dock a{display:grid;justify-items:center;gap:2px;padding:8px 4px;border-radius:17px;color:var(--muted);text-decoration:none;font-size:12px;font-weight:500}
  .dock a.on{color:var(--on);background:var(--grad)}
  .toast{bottom:104px;right:16px}
}
@media(max-width:1000px) and (min-width:721px){.srow{grid-template-columns:minmax(180px,1fr) minmax(180px,1fr) 104px 18px}}
@media(max-width:720px){
  .welcome{grid-template-columns:minmax(0,1fr);min-height:0;border-radius:24px}
  .welcome>div{padding:26px 24px 0}
  .welcome p{margin:8px 0 18px;font-size:15px}
  .welcome svg.art{width:215px;justify-self:end;margin:-14px -4px -26px 0}
  .grid4,.figs{grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
  .stat{padding:16px;grid-template-columns:minmax(0,1fr);row-gap:0}
  .stat .l svg.i{grid-row:auto;width:40px;height:40px;padding:10px;border-radius:13px;margin-bottom:10px}
  .stat .v,.stat .d{grid-column:1}
  .stat .v{font-size:21px}
  .panel{padding:20px 18px}
  .panel.flush .panel-h{padding:20px 18px 0!important}
  .uses{grid-template-columns:minmax(0,1fr);gap:14px}
  .use,.ip-card{min-height:0}
  .use .graph{height:60px;margin-top:12px}
  .use .cells,.use .idle{margin:16px 0 20px}
  .ip-card .row{margin-top:18px}
  .ip-addr{font-size:26px}
  .srow{grid-template-columns:minmax(0,1fr) auto;gap:12px;padding:16px 18px}
  .srow .mini{grid-column:1/-1;order:3}
  .srow>svg{display:none}
  .hero-h{gap:14px}
  .srv-hero .os-badge.lg{width:52px;height:52px;flex-basis:52px;border-radius:16px}
  .hero-acts{margin:0;width:100%;display:grid;grid-template-columns:repeat(2,max-content);gap:10px 8px}
  .hero-acts .pill{justify-self:start}
  .hero-acts .btn{min-height:40px;padding:6px 13px;font-size:13.5px}
  .srv-hero{gap:14px}
  .pmenu-list{right:auto;left:0}
  .top-r .pmenu-list{left:auto;right:0}
  .specs,.facts,.land-steps,.seg{grid-template-columns:minmax(0,1fr)}
  .figs.t3{grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
  .figs.t3 .stat{padding:14px 12px}.figs.t3 .v{font-size:16px}
  .logline{grid-template-columns:1fr auto}
  .logline .m{grid-column:1/-1}
  .con-big .con-body{height:50vh}
  .con-tools .grow{display:none}
  .find .filters{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;width:100%}
  .find .chip{flex:0 0 auto}
  .cred>span{flex-basis:74px}
  .kinds thead{display:none}
  .kinds tr{display:grid;padding:14px 0;border-bottom:1px solid var(--line)}
  .kinds td,.kinds tbody th{border:0;padding:3px 0}
  .kinds td::before{content:attr(data-l) ": ";color:var(--acc);font-weight:500}
  .kinds tbody th{font-weight:700;color:var(--text)}
  #view .tbl thead{display:none}
  #view .tbl table,#view .tbl tbody{display:block}
  #view .tbl tr{display:block;padding:16px 18px;border-bottom:1px solid var(--line)}
  #view .tbl tr:last-child{border-bottom:0}
  #view .tbl td{display:flex;justify-content:space-between;align-items:center;gap:14px;border:0;padding:5px 0!important;text-align:right!important;max-width:none!important;white-space:normal!important;min-width:0}
  #view .tbl td::before{content:attr(data-l);color:var(--dim);font:400 13px var(--body);flex:0 0 auto}
  #view .tbl td:first-child{text-align:left!important;justify-content:flex-start;padding-bottom:8px!important}
  #view .tbl td:first-child::before,#view .tbl td[data-l=""]::before{content:none}
  #view .tbl td.acts{justify-content:flex-end;flex-wrap:wrap;padding-top:10px!important}
  #view .tbl td.acts::before{content:none}
  #view .tbl td:empty{display:none}
  #view .tbl tr{position:relative}
  #view .tbl td.ck{position:absolute;right:18px;top:24px;padding:0!important;width:auto}
  #view .tbl td.ck input{width:22px;height:22px}
  #view .tbl td.ck+td{text-align:left!important;justify-content:flex-start;padding:0 40px 8px 0!important}
  #view .tbl td.ck+td::before{content:none}
  .trow{padding:15px 18px;gap:12px;flex-wrap:wrap}
  .trow .grow{flex:1 1 60%}
  .trow>svg{display:none}
}
@media(max-width:430px){.srv-grid,.themes{grid-template-columns:minmax(0,1fr)}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important}}
/* ---------- desktop: search button ---------- */
.pc-find{display:inline-flex;align-items:center;gap:10px;height:40px;width:268px;padding:0 8px 0 13px;border-radius:12px;border:1px solid var(--line);background:var(--panel);color:var(--dim);cursor:pointer;box-shadow:var(--lift);transition:border-color .15s,color .15s}
.pc-find:hover{border-color:var(--line2);color:var(--text)}
.pc-find span{flex:1;text-align:left;white-space:nowrap;font-size:13.5px}
.pc-find kbd,.pc-foot kbd,.pc-hr kbd,#pc-hint kbd{display:inline-block;min-width:24px;padding:1px 7px;border-radius:7px;border:1px solid var(--line2);background:var(--raise);color:var(--muted);font:500 11.5px/1.7 var(--mono);text-align:center;white-space:nowrap}
.pc-railbtn{display:none}
.pc-sr{position:absolute!important;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}

/* ---------- palette ---------- */
.modal.pcp{place-items:start center;padding:min(11vh,96px) 20px 20px}
.modal.pcp .box{max-width:660px;padding:0;overflow:hidden;border-radius:20px;border:1px solid var(--line2)}
.pc-top{display:flex;align-items:center;gap:12px;padding:8px 14px 8px 20px;border-bottom:1px solid var(--line)}
.pc-mag{display:grid;color:var(--acc)}
.pcp input.pc-q{flex:1;min-width:0;min-height:48px;padding:0;border:0;border-radius:0;background:none;box-shadow:none;font-size:16.5px}
.pc-crumb{flex:0 1 auto;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;border:0;border-radius:9px;padding:4px 10px;cursor:pointer;font-size:13px;font-weight:500;background:color-mix(in srgb,var(--acc) 15%,transparent);color:var(--acc)}
.pc-esc{border:1px solid var(--line2);background:var(--raise);color:var(--muted);border-radius:8px;padding:3px 9px;font:500 11.5px var(--mono);cursor:pointer}
.pc-esc:hover{color:var(--text)}
#pc-list{max-height:min(440px,calc(100vh - 250px));overflow:auto;padding:4px 8px 8px;scroll-padding:30px 0 8px}
.pc-g{padding:11px 10px 5px;font-size:12px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pc-o{display:flex;align-items:center;gap:12px;min-height:48px;padding:7px 10px;border-radius:12px;cursor:pointer}
.pc-o[aria-selected=true]{background:color-mix(in srgb,var(--a2) 17%,var(--panel));box-shadow:inset 3px 0 0 var(--acc)}
.pc-o.off{opacity:.48;cursor:not-allowed}
.pc-ic{flex:0 0 32px;width:32px;height:32px;display:grid;place-items:center;border-radius:10px;background:var(--raise);color:var(--muted)}
.pc-o[aria-selected=true] .pc-ic{color:var(--acc)}
.pc-ic.go,.pc-o[aria-selected=true] .pc-ic.go{color:var(--ok)}.pc-ic.warn,.pc-o[aria-selected=true] .pc-ic.warn{color:var(--warn)}
.pc-av{font-weight:700;font-size:14px}
.pc-o .os-badge.sm{width:32px;height:32px;flex-basis:32px;border-radius:10px}
.pc-t{flex:1;min-width:0;display:grid;line-height:1.35}
.pc-n,.pc-s{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pc-n{font-weight:500}
.pc-n mark{background:none;color:var(--acc);font-weight:700}
.pc-s{font-size:12.5px;color:var(--dim)}
.pc-tick{display:grid;color:var(--acc)}
.pc-more{display:inline-flex;align-items:center;gap:4px;padding:3px 7px;border-radius:8px;font-size:12px;color:var(--dim);visibility:hidden}
.pc-more svg.i.sm{width:14px;height:14px;flex-basis:14px}
.pc-o[aria-selected=true] .pc-more{visibility:visible;background:var(--raise)}
.pc-more:hover{color:var(--text)}
.pc-rest{padding:6px 10px 2px;font-size:12.5px;color:var(--dim)}
.pc-none{display:grid;justify-items:center;gap:10px;padding:38px 20px;color:var(--muted);text-align:center;overflow-wrap:anywhere}
.pc-none svg.i{width:28px;height:28px;color:var(--dim)}
.pc-foot{display:flex;flex-wrap:wrap;gap:6px 18px;padding:10px 18px;border-top:1px solid var(--line);background:var(--well);font-size:12px;color:var(--dim)}
.pc-foot span{display:inline-flex;align-items:center;gap:5px}
.pc-foot .pc-end{margin-left:auto}

/* ---------- help sheet and "g" hint ---------- */
.modal.pc-helpm .box{max-width:680px}
.pc-help{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 34px;margin-top:20px}
.pc-help h4{margin:0 0 4px;font-size:13px;color:var(--dim);font-weight:400}
.pc-help dl{margin:0}
.pc-hr{display:flex;align-items:center;gap:12px;min-height:38px;border-bottom:1px solid var(--line)}
.pc-hr:last-child{border-bottom:0}
.pc-hr dt{display:flex;align-items:center;gap:5px;flex:0 0 92px}
.pc-hr dt i{font-style:normal;font-size:11px;color:var(--dim)}
.pc-hr dd{margin:0;font-size:13.5px}
.pc-note{margin:14px 0 0}
#pc-hint{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:65;display:flex;flex-wrap:wrap;justify-content:center;align-items:center;gap:8px 16px;width:max-content;max-width:calc(100vw - 32px);padding:12px 18px;border-radius:16px;background:var(--raise);border:1px solid var(--line2);box-shadow:0 20px 50px -12px rgb(0 0 0 / .55);font-size:13px;animation:pop .14s ease-out}
#pc-hint>b{color:var(--acc)}
#pc-hint span{display:inline-flex;align-items:center;gap:6px}
@media(max-width:620px){.pc-help{grid-template-columns:minmax(0,1fr)}.pc-foot{display:none}}

/* between phone and wide screens the search button is only an icon; phones keep their own layout */
@media(max-width:1099px){
  .pc-find{width:40px;padding:0;justify-content:center}
  .pc-find span,.pc-find kbd{display:none}
}
@media(max-width:759px){.pc-find{display:none}}

/* ---------- wide screens ---------- */
@media(min-width:1100px){
  .pc-railbtn{display:inline-grid;flex:0 0 38px;margin-left:-8px}
  #app{transition:grid-template-columns .18s ease}
  body.pc-rail #app{grid-template-columns:78px minmax(0,1fr)}
  body.pc-rail .side{padding:18px 11px 14px;overflow-x:hidden}
  body.pc-rail .side .brand{justify-content:center;padding:0}
  body.pc-rail .side .brand>span:not(.logo-mark),
  body.pc-rail .nav a span,
  body.pc-rail .side .me>div:not(.avatar){position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
  body.pc-rail .nav a{position:relative;justify-content:center;gap:0;padding:8px 0}
  body.pc-rail .nav .sec{height:1px;margin:9px 8px;overflow:hidden;font-size:0;background:var(--line2)}
  body.pc-rail .nav .sec:first-child{display:none}
  body.pc-rail .side .foot{flex-direction:column;gap:8px;padding:8px 0}
  body.pc-rail .side .me{flex:0 0 auto;gap:0}
  #pc-tip{position:fixed;z-index:65;transform:translateY(-50%);pointer-events:none;padding:6px 12px;border-radius:10px;background:var(--raise);border:1px solid var(--line2);box-shadow:0 12px 30px -10px rgb(0 0 0 / .55);font-size:13px;font-weight:500;white-space:nowrap}
}
/* the icon rail stays reachable on short screens */
@media(min-width:1100px) and (max-height:960px){
  body.pc-rail .side{gap:12px;padding-top:14px;padding-bottom:10px}
  body.pc-rail .nav{gap:1px}
  body.pc-rail .nav a{min-height:36px;padding:5px 0}
  body.pc-rail .nav .sec{margin:6px 8px}
}
@media(min-width:1100px) and (max-height:860px){body.pc-rail .side .me{display:none}}
/* very wide monitors: keep the page in the middle instead of hugging the sidebar */
@media(min-width:1760px){
  main{margin-inline:auto}
  .topbar{padding-inline:max(36px,calc((100% - 1480px) / 2 + 36px))}
}
/* ---------- phone app shell (nothing here applies above 1000px) ---------- */
#mob-bar,#mob-lead,#mob-me,#mob-keys,.mob-sheet{display:none}

@media(max-width:1000px){
  html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
  body{-webkit-tap-highlight-color:transparent}
  a,button,summary,label,.btn{touch-action:manipulation}

  /* top bar: back or logo, page name, account */
  .topbar{gap:10px;min-height:calc(60px + env(safe-area-inset-top));padding:env(safe-area-inset-top) max(12px,env(safe-area-inset-right)) 0 max(12px,env(safe-area-inset-left));background:color-mix(in srgb,var(--bg) 88%,transparent);-webkit-backdrop-filter:blur(18px) saturate(1.4);backdrop-filter:blur(18px) saturate(1.4)}
  .topbar .menu-btn{display:none}
  .topbar .pmenu:has(#theme-list){display:none}
  #mob-lead{display:grid;place-items:center;flex:0 0 44px;width:44px;height:44px;border:0;padding:0;border-radius:15px;background:none;color:var(--text);cursor:pointer}
  #mob-lead.back{background:var(--raise)}
  #mob-lead.back svg.i{width:22px;height:22px;flex-basis:22px}
  #mob-lead .logo-mark{width:38px;height:38px;flex-basis:38px;border-radius:13px}
  #mob-lead .logo-mark svg{width:24px;height:24px}
  .crumbs{font-size:0;gap:0;flex:1}
  .crumbs b{font-size:17.5px;letter-spacing:-.015em;font-weight:700}
  .crumbs>:not(b){display:none}
  .top-r{gap:10px;flex:0 0 auto}
  #mob-me{display:grid;place-items:center;width:44px;height:44px;border-radius:50%;border:0;padding:0;background:var(--grad);color:var(--on);font-weight:700;font-size:17px;cursor:pointer}

  /* dock */
  #dock{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));align-items:end;left:0;right:0;bottom:0;margin:0 auto;max-width:560px;
    padding:6px max(6px,env(safe-area-inset-right)) calc(6px + env(safe-area-inset-bottom)) max(6px,env(safe-area-inset-left));
    border-radius:26px 26px 0 0;background:color-mix(in srgb,var(--panel) 94%,transparent);-webkit-backdrop-filter:blur(22px) saturate(1.5);backdrop-filter:blur(22px) saturate(1.5);box-shadow:0 -1px 0 var(--line),0 -14px 34px -18px rgb(0 0 0 / .6)}
  :root[data-theme=daylight] #dock{background:rgb(255 255 255 / .95);box-shadow:0 -1px 0 var(--line),0 -14px 34px -18px rgb(30 35 60 / .28)}
  #dock a,#dock button{display:grid;justify-items:center;gap:3px;min-width:0;min-height:54px;padding:4px 0 3px;border:0;border-radius:16px;background:none;color:var(--dim);text-decoration:none;font-size:11.5px;font-weight:500;line-height:1.3;cursor:pointer}
  #dock i{display:grid;place-items:center;width:56px;max-width:100%;height:30px;border-radius:15px;transition:background .2s,transform .15s}
  #dock svg.i{width:22px;height:22px;flex-basis:22px}
  #dock a.on,#dock button.on{background:none;color:var(--text)}
  #dock .on i{background:color-mix(in srgb,var(--a2) 22%,transparent);color:var(--acc)}
  #dock a:active i,#dock button:active i{transform:scale(.9)}
  #dock .mob-fab i{width:58px;height:58px;margin-top:-30px;border-radius:21px;background:var(--grad);color:var(--on);box-shadow:0 0 0 5px var(--bg),0 12px 26px -8px color-mix(in srgb,var(--a2) 75%,transparent)}
  #dock .mob-fab.on i{background:var(--grad);color:var(--on)}
  #dock .mob-fab svg.i{width:28px;height:28px;flex-basis:28px;stroke-width:2.4}
  body.mob-typing #dock{display:none}

  main{padding:8px max(14px,env(safe-area-inset-right)) calc(112px + env(safe-area-inset-bottom)) max(14px,env(safe-area-inset-left))}

  /* notifications drop from the top, clear of the bars */
  .toast{top:calc(10px + env(safe-area-inset-top));bottom:auto;left:12px;right:12px;max-width:520px;margin:0 auto}

  /* bottom sheet */
  .mob-sheet{display:block;position:fixed;inset:0;z-index:68}
  .mob-shade{position:absolute;inset:0;background:rgb(10 6 16 / .62);animation:mob-fade .2s ease-out}
  .mob-card{position:absolute;left:0;right:0;bottom:0;margin:0 auto;max-width:560px;max-height:88vh;max-height:88dvh;overflow:auto;overscroll-behavior:contain;
    padding:0 16px calc(18px + env(safe-area-inset-bottom));border-radius:30px 30px 0 0;background:var(--panel);box-shadow:0 -20px 60px -20px rgb(0 0 0 / .65);outline:none;animation:mob-up .28s cubic-bezier(.2,.9,.3,1);transition:transform .2s}
  .mob-card:focus-visible{outline:none}
  .mob-sheet.out .mob-shade{opacity:0;transition:opacity .2s}
  .mob-sheet.out .mob-card{transform:translateY(105%)!important}
  .mob-grab{position:sticky;top:0;z-index:2;height:24px;margin:0 -16px 4px;background:var(--panel)}
  .mob-grab::after,.modal .box::before{content:"";display:block;width:42px;height:5px;margin:0 auto;border-radius:3px;background:var(--line2)}
  .mob-grab::after{position:relative;top:9px}
  body.mob-lock{overflow:hidden}
  .mob-card h4{margin:0 4px 10px;font-size:18px;overflow-wrap:anywhere}
  .mob-card h5{margin:18px 4px 8px;font-size:12.5px;font-weight:500;color:var(--dim)}
  .mob-who{display:flex;align-items:center;gap:13px;padding:4px 2px 2px}
  .mob-who .avatar{width:48px;height:48px;flex-basis:48px;border-radius:50%;font-size:19px}
  .mob-who b{display:block;font-size:17px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .mob-who span{display:block;font-size:13px;color:var(--dim)}
  .mob-who .icon-btn{width:44px;height:44px;border-radius:50%}
  .mob-who .icon-btn svg{transform:rotate(45deg);width:20px;height:20px}
  .mob-tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:4px 2px}
  .mob-tiles a{display:grid;justify-items:center;align-content:start;gap:7px;padding:8px 1px;border-radius:16px;color:var(--muted);text-decoration:none;font-size:11.5px;font-weight:500;line-height:1.3;text-align:center}
  .mob-tiles i{display:grid;place-items:center;width:52px;height:52px;border-radius:18px;background:var(--well);color:var(--acc);transition:transform .12s}
  .mob-tiles svg.i{width:23px;height:23px;flex-basis:23px}
  .mob-tiles a:active i{transform:scale(.9)}
  .mob-tiles a.on{color:var(--text)}
  .mob-tiles a.on i{background:var(--grad);color:var(--on)}
  .mob-themes{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px}
  .mob-themes button{display:grid;justify-items:center;gap:7px;padding:11px 2px 9px;border-radius:16px;border:1.5px solid transparent;background:var(--well);font-size:11.5px;font-weight:500;cursor:pointer}
  .mob-themes button.on{border-color:var(--acc)}
  .mob-themes .sw{width:30px;height:30px;flex-basis:30px;border-radius:11px}
  .mob-out{margin-top:18px;min-height:50px;color:var(--bad)}
  .mob-list{display:grid;gap:6px}
  .mob-list .pm-item{min-height:54px;padding:8px 16px;border-radius:16px;background:var(--well);font-size:15.5px;text-decoration:none;justify-content:flex-start}
  .mob-list .pm-item:active:not(:disabled){background:var(--raise)}
  .mob-list .pm-item svg{width:20px;height:20px;flex-basis:20px}
  .mob-list .pm-item.bad{color:var(--bad)}
}

@keyframes mob-up{from{transform:translateY(100%)}}
@keyframes mob-fade{from{opacity:0}}

/* ---------- phone pages ---------- */
@media(max-width:760px){
  /* no zoom on focus, fingers-sized targets */
  input[type=text],input[type=password],input[type=email],input[type=url],input[type=number],input[type=search],select,textarea,.con-foot .term-input,.pcp input.pc-q{font-size:16px}
  input,textarea,select{scroll-margin:90px 0}
  .btn{min-height:46px}
  .btn.sm{min-height:44px;padding:6px 15px}
  .icon-btn{width:44px;height:44px;border-radius:14px}
  .chip,.panel-h .chip{min-height:44px;border-radius:14px}
  .eye{width:44px;height:44px;right:2px}
  .tabs button{min-height:44px}
  .check{min-height:44px}
  .srv:active,.srow:active,.trow:active,.os:active,.pick:active,.seg button:active{transform:scale(.98)}
  .srv,.srow,.trow,.os,.pick,.seg button{transition:transform .12s,border-color .15s,background .15s}

  /* dialogs are bottom sheets */
  .modal{display:flex;flex-direction:column;justify-content:flex-end;align-items:stretch;place-items:normal;padding:calc(24px + env(safe-area-inset-top)) 0 0;overflow:hidden}
  .modal .box{max-width:560px;margin:0 auto;max-height:100%;overflow:auto;overscroll-behavior:contain;border-radius:30px 30px 0 0;padding:12px 20px calc(20px + env(safe-area-inset-bottom));animation:mob-up .28s cubic-bezier(.2,.9,.3,1);transition:transform .2s}
  .modal .box::before{margin-bottom:18px}
  .modal .actions{gap:10px;margin-top:22px}
  .modal .actions .btn{flex:1 1 130px;min-height:50px}

  .page-h{margin:2px 0 16px;gap:14px}
  .page-h h1{font-size:25px}
  .page-h .sub{font-size:13.5px}
  .page-h .toolbar{width:100%}
  .page-h .toolbar>.btn{flex:1 1 140px}
  .panel{border-radius:22px}

  /* chip strips scroll sideways instead of stacking */
  #view .filters{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;width:100%;min-width:0;max-width:100%;overscroll-behavior-x:contain}
  #view .filters>*{flex:0 0 auto}
  #view .find>*{min-width:0;max-width:100%}
  #view .find>div:first-child{flex:1 1 100%}
  /* admin lists: the search box gets its own line, choices scroll under it */
  #view .filters:has(>div>input[type=search]){flex-wrap:wrap;overflow:visible}
  #view .filters>div:has(>input[type=search]){flex:1 1 100%!important;min-width:0!important}
  #view .filters .filters:empty{display:none}

  /* sign-in: the form should be on the first screen */
  .stage{padding:calc(16px + env(safe-area-inset-top)) 16px 32px}
  .stage-in{gap:18px;padding-top:14px}
  #art{width:136px;margin:-12px 0 -2px}
  .pitch h1{font-size:28px}
  .pitch p{font-size:14px;margin-top:8px;line-height:1.55}
  .tabs{margin-bottom:18px}

  /* a long value with a button gets its own line */
  #view .kv>div:has(.icon-btn){flex-wrap:wrap;gap:2px 16px}
  #view .kv>div:has(.icon-btn)>span:last-child{flex:1 1 100%;display:flex;align-items:center;justify-content:space-between;gap:10px;text-align:left}

  /* dashboard */
  .welcome{margin:2px 0 16px}
  .welcome>div{padding:22px 20px}
  .welcome h1{font-size:25px;padding-right:84px}
  .welcome p{font-size:14.5px;margin:10px 0 18px}
  .welcome .row{flex-wrap:nowrap}
  .welcome .row .btn{flex:1 1 0;padding-inline:8px;min-width:0}
  .welcome svg.art{position:absolute;top:8px;right:-6px;width:112px;margin:0}

  /* server cards */
  .srv{padding:18px;gap:15px}
  .srv-b .btn{min-width:108px}

  /* tabs stay under the top bar while the page scrolls */
  .tabbar{position:sticky;top:calc(60px + env(safe-area-inset-top));z-index:25;margin:0 -14px 16px;padding:6px 14px 8px;border-radius:0;gap:6px;background:color-mix(in srgb,var(--bg) 94%,transparent);-webkit-backdrop-filter:blur(16px);backdrop-filter:blur(16px);box-shadow:0 1px 0 var(--line);overscroll-behavior-x:contain}
  .tabbar a{flex:0 0 auto;min-height:44px;padding:0 15px;border-radius:14px;background:var(--panel);font-size:14px}
  .tabbar a.on{background:color-mix(in srgb,var(--a2) 26%,var(--panel))}

  /* server page */
  .srv-hero{margin:4px 0 12px;gap:12px}
  .srv-hero h1{font-size:23px}
  .srv-hero .hero-h .row{margin-top:4px!important;font-size:13px;gap:4px 10px!important}
  .srv-hero .hero-acts{display:flex;flex-wrap:wrap;gap:8px}
  body.mob-detail .hero-acts>.pmenu:has([data-do]),body.mob-detail .hero-acts>[data-act=suspend],body.mob-detail .hero-acts>[data-act=del]{display:none}

  /* live usage: two compact tiles per row, address across */
  .uses{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:12px}
  .uses>.use{position:relative;min-height:0;padding:14px 14px 0;border-radius:20px}
  .use .use-t{display:block}
  .use .k{min-height:44px;gap:6px;padding-right:50px;font-size:13.5px}
  .use .ring{position:absolute;top:12px;right:12px;width:48px;height:48px}
  .use .ring svg{width:48px;height:48px}
  .use .ring b{font-size:12px}
  .use .v{font-size:20px;margin-top:6px}
  .use .now{font-size:12px;line-height:1.4;min-height:34px}
  .use .foot-t{display:none}
  .use .graph{height:42px;margin:6px -14px 0;width:calc(100% + 28px)}
  .use .cells{grid-template-columns:repeat(20,1fr);gap:3px;margin:10px 0 14px}
  .use .cells i{height:12px;border-radius:3px}
  .uses>.use:nth-child(3){grid-column:1/-1}
  .uses>.use:nth-child(3) .now{min-height:0}
  .use .idle{margin:8px 0 14px;font-size:12px;line-height:1.4}
  .uses>.ip-card{grid-column:1/-1;min-height:0;padding:18px}
  .panel .facts2{gap:14px 16px}
  .cred{padding-left:14px;gap:8px}
  .cred>span{flex-basis:70px}

  /* create page */
  #view .seg{grid-template-columns:none;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);gap:8px}
  #view .seg button{flex-direction:column;justify-content:center;text-align:center;gap:8px;padding:14px 6px;font-size:12.5px;line-height:1.3}
  #view .os-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
  #view .os-grid .os{flex-direction:column;align-items:flex-start;justify-content:flex-start;gap:10px;padding:14px}
  #view .os-grid b{font-size:13.5px}
  #view #days-seg{display:grid!important;grid-template-columns:repeat(3,minmax(0,1fr))}
  #view #days-seg .chip{justify-content:center;padding:5px 4px}
  #view form[data-form=create]>.panel{position:static!important}
  body.mob-detail form[data-form=create] #btn-create{display:none}

  /* console */
  body.mob-console .srv-hero{display:none}
  body.mob-console main{padding-bottom:calc(12px + env(safe-area-inset-bottom))}
  body.mob-console #dock{display:none}
  .con-tools{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;margin:0 -14px 10px;padding:0 14px;gap:8px;overscroll-behavior-x:contain}
  .con-tools>*{flex:0 0 auto}
  .con-tools .grow{display:none}
  .con{border-radius:18px}
  .con-bar{gap:10px;padding:10px 14px}
  .con-bar .con-dots{display:none}
  .con-big .con-body{height:calc(100vh - 372px);height:calc(100dvh - 372px - env(safe-area-inset-top) - env(safe-area-inset-bottom));min-height:200px;padding:10px 0;font-size:12.5px;line-height:1.65;overscroll-behavior:contain}
  .con-raw{padding-inline:14px}
  .con-sep{margin-inline:14px}
  .con-foot{padding:6px 14px;gap:8px;min-height:56px}
  .con-foot .term-input{min-width:0;flex:1 1 40px;min-height:44px}
  .con-foot .term-input:focus,.con-foot .term-input:focus-visible{outline:none;box-shadow:none}
  .con-foot>.muted.small{display:none}
  .term-ps{max-width:62%;overflow:hidden;text-overflow:ellipsis}
  #mob-keys{display:flex;gap:6px;overflow-x:auto;scrollbar-width:none;margin:10px -14px 0;padding:0 14px}
  #mob-keys button{flex:0 0 auto;min-width:46px;min-height:44px;padding:0 13px;border:0;border-radius:13px;background:var(--raise);font:500 13px var(--mono);cursor:pointer}
  #mob-keys button:active{background:var(--line2)}
  #mob-keys.off{display:none}

  /* sticky action bar */
  body.mob-detail #dock{display:none}
  #mob-bar.tiles,#mob-bar.create{position:fixed;left:0;right:0;bottom:0;z-index:36;padding:10px max(12px,env(safe-area-inset-right)) calc(10px + env(safe-area-inset-bottom)) max(12px,env(safe-area-inset-left));border-radius:26px 26px 0 0;background:color-mix(in srgb,var(--panel) 95%,transparent);-webkit-backdrop-filter:blur(22px) saturate(1.5);backdrop-filter:blur(22px) saturate(1.5);box-shadow:0 -1px 0 var(--line),0 -14px 34px -18px rgb(0 0 0 / .6);animation:mob-up .25s ease-out}
  :root[data-theme=daylight] #mob-bar{box-shadow:0 -1px 0 var(--line),0 -14px 34px -18px rgb(30 35 60 / .28)!important}
  #mob-bar.tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
  #mob-bar.tiles>*{display:grid;justify-items:center;align-content:center;gap:3px;min-height:58px;padding:6px 2px;border:0;border-radius:18px;background:var(--raise);color:var(--text);font-size:12px;font-weight:500;line-height:1.3;text-decoration:none;cursor:pointer;transition:transform .12s}
  #mob-bar.tiles>:active:not(:disabled){transform:scale(.95)}
  #mob-bar.tiles svg.i{width:21px;height:21px;flex-basis:21px}
  #mob-bar.tiles>.main{background:var(--grad);color:var(--on)}
  #mob-bar.tiles>.warn svg{color:var(--warn)}
  #mob-bar.tiles>:disabled{opacity:.35;cursor:not-allowed}
  #mob-bar.create{display:flex;align-items:center;gap:14px}
  #mob-bar .mob-sum{flex:1;min-width:0;padding-left:6px}
  #mob-bar .mob-sum b,#mob-bar .mob-sum span{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  #mob-bar .mob-sum span{font-size:12.5px;color:var(--muted)}
  #mob-bar .btn{flex:0 0 auto;min-height:52px;padding-inline:28px;font-size:16px;border-radius:18px}
  body.mob-typing #mob-bar.tiles,body.mob-typing #mob-bar.create{display:none}
}

/* sideways phones and very short screens */
@media(max-width:1000px) and (max-height:500px){
  .mob-card{max-height:94vh;max-height:94dvh}
}
</style>
</head>
<body>
<div id="bg" aria-hidden="true"></div>

<!-- ============ AUTH ============ -->
<section id="auth" class="hidden">
  <div class="stage">
    <header class="stage-top">
      <div class="brand"><span class="logo-mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M6.700 19a5.200 5.200 0 0 1-.7-10.350 6.800 6.800 0 0 1 12.900-1.300A5.900 5.900 0 0 1 17.800 19zM13 7.500l-4 5.200h2.600L11 16.500l4-5.200h-2.600z"/></svg></span><span id="auth-name">Hero Cloud<small>Cloud infrastructure</small></span></div>
      <nav aria-label="On this page"><a href="#how" data-jump="how">How it works</a><a href="#types" data-jump="types">Server types</a><a href="#faq" data-jump="faq">Questions</a></nav>
    </header>
    <div class="stage-in">
      <div class="pitch">
        <h1>Your own server, ready when you are.</h1>
        <p>Create a KVM or LXC server, watch it install in your browser, then log in as root. Every one comes with its own IPv4 address.</p>
        <div id="art"></div>
      </div>
      <div class="card">
      <div class="tabs" role="tablist">
        <button type="button" id="tab-login" class="on" data-auth="login">Sign in</button>
        <button type="button" id="tab-reg" data-auth="register">Create account</button>
      </div>

      <form id="form-login" autocomplete="on">
        <h2>Welcome back</h2>
        <p class="sub">Sign in with your username or email.</p>
        <div id="err-login" class="err"></div>
        <div class="field"><label for="l-user">Username or email</label>
          <input id="l-user" type="text" name="username" autocomplete="username" required></div>
        <div class="field"><label for="l-pass">Password</label>
          <div class="inp"><input id="l-pass" type="password" name="password" autocomplete="current-password" required>
          <button type="button" class="eye" data-eye="l-pass" aria-label="Show or hide password"><svg class="i" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div></div>
        <button id="btn-login" class="btn block lg" type="submit">Sign in</button>
      </form>

      <form id="form-reg" class="hidden" autocomplete="off">
        <h2>Create your account</h2>
        <p class="sub">Then choose a size and create your first server.</p>
        <div id="err-reg" class="err"></div>
        <div id="reg-closed" class="note hidden" style="margin-bottom:14px"><span>New registrations are closed. Ask the administrator for an account.</span></div>
        <div id="reg-fields">
          <div class="field"><label for="r-name">Full name</label>
            <input id="r-name" type="text" maxlength="60" placeholder="Your name"></div>
          <div class="field"><label for="r-user">Username</label>
            <input id="r-user" type="text" maxlength="32" placeholder="letters, digits, . _ -" autocomplete="off" required>
            <div class="hint">3 to 32 characters.</div></div>
          <div class="field"><label for="r-email">Email</label>
            <input id="r-email" type="email" maxlength="120" placeholder="you@example.com" autocomplete="off" required></div>
          <div class="field"><label for="r-pass">Password</label>
            <div class="inp"><input id="r-pass" type="password" minlength="8" autocomplete="new-password" required>
            <button type="button" class="eye" data-eye="r-pass" aria-label="Show or hide password"><svg class="i" viewBox="0 0 24 24"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></button></div>
            <div class="meter" id="meter"><i></i><i></i><i></i><i></i></div>
            <div class="meter-txt" id="meter-txt">At least 8 characters. Mix letters, numbers and symbols.</div></div>
          <div class="field"><label for="r-pass2">Confirm password</label>
            <input id="r-pass2" type="password" minlength="8" autocomplete="new-password" required></div>
          <button id="btn-reg" class="btn block lg" type="submit">Create account</button>
        </div>
      </form>
      </div>
    </div>
  </div>

  <div class="landing">
    <section class="split">
      <div>
        <h2 class="land-h">The console is the server.</h2>
        <p class="land-sub">Follow the install line by line. When it is done, the same screen asks for your username and password, and you are in. Run commands, update packages or reset the root password without installing any software on your phone or computer.</p>
      </div>
      <div class="demo-con" role="img" aria-label="Example of the console: install finishes, root logs in, and a package update runs">
        <header>root@my-server</header>
        <pre>KVM VM my-server created and started
<em>my-server login:</em> root
<em>Password:</em>
<i>Welcome to Ubuntu 24.04 LTS on my-server.</i>
<em>root@my-server:~#</em> apt-get update
Reading package lists...
[exit 0]
<em>root@my-server:~#</em> _</pre>
      </div>
    </section>

    <section id="how">
      <h2 class="land-h">From new account to root login</h2>
      <ol class="land-steps">
        <li><h3>Choose a system</h3><p>Pick KVM, LXC or BDS, then Ubuntu, Debian, AlmaLinux or Rocky Linux. Alpine is there where the type supports it.</p></li>
        <li><h3>Set size and time</h3><p>Choose vCPU, memory and disk. Then choose 7 days, 30 days, 3 months, 6 months or 1 year.</p></li>
        <li><h3>Get your address</h3><p>Your IPv4 address and root password are on the server page as soon as you press create.</p></li>
        <li><h3>Log in</h3><p>When the install finishes, sign in from the console or with SSH and start working.</p></li>
      </ol>
    </section>

    <section id="types">
      <h2 class="land-h">Three kinds of server</h2>
      <p class="land-sub">Not sure which one you need? KVM works for almost everything. LXC is lighter and starts sooner.</p>
      <table class="kinds">
        <thead><tr><th></th><th>KVM</th><th>LXC</th><th>BDS</th></tr></thead>
        <tbody>
          <tr><th scope="row">What it is</th><td data-l="KVM">A full virtual machine</td><td data-l="LXC">A Linux container</td><td data-l="BDS">A Docker environment</td></tr>
          <tr><th scope="row">Kernel</th><td data-l="KVM">Its own</td><td data-l="LXC">Shared with the host</td><td data-l="BDS">Shared with the host</td></tr>
          <tr><th scope="row">Dedicated IPv4</th><td data-l="KVM">Included, assigned automatically</td><td data-l="LXC">Included, assigned automatically</td><td data-l="BDS">Not assigned automatically</td></tr>
          <tr><th scope="row">Good for</th><td data-l="KVM">Websites, databases, VPNs, custom kernels</td><td data-l="LXC">Game servers, bots, small sites</td><td data-l="BDS">Single apps and quick tests</td></tr>
        </tbody>
      </table>
    </section>

    <section>
      <h2 class="land-h">What you can do from the panel</h2>
      <dl class="facts">
        <div><dt>See live CPU, memory and disk</dt><dd>Usage sits right under the size of your plan and keeps updating while the page is open.</dd></div>
        <div><dt>Control the power</dt><dd>Start, restart, stop or force power off, from your phone or your computer.</dd></div>
        <div><dt>Change the operating system</dt><dd>Reinstall with a different system whenever you want. You type the server name first, so it never happens by accident.</dd></div>
        <div><dt>Keep your account private</dt><dd>You see only your own servers and passwords. You can check which devices are signed in and sign the others out.</dd></div>
      </dl>
    </section>

    <section class="faq" id="faq">
      <h2 class="land-h">Questions people ask</h2>
      <details><summary>What is a dedicated IPv4?</summary><p>Each KVM and LXC server gets its own public IPv4 address from the node's pool. It is assigned when the server is created and shown on the server page. If the pool is empty, the administrator adds more addresses under IPv4 pools.</p></details>
      <details><summary>Do I get full root access?</summary><p>Yes. KVM servers are full virtual machines with their own kernel. LXC and BDS servers run as root inside their own environment. The root username and password are on your server page.</p></details>
      <details><summary>How long does a server run?</summary><p>You choose the validity when you create the server, from 7 days up to a year. When the time ends, the server is stopped. An administrator can extend it, and the server page shows the end date and how many days are left.</p></details>
      <details><summary>Can I upgrade CPU, memory or disk later?</summary><p>Yes. Plan changes are made by the administrator from the Plan tab. Disk can only grow, so choose the size you need with some room to spare.</p></details>
      <details><summary>Can other customers see my servers?</summary><p>No. Each account sees only its own servers, root passwords, console output and activity. Administrators can manage every server on the platform.</p></details>
    </section>

    <footer class="land-foot"><span>Hero Cloud</span><span id="auth-ver">v2.2.0</span></footer>
  </div>
</section>

<!-- ============ APP ============ -->
<div id="app" class="hidden">
  <div class="scrim" data-act="menu-close"></div>
  <aside class="side" id="side">
    <div class="brand"><span class="logo-mark"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" fill-rule="evenodd" d="M6.700 19a5.200 5.200 0 0 1-.7-10.350 6.800 6.800 0 0 1 12.900-1.300A5.900 5.900 0 0 1 17.800 19zM13 7.500l-4 5.200h2.600L11 16.500l4-5.200h-2.600z"/></svg></span><span id="side-name">Hero Cloud<small id="side-ver">Control panel</small></span></div>
    <nav class="nav" id="nav"></nav>
    <div class="foot">
      <div class="me"><div class="avatar" id="avatar">H</div><div style="min-width:0"><div class="n" id="me-name">-</div><span class="pill sm" id="me-role">-</span></div></div>
      <button class="icon-btn" data-act="logout" type="button" title="Sign out" aria-label="Sign out"><svg class="i sm" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/></svg></button>
    </div>
  </aside>
  <div class="main-wrap">
    <header class="topbar"><button class="icon-btn menu-btn" type="button" data-act="menu" aria-label="Open menu" aria-controls="side"><svg class="i" viewBox="0 0 24 24"><path d="M4 7h16M4 12h16M4 17h16"/></svg></button><div class="crumbs" id="crumbs"></div><div class="top-r"><details class="pmenu"><summary class="icon-btn" title="Change theme" aria-label="Change theme"><svg class="i" viewBox="0 0 24 24"><path d="M12 3a9 9 0 1 0 0 18c1.500 0 2-1 1.600-2.200-.5-1.500.4-2.800 2-2.800H18a3 3 0 0 0 3-3.200C20.700 7.200 16.800 3 12 3z"/><path d="M7.500 11.500h.01M10 7.500h.01M15 7.500h.01"/></svg></summary><div class="pmenu-list" id="theme-list"></div></details><span class="live" id="live"><i></i><span>Live</span></span></div></header>
    <main id="view" tabindex="-1"><div class="loading">Loading...</div></main>
  </div>
  <nav class="dock" id="dock" aria-label="Main"></nav>
</div>

<div id="layer"></div>

<script>
(function(){
"use strict";

/* ================= embedded OS logos (Simple Icons, CC0) ================= */
var LOGOS = {"ubuntu":"M17.61.455a3.41 3.41 0 0 0-3.41 3.41 3.41 3.41 0 0 0 3.41 3.41 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41M12.92.8C8.923.777 5.137 2.941 3.148 6.451a5 5 0 0 1 .26-.007 4.9 4.9 0 0 1 2.585.737A8.32 8.32 0 0 1 12.688 3.6 4.94 4.94 0 0 1 13.723.834 11 11 0 0 0 12.92.8m9.226 4.994a4.9 4.9 0 0 1-1.918 2.246 8.36 8.36 0 0 1-.273 8.303 4.9 4.9 0 0 1 1.632 2.54 11.16 11.16 0 0 0 .559-13.089M3.41 7.932A3.41 3.41 0 0 0 0 11.342a3.41 3.41 0 0 0 3.41 3.409 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41zm2.027 7.866a4.9 4.9 0 0 1-2.915.358 11.1 11.1 0 0 0 7.991 6.698 11.2 11.2 0 0 0 2.422.249 4.88 4.88 0 0 1-.999-2.85 9 9 0 0 1-.836-.136 8.3 8.3 0 0 1-5.663-4.32zm11.405.928a3.41 3.41 0 0 0-3.41 3.41 3.41 3.41 0 0 0 3.41 3.41 3.41 3.41 0 0 0 3.41-3.41 3.41 3.41 0 0 0-3.41-3.41","debian":"M13.88 12.685c-.4 0 .08.2.601.28.14-.1.27-.22.39-.33a3 3 0 0 1-.99.05m2.14-.53c.23-.33.4-.69.47-1.06-.06.27-.2.5-.33.73-.75.47-.07-.27 0-.56-.8 1.01-.11.6-.14.89m.781-2.05c.05-.721-.14-.501-.2-.221.07.04.13.5.2.22M12.38.31c.2.04.45.07.42.12.23-.05.28-.1-.43-.12m.43.12-.15.03.14-.01V.43m6.633 9.944c.02.64-.2.95-.38 1.5l-.35.181c-.28.54.03.35-.17.78-.44.39-1.34 1.22-1.62 1.301-.201 0 .14-.25.19-.34-.591.4-.481.6-1.371.85l-.03-.06c-2.221 1.04-5.303-1.02-5.253-3.842-.03.17-.07.13-.12.2a3.55 3.55 0 0 1 2.001-3.501 3.36 3.36 0 0 1 3.732.48 3.34 3.34 0 0 0-2.721-1.3c-1.18.01-2.281.76-2.651 1.57-.6.38-.67 1.47-.93 1.661-.361 2.601.66 3.722 2.38 5.042.27.19.08.21.12.35a4.7 4.7 0 0 1-1.53-1.16c.23.33.47.66.8.91-.55-.18-1.27-1.3-1.48-1.35.93 1.66 3.78 2.921 5.261 2.3a6.2 6.2 0 0 1-2.33-.28c-.33-.16-.77-.51-.7-.57a5.802 5.803 0 0 0 5.902-.84c.44-.35.93-.94 1.07-.95-.2.32.04.16-.12.44.44-.72-.2-.3.46-1.24l.24.33c-.09-.6.74-1.321.66-2.262.19-.3.2.3 0 .97.29-.74.08-.85.15-1.46.08.2.18.42.23.63-.18-.7.2-1.2.28-1.6-.09-.05-.28.3-.32-.53 0-.37.1-.2.14-.28-.08-.05-.26-.32-.38-.861.08-.13.22.33.34.34-.08-.42-.2-.75-.2-1.08-.34-.68-.12.1-.4-.3-.34-1.091.3-.25.34-.74.54.77.84 1.96.981 2.46-.1-.6-.28-1.2-.49-1.76.16.07-.26-1.241.21-.37A7.82 7.82 0 0 0 17.702 1.6c.18.17.42.39.33.42-.75-.45-.62-.48-.73-.67-.61-.25-.65.02-1.06 0C15.082.73 14.862.8 13.8.4l.05.23c-.77-.25-.9.1-1.73 0-.05-.04.27-.14.53-.18-.741.1-.701-.14-1.431.03.17-.13.36-.21.55-.32-.6.04-1.44.35-1.18.07C9.6.68 7.847 1.3 6.867 2.22L6.838 2c-.45.54-1.96 1.611-2.08 2.311l-.131.03c-.23.4-.38.85-.57 1.261-.3.52-.45.2-.4.28-.6 1.22-.9 2.251-1.16 3.102.18.27 0 1.65.07 2.76-.3 5.463 3.84 10.776 8.363 12.006.67.23 1.65.23 2.49.25-.99-.28-1.12-.15-2.08-.49-.7-.32-.85-.7-1.34-1.13l.2.35c-.971-.34-.57-.42-1.361-.67l.21-.27c-.31-.03-.83-.53-.97-.81l-.34.01c-.41-.501-.63-.871-.61-1.161l-.111.2c-.13-.21-1.52-1.901-.8-1.511-.13-.12-.31-.2-.5-.55l.14-.17c-.35-.44-.64-1.02-.62-1.2.2.24.32.3.45.33-.88-2.172-.93-.12-1.601-2.202l.15-.02c-.1-.16-.18-.34-.26-.51l.06-.6c-.63-.74-.18-3.102-.09-4.402.07-.54.53-1.1.88-1.981l-.21-.04c.4-.71 2.341-2.872 3.241-2.761.43-.55-.09 0-.18-.14.96-.991 1.26-.7 1.901-.88.7-.401-.6.16-.27-.151 1.2-.3.85-.7 2.421-.85.16.1-.39.14-.52.26 1-.49 3.151-.37 4.562.27 1.63.77 3.461 3.011 3.531 5.132l.08.02c-.04.85.13 1.821-.17 2.711l.2-.42M9.54 13.236l-.05.28c.26.35.47.73.8 1.01-.24-.47-.42-.66-.75-1.3m.62-.02c-.14-.15-.22-.34-.31-.52.08.32.26.6.43.88zm10.945-2.382-.07.15c-.1.76-.34 1.511-.69 2.212.4-.73.65-1.541.75-2.362M12.45.12c.27-.1.66-.05.95-.12-.37.03-.74.05-1.1.1zM3.006 5.142c.07.57-.43.8.11.42.3-.66-.11-.18-.1-.42m-.64 2.661c.12-.39.15-.62.2-.84-.35.44-.17.53-.2.83","almalinux":"M23.994 15.133c.079 1.061-.668 1.927-1.69 2.005a1.8 1.8 0 0 1-1.928-1.651c-.078-1.062.63-1.849 1.691-1.967 1.023-.078 1.849.59 1.927 1.613m-12.623 4.955c-.944 0-1.73.786-1.73 1.809 0 1.14.747 1.848 1.887 1.848.904-.04 1.691-.865 1.691-1.809 0-.983-.904-1.848-1.848-1.848m1.061-9.675c-.039-.865-.078-1.73.08-2.556.156-.944.314-1.887.904-2.674.707-.983 1.809-.944 2.399.118.314.511.432 1.062.471 1.652 0 .354.158.432.472.393.944-.157 1.888-.157 2.792.197.118.039.236.118.394 0 .314-.276.393-1.652.196-2.006-.354-.63-.904-.55-1.455-.55-.629.039-1.18-.158-1.612-.67-.393-.471-.511-1.06-.59-1.65-.04-.276-.079-.512-.315-.709-.55-.55-1.809-.432-2.477.118-2.556 2.045-2.989 5.467-1.534 8.18.04.118.118.236.275.157m7.984 3.658c.354-.511.865-.747 1.415-.983a.97.97 0 0 0 .59-.472c.354-.669-.078-1.81-.747-2.36-2.595-2.006-5.938-1.612-8.18.433-.118.078-.157.196-.078.314.786-.236 1.612-.472 2.477-.51.905-.08 1.848-.158 2.753.235 1.14.472 1.337 1.534.472 2.36-.393.393-.905.668-1.455.825-.315.08-.354.236-.236.551.354.865.59 1.77.472 2.753-.04.157-.079.275.078.393.354.236 1.691 0 1.967-.275.511-.472.314-1.023.196-1.534-.157-.63-.078-1.219.276-1.73m-7.197-2.045c-.118-.079-.197-.118-.315 0 .472.708.905 1.455 1.259 2.241.314.866.668 1.73.55 2.714-.118 1.18-1.1 1.69-2.123 1.101-.511-.275-.905-.669-1.22-1.14-.196-.276-.393-.276-.629-.08-.747.63-1.533 1.102-2.516 1.26-.158 0-.315 0-.394.157-.118.393.472 1.612.826 1.809.59.354 1.062 0 1.534-.276.55-.314 1.101-.432 1.73-.236.59.197.983.63 1.337 1.102.158.196.315.353.63.432.747.197 1.77-.59 2.084-1.376 1.18-3.028-.157-6.135-2.753-7.708m-2.556 2.438c.472-.669.826-1.416.983-2.202-.157-.04-.197.04-.315.078-.904.944-1.848 1.849-3.067 2.478-.472.236-.983.433-1.534.433-.865 0-1.376-.551-1.298-1.416a2.92 2.92 0 0 1 .787-1.849c.236-.275.236-.432-.04-.668-.786-.55-1.494-1.22-1.848-2.124-.078-.275-.275-.275-.51-.157a4 4 0 0 0-.434.236c-1.022.63-1.14 1.416-.275 2.28.63.63.944 1.338.708 2.203-.118.433-.354.747-.63 1.101a.95.95 0 0 0-.235.787c.079.747.826 1.494 1.73 1.573 2.517.236 4.562-.63 5.978-2.753m-4.68-5.152c1.376 1.18 3.067 1.455 4.837 1.377.157 0 .315 0 .354-.118.04-.197-.157-.197-.275-.236-.826-.354-1.691-.63-2.438-1.14S6.848 8.25 6.534 7.266c-.236-.747.078-1.415.825-1.651.669-.236 1.337-.236 1.967 0 .393.157.55.078.629-.354.118-.747.354-1.455.826-2.085.55-.786.55-.865-.354-1.376-.04 0-.04-.04-.079-.04-.865-.471-1.534-.196-1.848.709-.472 1.376-1.377 1.887-2.832 1.612a4 4 0 0 0-.472-.079c-.747.118-1.18.55-1.297 1.14-.158 1.81.786 3.107 2.084 4.17m-2.32 3.658c-.079-.944-1.023-1.652-2.045-1.534-.905.079-1.691 1.022-1.613 1.966.08.983 1.023 1.77 1.967 1.652 1.14-.079 1.73-1.18 1.69-2.084zm15.18-8.298c.943-.079 1.73-.983 1.651-1.927-.078-.983-1.022-1.77-2.005-1.691-1.023.079-1.73.983-1.652 1.966s.983 1.73 2.006 1.652m-12.27-.826c1.062-.157 1.77-1.023 1.652-2.045C8.107.897 7.163.149 6.18.267c-1.062.118-1.691.944-1.573 2.085.118.865 1.061 1.612 1.966 1.494","rockylinux":"M23.332 15.957A12 12 0 0 0 24 12c0-6.627-5.373-12-12-12S0 5.373 0 12c0 3.28 1.315 6.251 3.447 8.417L15.62 8.245l3.005 3.005zm-2.192 3.819-5.52-5.52L6.975 22.9c1.528.706 3.23 1.1 5.025 1.1 3.661 0 6.94-1.64 9.14-4.224","alpinelinux":"M5.998 1.607 0 12l5.998 10.393h12.004L24 12 18.002 1.607zM9.965 7.12 12.66 9.9l1.598 1.595.002-.002 2.41 2.363q-.299.208-.563.344a4 4 0 0 1-.496.217 3 3 0 0 1-.425.111q-.196.034-.358.034-.194-.002-.338-.034a1.3 1.3 0 0 1-.24-.072 1 1 0 0 1-.2-.113l-1.062-1.092-3.039-3.041-1.1 1.053-3.07 3.072a1 1 0 0 1-.2.111 1.3 1.3 0 0 1-.237.073 1.7 1.7 0 0 1-.338.033q-.162.001-.358-.031a3 3 0 0 1-.425-.114 4 4 0 0 1-.496-.217 5 5 0 0 1-.563-.343zm4.72.785 4.579 4.598 1.382 1.353a5 5 0 0 1-.564.344 4 4 0 0 1-.494.217 3 3 0 0 1-.426.111q-.196.034-.36.034-.193-.002-.337-.034a1.3 1.3 0 0 1-.385-.146.2.2 0 0 1-.053-.04l-1.232-1.218-2.111-2.111-.334.334L12.79 9.8l1.896-1.897zm-5.966 4.12v2.529a2 2 0 0 1-.356-.035 3 3 0 0 1-.422-.116 4 4 0 0 1-.488-.214 5 5 0 0 1-.555-.34l1.82-1.825Z"};

/* ================= state ================= */
var S = {
  me: null, pub: {name: "Hero Cloud", registration: "open", version: "1.0.0"},
  os: null, nodes: [], route: null, tab: "overview", timer: null,
  f: {}, lists: {}, create: {kind: "kvm", os: "", node: "", cpu: 1, ram: 1024, disk: 20, days: 30}, reOs: "", term: {}
};

/* ================= helpers ================= */
var $ = function(s, r){ return (r || document).querySelector(s); };
var $$ = function(s, r){ return Array.prototype.slice.call((r || document).querySelectorAll(s)); };
var esc = function(v){
  return String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, function(c){
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"}[c];
  });
};
var tsec = function(t){ var n = Number(t) || 0; return n > 1e12 ? n / 1000 : n; };
var fmtTime = function(t){ var s = tsec(t); return s ? new Date(s * 1000).toLocaleString() : "-"; };
var fmtDay = function(t){ var s = tsec(t); return s ? new Date(s * 1000).toLocaleDateString() : "-"; };
var ago = function(t){
  var s = tsec(t); if(!s){ return "-"; }
  var d = Date.now() / 1000 - s;
  if(d < 5){ return "just now"; }
  if(d < 60){ return Math.floor(d) + "s ago"; }
  if(d < 3600){ return Math.floor(d / 60) + "m ago"; }
  if(d < 86400){ return Math.floor(d / 3600) + "h ago"; }
  return Math.floor(d / 86400) + "d ago";
};
var pct = function(a, b){ return b ? Math.min(100, Math.round(a / b * 100)) : 0; };
var isAdmin = function(){ return !!(S.me && S.me.role === "admin"); };
var cap = function(s){ s = String(s || ""); return s.charAt(0).toUpperCase() + s.slice(1); };
var KIND_LABEL = {kvm: "KVM", lxc: "LXC", docker: "BDS"};

var ICON = {
  dash: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
  plus: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1-4 4.2-6 8-6s7 2 8 6"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.4 3.4-5 6.5-5s5.7 1.6 6.5 5"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18.5 15c1.6.6 2.7 2.2 3 5"/>',
  shield: '<path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
  nodes: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5l-5 5M12 11.5l5 5"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
  wall: '<path d="M3 10v4h4l8 5V5L7 10H3z"/><path d="M18 8.5a5 5 0 0 1 0 7"/>',
  jobs: '<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>',
  logs: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  start: '<path d="M7 5v14l12-7z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  restart: '<path d="M3 12a9 9 0 1 0 3-6.7M3 4v5h5"/>',
  zap: '<path d="M13 2L4 14h7l-1 8 9-12h-7z"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7"/>',
  check: '<path d="M5 12l5 5L20 7"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  alert: '<path d="M12 9v4M12 17h.01"/><path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  terminal: '<path d="M4 17l6-6-6-6M12 19h8"/>',
  cpu: '<rect x="5" y="5" width="14" height="14" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/>',
  memory: '<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 7v10M11 7v10M15 7v10M19 7v10M6 17v3M18 17v3"/>',
  disk: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
  layers: '<path d="M12 2l10 5-10 5L2 7z"/><path d="M2 17l10 5 10-5M2 12l10 5 10-5"/>',
  box: '<path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8"/>',
  cube: '<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M12 12l9-5M12 12v10M12 12L3 7"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
  power: '<path d="M18.4 6.6a9 9 0 1 1-12.8 0M12 2v10"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  pencil: '<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  chat: '<path d="M21 12a8 8 0 0 1-8 8H4l2-3.500A8 8 0 1 1 21 12z"/><path d="M9 11h7M9 14.500h4"/>',
  bell: '<path d="M6 16V11a6 6 0 1 1 12 0v5l1.500 2h-15z"/><path d="M10 21h4"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  external: '<path d="M14 3h7v7M10 14L21 3M19 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h6"/>'
};
var icon = function(name, cls){
  return '<svg class="i' + (cls ? " " + cls : "") + '" viewBox="0 0 24 24" aria-hidden="true">' + (ICON[name] || "") + '</svg>';
};

var OSMAP = {
  ubuntu: {slug: "ubuntu", c: "#E95420"},
  debian: {slug: "debian", c: "#C70A4E"},
  almalinux: {slug: "almalinux", c: "#1F6FB2"},
  rocky: {slug: "rockylinux", c: "#10B981"},
  alpine: {slug: "alpinelinux", c: "#0D597F"}
};
var osKeyFromName = function(name){
  var n = String(name || "");
  if(/ubuntu/i.test(n)){ return "ubuntu"; }
  if(/debian/i.test(n)){ return "debian"; }
  if(/alma/i.test(n)){ return "almalinux"; }
  if(/rocky/i.test(n)){ return "rocky"; }
  if(/alpine/i.test(n)){ return "alpine"; }
  return "";
};
var badge = function(os, size){
  var key = String(os.id || "").split("-")[0] || osKeyFromName(os.name);
  var m = OSMAP[key] || {slug: "", c: "#475569"};
  var svg = m.slug ? LOGOS[m.slug] : "";
  var letters = esc(String(os.name || "OS").replace(/[^A-Za-z0-9]/g, "").slice(0, 2).toUpperCase() || "OS");
  var inner = svg ? '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="' + svg + '"/></svg>' : letters;
  return '<span class="os-badge' + (size ? " " + size : "") + '" style="--c:' + m.c + '" title="' + esc(os.name) + '">' + inner + '</span>';
};
var badgeName = function(name, size){
  return badge({id: osKeyFromName(name), name: name}, size);
};

var kindTag = function(k){ return '<span class="kind ' + esc(k) + '">' + esc(KIND_LABEL[k] || k) + '</span>'; };
var statePill = function(s){
  var cls = s === "running" ? "ok" : (s === "creating" ? "warn" : (s === "error" ? "bad" : ""));
  return '<span class="pill ' + cls + '">' + esc(cap(s || "unknown")) + '</span>';
};
var emptyState = function(ic, text, extra){
  return '<div class="empty"><div class="ei">' + icon(ic) + '</div><div>' + esc(text) + '</div>' + (extra || "") + '</div>';
};
var statCard = function(label, value, desc, ic){
  return '<div class="panel stat"><div class="l">' + icon(ic) + '<span>' + esc(label) + '</span></div><div class="v">' + esc(value) + '</div><div class="d">' + esc(desc) + '</div></div>';
};
var pageHead = function(title, sub, acts){
  return '<div class="page-h"><div><h1>' + title + '</h1>' + (sub ? '<div class="sub">' + sub + '</div>' : '') + '</div>' + (acts ? '<div class="toolbar">' + acts + '</div>' : '') + '</div>';
};
var panelHead = function(ic, title, right){
  return '<div class="panel-h"><span class="ico">' + icon(ic) + '</span><h4>' + esc(title) + '</h4>' + (right ? '<div class="r">' + right + '</div>' : '') + '</div>';
};
var bar = function(p, tone){
  return '<div class="bar ' + (tone || "") + '"><i style="width:' + Math.max(0, Math.min(100, p)) + '%"></i></div>';
};
var uaName = function(ua){
  var u = String(ua || "");
  var br = /Edg/.test(u) ? "Edge" : /Chrome/.test(u) ? "Chrome" : /Firefox/.test(u) ? "Firefox" : /Safari/.test(u) ? "Safari" : /curl/.test(u) ? "curl" : "Browser";
  var os = /Windows/.test(u) ? "Windows" : /Android/.test(u) ? "Android" : /iPhone|iPad/.test(u) ? "iOS" : /Mac/.test(u) ? "macOS" : /Linux/.test(u) ? "Linux" : "";
  return br + (os ? " on " + os : "");
};

/* ================= api ================= */
function api(method, path, body){
  var opt = {method: method, credentials: "same-origin", headers: {}, cache: "no-store"};
  if(body !== undefined){
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  return fetch(path, opt).then(function(r){
    return r.json().catch(function(){ return {}; }).then(function(data){
      if(!r.ok){
        var e = new Error((data && data.error) || ("request failed (" + r.status + ")"));
        e.status = r.status;
        throw e;
      }
      return data;
    });
  });
}

function ensureOs(){
  if(S.os){ return Promise.resolve(S.os); }
  return api("GET", "/api/os").then(function(list){ S.os = list; return list; });
}

/* ================= feedback ================= */
function toast(msg, kind){
  var t = document.createElement("div");
  t.className = "toast " + (kind || "");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(function(){ t.remove(); }, 3800);
}

function copyText(text){
  var done = function(){ toast("Copied to clipboard", "ok"); };
  var fallback = function(){
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); } catch(e){ toast("Copy failed, select the text and copy it", "warn"); }
    ta.remove();
  };
  if(navigator.clipboard && window.isSecureContext){
    navigator.clipboard.writeText(text).then(done, fallback);
  } else {
    fallback();
  }
}

/* ================= modals ================= */
function modal(html, after, onClose){
  var m = document.createElement("div");
  m.className = "modal";
  m.innerHTML = '<div class="box" role="dialog" aria-modal="true">' + html + '</div>';
  var closed = false;
  m.close = function(v){
    if(closed){ return; }
    closed = true;
    m.remove();
    if(onClose){ onClose(v); }
  };
  m.addEventListener("click", function(e){
    if(e.target === m || e.target.closest("[data-close]")){ m.close(false); }
  });
  document.body.appendChild(m);
  if(after){ after(m); }
  return m;
}

function topModal(){
  var ms = $$(".modal");
  return ms.length ? ms[ms.length - 1] : null;
}

function confirmBox(o){
  return new Promise(function(resolve){
    var typed = o.typed
      ? '<div class="field" style="margin:16px 0 0"><label>Type <code>' + esc(o.typed) + '</code> to confirm</label><input id="cf-in" type="text" autocomplete="off"></div>'
      : "";
    modal('<h3>' + icon(o.danger ? "alert" : "info", "sm") + esc(o.title) + '</h3><p class="muted" style="margin:8px 0 0">' + esc(o.text) + '</p>' + typed
      + '<div class="actions"><button class="btn ghost" data-close type="button">Cancel</button><button class="btn ' + (o.danger ? "danger" : "") + '" id="cf-ok" type="button">' + esc(o.ok || "Confirm") + '</button></div>',
      function(m){
        var inp = $("#cf-in", m);
        $("#cf-ok", m).addEventListener("click", function(){
          if(o.typed && inp.value !== o.typed){ toast("Type the name exactly to confirm", "warn"); return; }
          m.close(true);
        });
        if(inp){ setTimeout(function(){ inp.focus(); }, 40); }
      },
      function(v){ resolve(v === true); });
  });
}

function askValue(o){
  return new Promise(function(resolve){
    modal('<h3>' + icon("key", "sm") + esc(o.title) + '</h3><p class="muted" style="margin:6px 0 0">' + esc(o.text || "") + '</p>'
      + '<div class="field" style="margin:16px 0 0"><label>' + esc(o.label) + '</label><input id="av-in" type="' + (o.type || "text") + '" autocomplete="off" placeholder="' + esc(o.ph || "") + '"></div>'
      + '<div class="actions"><button class="btn ghost" data-close type="button">Cancel</button><button class="btn" id="av-ok" type="button">' + esc(o.ok || "Save") + '</button></div>',
      function(m){
        var inp = $("#av-in", m);
        setTimeout(function(){ inp.focus(); }, 40);
        var submit = function(){
          if(o.min && inp.value.length < o.min){ toast("At least " + o.min + " characters", "warn"); return; }
          m.close(inp.value);
        };
        $("#av-ok", m).addEventListener("click", submit);
        inp.addEventListener("keydown", function(e){ if(e.key === "Enter"){ submit(); } });
      },
      function(v){ resolve(typeof v === "string" ? v : null); });
  });
}

function showSecret(title, value, note, onClose){
  modal('<h3>' + icon("key", "sm") + esc(title) + '</h3>' + (note ? '<p class="muted" style="margin:6px 0 0">' + esc(note) + '</p>' : '')
    + '<div class="secret"><code>' + esc(value) + '</code><button class="icon-btn" type="button" data-copy="' + esc(value) + '" title="Copy" aria-label="Copy">' + icon("copy") + '</button></div>'
    + '<div class="actions"><button class="btn" data-close type="button">Done</button></div>', null, onClose);
}

/* ================= illustration: a floating stack of servers ================= */
function isoArt(cls){
  var P = function(x, y, z){ return (300 + (x - y) * .866).toFixed(1) + "," + (330 + (x + y) * .5 - z).toFixed(1); };
  var poly = function(pts, fill, extra){ return '<polygon points="' + pts.join(" ") + '" fill="' + fill + '" stroke="' + fill + '" stroke-width="7" stroke-linejoin="round"' + (extra || "") + '/>'; };
  var box = function(x, y, z, a, b, h){
    return poly([P(x, y + b, z), P(x + a, y + b, z), P(x + a, y + b, z + h), P(x, y + b, z + h)], "var(--iso3)")
      + poly([P(x + a, y, z), P(x + a, y + b, z), P(x + a, y + b, z + h), P(x + a, y, z + h)], "var(--iso2)")
      + poly([P(x, y, z + h), P(x + a, y, z + h), P(x + a, y + b, z + h), P(x, y + b, z + h)], "var(--iso1)");
  };
  // lights on the left face of a unit
  var face = function(x, y, z, w, h, c, k){
    return '<polygon points="' + [P(x, y, z), P(x + w, y, z), P(x + w, y, z + h), P(x, y, z + h)].join(" ") + '" fill="' + c + '"' + (k ? ' class="blk ' + k + '"' : '') + '/>';
  };
  var side = function(x, y, z, w, h, c){
    return '<polygon points="' + [P(x, y, z), P(x, y - w, z), P(x, y - w, z + h), P(x, y, z + h)].join(" ") + '" fill="' + c + '"/>';
  };
  var disc = function(r, fill, o, sw){
    return '<ellipse cx="300" cy="372" rx="' + r + '" ry="' + (r * .577).toFixed(0) + '" ' + (sw ? 'fill="none" stroke="' + fill + '" stroke-width="' + sw + '"' : 'fill="' + fill + '"') + ' opacity="' + o + '"/>';
  };
  var cols = ["var(--cpu)", "var(--ram)", "var(--disk)", "var(--net)"], h = "", A = 190, B = 190;
  h += disc(262, "var(--a2)", .1) + disc(214, "var(--a1)", .14) + disc(262, "var(--a2)", .35, 1.5);
  // units, bottom to top
  for(var i = 0; i < 4; i++){
    var z = -30 + i * 58, g = "";
    g += box(-A / 2, -B / 2, z, A, B, 34);
    for(var k = 0; k < 3; k++){ g += face(-A / 2 + 14 + k * 17, B / 2 + 4, z + 14, 9, 8, cols[(i + k) % 4], ["a", "b", "c"][(i + k) % 3]); }
    for(k = 0; k < 6; k++){ g += face(-A / 2 + 84 + k * 16, B / 2 + 4, z + 8, 8, 19, "var(--iso2)"); }
    g += side(A / 2 + 4, B / 2 - 20, z + 13, 70, 7, cols[i]);
    if(i === 3){
      g += '<polygon points="' + [P(-62, -62, z + 35), P(62, -62, z + 35), P(62, 62, z + 35), P(-62, 62, z + 35)].join(" ") + '" fill="url(#artg)" stroke="url(#artg)" stroke-width="10" stroke-linejoin="round"/>'
        + '<g transform="matrix(.866 .5 -.866 .5 300 ' + (330 - z - 35) + ') rotate(-45) scale(.92)" fill="var(--on)"><circle cx="-26" cy="10" r="18"/><circle cx="-1" cy="-9" r="26"/><circle cx="27" cy="8" r="20"/><rect x="-26" y="4" width="53" height="24"/></g>';
    }
    h += '<g class="fl ' + ["a", "b", "c", "d"][i] + '">' + g + '</g>';
  }
  // small nodes around it
  [[-300, -20, 62, "var(--ram)", "b"], [60, -300, 96, "var(--net)", "c"], [262, 40, 6, "var(--disk)", "d"]].forEach(function(n){
    h += '<g class="fl ' + n[4] + '">' + box(n[0] / 1.15 - 22, n[1] / 1.15 - 22, n[2], 44, 44, 30)
      + face(n[0] / 1.15 - 12, n[1] / 1.15 + 26, n[2] + 11, 24, 8, n[3], "b") + '</g>';
  });
  return '<svg class="' + cls + '" viewBox="0 20 650 510" aria-hidden="true"><defs><linearGradient id="artg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" style="stop-color:var(--a1)"/><stop offset="1" style="stop-color:var(--a2)"/></linearGradient></defs>' + h + '</svg>';
}

function artStart(){
  var a = $("#art");
  if(a && !a.firstChild){ a.innerHTML = isoArt("art-in"); }
}

/* ================= themes ================= */
var THEMES = [["sunset", "Sunset", "Dark, orange and pink"], ["ocean", "Ocean", "Dark, blue and teal"], ["forest", "Forest", "Dark, green"], ["daylight", "Daylight", "Light"]];

function themeNow(){
  var t = null;
  try { t = localStorage.getItem("hero-theme"); } catch(e){}
  if(!THEMES.some(function(x){ return x[0] === t; })){ t = (S.pub && S.pub.theme) || "sunset"; }
  return t;
}

function applyTheme(){
  var t = themeNow();
  document.documentElement.setAttribute("data-theme", t);
  var meta = document.querySelector('meta[name="theme-color"]');
  if(meta){ meta.setAttribute("content", getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()); }
  $("#theme-list").innerHTML = THEMES.map(function(x){
    return '<button class="pm-item" type="button" data-act="theme" data-theme-id="' + x[0] + '"' + (x[0] === t ? ' aria-current="true"' : '') + '><span class="sw ' + x[0] + '"></span>' + x[1] + (x[0] === t ? '<span class="tick">' + icon("check", "sm") + '</span>' : '') + '</button>';
  }).join("");
}

/* ================= dashboard pieces ================= */
function gb(mb){
  mb = Number(mb) || 0;
  return mb >= 1024 ? (Math.round(mb / 102.4) / 10) + " GB" : Math.round(mb) + " MB";
}

function miniBars(v, disk){
  var N = liveNums(v);
  var line = function(name, c, p, idle){
    return '<div class="m" style="--c:var(--' + c + ')"><span>' + name + '</span><div class="t"><i style="width:' + (p == null ? 0 : Math.min(100, p)) + '%"></i></div><b>' + (p == null ? idle : p + "%") + '</b></div>';
  };
  var idle = N.off ? "Off" : "No data";
  return '<div class="mini">' + line("CPU", "cpu", N.cpuP, idle) + line("Memory", "ram", N.ramP, idle) + (disk ? line("Disk", "disk", N.diskP, idle) : "") + '</div>';
}

function ended(v){ return !!v.expires_at && tsec(v.expires_at) * 1000 < Date.now(); }
function locked(v){ return !isAdmin() && (!!v.suspended || ended(v)); }

function welcome(vps){
  var run = vps.filter(function(v){ return v.state === "running"; }).length;
  var bad = vps.filter(function(v){ return v.state === "error"; }).length;
  var soon = vps.filter(function(v){ var d = daysLeft(v); return d !== null && d <= 3 && !ended(v); }).length;
  var over = vps.filter(ended).length;
  var line = !vps.length ? "You have no servers yet. Pick a system and a size, and the panel builds it for you."
    : (run === vps.length ? (run === 1 ? "Your server is up and running." : "All " + run + " servers are up and running.") : run + " of " + vps.length + (vps.length === 1 ? " server is" : " servers are") + " running right now.");
  if(bad){ line += " " + bad + (bad === 1 ? " needs" : " need") + " your attention."; }
  else if(over){ line += " " + over + (over === 1 ? " server has" : " servers have") + " reached the end date."; }
  else if(soon){ line += " " + soon + (soon === 1 ? " server ends" : " servers end") + " within 3 days."; }
  var hr = new Date().getHours();
  var greet = hr < 12 ? "Good morning" : (hr < 17 ? "Good afternoon" : "Good evening");
  return '<section class="welcome"><div><h1>' + greet + ", " + esc(S.me.name || S.me.username) + '</h1><p>' + line + '</p>'
    + '<div class="row"><a class="btn ink" href="#/create">' + icon("plus", "sm") + 'Create server</a>' + (vps.length ? '<a class="btn glass" href="#/servers">My servers</a>' : '') + '</div></div>'
    + isoArt("art") + '</section>';
}

function srvRow(v){
  return '<a class="srow" href="#/servers/' + esc(v.id) + '"><div class="srv-t">' + badgeName(v.os, "") + '<div class="grow"><b>' + esc(v.name) + '</b><span class="small muted">' + esc(v.ip || "No IPv4 address") + '</span></div></div>'
    + miniBars(v) + (v.suspended ? '<span class="pill bad">Suspended</span>' : statePill(v.state)) + icon("arrow", "sm") + '</a>';
}

/* phone view: tables turn into records, so each cell carries its column name */
function labelTables(){
  $$("#view table").forEach(function(t){
    var heads = $$("thead th", t).map(function(h){ return h.textContent.trim(); });
    if(!heads.length){ return; }
    $$("tbody tr", t).forEach(function(tr){
      Array.prototype.forEach.call(tr.children, function(td, i){ td.setAttribute("data-l", heads[i] || ""); });
    });
  });
}
new MutationObserver(labelTables).observe($("#view"), {childList: true, subtree: true});

function navOpen(open){
  document.body.classList.toggle("nav-open", open);
  if(open){ var f = $("#nav a.on") || $("#nav a"); if(f){ f.focus(); } }
}
document.addEventListener("keydown", function(e){
  if(e.key !== "Escape"){ return; }
  navOpen(false);
  $$(".pmenu[open]").forEach(function(d){ d.removeAttribute("open"); });
});
document.addEventListener("click", function(e){
  var j = e.target.closest("[data-jump]");
  if(j){ e.preventDefault(); $("#" + j.getAttribute("data-jump")).scrollIntoView({behavior: "smooth"}); return; }
  $$(".pmenu[open]").forEach(function(d){ if(!d.contains(e.target)){ d.removeAttribute("open"); } });
});

/* ================= live usage cards ================= */
function ring(p){
  var L = 2 * Math.PI * 33, ok = p != null;
  return '<div class="ring"><svg viewBox="0 0 76 76" aria-hidden="true"><circle cx="38" cy="38" r="33"/>' + (ok && p > 0 ? '<circle cx="38" cy="38" r="33" stroke-dasharray="' + L.toFixed(1) + '" stroke-dashoffset="' + (L * (1 - Math.min(100, p) / 100)).toFixed(1) + '"/>' : '') + '</svg><b>' + (ok ? p + "%" : "&ndash;") + '</b></div>';
}

/* the last hour, from the panel's own record: i is 1 for CPU, 2 for memory */
function usageGraph(v, i, color){
  var a = (v.history || []).filter(function(p){ return p[i] != null; });
  if(a.length < 2){ return ""; }
  var t0 = a[0][0], span = Math.max(1, a[a.length - 1][0] - t0);
  var top = Math.min(100, Math.max(12, Math.max.apply(null, a.map(function(p){ return p[i]; })) * 1.3));
  var step = Math.ceil(a.length / 60), pts = [];
  for(var k = 0; k < a.length; k += step){
    var s = a.slice(k, k + step), m = s.reduce(function(x, p){ return x + p[i]; }, 0) / s.length;
    pts.push([(s[0][0] - t0) / span * 300, 72 - m / top * 64]);
  }
  pts[pts.length - 1][0] = 300;
  // smooth line through the midpoints
  var d = "M" + pts[0][0].toFixed(1) + " " + pts[0][1].toFixed(1);
  for(k = 1; k < pts.length; k++){
    var x0 = pts[k - 1][0], x1 = pts[k][0], mx = ((x0 + x1) / 2).toFixed(1);
    d += " C" + mx + " " + pts[k - 1][1].toFixed(1) + " " + mx + " " + pts[k][1].toFixed(1) + " " + x1.toFixed(1) + " " + pts[k][1].toFixed(1);
  }
  var mins = Math.max(1, Math.round(span / 60)), id = "gr" + i;
  return '<div class="foot-t">' + (mins >= 58 ? "Last hour" : "Last " + mins + (mins === 1 ? " minute" : " minutes")) + '</div>'
    + '<svg class="graph" viewBox="0 0 300 74" preserveAspectRatio="none" role="img" aria-label="Usage over time"><defs><linearGradient id="' + id + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" style="stop-color:' + color + ';stop-opacity:.42"/><stop offset="1" style="stop-color:' + color + ';stop-opacity:.03"/></linearGradient></defs>'
    + '<path d="' + d + ' L300 74 L0 74 Z" fill="url(#' + id + ')"/><path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="2.500" vector-effect="non-scaling-stroke" stroke-linecap="round"/></svg>';
}

function useCard(c, ic, name, value, now, p, body){
  return '<div class="panel use" style="--c:var(--' + c + ')"><div class="use-t"><div><div class="k">' + icon(ic, "sm") + name + '</div><div class="v">' + esc(value) + '</div><div class="now">' + esc(now) + '</div></div>' + ring(p) + '</div>' + body + '</div>';
}

function usageCards(v){
  var N = liveNums(v), idle = '<div class="idle">' + (N.off ? "The graph starts when the server is on." : "The graph appears after about 30 seconds.") + '</div>';
  var cells = "";
  for(var i = 0; i < 20; i++){ cells += '<i' + (N.diskP != null && N.diskP > i * 5 ? ' class="f"' : '') + '></i>'; }
  return '<div class="uses">'
    + useCard("cpu", "cpu", "CPU", v.vcpu + " vCPU", N.off ? "Server is off" : (N.cores == null ? "Measuring live use" : N.cores + " in use now"), N.cpuP, (N.off ? "" : usageGraph(v, 1, "var(--cpu)")) || idle)
    + useCard("ram", "memory", "Memory", v.ram_mb + " MB", N.off ? "Server is off" : (N.ramUsed == null ? "Measuring live use" : N.ramUsed + " MB in use now"), N.ramP, (N.off ? "" : usageGraph(v, 2, "var(--ram)")) || idle)
    + useCard("disk", "disk", "Disk", v.disk_gb + " GB", N.off ? "Server is off" : (N.diskUsed == null ? "Use not reported" : N.diskUsed + " GB in use now"), N.diskP, N.diskP == null ? '<div class="idle">' + (N.off ? "Shown when the server is on." : "This server type has not reported disk use yet.") + '</div>' : '<div class="cells">' + cells + '</div>')
    + ipCard(v) + '</div>';
}

/* ================= shell ================= */
var NAV = [
  {sec: "Workspace"},
  {k: "dashboard", label: "Dashboard", ic: "dash", href: "#/dashboard"},
  {k: "servers", label: "My servers", ic: "server", href: "#/servers"},
  {k: "create", label: "Create server", ic: "plus", href: "#/create"},
  {k: "support", label: "Support", ic: "chat", href: "#/support"},
  {k: "account", label: "Account & security", ic: "user", href: "#/account"},
  {sec: "Administration", admin: true},
  {k: "admin", label: "Overview", ic: "grid", href: "#/admin", admin: true},
  {k: "admin/users", label: "Users", ic: "users", href: "#/admin/users", admin: true},
  {k: "admin/servers", label: "All servers", ic: "server", href: "#/admin/servers", admin: true},
  {k: "admin/plans", label: "Plans", ic: "box", href: "#/admin/plans", admin: true},
  {k: "admin/tickets", label: "Support tickets", ic: "chat", href: "#/admin/tickets", admin: true},
  {k: "admin/notice", label: "Announcement", ic: "bell", href: "#/admin/notice", admin: true},
  {k: "admin/nodes", label: "Nodes", ic: "nodes", href: "#/admin/nodes", admin: true},
  {k: "admin/ips", label: "IPv4 pools", ic: "globe", href: "#/admin/ips", admin: true},
  {k: "admin/os", label: "OS catalog", ic: "layers", href: "#/admin/os", admin: true},
  {k: "admin/wall", label: "Wall broadcast", ic: "wall", href: "#/admin/wall", admin: true},
  {k: "admin/jobs", label: "Jobs", ic: "jobs", href: "#/admin/jobs", admin: true},
  {k: "admin/logs", label: "Logs", ic: "logs", href: "#/admin/logs", admin: true},
  {k: "admin/settings", label: "Panel settings", ic: "settings", href: "#/admin/settings", admin: true}
];

function renderNav(){
  var admin = isAdmin();
  var html = "";
  NAV.forEach(function(it){
    if(it.admin && !admin){ return; }
    if(it.sec){ html += '<div class="sec">' + esc(it.sec) + '</div>'; return; }
    html += '<a href="' + it.href + '" data-k="' + it.k + '">' + icon(it.ic) + '<span>' + esc(it.label) + '</span></a>';
  });
  $("#nav").innerHTML = html;
  $("#dock").innerHTML = [["dashboard", "Home", "dash", "#/dashboard"], ["servers", "Servers", "server", "#/servers"], ["create", "Create", "plus", "#/create"], ["account", "Account", "user", "#/account"]].map(function(d){
    return '<a href="' + d[3] + '" data-k="' + d[0] + '">' + icon(d[2]) + d[1] + '</a>';
  }).join("");
}

function setActiveNav(k){
  $$("#nav a, #dock a").forEach(function(a){
    var on = a.getAttribute("data-k") === k;
    a.classList.toggle("on", on);
    if(on){ a.setAttribute("aria-current", "page"); } else { a.removeAttribute("aria-current"); }
  });
}

function setCrumbs(list){
  $("#crumbs").innerHTML = list.map(function(c, i){
    var last = i === list.length - 1;
    var inner = (!last && c.href)
      ? '<a class="crumb-link" href="' + esc(c.href) + '">' + esc(c.t) + '</a>'
      : (last ? '<b>' + esc(c.t) + '</b>' : esc(c.t));
    return (i ? '<span class="sep">/</span>' : "") + inner;
  }).join("");
  var tail = list[list.length - 1];
  document.title = (tail ? tail.t + " | " : "") + (S.pub.name || "Hero Cloud");
}

function applyPublic(){
  var p = S.pub || {};
  $("#auth-name").innerHTML = esc(p.name || "Hero Cloud") + '<small>Cloud infrastructure</small>';
  $("#side-name").innerHTML = esc(p.name || "Hero Cloud") + '<small id="side-ver">Control panel</small>';
  $("#auth-ver").textContent = "v" + (p.version || "1.0.0");
  var open = p.registration !== "closed";
  $("#reg-closed").classList.toggle("hidden", open);
  $("#reg-fields").classList.toggle("hidden", !open);
  applyBg();
}

function applyBg(){
  var bg = (S.pub && S.pub.bg) || {kind: "none", url: ""};
  var host = $("#bg");
  var key = bg.kind + "|" + bg.url;
  if (host.getAttribute("data-key") !== key){
    host.setAttribute("data-key", key);
    host.innerHTML = "";
    if (bg.kind === "image"){
      var im = document.createElement("img");
      im.alt = "";
      im.src = bg.url;
      host.appendChild(im);
    } else if (bg.kind === "video"){
      var v = document.createElement("video");
      v.muted = true;
      v.loop = true;
      v.autoplay = true;
      v.playsInline = true;
      v.setAttribute("preload", "auto");
      v.src = bg.url;
      host.appendChild(v);
      var pr = v.play();
      if (pr && pr.catch){ pr.catch(function(){}); }
    }
  }
  var op = S.pub && S.pub.bg_opacity != null ? S.pub.bg_opacity : 45;
  document.documentElement.style.setProperty("--shade", String(Number(op) / 100));
  document.body.classList.toggle("has-bg", bg.kind !== "none");
  applyTheme();
}

function showAuth(){
  S.me = null;
  clearInterval(S.timer);
  $("#app").classList.add("hidden");
  $("#auth").classList.remove("hidden");
  artStart();
}

function enterApp(){
  $("#auth").classList.add("hidden");
  $("#app").classList.remove("hidden");
  $("#me-name").textContent = S.me.username;
  $("#avatar").textContent = String(S.me.username || "H").charAt(0).toUpperCase();
  $("#me-role").textContent = isAdmin() ? "Administrator" : "Customer";
  $("#me-role").className = "pill sm " + (isAdmin() ? "admin" : "user");
  $("#side-name").innerHTML = esc(S.pub.name || "Hero Cloud") + '<small id="side-ver">Control panel</small>';
  renderNav();
  if(!location.hash || location.hash === "#"){
    history.replaceState(null, "", "#/dashboard");
  }
  dispatch();
}

/* ================= routing ================= */
function go(path){
  if(location.hash === path){ dispatch(); } else { location.hash = path; }
}

function parseHash(){
  return (location.hash || "").replace(/^#\/?/, "").split("/").filter(Boolean).map(function(x){
    try { return decodeURIComponent(x); } catch(e){ return x; }
  });
}

function dispatch(){
  if(!S.me){ return; }
  var parts = parseHash();
  var head = parts[0] || "dashboard";
  var route;
  if(head === "admin"){
    if(!isAdmin()){ go("#/dashboard"); return; }
    var sub = parts[1] || "";
    if(sub === "users" && parts[2]){ route = {k: "admin/users", fn: pUser, arg: parts[2]}; }
    else if(sub === "users"){ route = {k: "admin/users", fn: pUsers}; }
    else if(sub === "servers"){ route = {k: "admin/servers", fn: pAllServers, refresh: true}; }
    else if(sub === "plans"){ route = {k: "admin/plans", fn: pPlans}; }
    else if(sub === "tickets" && parts[2]){ route = {k: "admin/tickets", fn: pTicket, arg: parts[2], refresh: true}; }
    else if(sub === "tickets"){ route = {k: "admin/tickets", fn: pTickets, refresh: true}; }
    else if(sub === "notice"){ route = {k: "admin/notice", fn: pNotice}; }
    else if(sub === "nodes"){ route = {k: "admin/nodes", fn: pNodes}; }
    else if(sub === "ips"){ route = {k: "admin/ips", fn: pIps}; }
    else if(sub === "os"){ route = {k: "admin/os", fn: pOs}; }
    else if(sub === "wall"){ route = {k: "admin/wall", fn: pWall}; }
    else if(sub === "jobs"){ route = {k: "admin/jobs", fn: pJobs, refresh: true}; }
    else if(sub === "logs"){ route = {k: "admin/logs", fn: pLogs, refresh: true}; }
    else if(sub === "settings"){ route = {k: "admin/settings", fn: pSettings}; }
    else { route = {k: "admin", fn: pAdminOverview, refresh: true}; }
  } else if(head === "servers" && parts[1]){
    route = {k: "servers", fn: pServer, arg: parts[1], tab: parts[2] || "overview", refresh: true};
  } else if(head === "servers"){
    route = {k: "servers", fn: pServers, refresh: true};
  } else if(head === "create"){
    route = {k: "create", fn: pCreate};
  } else if(head === "support"){
    route = parts[1] ? {k: "support", fn: pTicket, arg: parts[1], refresh: true} : {k: "support", fn: pSupport};
  } else if(head === "account"){
    route = {k: "account", fn: pAccount};
  } else {
    route = {k: "dashboard", fn: pDashboard, refresh: true};
  }
  S.route = route;
  S.tab = route.tab || "overview";
  if(S.path !== location.hash){ S.path = location.hash; window.scrollTo(0, 0); }
  if(route.k !== "create"){ S.create.owner = ""; }
  applyTheme();
  clearInterval(S.timer);
  clearInterval(S.termT);
  S.termId = null;
  clearTimeout(S.fastT);
  setActiveNav(route.k);
  navOpen(false);
  var vw = $("#view");
  vw.classList.remove("page-in");
  void vw.offsetWidth;
  vw.classList.add("page-in");
  clearTimeout(S.enterT);
  S.enterT = setTimeout(function(){ vw.classList.remove("page-in"); }, 1400);
  Promise.resolve().then(function(){ return route.fn(route.arg, route.tab); })
    .then(function(){
      if(route.refresh){ S.timer = setInterval(refreshCurrent, 7000); }
    })
    .catch(onError);
}

function refreshCurrent(){
  if(!S.me || !S.route || topModal() || document.querySelector(".pmenu[open]")){ return; }
  var a = document.activeElement;
  if(a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)){ return; }
  if($("#t-reply") && $("#t-reply").value){ return; }
  if(S.route.k === "servers" && (S.tab === "reinstall" || S.tab === "plan" || S.tab === "console")){ return; }
  Promise.resolve().then(function(){ return S.route.fn(S.route.arg, S.route.tab); })
    .catch(function(e){ if(e && e.status === 401){ showAuth(); } });
}

function onError(e){
  if(e && e.status === 401){ showAuth(); return; }
  $("#view").innerHTML = '<div class="panel">' + emptyState("alert", (e && e.message) || "Something went wrong") + '</div>';
  toast((e && e.message) || "Something went wrong", "bad");
}

/* ================= shared list machinery ================= */
function isOn(f, field, value){
  var cur = f[field];
  return cur === value || (cur === undefined && value === "all");
}

function chip(key, field, value, label, count, f){
  return '<button type="button" class="chip' + (isOn(f, field, value) ? " on" : "") + '" data-act="chip" data-key="' + esc(key)
    + '" data-f="' + esc(field) + '" data-v="' + esc(value) + '">' + esc(label)
    + (count !== undefined ? ' <b>' + count + '</b>' : '') + '</button>';
}

function selectHTML(key, field, label, options, cur){
  return '<select data-change="filter" data-key="' + esc(key) + '" data-f="' + esc(field) + '" aria-label="' + esc(label) + '" style="width:auto;min-width:150px">'
    + options.map(function(o){ return '<option value="' + esc(o[0]) + '"' + (String(cur) === String(o[0]) ? " selected" : "") + '>' + esc(o[1]) + '</option>'; }).join("")
    + '</select>';
}

function listToolbar(key, placeholder){
  var f = S.f[key] || {};
  return '<div class="filters" style="padding:16px 18px 0"><div style="position:relative;flex:0 1 320px;min-width:200px">'
    + '<span style="position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--dim)">' + icon("search", "sm") + '</span>'
    + '<input type="search" data-filter="q" data-key="' + esc(key) + '" placeholder="' + esc(placeholder || "Search") + '" value="' + esc(f.q || "") + '" style="padding-left:34px"></div>'
    + '<div class="filters" id="extra-' + esc(key) + '" style="margin:0"></div></div>'
    + '<div class="filters" id="bar-' + esc(key) + '" style="padding:12px 18px 14px;margin:0;border-bottom:1px solid var(--line)"></div>';
}

function listDraw(key){
  var L = S.lists[key];
  if(!L){ return; }
  var f = S.f[key] || (S.f[key] = {q: ""});
  var rows = L.rows.filter(function(v){ return L.filter(v, f); });
  var bar = $("#bar-" + key);
  if(bar && L.bar){ bar.innerHTML = L.bar(f, L.rows); }
  var body = $("#list-" + key);
  if(body){ body.innerHTML = L.table(rows); }
}

function registerList(key, cfg){
  S.f[key] = S.f[key] || {q: ""};
  S.lists[key] = cfg;
  if(cfg.extra && $("#extra-" + key)){ $("#extra-" + key).innerHTML = cfg.extra(S.f[key]); }
  listDraw(key);
}

/* ================= VPS rendering ================= */
function vpsActions(v, short){
  var busy = v.state === "creating";
  var on = v.state === "running";
  var btn = function(act, ic, title, cls, disabled){
    return '<button class="icon-btn ' + (cls || "") + '" data-act="vps" data-id="' + esc(v.id) + '" data-do="' + act + '" title="' + title + '" aria-label="' + title + '" type="button"' + (disabled ? " disabled" : "") + '>' + icon(ic) + '</button>';
  };
  return '<span style="display:inline-flex;gap:6px;align-items:center">'
    + btn("start", "start", "Start", "go", busy || on)
    + btn("restart", "restart", "Restart", "", busy || !on)
    + btn("stop", "stop", "Stop", "warn", busy || !on)
    + (short ? "" : btn("kill", "zap", "Force power off", "bad", busy || !on))
    + '<a class="btn ghost sm" href="#/servers/' + esc(v.id) + '">Manage</a></span>';
}

function vpsTable(rows, opt){
  opt = opt || {};
  if(!rows.length){
    return emptyState("server", opt.empty || "No servers yet", opt.emptyCta || '<div style="margin-top:14px"><a class="btn" href="#/create">' + icon("plus", "sm") + 'Create your first server</a></div>');
  }
  var head = '<tr>' + (opt.pick ? '<th class="ck"><input type="checkbox" data-sel="all" aria-label="Select all"></th>' : '') + '<th>Server</th>' + (opt.owner ? '<th>Owner</th>' : '') + '<th>Type</th>' + (opt.node ? '<th>Node</th>' : '')
    + '<th>Specs</th><th>Dedicated IPv4</th><th>State</th><th style="text-align:right">Actions</th></tr>';
  var body = rows.map(function(v){
    return '<tr>'
      + (opt.pick ? '<td class="ck"><input type="checkbox" data-sel="' + esc(v.id) + '" aria-label="Select ' + esc(v.name) + '"' + ((S.sel || {})[v.id] ? " checked" : "") + '></td>' : '')
      + '<td><div class="row" style="flex-wrap:nowrap;gap:12px">' + badgeName(v.os, "sm") + '<div style="min-width:0"><a href="#/servers/' + esc(v.id) + '" style="color:var(--text);text-decoration:none;font-weight:700">' + esc(v.name) + '</a><div class="small muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:240px">' + esc(v.os) + '</div></div></div></td>'
      + (opt.owner ? '<td class="small">' + esc(v.owner_name || "-") + '</td>' : '')
      + '<td>' + kindTag(v.kind) + '</td>'
      + (opt.node ? '<td class="small" style="white-space:nowrap">' + esc(v.node_name || "-") + '</td>' : '')
      + '<td class="small" style="white-space:nowrap">' + esc(v.vcpu) + ' vCPU, ' + gb(v.ram_mb) + '<div class="muted">' + esc(v.disk_gb) + ' GB disk</div></td>'
      + '<td class="mono small">' + (v.ip ? esc(v.ip) : '<span class="dim">none</span>') + '</td>'
      + '<td>' + (v.suspended ? '<span class="pill bad">Suspended</span>' : statePill(v.state)) + '</td>'
      + '<td class="acts" style="text-align:right">' + (opt.brief ? '<a class="btn ghost sm" href="#/servers/' + esc(v.id) + '">Manage</a>' : vpsActions(v, opt.pick)) + '</td></tr>';
  }).join("");
  return '<div class="tbl"><table><thead>' + head + '</thead><tbody>' + body + '</tbody></table></div>';
}

function stateChips(key, rows, f){
  var states = [["all", "All"], ["running", "Running"], ["stopped", "Stopped"], ["creating", "Building"], ["error", "Error"]];
  return states.map(function(s){
    var c = s[0] === "all" ? rows.length : rows.filter(function(v){ return v.state === s[0]; }).length;
    return chip(key, "state", s[0], s[1], c, f);
  }).join("");
}

function vpsFilter(v, f){
  if(f.state && f.state !== "all" && v.state !== f.state){ return false; }
  if(f.kind && f.kind !== "all" && v.kind !== f.kind){ return false; }
  if(f.node && f.node !== "all" && v.node_id !== f.node){ return false; }
  if(f.owner && f.owner !== "all" && v.owner_name !== f.owner){ return false; }
  if(f.q){
    var hay = [v.name, v.os, v.ip, v.node_name, v.owner_name, v.kind].join(" ").toLowerCase();
    if(hay.indexOf(String(f.q).toLowerCase()) < 0){ return false; }
  }
  return true;
}

function jobName(a){
  return {exec: "Command", apt: "Package update", passwd: "Password change", wall: "Broadcast", kill: "Force power off"}[a] || cap(a);
}

function jobWord(s){
  return {done: "finished", failed: "failed", running: "is running", pending: "is waiting"}[s] || s;
}

function jobTable(jobs, brief){
  if(!jobs.length){ return emptyState("jobs", "No jobs yet"); }
  return '<div class="tbl"><table><thead><tr><th>Action</th><th>Status</th>' + (brief ? '' : '<th>Server</th><th>Node</th>') + '<th>Result</th><th>When</th></tr></thead><tbody>'
    + jobs.map(function(j){
      var cls = j.status === "done" ? "ok" : (j.status === "failed" ? "bad" : (j.status === "running" || j.status === "pending" ? "warn" : ""));
      return '<tr><td class="b">' + esc(jobName(j.action)) + '</td><td><span class="pill ' + cls + '">' + esc(cap(j.status)) + '</span></td>'
        + (brief ? '' : '<td class="small">' + esc(j.vps_name || "-") + '</td><td class="small">' + esc(j.node_name || "-") + '</td>')
        + '<td class="small muted" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(j.result || "") + '">' + esc(j.result || "-") + '</td>'
        + '<td class="small muted" title="' + esc(fmtTime(j.created)) + '">' + esc(ago(j.created)) + '</td></tr>';
    }).join("") + '</tbody></table></div>';
}

function jobRow(j){
  var bad = j.status === "failed", ok = j.status === "done";
  var ic = bad ? "ban" : (ok ? "check" : "refresh");
  var color = bad ? "var(--bad)" : (ok ? "var(--ok)" : "var(--gold)");
  return '<div class="jobrow"><div class="ic" style="color:' + color + '">' + icon(ic) + '</div>'
    + '<div class="grow"><b>' + esc(jobName(j.action)) + ' ' + esc(jobWord(j.status)) + '</b><span>' + esc([j.vps_name, j.node_name].filter(Boolean).join(" on ")) + (j.result ? (j.vps_name || j.node_name ? " - " : "") + esc(j.result) : "") + '</span></div>'
    + '<div class="small muted">' + esc(ago(j.created)) + '</div></div>';
}

/* ================= pages: user workspace ================= */
function pDashboard(){
  return Promise.all([api("GET", "/api/vps"), api("GET", "/api/nodes"), ensureOs(), api("GET", "/api/notice")]).then(function(r){
    var vps = r[0], nodes = r[1], os = r[2];
    S.nodes = nodes;
    setCrumbs([{t: "Workspace"}, {t: "Dashboard", cur: true}]);
    var quick = os.slice(0, 4).map(function(o){
      return '<a class="os" href="#/create" data-act="quick" data-os="' + esc(o.id) + '">' + badge(o, "sm")
        + '<span><b>' + esc(o.name) + '</b><small>' + esc(o.kinds.map(function(k){ return KIND_LABEL[k]; }).join(" / ")) + '</small></span></a>';
    }).join("");
    var nodeList = nodes.map(function(n){
      return '<div class="spread" style="padding:8px 0"><span class="b">' + esc(n.name) + '</span><span class="pill sm ' + (n.online ? "ok" : "bad") + '">' + (n.online ? "Online" : "Offline") + '</span></div>';
    }).join("");
    $("#view").innerHTML = noticeHtml(r[3]) + welcome(vps)
      + '<div class="grid3"><div class="panel flush">'
      + '<div class="panel-h"><h4>Your servers</h4>' + (vps.length ? '<div class="r"><a class="btn ghost sm" href="#/servers">View all ' + vps.length + '</a></div>' : '') + '</div>'
      + '<div style="padding-bottom:8px">' + (vps.length ? vps.slice(0, 6).map(srvRow).join("") : emptyState("server", "Your servers will be listed here with their live CPU and memory.")) + '</div></div>'
      + '<div class="stack">'
      + '<div class="panel">' + panelHead("layers", "Start with a system") + '<div class="stack" style="gap:10px">' + (quick || emptyState("box", "No operating systems enabled")) + '</div></div>'
      + '<div class="panel">' + panelHead("nodes", "Nodes") + (nodeList || emptyState("nodes", "No nodes available")) + '</div>'
      + '</div></div>';
  });
}

function srvCard(v){
  var busy = v.state === "creating", on = v.state === "running";
  var b = function(act, ic, title, tone, off){
    return '<button class="icon-btn ' + tone + '" data-act="vps" data-id="' + esc(v.id) + '" data-do="' + act + '" title="' + title + '" aria-label="' + title + " " + esc(v.name) + '" type="button"' + (off ? " disabled" : "") + '>' + icon(ic) + '</button>';
  };
  return '<article class="srv"><div class="srv-t">' + badgeName(v.os, "") + '<div class="grow"><a class="n" href="#/servers/' + esc(v.id) + '">' + esc(v.name) + '</a><div class="small muted">' + esc(v.os) + '</div></div>' + kindTag(v.kind) + '</div>'
    + '<div class="spread">' + (v.suspended ? '<span class="pill bad">Suspended</span>' : (v.note === "deleting" ? '<span class="pill warn">Deleting</span>' : statePill(v.state))) + '<span class="small muted">' + esc(v.vcpu) + ' vCPU, ' + gb(v.ram_mb) + ', ' + esc(v.disk_gb) + ' GB disk</span></div>'
    + miniBars(v, true)
    + '<div class="srv-ip"><span>' + (v.ip ? esc(v.ip) : '<span class="dim">No IPv4 address</span>') + '</span><span class="row" style="gap:8px;flex-wrap:nowrap">' + expiryPill(v) + (v.ip ? '<button class="icon-btn" type="button" data-copy="' + esc(v.ip) + '" title="Copy address" aria-label="Copy address">' + icon("copy") + '</button>' : '') + '</span></div>'
    + '<div class="srv-b"><span class="row" style="gap:7px;flex-wrap:nowrap">' + (on ? b("stop", "stop", "Stop", "warn", busy) : b("start", "start", "Start", "go", busy || locked(v))) + b("restart", "restart", "Restart", "", busy || !on || locked(v))
    + '<a class="icon-btn" href="#/servers/' + esc(v.id) + '/console" title="Console" aria-label="Console of ' + esc(v.name) + '">' + icon("terminal") + '</a></span>'
    + '<a class="btn sm" href="#/servers/' + esc(v.id) + '">Manage</a></div></article>';
}

function pServers(){
  return api("GET", "/api/vps").then(function(rows){
    setCrumbs([{t: "Workspace"}, {t: "My servers", cur: true}]);
    var f = S.f.mine || {};
    $("#view").innerHTML = pageHead("My servers", rows.length + (rows.length === 1 ? " server" : " servers") + " on your account", '<a class="btn" href="#/create">' + icon("plus", "sm") + 'New server</a>')
      + '<div class="find"><div><input type="search" data-filter="q" data-key="mine" aria-label="Search servers" placeholder="Search by name, system or IPv4" value="' + esc(f.q || "") + '"></div><div class="filters" id="bar-mine"></div></div>'
      + '<div id="list-mine"></div>';
    registerList("mine", {
      rows: rows, filter: vpsFilter,
      bar: function(f, all){ return stateChips("mine", all, f); },
      table: function(list){
        if(!list.length){
          return '<div class="panel">' + (rows.length ? emptyState("search", "No servers match. Clear the search or choose All.") : emptyState("server", "You have no servers yet.", '<a class="btn" style="margin-top:10px" href="#/create">' + icon("plus", "sm") + 'Create your first server</a>')) + '</div>';
        }
        return '<div class="srv-grid">' + list.map(srvCard).join("") + '</div>';
      }
    });
  });
}

function pCreate(){
  return Promise.all([api("GET", "/api/nodes"), isAdmin() ? api("GET", "/api/users") : Promise.resolve([]), api("GET", "/api/os"), api("GET", "/api/plans"), api("GET", "/api/public")]).then(function(r){
    S.plans = r[3];
    S.pub = Object.assign(S.pub || {}, r[4]);
    var nodes = r[0], users = r[1];
    S.os = r[2];
    S.nodes = nodes;
    var C = S.create;
    var online = nodes.filter(function(n){ return n.online; });
    if(!C.node || !online.some(function(n){ return n.id === C.node; })){ C.node = online.length ? online[0].id : ""; }
    setCrumbs([{t: "Workspace"}, {t: "Create server", cur: true}]);
    var ownerSel = "";
    if(isAdmin()){
      ownerSel = '<div class="field" style="margin:0"><label class="lbl" for="c-owner">Account owner</label><select id="c-owner">'
        + '<option value="' + esc(S.me.id) + '"' + (!C.owner || C.owner === S.me.id ? " selected" : "") + '>Myself (' + esc(S.me.username) + ')</option>'
        + users.filter(function(u){ return u.id !== S.me.id; }).map(function(u){
          return '<option value="' + esc(u.id) + '"' + (C.owner === u.id ? " selected" : "") + '>' + esc(u.username) + ' (' + esc(u.role) + ')</option>';
        }).join("") + '</select></div>';
    }
    $("#view").innerHTML = pageHead("Create a server", "Pick a type, an operating system and a size. A free IPv4 address is assigned automatically.", "")
      + '<form data-form="create" class="grid3" style="align-items:start">'
      + '<div class="stack">'
      +   '<div class="panel">' + panelHead("layers", "Server type") + '<div id="type-seg"></div></div>'
      +   '<div class="panel">' + panelHead("box", "Operating system", '<span class="small muted" id="os-count"></span>') + '<div class="os-grid" id="os-grid"></div></div>'
      +   '<div class="panel">' + panelHead("cpu", "Size") + '<div id="sizes"></div></div>'
      + '</div>'
      + '<div class="panel" style="position:sticky;top:84px">' + panelHead("settings", "Details")
      +   '<div class="stack" style="gap:14px">'
      +     '<div class="field" style="margin:0"><label class="lbl" for="c-name">Server name</label><input id="c-name" type="text" maxlength="31" placeholder="my-server" autocomplete="off" value="' + esc(C.name || "") + '" required><div class="hint">Lowercase letters, digits and dashes. Starts with a letter. Max 31 characters.</div></div>'
      +     '<div class="field" style="margin:0"><label class="lbl" for="c-node">Node</label><select id="c-node">'
      +       (online.length ? online.map(function(n){ return '<option value="' + esc(n.id) + '"' + (n.id === C.node ? " selected" : "") + '>' + esc(n.name) + ' (' + (n.kind === "local" ? "local" : "agent") + ')</option>'; }).join("") : '<option value="">No node is online</option>')
      +     '</select></div>'
      +     ownerSel
      +     validityField(C)
      +     '<div id="summary"></div>'
      +     '<button class="btn block lg" type="submit" id="btn-create"' + (online.length ? "" : " disabled") + '>' + icon("up", "sm") + 'Create server</button>'
      +     '<div class="note info">' + icon("info") + '<span>The root password is shown once after creation and is always available from the server Overview page.</span></div>'
      +   '</div></div>'
      + '</form>';
    drawType();
    drawSizes();
    drawSummary();
  });
}

var VALID_CHOICES = [[7, "7 days"], [30, "30 days"], [90, "3 months"], [180, "6 months"], [365, "1 year"]];

function validityField(C){
  return '<div class="field" style="margin:0"><label class="lbl">Validity</label>'
    + '<div class="row" style="gap:6px;flex-wrap:wrap" id="days-seg">'
    + VALID_CHOICES.map(function(c){
        return '<button type="button" class="chip' + (Number(C.days) === c[0] ? " on" : "") + '" data-act="days" data-days="' + c[0] + '">' + esc(c[1]) + '</button>';
      }).join("")
    + '</div><div class="hint">The server runs for this long. When the time ends, the panel stops it. An administrator can extend it.</div></div>';
}

function drawType(){
  var C = S.create;
  var node = (S.nodes || []).filter(function(n){ return n.id === C.node; })[0];
  var caps = (node && node.stats) || {};
  var kinds = [["kvm", "KVM virtual machine", "server"], ["lxc", "LXC container", "box"], ["docker", "BDS (Docker)", "cube"]].filter(function(t){
    return caps[t[0]] !== false && (t[0] !== "lxc" || isAdmin() || S.pub.lxc_customers);
  });
  if(kinds.length && !kinds.some(function(t){ return t[0] === C.kind; })){ C.kind = kinds[0][0]; }
  $("#type-seg").innerHTML = '<div class="seg">' + kinds.map(function(t){
    return '<button type="button" data-act="kind" data-k="' + t[0] + '" class="' + (C.kind === t[0] ? "on" : "") + '">' + icon(t[2]) + esc(t[1]) + '</button>';
  }).join("") + '</div>';
  drawOs();
}

function drawOs(){
  var C = S.create;
  var list = (S.os || []).filter(function(o){ return o.kinds.indexOf(C.kind) >= 0; });
  if(C.os && !list.some(function(o){ return o.id === C.os; })){ C.os = ""; }
  if(!C.os && list.length){ C.os = list[0].id; }
  $("#os-grid").innerHTML = list.map(function(o){
    return '<button type="button" class="os ' + (C.os === o.id ? "on" : "") + '" data-act="os" data-id="' + esc(o.id) + '">' + badge(o, "")
      + '<span><b>' + esc(o.name) + '</b><small>' + esc(o.kinds.map(function(k){ return KIND_LABEL[k]; }).join(" / ")) + '</small></span></button>';
  }).join("") || emptyState("box", "No operating system is available for this type");
  $("#os-count").textContent = list.length + " available";
  drawSummary();
}

function drawSummary(){
  var C = S.create;
  var o = (S.os || []).filter(function(x){ return x.id === C.os; })[0];
  var box = $("#summary");
  if(!box){ return; }
  box.innerHTML = '<div class="summary">' + (o ? badge(o, "lg") : '<span class="os-badge lg" style="--c:#334155">?</span>')
    + '<div style="min-width:0"><div class="t">' + esc(o ? o.name : "Choose an operating system") + '</div>'
    + '<div class="small muted" style="margin-top:3px">' + esc(KIND_LABEL[C.kind] || "") + ', ' + esc(C.cpu) + ' vCPU, ' + esc(C.ram) + ' MB memory, ' + esc(C.disk) + ' GB disk, ' + esc(C.days || 30) + ' days</div></div></div>';
}

/* ================= server page (My servers) ================= */
var SERVER_TABS = [
  ["overview", "Overview", "grid"], ["console", "Console", "terminal"], ["network", "Network", "globe"],
  ["plan", "Plan", "cpu"], ["maintenance", "Maintenance", "settings"], ["reinstall", "Reinstall", "refresh"],
  ["activity", "Activity", "activity"]
];

function goTab(id, tab){
  go("#/servers/" + encodeURIComponent(id) + (tab && tab !== "overview" ? "/" + tab : ""));
}

function pkgName(v){
  var o = String(v.os || "");
  if(/alpine/i.test(o)){ return "apk"; }
  if(/alma|rocky/i.test(o)){ return "dnf"; }
  return "apt";
}

function pServer(id, tab){
  return Promise.all([api("GET", "/api/vps/" + encodeURIComponent(id)), ensureOs()]).then(function(res){
    var v = res[0];
    S.server = v;
    S.tab = tab || "overview";
    setCrumbs([{t: "Workspace"}, {t: "My servers", href: "#/servers"}, {t: v.name, cur: true}]);
    var bar = '<div class="tabbar">' + SERVER_TABS.map(function(t){
      return '<a href="#/servers/' + esc(v.id) + '/' + t[0] + '" class="' + (S.tab === t[0] ? "on" : "") + '">' + icon(t[2]) + esc(t[1]) + '</a>';
    }).join("") + '</div>';
    var busy = v.state === "creating";
    var on = v.state === "running";
    var power = '<details class="pmenu"><summary class="btn ghost">' + icon("power", "sm") + 'Power</summary><div class="pmenu-list">'
      + '<button class="pm-item go" type="button" data-act="vps" data-id="' + esc(v.id) + '" data-do="start"' + (busy || on || locked(v) ? " disabled" : "") + '>' + icon("start", "sm") + 'Start</button>'
      + '<button class="pm-item" type="button" data-act="vps" data-id="' + esc(v.id) + '" data-do="restart"' + (busy || !on || locked(v) ? " disabled" : "") + '>' + icon("restart", "sm") + 'Restart</button>'
      + '<button class="pm-item warn" type="button" data-act="vps" data-id="' + esc(v.id) + '" data-do="stop"' + (busy || !on ? " disabled" : "") + '>' + icon("stop", "sm") + 'Stop</button>'
      + '<button class="pm-item bad" type="button" data-act="vps" data-id="' + esc(v.id) + '" data-do="kill"' + (busy || !on ? " disabled" : "") + '>' + icon("zap", "sm") + 'Force power off</button>'
      + '</div></details>';
    var head = '<div class="srv-hero"><div class="hero-h">' + badgeName(v.os, "lg")
      + '<div><h1>' + esc(v.name) + '</h1><div class="row muted" style="margin-top:8px;gap:6px 14px">' + kindTag(v.kind)
      + '<span>' + esc(v.os) + '</span><span>' + esc(v.node_name || "-") + '</span><span>Created ' + esc(ago(v.created)) + '</span></div></div></div>'
      + '<div class="hero-acts" style="align-items:center">' + expiryPill(v) + (v.suspended ? '<span class="pill bad">Suspended</span>' : statePill(v.state)) + power
      + (isAdmin() ? '<button class="btn ghost" type="button" data-act="suspend" data-id="' + esc(v.id) + '" data-name="' + esc(v.name) + '" data-on="' + (v.suspended ? "0" : "1") + '">' + icon(v.suspended ? "check" : "ban", "sm") + (v.suspended ? "Lift suspension" : "Suspend") + '</button>' : '')
      + '<button class="btn danger" type="button" data-act="del" data-id="' + esc(v.id) + '" data-name="' + esc(v.name) + '"' + (!isAdmin() && v.suspended ? " disabled" : "") + '>' + icon("trash", "sm") + 'Delete</button>'
      + '</div></div>';
    var body;
    if(S.tab === "console"){ body = tabConsole(v); }
    else if(S.tab === "network"){ body = tabNetwork(v); }
    else if(S.tab === "plan"){ body = tabPlan(v); }
    else if(S.tab === "maintenance"){ body = tabMaintenance(v); }
    else if(S.tab === "reinstall"){ body = tabReinstall(v); }
    else if(S.tab === "activity"){ body = tabActivity(v); }
    else { body = tabOverview(v); }
    if($("#view .pmenu[open]") && S.shown === v.id){ return; }   // a menu was opened while this was loading
    S.shown = v.id;
    $("#view").innerHTML = head + bar + '<div id="tabbody">' + body + '</div>';
    if(S.tab === "console"){
      // the console keeps itself up to date (its own timer), so it is not re-rendered by refreshCurrent
      termBootSync(v);
      termStart(v.id);
      termPaint();
      return;
    }
    // while the overview shows a running job, refresh faster
    clearTimeout(S.fastT);
    var cj = v.console_job;
    if(cj && (cj.status === "pending" || cj.status === "running") && S.tab === "overview"){
      S.fastT = setTimeout(refreshCurrent, 2000);
    }
  }).catch(function(e){
    if(e && e.status === 404){
      $("#view").innerHTML = '<div class="panel">' + emptyState("alert", "This server does not exist or is not on your account.", '<div style="margin-top:14px"><a class="btn ghost" href="#/servers">Back to my servers</a></div>') + '</div>';
      return;
    }
    throw e;
  });
}

function kvRow(label, html){
  return '<div><span>' + esc(label) + '</span><span>' + html + '</span></div>';
}

function netmask(p){
  p = Number(p) || 0;
  var out = [];
  for(var i = 0; i < 4; i++){
    var bits = Math.max(0, Math.min(8, p - i * 8));
    out.push(256 - Math.pow(2, 8 - bits));
  }
  return out.join(".");
}

function fmtClock(t){
  var s = tsec(t);
  return s ? new Date(s * 1000).toLocaleTimeString() : "-";
}

function liveRam(v){
  var ns = v.node_stats || {};
  var tot = Number(ns.ram_total_mb) || 0;
  var used = Number(ns.ram_used_mb) || 0;
  var online = !!v.node_last_seen && (Date.now() / 1000 - tsec(v.node_last_seen)) < 90;
  return {tot: tot, used: used, free: Math.max(0, tot - used), p: pct(used, tot), online: online, ns: ns};
}

function ramTone(p){ return p > 85 ? "bad" : (p > 65 ? "warn" : "ok"); }

function ramBlock(v){
  var r = liveRam(v);
  if(!r.tot){
    return '<div class="note info">' + icon("info") + '<span>Waiting for the host to report memory. Live numbers appear after the first heartbeat.</span></div>';
  }
  var alloc = pct(Number(v.ram_mb) || 0, r.tot);
  return '<div class="livebar">'
    + '<div class="spread"><span class="muted">Host memory in use, live</span><span class="b">' + r.p + '%</span></div>'
    + '<div class="bar ' + ramTone(r.p) + '"><i style="width:' + r.p + '%"></i></div>'
    + '<div class="metric">'
    +   '<div><b>' + esc(r.used) + ' MB</b><span>Used</span></div>'
    +   '<div><b>' + esc(r.free) + ' MB</b><span>Free</span></div>'
    +   '<div><b>' + esc(r.tot) + ' MB</b><span>Total</span></div>'
    + '</div>'
    + '<div class="spread small muted" style="margin-top:16px"><span>This server is allocated</span><span>' + esc(v.ram_mb) + ' MB, ' + alloc + '% of host</span></div>'
    + '<div class="bar"><i style="width:' + alloc + '%" class="alloc"></i></div>'
    + '</div>';
}

function liveNums(v){
  var L = v.live || {};
  var off = v.state !== "running";
  var vcpu = Number(v.vcpu) || 1;
  var cpuP = (off || L.cpu_pct == null) ? null : Math.round(L.cpu_pct);
  var ramUsed = (off || L.ram_used_mb == null) ? null : Math.round(Number(L.ram_used_mb));
  var diskUsed = (off || L.disk_used_gb == null) ? null : Number(L.disk_used_gb);
  return {
    off: off,
    cpuP: cpuP,
    cores: cpuP == null ? null : Math.round(cpuP * vcpu) / 100,
    ramUsed: ramUsed,
    ramP: ramUsed == null ? null : pct(ramUsed, Number(v.ram_mb) || 0),
    diskUsed: diskUsed,
    diskP: diskUsed == null ? null : pct(diskUsed, Number(v.disk_gb) || 0)
  };
}

function daysLeft(v){
  var e = Number(v.expires_at) || 0;
  return e ? Math.ceil((e - Date.now() / 1000) / 86400) : null;
}

function untilText(v){
  var e = Number(v.expires_at) || 0;
  return e ? fmtDay(e) : "No end date";
}

function expiryPill(v){
  var d = daysLeft(v);
  if(d === null){ return '<span class="pill sm">No end date</span>'; }
  if(d <= 0){ return '<span class="pill bad sm">Validity ended</span>'; }
  return '<span class="pill ' + (d <= 3 ? "warn" : "ok") + ' sm">' + d + (d === 1 ? " day" : " days") + " left</span>";
}

function ipCard(v){
  var ip = v.ip_info || {}, order = (S.pub && S.pub.ipv4_order_url) || "";
  return '<div class="ip-card' + (ip.ip ? "" : " none") + '"><span class="ip-tag">' + icon("globe", "sm") + 'Dedicated IPv4</span>'
    + '<div class="ip-addr">' + (ip.ip ? esc(ip.ip) : '<span class="dim">No address yet</span>') + '</div>'
    + '<div class="small">' + (ip.ip ? "Only this server uses it" : "Ask for an address to reach this server directly") + '</div>'
    + '<div class="row" style="gap:8px">'
    + (ip.ip ? '<button class="btn ink sm" type="button" data-copy="' + esc(ip.ip) + '">' + icon("copy", "sm") + 'Copy IP</button>' : '')
    + (order ? '<a class="btn ' + (ip.ip ? "glass" : "") + ' sm" href="' + esc(order) + '" target="_blank" rel="noopener">Order another</a>' : (isAdmin() ? '<a class="btn ' + (ip.ip ? "glass" : "ghost") + ' sm" href="#/admin/settings">Set order link</a>' : ''))
    + '</div></div>';
}

function tabOverview(v){
  var r = liveRam(v), ns = v.node_stats || {}, jobs = v.jobs || [], ip = v.ip_info && v.ip_info.ip, dl = daysLeft(v);
  var note = v.suspended ? '<div class="note bad" style="margin-bottom:18px">' + icon("ban") + '<span>' + (isAdmin() ? "This server is suspended. Its owner cannot start or use it." : 'This server is suspended. Your data is kept. <a href="#/support" style="color:inherit">Write to support</a> to use it again.') + '</span></div>'
    : v.state === "error"
    ? '<div class="note bad" style="margin-bottom:18px">' + icon("alert") + '<span>' + esc(v.note || "The last operation failed. Open the Activity tab for details.") + '</span></div>'
    : (v.state === "creating" ? '<div class="note info" style="margin-bottom:18px">' + icon("refresh") + '<span>' + esc(v.note || "Your server is being built. Follow every step in the Console tab.") + '</span></div>' : "");
  if(!v.suspended && ended(v)){
    note = '<div class="note bad" style="margin-bottom:18px">' + icon("alert") + '<span>The validity of this server ended on ' + esc(fmtDay(v.expires_at)) + (isAdmin() ? '. Extend it from the Plan tab.' : '. <a href="#/support">Ask support</a> to extend it.') + '</span></div>' + note;
  } else if(v.note && v.state !== "error" && v.state !== "creating"){
    note += '<div class="note" style="margin-bottom:18px">' + icon("info") + '<span>' + esc(v.note) + '</span></div>';
  }
  var fact = function(k, h){ return '<div><dt>' + k + '</dt><dd>' + h + '</dd></div>'; };
  var cred = function(k, val, btns){ return '<div class="cred"><span>' + k + '</span><b>' + val + '</b>' + btns + '</div>'; };
  var copy = function(t, name){ return '<button class="icon-btn" type="button" data-copy="' + esc(t) + '" title="Copy ' + name + '" aria-label="Copy ' + name + '">' + icon("copy") + '</button>'; };
  var login = '<div class="panel">' + panelHead("key", "Login details", '<a class="btn sm" href="#/servers/' + esc(v.id) + '/console">' + icon("terminal", "sm") + 'Open console</a>')
    + '<div class="creds">'
    + cred("Username", "root", copy("root", "username"))
    + cred("Password", "&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;&bull;",
        '<button class="icon-btn" type="button" data-act="pass" data-id="' + esc(v.id) + '" title="Show password" aria-label="Show password">' + icon("eye") + '</button><button class="icon-btn" type="button" data-act="pass-copy" data-id="' + esc(v.id) + '" title="Copy password" aria-label="Copy password">' + icon("copy") + '</button>')
    + (ip ? cred("SSH", esc("ssh root@" + ip), copy("ssh root@" + ip, "SSH command")) : "")
    + '</div></div>';
  var details = '<div class="panel">' + panelHead("server", "Server details") + '<dl class="facts2">'
    + fact("Operating system", esc(v.os)) + fact("Type", v.has_kvm ? "KVM virtual machine" : esc(KIND_LABEL[v.kind] || v.kind) + ", shared kernel")
    + fact("Valid until", esc(untilText(v)) + (dl == null ? "" : " (" + Math.max(0, dl) + (dl === 1 ? " day" : " days") + " left)")) + fact("Created", esc(fmtTime(v.created)))
    + fact("Node", esc(v.node_name || "-")) + fact("Server ID", '<span class="mono small">' + esc(v.id) + '</span>')
    + (isAdmin() ? fact("Owner", esc(v.owner_name || "-")) + fact("Node load", esc(ns.load != null ? ns.load : "-") + " on " + esc(ns.cpus != null ? ns.cpus : "-") + " cores") : "")
    + '</dl></div>';
  var memory = '<div class="panel">' + panelHead("memory", "Host memory", '<span class="pill ' + (r.online ? "ok" : "bad") + ' sm">' + (r.online ? "Live" : "Offline") + '</span>') + ramBlock(v) + '</div>';
  var act = '<div class="panel">' + panelHead("clock", "Latest activity", jobs.length > 5 ? '<a class="btn ghost sm" href="#/servers/' + esc(v.id) + '/activity">View all</a>' : "")
    + (jobs.length ? jobs.slice(0, 5).map(jobRow).join("") : '<div class="muted">Nothing has happened on this server yet.</div>') + '</div>';
  return note + usageCards(v) + '<div class="grid2"><div class="stack">' + login + details + '</div><div class="stack">' + act + memory + '</div></div>';
}

function consoleClass(line){
  if(/^[$>] /.test(line)){ return "cmd"; }
  if(/error|fail|fatal|denied|not installed|timed out|refused|not supported/i.test(line)){ return "bad"; }
  if(/\bdone\b|success|complete|finished|created|started|\bok\b/i.test(line)){ return "ok"; }
  return "";
}

/* ---------- console: one terminal per server (install output, root login, shell) ---------- */
function termState(id){
  var T = S.term || (S.term = {});
  return T[id] || (T[id] = {user: "root", authed: false, step: "", lines: [], boot: null,
    hist: [], hi: null, lastHtml: ""});
}

function termBootSync(v){
  var T = termState(v.id);
  var job = (v.jobs || []).filter(function(j){ return j.action === "create" || j.action === "reinstall"; })[0];
  if(!job){ T.boot = null; return; }
  if(!T.boot || T.boot.jid !== job.id){
    T.boot = {jid: job.id, st: job.status, out: "", title: cap(job.action) + " install"};
  } else {
    T.boot.st = job.status;
  }
}

function termMode(v, T){
  var bootBusy = !!(T.boot && (T.boot.st === "pending" || T.boot.st === "running"));
  if(v.state === "creating" || bootBusy){ T.authed = false; T.step = ""; return "wait"; }
  if(v.state === "error"){ T.authed = false; T.step = ""; return "err"; }
  if(v.state !== "running"){ T.authed = false; T.step = ""; return "off"; }
  if(!T.authed){ return T.step === "pass" ? "pass" : "user"; }
  return "shell";
}

function termPollJob(id, e){
  return api("GET", "/api/vps/" + encodeURIComponent(id) + "/jobs/" + encodeURIComponent(e.jid) + "/log").then(function(r){
    var was = e.st;
    e.st = r.status;
    e.out = r.log || "";
    if(was !== e.st && (e.st === "done" || e.st === "failed")){ S.termForce = true; }
  }).catch(function(){});
}

function termTick(){
  var id = S.termId;
  if(!id || !S.route || S.route.k !== "servers" || S.tab !== "console" || S.termBusy){ return; }
  S.termBusy = true;
  S.termN = (S.termN || 0) + 1;
  var T = termState(id), work = [];
  if(S.termN % 2 === 0 || S.termForce){
    S.termForce = false;
    work.push(api("GET", "/api/vps/" + encodeURIComponent(id)).then(function(v){
      if(S.termId !== id){ return; }
      var was = S.server && S.server.id === v.id ? S.server.state : v.state;
      S.server = v;
      termBootSync(v);
      // the header, power menu and package buttons depend on the state, so draw the page again when it changes
      if(was !== v.state && !topModal()){ return pServer(id, "console"); }
    }).catch(function(){}));
  }
  if(T.boot && (T.boot.st === "pending" || T.boot.st === "running")){ work.push(termPollJob(id, T.boot)); }
  T.lines.forEach(function(e){
    if(e.k === "job" && e.jid && (e.st === "pending" || e.st === "running")){ work.push(termPollJob(id, e)); }
  });
  Promise.all(work).then(function(){ S.termBusy = false; termPaint(); }, function(){ S.termBusy = false; });
}

function termStart(id){
  clearInterval(S.termT);
  S.termId = id;
  S.termBusy = false;
  S.termN = 0;
  termState(id).lastHtml = "";
  S.termT = setInterval(termTick, 1000);
  termTick();
}

function termLines(txt){
  txt = String(txt || "").replace(/\s+$/, "");
  if(!txt){ return ""; }
  return txt.split("\n").map(function(line){
    return '<div class="con-raw ' + consoleClass(line) + '">' + (esc(line) || " ") + '</div>';
  }).join("");
}

function termOutHtml(v, T){
  var h = "";
  if(T.boot){
    h += '<div class="con-sep"><span>' + esc(T.boot.title) + ' output</span><b>' + esc(cap(T.boot.st || "pending")) + '</b></div>';
    var bootEmpty = (T.boot.st === "done" || T.boot.st === "failed")
      ? "No install log was stored for this server. It was built before the console log existed."
      : "Waiting for the panel to start the build\u2026";
    h += termLines(T.boot.out) || '<div class="con-raw dim">' + esc(bootEmpty) + '</div>';
  }
  T.lines.forEach(function(e){
    if(e.k === "prompt"){ h += '<div class="con-raw prompt">' + esc(e.text) + '</div>'; }
    else if(e.k === "sys"){ h += '<div class="con-raw sys' + (e.bad ? " bad" : "") + '">' + esc(e.text) + '</div>'; }
    else if(e.k === "job"){
      var running = e.st === "pending" || e.st === "running";
      h += termLines(e.out) || (running ? '<div class="con-raw dim">running&hellip;</div>' : "");
    }
  });
  return h || '<div class="con-empty">Nothing here yet. Log in below to run commands.</div>';
}

function termInHtml(v, T, mode){
  var ps = function(t){ return '<span class="term-ps">' + esc(t) + '</span>'; };
  if(mode === "wait"){
    return '<span class="term-wait">' + icon("refresh", "sm") + 'Installing. The login prompt appears when the install finishes.</span><span class="con-cursor"></span>';
  }
  if(mode === "err"){
    return '<span class="muted">The install did not finish. Read the output above, then reinstall from the Reinstall tab.</span>';
  }
  if(mode === "off"){
    return '<span class="muted">' + (v.suspended ? "This server is suspended. Contact support." : (ended(v) ? "The validity of this server has ended." : "The server is off. Start it from the Power menu to log in.")) + '</span>';
  }
  if(mode === "user"){
    return ps(v.name + " login:") + '<input class="term-input" data-term="user" value="root" autocomplete="username" spellcheck="false" aria-label="Username">';
  }
  if(mode === "pass"){
    return ps("Password:") + '<input class="term-input" type="password" data-term="pass" autocomplete="current-password" aria-label="Password">';
  }
  return ps("root@" + v.name + ":~#") + '<input class="term-input" data-term="cmd" autocomplete="off" spellcheck="false" aria-label="Command">'
    + '<span class="muted small">exit to log out</span>';
}

function termPaint(){
  var id = S.termId, v = S.server;
  var out = $("#term-out"), inEl = $("#term-in");
  if(!id || !v || v.id !== id || !out || !inEl || S.tab !== "console"){ return; }
  var T = termState(id);
  var mode = termMode(v, T);
  var h = termOutHtml(v, T);
  if(T.lastHtml !== h){
    var box = $("#con-body");
    var stick = box ? (box.scrollHeight - box.scrollTop - box.clientHeight < 60) : true;
    out.innerHTML = h;
    T.lastHtml = h;
    if(stick && box){ box.scrollTop = box.scrollHeight; }
  }
  if(inEl.getAttribute("data-mode") !== mode){
    inEl.setAttribute("data-mode", mode);
    inEl.innerHTML = termInHtml(v, T, mode);
    var inp = inEl.querySelector("[data-term]");
    if(inp){ inp.focus(); }
  }
}

function termEnter(el){
  var id = S.termId, v = S.server;
  if(!id || !v || v.id !== id){ return; }
  var T = termState(id), kind = el.getAttribute("data-term"), val = String(el.value || "");
  if(kind === "user"){
    T.user = val.trim() || "root";
    T.step = "pass";
    T.lines.push({k: "prompt", text: v.name + " login: " + T.user});
    termPaint();
    return;
  }
  if(kind === "pass"){
    api("POST", "/api/vps/" + encodeURIComponent(id) + "/console-login", {username: T.user, password: val}).then(function(){
      T.authed = true;
      T.step = "";
      T.lines.push({k: "sys", text: "Welcome to " + (v.os || "Linux") + " on " + v.name + "."});
      T.lines.push({k: "sys", text: "Type a command and press Enter. Type exit to log out."});
      termPaint();
    }).catch(function(err){
      T.step = "user";
      T.lines.push({k: "sys", text: (err && err.message) || "Login incorrect", bad: true});
      termPaint();
    });
    return;
  }
  var cmd = val.trim();
  if(!cmd){ return; }
  el.value = "";
  T.hist.push(cmd);
  T.hi = null;
  var prompt = "root@" + v.name + ":~# " + cmd;
  if(cmd === "exit" || cmd === "logout"){
    T.lines.push({k: "prompt", text: prompt});
    T.lines.push({k: "sys", text: "logout"});
    T.authed = false;
    T.step = "";
    termPaint();
    return;
  }
  if(cmd === "clear"){ T.lines = []; termPaint(); return; }
  var entry = {k: "job", jid: null, st: "pending", out: ""};
  T.lines.push({k: "prompt", text: prompt});
  T.lines.push(entry);
  termPaint();
  api("POST", "/api/vps/" + encodeURIComponent(id) + "/exec", {cmd: cmd}).then(function(r){
    entry.jid = r.job;
  }).catch(function(err){
    entry.st = "failed";
    entry.out = (err && err.message) || "command failed";
    termPaint();
  });
}

function tabConsole(v){
  var running = v.state === "running";
  var pk = pkgName(v);
  var ip = v.ip_info && v.ip_info.ip;
  var tools = '<div class="con-tools">'
    + '<button class="btn sm" type="button" data-act="apt" data-id="' + esc(v.id) + '" data-mode="update"' + (running ? "" : " disabled") + '>' + icon("refresh", "sm") + (pk === "apt" ? "APT update" : pk.toUpperCase() + " update") + '</button>'
    + '<button class="btn sm go" type="button" data-act="apt" data-id="' + esc(v.id) + '" data-mode="upgrade"' + (running ? "" : " disabled") + '>' + icon("start", "sm") + (pk === "apt" ? "APT upgrade" : pk.toUpperCase() + " upgrade") + '</button>'
    + '<button class="btn sm warn" type="button" data-act="passwd" data-id="' + esc(v.id) + '"' + (running ? "" : " disabled") + '>' + icon("key", "sm") + 'Reset root password</button>'
    + '<span class="grow"></span>'
    + '<button class="btn ghost sm" type="button" data-act="term-clear">' + icon("trash", "sm") + 'Clear</button>'
    + (ip ? '<button class="btn ghost sm" type="button" data-copy="' + esc("ssh root@" + ip) + '">' + icon("copy", "sm") + 'Copy SSH</button>' : '')
    + '</div>';
  return tools
    + '<div class="con con-big">'
    +   '<div class="con-bar"><div class="con-dots"><i></i><i></i><i></i></div>'
    +   '<div class="con-title">' + esc("root@" + v.name + " : console") + '</div>'
    +   '<span class="pill sm ' + (running ? "ok" : "") + '">' + esc(cap(v.state)) + '</span></div>'
    +   '<div class="con-body" id="con-body"><div id="term-out"></div></div>'
    +   '<div class="con-foot" id="term-in"></div>'
    + '</div>';
}

function tabNetwork(v){
  var ip = v.ip_info || {};
  var assigned = !!ip.ip;
  var ns = v.node_stats || {};
  var sshCmd = assigned ? "ssh root@" + ip.ip : "";
  return '<div class="grid2">'
    + '<div class="stack">' + ipCard(v)
    +   '<div class="panel">' + panelHead("key", "Access")
    +     '<div class="kv">'
    +     kvRow("SSH command", sshCmd ? '<span class="mono">' + esc(sshCmd) + '</span> <button class="icon-btn" type="button" data-copy="' + esc(sshCmd) + '" aria-label="Copy SSH">' + icon("copy", "sm") + '</button>' : '<span class="dim">Needs a dedicated IPv4 first</span>')
    +     kvRow("Root password", '<button class="btn ghost sm" type="button" data-act="pass" data-id="' + esc(v.id) + '">' + icon("eye", "sm") + 'Reveal</button>')
    +     '</div></div>'
    + '</div>'
    + '<div class="panel">' + panelHead("server", "Network details")
    +   '<div class="kv">'
    +   kvRow("Address", '<span class="mono">' + esc(assigned ? ip.ip : "-") + '</span>')
    +   kvRow("Gateway", '<span class="mono">' + esc(assigned ? ip.gateway : "-") + '</span>')
    +   kvRow("Prefix", '<span class="mono">' + esc(assigned ? "/" + ip.prefix : "-") + '</span>')
    +   kvRow("Netmask", '<span class="mono">' + esc(assigned ? netmask(ip.prefix) : "-") + '</span>')
    +   kvRow("Node", esc(v.node_name || "-"))
    +   kvRow("Node hostname", esc(ns.hostname || "-"))
    +   '</div></div></div>';
}

function planNote(v){
  if(v.kind === "kvm"){ return "CPU and memory apply after the next start. To grow the disk, stop the server first. The disk can only grow."; }
  if(v.kind === "lxc"){ return "CPU and memory limits apply live. LXC disk size is recorded on the panel (the container shares the host disk)."; }
  return "CPU and memory limits apply live. BDS disk size is recorded on the panel (the container shares the host disk).";
}

function planField(id, label, val, min, max, step){
  return '<div class="field" style="margin:0"><label class="lbl" for="' + id + '">' + esc(label) + '</label>'
    + '<input id="' + id + '" type="number" min="' + min + '" max="' + max + '" step="' + step + '" value="' + esc(val) + '"></div>';
}

function tabPlan(v){
  var stats = '<div class="figs t3">'
    + statCard("vCPU", v.vcpu, "current", "cpu")
    + statCard("Memory", v.ram_mb + " MB", "current", "memory")
    + statCard("Disk", v.disk_gb + " GB", "can only grow", "disk")
    + '</div>';
  var validity = '<div class="panel" style="margin-top:16px">' + panelHead("clock", "Validity")
    + '<div class="spread" style="flex-wrap:wrap;gap:12px"><span>Ends <b>' + esc(untilText(v)) + '</b></span>' + expiryPill(v) + '</div>'
    + (isAdmin()
      ? '<div class="row" style="gap:10px;margin-top:16px;flex-wrap:wrap">'
        + '<input id="ex-days" type="number" min="1" max="3650" value="30" style="max-width:150px" aria-label="Days to add">'
        + '<span class="muted small">days to add</span>'
        + '<button class="btn" type="button" data-act="extend-go" data-id="' + esc(v.id) + '">' + icon("clock", "sm") + 'Extend validity</button></div>'
      : '<p class="muted small" style="margin:12px 0 0">Need more time? Contact support to extend this server.</p>')
    + '</div>';
  if(!isAdmin()){
    return '<div class="note info">' + icon("info") + '<span>Plan changes are handled by the Hero Cloud team. Contact support to upgrade this server.</span></div>'
      + '<div style="margin-top:16px">' + stats + '</div>' + validity;
  }
  return stats + validity
    + '<div class="panel" style="margin-top:16px">' + panelHead("cpu", "Change the plan")
    +   '<div class="specs">'
    +   planField("pl-cpu", "vCPU", v.vcpu, 1, 64, 1)
    +   planField("pl-ram", "Memory (MB)", v.ram_mb, 256, 1048576, 256)
    +   planField("pl-disk", "Disk (GB)", v.disk_gb, v.disk_gb, 2000, 1)
    +   '</div>'
    +   '<div class="note info" style="margin-top:14px">' + icon("info") + '<span>' + esc(planNote(v)) + '</span></div>'
    +   '<div class="spread" style="margin-top:18px;flex-wrap:wrap;gap:12px">'
    +     '<span id="pl-preview" class="muted">Current: ' + esc(v.vcpu) + ' vCPU, ' + esc(v.ram_mb) + ' MB, ' + esc(v.disk_gb) + ' GB</span>'
    +     '<button class="btn lg" type="button" data-act="plan-go" data-id="' + esc(v.id) + '">' + icon("check", "sm") + 'Apply new plan</button>'
    +   '</div>'
    + '</div>';
}

function planPreview(){
  var v = S.server, el = $("#pl-preview");
  if(!v || !el){ return; }
  var c = Number($("#pl-cpu").value), r = Number($("#pl-ram").value), d = Number($("#pl-disk").value);
  var same = c === Number(v.vcpu) && r === Number(v.ram_mb) && d === Number(v.disk_gb);
  var bad = d < Number(v.disk_gb) || c < 1 || r < 256;
  el.className = bad ? "bad" : "muted";
  el.textContent = bad
    ? "Disk can only grow, and CPU and memory must be at least 1 and 256 MB"
    : (same ? "No change yet" : "New plan: " + c + " vCPU \u00b7 " + r + " MB \u00b7 " + d + " GB (now " + v.vcpu + ", " + v.ram_mb + ", " + v.disk_gb + ")");
}

function tabMaintenance(v){
  var running = v.state === "running";
  var pk = pkgName(v);
  var gate = running ? "" : '<div class="note warn">' + icon("alert") + '<span>Start the server to run package updates or change the root password.</span></div>';
  var dis = running ? "" : " disabled";
  return gate
    + '<div class="grid2" style="margin-top:' + (running ? "0" : "14px") + '">'
    +   '<div class="panel">' + panelHead("refresh", "Package updates", '<span class="pill sm">' + pk + '</span>')
    +     '<p class="muted small" style="margin:0 0 14px">Runs inside the server. Every line streams to the Console. The update button refreshes the package list; the upgrade button installs the newest versions.</p>'
    +     '<div class="row" style="gap:10px;flex-wrap:wrap">'
    +     '<button class="btn" type="button" data-act="apt" data-id="' + esc(v.id) + '" data-mode="update"' + dis + '>' + icon("refresh", "sm") + 'Update package list</button>'
    +     '<button class="btn go" type="button" data-act="apt" data-id="' + esc(v.id) + '" data-mode="upgrade"' + dis + '>' + icon("start", "sm") + 'Upgrade packages</button>'
    +     '</div></div>'
    +   '<div class="panel">' + panelHead("key", "Root password")
    +     '<p class="muted small" style="margin:0 0 14px">Generates a new strong password and sets it on the server. The old password stops working when the change finishes. The new one is shown once.</p>'
    +     '<button class="btn warn" type="button" data-act="passwd" data-id="' + esc(v.id) + '"' + dis + '>' + icon("key", "sm") + 'Reset root password</button>'
    +   '</div>'
    + '</div>'
    + '<div class="grid2" style="margin-top:16px">'
    +   '<div class="panel">' + panelHead("terminal", "Live console")
    +     '<p class="muted small" style="margin:0 0 14px">Every install, update and password step shows up here, line by line.</p>'
    +     '<a class="btn ghost" href="#/servers/' + esc(v.id) + '/console">' + icon("terminal", "sm") + 'Open console</a></div>'
    +   '<div class="panel">' + panelHead("globe", "Access")
    +     '<p class="muted small" style="margin:0 0 14px">' + (v.ip ? "Dedicated IPv4 " + esc(v.ip) : "No dedicated IPv4 yet") + '</p>'
    +     (v.ip ? '<button class="btn ghost" type="button" data-copy="ssh root@' + esc(v.ip) + '">' + icon("copy", "sm") + 'Copy SSH command</button>' : '')
    +   '</div>'
    + '</div>';
}

function tabReinstall(v){
  var list = (S.os || []).filter(function(o){ return o.kinds.indexOf(v.kind) >= 0; });
  if(S.reOs && !list.some(function(o){ return o.id === S.reOs; })){ S.reOs = ""; }
  return '<div class="note bad">' + icon("alert") + '<span>Reinstalling erases everything on this server, including files, databases and the current root password. Back up first.</span></div>'
    + '<div class="panel" style="margin-top:14px">' + panelHead("layers", "Choose an operating system", '<span class="small muted">' + list.length + ' available for ' + esc(KIND_LABEL[v.kind]) + '</span>')
    +   '<div class="os-grid">' + list.map(function(o){
          return '<button type="button" class="os ' + (S.reOs === o.id ? "on" : "") + '" data-act="re-os" data-id="' + esc(o.id) + '">' + badge(o, "")
            + '<span><b>' + esc(o.name) + '</b><small>' + esc(o.kinds.map(function(k){ return KIND_LABEL[k]; }).join(" / ")) + '</small></span></button>';
        }).join("") + '</div>'
    +   '<div class="grid2" style="margin-top:18px;align-items:end">'
    +     '<div class="field" style="margin:0"><label class="lbl" for="re-confirm">Type <code>' + esc(v.name) + '</code> to confirm</label><input id="re-confirm" type="text" autocomplete="off" placeholder="' + esc(v.name) + '"></div>'
    +     '<div><button class="btn danger lg block" type="button" id="re-go" data-act="re-go" data-id="' + esc(v.id) + '" disabled>' + icon("refresh", "sm") + 'Reinstall server</button></div>'
    +   '</div></div>';
}

function tabActivity(v){
  var jobs = v.jobs || [];
  if(!jobs.length){ return '<div class="panel">' + panelHead("activity", "Activity for " + v.name) + emptyState("jobs", "No activity yet") + '</div>'; }
  var rows = jobs.map(function(j){
    var cls = j.status === "done" ? "ok" : (j.status === "failed" ? "bad" : (j.status === "running" || j.status === "pending" ? "warn" : ""));
    return '<tr><td class="b">' + esc(jobName(j.action)) + '</td>'
      + '<td><span class="pill ' + cls + '">' + esc(cap(j.status)) + '</span></td>'
      + '<td class="small muted" title="' + esc(fmtTime(j.created)) + '">' + esc(ago(j.created)) + '</td>'
      + '<td class="small" style="max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="' + esc(j.result || "") + '">' + esc((j.result || "-").slice(0, 200)) + '</td>'
      + '<td style="text-align:right"><button class="btn ghost sm" type="button" data-act="job-log" data-id="' + esc(v.id) + '" data-job="' + esc(j.id) + '">' + icon("logs", "sm") + 'Output</button></td></tr>';
  }).join("");
  return '<div class="panel flush" style="margin-top:0">' + panelHead("activity", "Activity for " + v.name)
    + '<div class="tbl"><table><thead><tr><th>Action</th><th>Status</th><th>When</th><th>Result</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div></div>';
}

function pAccount(){
  return Promise.all([api("GET", "/api/me"), api("GET", "/api/account/sessions")]).then(function(r){
    var me = r[0], sess = r[1];
    S.me = Object.assign(S.me || {}, me);
    setCrumbs([{t: "Workspace"}, {t: "Account", cur: true}]);
    var rows = sess.map(function(s){
      return '<tr><td><div class="b">' + esc(uaName(s.ua)) + '</div><div class="small muted mono">' + esc(s.ip) + '</div></td>'
        + '<td class="small muted">' + esc(fmtTime(s.created)) + '</td>'
        + '<td class="small muted">' + esc(ago(s.last)) + '</td>'
        + '<td>' + (s.current ? '<span class="pill ok">This device</span>' : '') + '</td>'
        + '<td class="acts">' + (s.current ? '' : '<button class="btn danger sm" type="button" data-act="sess-revoke" data-sid="' + esc(s.sid) + '">Sign out</button>') + '</td></tr>';
    }).join("");
    $("#view").innerHTML = pageHead("Account & security", "Profile, password and signed-in devices", "")
      + '<div class="grid2">'
      + '<div class="stack">'
      +   '<div class="panel">' + panelHead("user", "Profile")
      +     '<form data-form="profile" class="stack" style="gap:12px">'
      +       '<div class="field" style="margin:0"><label class="lbl" for="p-name">Full name</label><input id="p-name" type="text" maxlength="60" value="' + esc(me.name || "") + '"></div>'
      +       '<div class="field" style="margin:0"><label class="lbl" for="p-email">Email</label><input id="p-email" type="email" maxlength="120" value="' + esc(me.email || "") + '"></div>'
      +       '<div class="kv" style="margin-top:4px"><div><span>Username</span><span class="mono">' + esc(me.username) + '</span></div><div><span>Role</span><span class="pill ' + (me.role === "admin" ? "admin" : "user") + '">' + esc(cap(me.role)) + '</span></div><div><span>Member since</span><span>' + esc(fmtDay(me.created)) + '</span></div></div>'
      +       '<div><button class="btn" type="submit">Save profile</button></div>'
      +     '</form></div>'
      +   '<div class="panel">' + panelHead("lock", "Change password")
      +     '<form data-form="password" class="stack" style="gap:12px">'
      +       '<div class="field" style="margin:0"><label class="lbl" for="a-old">Current password</label><input id="a-old" type="password" autocomplete="current-password" required></div>'
      +       '<div class="field" style="margin:0"><label class="lbl" for="a-new">New password</label><input id="a-new" type="password" minlength="8" autocomplete="new-password" required><div class="hint">At least 8 characters.</div></div>'
      +       '<div class="field" style="margin:0"><label class="lbl" for="a-new2">Repeat new password</label><input id="a-new2" type="password" minlength="8" autocomplete="new-password" required></div>'
      +       '<div><button class="btn" type="submit">Update password</button></div>'
      +     '</form></div>'
      + '</div>'
      + '<div class="panel flush">' + '<div class="panel-h" style="padding:18px 18px 0"><span class="ico">' + icon("monitor") + '</span><h4>Signed-in devices</h4><div class="r"><button class="btn ghost sm" type="button" data-act="sess-others">Sign out other devices</button></div></div>'
      +   (sess.length ? '<div class="tbl" style="margin-top:10px"><table><thead><tr><th>Device</th><th>Signed in</th><th>Last active</th><th></th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : emptyState("monitor", "No active sessions"))
      + '</div></div>';
  });
}

/* ================= pages: administration ================= */
function pAdminOverview(){
  return Promise.all([api("GET", "/api/admin/stats"), api("GET", "/api/overview"), api("GET", "/api/nodes")]).then(function(r){
    var st = r[0], o = r[1], nodes = r[2];
    S.nodes = nodes;
    setCrumbs([{t: "Administration"}, {t: "Overview", cur: true}]);
    var states = st.vps_states || {};
    var jobs = st.jobs_24h || {};
    var jobTotal = Object.keys(jobs).reduce(function(a, k){ return a + jobs[k]; }, 0);
    var maxState = Math.max(1, st.vps_total);
    var stateRows = [["running", "Running", "ok"], ["stopped", "Stopped", ""], ["creating", "Building", "warn"], ["error", "Error", "bad"]].map(function(s){
      var c = states[s[0]] || 0;
      return '<div class="chart"><div class="r" style="grid-template-columns:110px minmax(0,1fr) 46px"><span>' + esc(s[1]) + '</span><div class="t"><i style="width:' + pct(c, maxState) + '%"></i></div><span class="n">' + c + '</span></div></div>';
    }).join("");
    var kindRows = ["kvm", "lxc", "docker"].map(function(k){
      var c = (st.vps_kinds || {})[k] || 0;
      return '<div class="r" style="grid-template-columns:110px minmax(0,1fr) 46px"><span>' + esc(KIND_LABEL[k]) + '</span><div class="t"><i style="width:' + pct(c, Math.max(1, st.vps_total)) + '%"></i></div><span class="n">' + c + '</span></div>';
    }).join("");
    var nodeRows = nodes.map(function(n){
      var s = n.stats || {};
      var ram = s.ram_total_mb ? pct(s.ram_used_mb, s.ram_total_mb) : 0;
      return '<div style="padding:10px 0;border-bottom:1px solid var(--line)"><div class="spread"><span style="display:flex;gap:9px;align-items:center"><i style="width:8px;height:8px;border-radius:50%;background:' + (n.online ? "var(--ok)" : "var(--bad)") + '"></i><b>' + esc(n.name) + '</b></span><span class="small muted">' + (n.online ? ram + "% RAM" : "offline") + '</span></div>' + (n.online ? bar(ram, ram > 85 ? "bad" : ram > 65 ? "warn" : "ok") : "") + '</div>';
    }).join("");
    $("#view").innerHTML = pageHead("Administration overview", "Accounts, servers, nodes and capacity across the whole platform",
        '<a class="btn ghost" href="#/admin/jobs">' + icon("jobs", "sm") + 'Jobs</a><a class="btn" href="#/admin/servers">' + icon("server", "sm") + 'All servers</a>')
      + '<div class="figs">'
      + statCard("Accounts", st.users, st.admins + (st.admins === 1 ? " administrator, " : " administrators, ") + st.suspended + " suspended", "users")
      + statCard("Servers", st.vps_total, (states.running || 0) + " running, " + (states.creating || 0) + " building", "server")
      + statCard("Nodes online", st.nodes_online + " / " + st.nodes_total, "Agents and the local host", "nodes")
      + statCard("IPv4 in use", st.ips_used + " / " + st.ips_total, (st.ips_total - st.ips_used) + (st.ips_total - st.ips_used === 1 ? " address free" : " addresses free"), "globe")
      + '</div>'
      + '<div class="figs" style="margin-top:16px">'
      + statCard("Jobs (24h)", jobTotal, (jobs.failed || 0) + " failed", "jobs")
      + statCard("Errors (24h)", st.errors_24h, "Warnings and errors in the log", "alert")
      + statCard("Tickets waiting", st.tickets_open, st.tickets_open ? "Customers need an answer" : "Everyone has an answer", "chat")
      + statCard("Suspended servers", st.vps_suspended, st.registration === "open" ? "Registration is open" : "Registration is closed", "ban")
      + '</div>'
      + '<div class="grid3" style="margin-top:18px"><div class="stack">'
      +   '<div class="panel">' + panelHead("clock", "Ending in the next 7 days") + ((st.expiring || []).length ? st.expiring.map(function(v){
            return '<div class="jobrow">' + badgeName(v.os, "sm") + '<div class="grow"><b>' + esc(v.name) + '</b><span>' + esc(v.owner_name || "no owner") + '</span></div>' + expiryPill(v) + '<a class="btn ghost sm" href="#/servers/' + esc(v.id) + '/plan">Extend</a></div>';
          }).join("") : '<div class="muted">No server ends this week.</div>') + '</div>'
      +   '<div class="panel">' + panelHead("server", "Servers by state") + '<div class="chart">' + stateRows + '</div></div>'
      +   '<div class="panel flush"><div class="panel-h" style="padding:18px 18px 0"><span class="ico">' + icon("activity") + '</span><h4>Recent activity</h4><div class="r"><a class="btn ghost sm" href="#/admin/jobs">All jobs</a></div></div><div style="padding:6px 18px 10px">'
      +     ((o.recent_jobs && o.recent_jobs.length) ? o.recent_jobs.map(jobRow).join("") : emptyState("jobs", "No activity yet")) + '</div></div>'
      + '</div><div class="stack">'
      +   '<div class="panel">' + panelHead("nodes", "Node health") + (nodeRows || emptyState("nodes", "No nodes registered")) + '</div>'
      +   '<div class="panel">' + panelHead("cube", "Server types") + '<div class="chart">' + kindRows + '</div></div>'
      + '</div></div>';
  });
}

function pUsers(){
  return api("GET", "/api/users").then(function(rows){
    setCrumbs([{t: "Administration"}, {t: "Users", cur: true}]);
    $("#view").innerHTML = pageHead("Users", rows.length + (rows.length === 1 ? " account" : " accounts") + " on the platform", '<button class="btn" type="button" data-act="user-add">' + icon("plus", "sm") + 'Add user</button><button class="btn ghost" type="button" data-act="csv-users">' + icon("logs", "sm") + 'Export CSV</button>')
      + '<div class="panel flush">' + listToolbar("users", "Search by name, username or email") + '<div id="list-users" style="padding-top:8px"></div></div>';
    registerList("users", {
      rows: rows,
      filter: function(u, f){
        if(f.state === "active" && u.status !== "active"){ return false; }
        if(f.state === "suspended" && u.status === "active"){ return false; }
        if(f.role && f.role !== "all" && u.role !== f.role){ return false; }
        if(f.q){
          var hay = [u.username, u.name, u.email].join(" ").toLowerCase();
          if(hay.indexOf(String(f.q).toLowerCase()) < 0){ return false; }
        }
        return true;
      },
      bar: function(f, all){
        return chip("users", "state", "all", "All", all.length, f) + chip("users", "state", "active", "Active", all.filter(function(u){ return u.status === "active"; }).length, f)
          + chip("users", "state", "suspended", "Suspended", all.filter(function(u){ return u.status !== "active"; }).length, f)
          + '<span style="width:1px;background:var(--line2);margin:0 4px"></span>'
          + chip("users", "role", "all", "Any role", undefined, f) + chip("users", "role", "admin", "Admins", all.filter(function(u){ return u.role === "admin"; }).length, f) + chip("users", "role", "user", "Customers", all.filter(function(u){ return u.role !== "admin"; }).length, f);
      },
      table: function(list){
        if(!list.length){ return emptyState("users", "No accounts match your filters"); }
        return '<div class="tbl"><table><thead><tr><th>Account</th><th>Role</th><th>Status</th><th>Servers</th><th>Joined</th><th style="text-align:right">Actions</th></tr></thead><tbody>'
          + list.map(function(u){
            var me = S.me && u.id === S.me.id;
            var dis = me ? " disabled" : "";
            return '<tr><td><div class="row" style="flex-wrap:nowrap;gap:12px"><span class="avatar" style="width:34px;height:34px;flex-basis:34px;font-size:13px">' + esc(String(u.username).charAt(0).toUpperCase()) + '</span><div style="min-width:0"><a href="#/admin/users/' + esc(u.id) + '" style="color:var(--text);text-decoration:none;font-weight:700">' + esc(u.username) + '</a>' + (me ? ' <span class="pill sm plain">you</span>' : '') + '<div class="small muted">' + esc(u.email || u.name || "") + '</div></div></div></td>'
              + '<td><span class="pill ' + (u.role === "admin" ? "admin" : "user") + '">' + esc(cap(u.role)) + '</span></td>'
              + '<td>' + (u.status === "active" ? '<span class="pill ok">Active</span>' : '<span class="pill bad">Suspended</span>') + '</td>'
              + '<td>' + esc(u.vps_count) + '</td>'
              + '<td class="small muted">' + esc(fmtDay(u.created)) + '</td>'
              + '<td class="acts"><a class="btn ghost sm" href="#/admin/users/' + esc(u.id) + '">Manage</a> '
              + '<button class="icon-btn ' + (u.status === "active" ? "warn" : "go") + '" type="button" data-act="user-status" data-id="' + esc(u.id) + '" data-to="' + (u.status === "active" ? "suspended" : "active") + '" data-name="' + esc(u.username) + '" title="' + (u.status === "active" ? "Suspend" : "Activate") + '" aria-label="Toggle status"' + dis + '>' + icon(u.status === "active" ? "ban" : "check") + '</button> '
              + '<button class="icon-btn bad" type="button" data-act="user-del" data-id="' + esc(u.id) + '" data-name="' + esc(u.username) + '" title="Delete account" aria-label="Delete account"' + dis + '>' + icon("trash") + '</button></td></tr>';
          }).join("") + '</tbody></table></div>';
      }
    });
  });
}

function pUser(id){
  return api("GET", "/api/users/" + encodeURIComponent(id)).then(function(u){
    var me = S.me && u.id === S.me.id;
    var dis = me ? " disabled" : "";
    setCrumbs([{t: "Administration"}, {t: "Users", href: "#/admin/users"}, {t: u.username, cur: true}]);
    var head = '<div class="page-h" style="margin-bottom:14px"><div class="hero-h"><span class="avatar" style="width:58px;height:58px;flex-basis:58px;font-size:21px">' + esc(String(u.username).charAt(0).toUpperCase()) + '</span>'
      + '<div><h1>' + esc(u.name || u.username) + '</h1><div class="row small muted" style="margin-top:7px"><span class="mono">@' + esc(u.username) + '</span><span class="dim">&middot;</span><span>' + esc(u.email || "no email") + '</span>'
      + '<span class="pill ' + (u.role === "admin" ? "admin" : "user") + '">' + esc(cap(u.role)) + '</span>' + (u.status === "active" ? '<span class="pill ok">Active</span>' : '<span class="pill bad">Suspended</span>') + '</div></div></div>'
      + '<div class="hero-acts">'
      + '<button class="btn ' + (u.status === "active" ? "warn" : "go") + '" type="button" data-act="user-status" data-id="' + esc(u.id) + '" data-to="' + (u.status === "active" ? "suspended" : "active") + '" data-name="' + esc(u.username) + '"' + dis + '>' + icon(u.status === "active" ? "ban" : "check", "sm") + (u.status === "active" ? "Suspend" : "Activate") + '</button>'
      + '<button class="btn ghost" type="button" data-act="user-role" data-id="' + esc(u.id) + '" data-to="' + (u.role === "admin" ? "user" : "admin") + '" data-name="' + esc(u.username) + '"' + dis + '>' + icon("shield", "sm") + (u.role === "admin" ? "Make customer" : "Make administrator") + '</button>'
      + '<button class="btn ghost" type="button" data-act="user-pass" data-id="' + esc(u.id) + '" data-name="' + esc(u.username) + '">' + icon("lock", "sm") + 'Reset password</button>'
      + '<button class="btn soft" type="button" data-act="for-user" data-id="' + esc(u.id) + '">' + icon("plus", "sm") + 'Create server</button>'
      + '<button class="btn danger" type="button" data-act="user-del" data-id="' + esc(u.id) + '" data-name="' + esc(u.username) + '"' + dis + '>' + icon("trash", "sm") + 'Delete</button>'
      + '</div></div>';
    $("#view").innerHTML = head + '<div class="grid3" style="align-items:start">'
      + '<div class="panel flush"><div class="panel-h" style="padding:18px 18px 0"><span class="ico">' + icon("server") + '</span><h4>Servers owned by this account</h4><div class="r"><span class="pill sm plain">' + u.vps.length + '</span></div></div>'
      +   '<div style="padding-top:10px">' + vpsTable(u.vps, {node: true, empty: "This account has no servers yet"}) + '</div></div>'
      + '<div class="panel">' + panelHead("user", "Account")
      +   '<div class="kv"><div><span>Username</span><span class="mono">' + esc(u.username) + '</span></div><div><span>Full name</span><span>' + esc(u.name || "-") + '</span></div><div><span>Email</span><span>' + esc(u.email || "-") + '</span></div><div><span>Role</span><span>' + esc(cap(u.role)) + '</span></div><div><span>Status</span><span>' + esc(cap(u.status)) + '</span></div><div><span>Joined</span><span>' + esc(fmtTime(u.created)) + '</span></div><div><span>Account ID</span><span class="mono small">' + esc(u.id) + '</span></div></div>'
      + '</div></div>';
  });
}

function pAllServers(){
  return Promise.all([api("GET", "/api/vps"), api("GET", "/api/nodes"), api("GET", "/api/users")]).then(function(r){
    var rows = r[0], nodes = r[1], users = r[2];
    S.nodes = nodes;
    setCrumbs([{t: "Administration"}, {t: "All servers", cur: true}]);
    $("#view").innerHTML = pageHead("All servers", rows.length + (rows.length === 1 ? " server" : " servers") + " across " + nodes.length + (nodes.length === 1 ? " node" : " nodes"), '<button class="btn ghost" type="button" data-act="csv-servers">' + icon("logs", "sm") + 'Export CSV</button><a class="btn" href="#/create">' + icon("plus", "sm") + 'Create server</a>')
      + '<div id="bulk" class="panel bulk hidden"></div><div class="panel flush">' + listToolbar("all", "Search by name, owner, IPv4 or node") + '<div id="list-all" style="padding-top:8px"></div></div>';
    registerList("all", {
      rows: rows, filter: vpsFilter,
      extra: function(f){
        return selectHTML("all", "node", "Node", [["all", "All nodes"]].concat(nodes.map(function(n){ return [n.id, n.name]; })), f.node || "all")
          + selectHTML("all", "kind", "Type", [["all", "All types"], ["kvm", "KVM"], ["lxc", "LXC"], ["docker", "BDS"]], f.kind || "all")
          + selectHTML("all", "owner", "Owner", [["all", "All owners"]].concat(users.map(function(u){ return [u.username, u.username]; })), f.owner || "all");
      },
      bar: function(f, all){ return stateChips("all", all, f); },
      table: function(list){ return vpsTable(list, {owner: true, node: true, pick: true, empty: "No servers match your filters", emptyCta: ""}); }
    });
    drawBulk();
  });
}

function pNodes(){
  return api("GET", "/api/nodes").then(function(nodes){
    S.nodes = nodes;
    setCrumbs([{t: "Administration"}, {t: "Nodes", cur: true}]);
    var cards = nodes.map(function(n){
      var s = n.stats || {};
      var ram = s.ram_total_mb ? pct(s.ram_used_mb, s.ram_total_mb) : 0;
      var diskUsed = s.disk_total_gb ? pct(s.disk_total_gb - s.disk_free_gb, s.disk_total_gb) : 0;
      var caps = n.online ? '<div class="row" style="gap:6px;margin-top:12px">' + ["kvm", "lxc", "docker"].map(function(k){
        return '<span class="pill sm ' + (s[k] ? "ok" : "") + '">' + esc(k === "docker" ? "BDS" : k.toUpperCase()) + '</span>';
      }).join("") + '</div>' : "";
      var stats = n.online
        ? '<div class="metric" style="grid-template-columns:repeat(3,minmax(0,1fr))"><div><b>' + esc(s.cpus || "-") + '</b><span>CPU cores</span></div><div><b>' + esc(s.load != null ? s.load : "-") + '</b><span>Load</span></div><div><b>' + esc(s.hostname || "-") + '</b><span>Hostname</span></div></div>'
          + '<div style="margin-top:12px"><div class="spread small"><span class="muted">Memory</span><span>' + ram + '%</span></div>' + bar(ram, ram > 85 ? "bad" : ram > 65 ? "warn" : "ok") + '</div>'
          + '<div style="margin-top:10px"><div class="spread small"><span class="muted">Disk used</span><span>' + diskUsed + '%</span></div>' + bar(diskUsed, diskUsed > 85 ? "bad" : diskUsed > 65 ? "warn" : "ok") + '</div>'
        : '<div class="note">' + icon("alert") + '<span>No heartbeat for over 90 seconds. Check the agent service on this server.</span></div>';
      return '<div class="panel">'
        + '<div class="spread"><div class="row" style="gap:10px"><i style="width:9px;height:9px;border-radius:50%;background:' + (n.online ? "var(--ok)" : "var(--bad)") + ';box-shadow:0 0 10px ' + (n.online ? "var(--ok)" : "transparent") + '"></i><b style="font-size:15px">' + esc(n.name) + '</b><span class="kind">' + esc(n.kind === "local" ? "local" : "agent") + '</span></div>'
        + '<div class="row" style="gap:6px">'
        + (n.kind === "agent" ? '<button class="icon-btn" type="button" data-act="node-token" data-id="' + esc(n.id) + '" title="Rotate token and get a new join command" aria-label="New join command">' + icon("refresh") + '</button>' : '')
        + (n.kind !== "local" ? '<button class="icon-btn bad" type="button" data-act="node-del" data-id="' + esc(n.id) + '" data-name="' + esc(n.name) + '" title="Remove node" aria-label="Remove node">' + icon("trash") + '</button>' : '')
        + '</div></div>'
        + stats + caps
        + '<div class="small muted" style="margin:14px 0 6px">Bridge interface</div>'
        + '<div class="inline"><input type="text" id="br-' + esc(n.id) + '" value="' + esc(n.bridge) + '" maxlength="15"><button class="btn ghost sm" type="button" data-act="node-bridge" data-id="' + esc(n.id) + '">Save</button></div>'
        + '<div class="small muted" style="margin-top:12px">' + esc(n.vps) + (n.vps === 1 ? ' server' : ' servers') + ' on this node, last seen ' + esc(ago(n.last_seen)) + '</div>'
        + '</div>';
    }).join("");
    var agents = nodes.filter(function(n){ return n.kind === "agent"; }).length;
    var maxNodes = (S.pub && S.pub.max_nodes) || 20;
    $("#view").innerHTML = pageHead("Nodes", agents + " of " + maxNodes + " agent nodes used", '<a class="btn" href="#/admin/ips">' + icon("globe", "sm") + 'IPv4 pools</a>')
      + '<div class="grid3" style="align-items:start"><div class="gridn" style="grid-template-columns:repeat(auto-fill,minmax(300px,1fr))">' + (cards || emptyState("nodes", "No nodes yet")) + '</div>'
      + '<div class="panel">' + panelHead("plus", "Add an agent node")
      +   '<form data-form="node" class="stack" style="gap:12px"><div class="field" style="margin:0"><label class="lbl" for="nn-name">Node name</label><input id="nn-name" type="text" maxlength="31" placeholder="node-02" required><div class="hint">You will get a one-line install command for the new server.</div></div>'
      +   '<button class="btn" type="submit">Generate join command</button></form>'
      +   '<div class="hr"></div><div class="small muted">Agents pull jobs from this panel every 5 seconds. A node is marked offline after 90 seconds without a heartbeat. You can add up to ' + maxNodes + ' agent nodes.</div></div></div>';
    if(agents >= maxNodes){
      var f = $('form[data-form="node"]');
      if(f){ f.outerHTML = '<div class="note warn">' + icon("alert") + '<span>You reached the limit of ' + maxNodes + ' agent nodes. Remove an unused node to add another.</span></div>'; }
    }
  });
}

function pIps(){
  return Promise.all([api("GET", "/api/ips"), api("GET", "/api/nodes")]).then(function(r){
    var ips = r[0], nodes = r[1];
    S.nodes = nodes;
    setCrumbs([{t: "Administration"}, {t: "IPv4 pools", cur: true}]);
    var used = ips.filter(function(i){ return !!i.vps_id; }).length;
    var rows = ips.map(function(i){
      return '<tr><td class="mono">' + esc(i.ip) + '/' + esc(i.prefix) + '</td><td class="mono small muted">' + esc(i.gateway) + '</td><td>' + esc(i.node_name || "-") + '</td>'
        + '<td>' + (i.vps_id ? '<a href="#/admin/servers" class="pill warn" style="text-decoration:none">' + esc(i.vps_name || "in use") + '</a>' : '<span class="pill ok">Free</span>') + '</td>'
        + '<td class="acts">' + (i.vps_id ? '' : '<button class="icon-btn bad" type="button" data-act="ip-del" data-id="' + esc(i.id) + '" title="Remove address" aria-label="Remove address">' + icon("trash") + '</button>') + '</td></tr>';
    }).join("");
    $("#view").innerHTML = pageHead("IPv4 pools", used + " of " + ips.length + " addresses in use", "")
      + '<div class="grid4" style="margin-bottom:14px">' + statCard("Total", ips.length, "addresses in all pools", "globe") + statCard("In use", used, "assigned to servers", "server") + statCard("Free", ips.length - used, "ready to assign", "check") + statCard("Nodes", nodes.length, "with pools", "nodes") + '</div>'
      + '<div class="grid3" style="align-items:start"><div class="panel flush"><div class="panel-h" style="padding:18px 18px 0"><span class="ico">' + icon("globe") + '</span><h4>Address pool</h4></div>'
      + (ips.length ? '<div class="tbl" style="margin-top:10px"><table><thead><tr><th>Address</th><th>Gateway</th><th>Node</th><th>Status</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : emptyState("globe", "No addresses yet. Add some on the right."))
      + '</div><div class="panel">' + panelHead("plus", "Add addresses")
      + '<form data-form="ips" class="stack" style="gap:12px"><div class="field" style="margin:0"><label class="lbl" for="ip-node">Node</label><select id="ip-node" required>'
      + nodes.map(function(n){ return '<option value="' + esc(n.id) + '">' + esc(n.name) + '</option>'; }).join("") + '</select></div>'
      + '<div class="field" style="margin:0"><label class="lbl" for="ip-text">Addresses</label><textarea id="ip-text" placeholder="203.0.113.10 203.0.113.1 24" required></textarea><div class="hint">One per line: address, gateway, prefix length. Separate by space or comma.</div></div>'
      + '<button class="btn" type="submit"' + (nodes.length ? "" : " disabled") + '>Add to pool</button></form></div></div>';
  });
}

function pOs(){
  return Promise.all([api("GET", "/api/os/admin"), api("GET", "/api/vps")]).then(function(r){
    var list = r[0], vps = r[1];
    S.os = null;
    setCrumbs([{t: "Administration"}, {t: "OS catalog", cur: true}]);
    var enabled = list.filter(function(o){ return o.enabled; }).length;
    var cards = list.map(function(o){
      var used = vps.filter(function(v){ return v.os === o.name; }).length;
      return '<div class="panel" style="display:flex;flex-direction:column;gap:14px' + (o.enabled ? '' : ';opacity:.7') + '">'
        + '<div class="spread"><div class="row" style="gap:14px;flex-wrap:nowrap">' + badge(o, "lg") + '<div style="min-width:0"><div class="b" style="font-size:15px">' + esc(o.name) + '</div><div class="row" style="gap:6px;margin-top:6px">' + o.kinds.map(function(k){ return kindTag(k); }).join("") + '</div></div></div>'
        + '<label class="toggle" title="Show this image to customers"><input type="checkbox" data-change="os" data-id="' + esc(o.id) + '"' + (o.enabled ? " checked" : "") + '><span></span></label></div>'
        + '<div class="kv"><div><span>Status</span><span>' + (o.enabled ? '<span class="pill ok">Visible to customers</span>' : '<span class="pill bad">Hidden</span>') + '</span></div><div><span>Servers using it</span><span>' + used + '</span></div></div>'
        + '</div>';
    }).join("");
    $("#view").innerHTML = pageHead("OS catalog", enabled + " of " + list.length + " images visible to customers", "")
      + '<div class="note info" style="margin-bottom:14px">' + icon("info") + '<span>Turn an image off to hide it from customers. Existing servers keep running on it.</span></div>'
      + '<div class="gridn" style="grid-template-columns:repeat(auto-fill,minmax(280px,1fr))">' + cards + '</div>';
  });
}

function pWall(){
  return Promise.all([api("GET", "/api/wall"), api("GET", "/api/nodes")]).then(function(r){
    var hist = r[0], nodes = r[1];
    S.nodes = nodes;
    setCrumbs([{t: "Administration"}, {t: "Wall broadcast", cur: true}]);
    var online = nodes.filter(function(n){ return n.online; });
    var checks = online.map(function(n){ return '<label class="check"><input type="checkbox" class="wall-node" value="' + esc(n.id) + '" checked>' + esc(n.name) + '</label>'; }).join("");
    var list = hist.map(function(w){
      return '<div class="wallmsg"><div class="spread small muted"><span>' + esc(w.by) + ' to ' + esc(w.targets || "") + '</span><span>' + esc(fmtTime(w.created)) + '</span></div><p>' + esc(w.message) + '</p></div>';
    }).join("");
    $("#view").innerHTML = pageHead("Wall broadcast", "Send a notice to every online node. It appears on the node console.", "")
      + '<div class="grid3" style="align-items:start"><div class="panel">' + panelHead("wall", "History") + (list || emptyState("wall", "No broadcasts sent yet.")) + '</div>'
      + '<div class="panel">' + panelHead("wall", "New broadcast")
      + '<form data-form="wall" class="stack" style="gap:12px"><div class="field" style="margin:0"><label class="lbl" for="w-msg">Message</label><textarea id="w-msg" maxlength="500" placeholder="Maintenance tonight at 02:00 UTC" required></textarea><div class="hint">Up to 500 characters.</div></div>'
      + '<div><div class="small muted" style="margin-bottom:8px">Send to</div>' + (checks || '<div class="small muted">No node is online.</div>') + '</div>'
      + '<button class="btn" type="submit"' + (online.length ? "" : " disabled") + '>' + icon("wall", "sm") + 'Send broadcast</button></form></div></div>';
  });
}

function pJobs(){
  return api("GET", "/api/jobs").then(function(rows){
    setCrumbs([{t: "Administration"}, {t: "Jobs", cur: true}]);
    $("#view").innerHTML = pageHead("Jobs", "Every build, power and maintenance task across all nodes", "")
      + '<div class="panel flush">' + listToolbar("jobs", "Search by action, server, node or result") + '<div id="list-jobs" style="padding-top:8px"></div></div>';
    registerList("jobs", {
      rows: rows,
      filter: function(j, f){
        if(f.state && f.state !== "all" && j.status !== f.state){ return false; }
        if(f.q){
          var hay = [j.action, j.vps_name, j.node_name, j.result, j.status].join(" ").toLowerCase();
          if(hay.indexOf(String(f.q).toLowerCase()) < 0){ return false; }
        }
        return true;
      },
      bar: function(f, all){
        var st = [["all", "All"], ["running", "Running"], ["pending", "Pending"], ["done", "Done"], ["failed", "Failed"]];
        return st.map(function(s){
          var c = s[0] === "all" ? all.length : all.filter(function(j){ return j.status === s[0]; }).length;
          return chip("jobs", "state", s[0], s[1], c, f);
        }).join("");
      },
      table: function(list){ return jobTable(list); }
    });
  });
}

function pLogs(){
  return api("GET", "/api/logs").then(function(rows){
    setCrumbs([{t: "Administration"}, {t: "Logs", cur: true}]);
    $("#view").innerHTML = pageHead("Logs", "The latest 200 panel events", "")
      + '<div class="panel flush">' + listToolbar("logs", "Search log messages") + '<div id="list-logs" style="padding:8px 18px 14px"></div></div>';
    registerList("logs", {
      rows: rows,
      filter: function(l, f){
        if(f.state && f.state !== "all" && l.level !== f.state){ return false; }
        if(f.q && String(l.msg).toLowerCase().indexOf(String(f.q).toLowerCase()) < 0){ return false; }
        return true;
      },
      bar: function(f, all){
        return [["all", "All", all.length], ["info", "Info", all.filter(function(l){ return l.level === "info"; }).length], ["warn", "Warnings", all.filter(function(l){ return l.level === "warn"; }).length], ["error", "Errors", all.filter(function(l){ return l.level === "error"; }).length]]
          .map(function(s){ return chip("logs", "state", s[0], s[1], s[2], f); }).join("");
      },
      table: function(list){
        if(!list.length){ return emptyState("logs", "No log entries match"); }
        return list.map(function(l){
          return '<div class="logline"><span class="muted">' + esc(fmtTime(l.created)) + '</span><span class="lv-' + esc(l.level) + '">' + esc(String(l.level).toUpperCase()) + '</span><span class="m">' + esc(l.msg) + '</span></div>';
        }).join("");
      }
    });
  });
}

function pSettings(){
  return Promise.all([api("GET", "/api/settings"), api("GET", "/api/admin/stats")]).then(function(r){
    var s = r[0], st = r[1];
    setCrumbs([{t: "Administration"}, {t: "Panel settings", cur: true}]);
    var op = s.bg_opacity != null ? s.bg_opacity : 45;
    var hasBg = !!(s.bg && s.bg.kind && s.bg.kind !== "none");
    var preview = hasBg
      ? (s.bg.kind === "video"
          ? '<video src="' + esc(s.bg.url) + '" muted loop autoplay playsinline></video>'
          : '<img src="' + esc(s.bg.url) + '" alt="">')
      : '<div class="empty" style="padding:28px"><div class="ei">' + icon("layers") + '</div><div>No photo or video. The panel uses the theme colours.</div></div>';
    var bgPanel = '<div class="panel">'
      + panelHead("layers", "Background", '<span class="pill ' + (hasBg ? "ok" : "") + ' sm">' + (hasBg ? (s.bg.kind === "video" ? "Video" : "Photo") : "Default") + '</span>')
      + '<div class="bgprev">' + preview + '</div>'
      + '<p class="muted small" style="margin:14px 0">Shown behind the sign-in page and the whole panel. JPG, PNG, WEBP, GIF, MP4 or WEBM, up to 40 MB. Videos loop silently.</p>'
      + '<div class="row"><button class="btn" type="button" data-act="bg-pick">' + icon("plus", "sm") + (hasBg ? "Replace background" : "Upload photo or video") + '</button>'
      + (hasBg ? '<button class="btn ghost" type="button" data-act="bg-del">' + icon("trash", "sm") + 'Remove</button>' : '') + '</div>'
      + '<input type="file" id="bg-file" accept="image/jpeg,image/png,image/webp,image/gif,video/mp4,video/webm" class="hidden">'
      + '<div id="bg-prog" class="bar hidden" style="margin-top:14px"><i style="width:100%;animation:shine 1.2s linear infinite"></i></div>'
      + '</div>';
    var form = '<div class="panel">' + panelHead("settings", "General")
      + '<form data-form="settings" class="stack" style="gap:18px">'
      +   '<div class="field" style="margin:0"><label class="lbl" for="s-name">Panel name</label><input id="s-name" type="text" maxlength="40" value="' + esc(s.name) + '"><div class="hint">Shown in the sidebar, the sign-in page and page titles.</div></div>'
      +   '<div class="spread"><div><div class="b">Open registration</div><div class="small muted">Allow new people to create accounts from the sign-in page.</div></div>'
      +     '<label class="toggle"><input type="checkbox" id="s-reg"' + (s.registration === "open" ? " checked" : "") + '><span></span></label></div>'
      +   '<div class="spread"><div><div class="b">Customers can create LXC servers</div><div class="small muted">LXC containers share the host kernel and are less isolated than KVM. Turn this on only for people you trust.</div></div>'
      +     '<label class="toggle"><input type="checkbox" id="s-lxc"' + (s.lxc_customers ? " checked" : "") + ' aria-label="Customers can create LXC servers"><span></span></label></div>'
      +   '<div class="field" style="margin:0"><label class="lbl" for="s-max">Servers per account</label><input id="s-max" type="number" min="0" max="1000" value="' + esc(s.max_vps) + '"><div class="hint">Maximum servers a customer can own. 0 means unlimited. Administrators are not limited.</div></div>'
      +   '<div class="field" style="margin:0"><label class="lbl" for="s-ipv4">Dedicated IPv4 order link</label><input id="s-ipv4" type="url" maxlength="300" value="' + esc(s.ipv4_order_url || "") + '" placeholder="https://your-store.example/ipv4"><div class="hint">Shown as &quot;Order another IPv4&quot; on every server. Leave empty to hide it.</div></div>'
      +   '<div class="field" style="margin:0"><label class="lbl" for="s-op">Background darkness <span id="s-op-v" class="mono">' + esc(op) + '%</span></label><input id="s-op" type="range" min="0" max="90" value="' + esc(op) + '"><div class="hint">Darkens the background so text stays readable.</div></div>'
      +   '<div class="field" style="margin:0"><span class="lbl">Panel theme</span><div class="themes" id="s-themes">' + THEMES.map(function(x){
            return '<button type="button" data-act="theme-pick" data-theme-id="' + x[0] + '" class="' + ((s.theme || "sunset") === x[0] ? "on" : "") + '"><span class="sw ' + x[0] + '"></span><span>' + x[1] + '<span class="small muted" style="display:block;font-weight:400">' + x[2] + '</span></span></button>';
          }).join("") + '</div><div class="hint">Everyone sees this theme first. Each person can choose another one from the top bar.</div></div>'
      +   '<div><button class="btn lg" type="submit">Save settings</button></div>'
      + '</form></div>';
    var info = '<div class="panel">' + panelHead("info", "Platform")
      + '<div class="kv"><div><span>Version</span><span class="mono">' + esc(S.pub.version || "1.0.0") + '</span></div>'
      + '<div><span>Accounts</span><span>' + st.users + ' (' + st.admins + ' admin)</span></div>'
      + '<div><span>Servers</span><span>' + st.vps_total + '</span></div>'
      + '<div><span>Nodes online</span><span>' + st.nodes_online + ' / ' + st.nodes_total + '</span></div>'
      + '<div><span>IPv4 addresses</span><span>' + st.ips_used + ' used of ' + st.ips_total + '</span></div>'
      + '<div><span>OS images visible</span><span>' + (st.os_total - st.os_disabled) + '</span></div></div></div>';
    $("#view").innerHTML = pageHead("Panel settings", "Branding, background, registration and limits for the whole platform", "")
      + '<div class="grid2">' + '<div class="stack">' + form + '</div>' + '<div class="stack">' + bgPanel + info + '</div></div>';
  });
}

/* ================= forms and actions ================= */
function uploadBg(file){
  if(!file){ return; }
  if(file.size > 40 * 1024 * 1024){ toast("That file is larger than 40 MB", "bad"); return; }
  var prog = $("#bg-prog");
  if(prog){ prog.classList.remove("hidden"); }
  fetch("/api/settings/background?name=" + encodeURIComponent(file.name), {
    method: "POST",
    credentials: "same-origin",
    headers: {"Content-Type": file.type || "application/octet-stream"},
    body: file
  }).then(function(r){
    return r.json().catch(function(){ return {}; }).then(function(d){
      if(!r.ok){ throw new Error(d.error || ("upload failed (" + r.status + ")")); }
      return d;
    });
  }).then(function(d){
    S.pub = Object.assign(S.pub || {}, d);
    applyPublic();
    toast("Background updated", "ok");
    refreshCurrent();
  }).catch(function(err){
    if(err && err.status === 401){ showAuth(); return; }
    toast(err.message || "Upload failed", "bad");
  }).then(function(){
    if(prog){ prog.classList.add("hidden"); }
  });
}

var ACT = {};

ACT.logout = function(){
  return api("POST", "/api/logout").catch(function(){}).then(function(){
    history.replaceState(null, "", location.pathname);
    location.reload();
  });
};

ACT.chip = function(el){
  var key = el.getAttribute("data-key");
  var f = S.f[key] || (S.f[key] = {q: ""});
  f[el.getAttribute("data-f")] = el.getAttribute("data-v");
  listDraw(key);
  $$('[data-act="chip"][data-key="' + key + '"]').forEach(function(c){
    c.classList.toggle("on", isOn(f, c.getAttribute("data-f"), c.getAttribute("data-v")));
  });
};

ACT.vps = function(el){
  var id = el.getAttribute("data-id"), word = el.getAttribute("data-do");
  var name = (S.server && S.server.id === id) ? S.server.name : "this server";
  var go2 = Promise.resolve(true);
  if(word === "kill"){
    go2 = confirmBox({title: "Force power off " + name + "?", text: "This cuts power immediately. Unsaved data inside the server may be lost.", ok: "Force power off", danger: true});
  } else if(word === "stop" || word === "restart"){
    go2 = confirmBox({title: cap(word) + " " + name + "?", text: word === "stop" ? "The server shuts down. Anything running on it goes offline until you start it again." : "The server is offline for a short while.", ok: cap(word)});
  }
  return go2.then(function(ok){
    if(!ok){ return; }
    return api("POST", "/api/vps/" + encodeURIComponent(id) + "/action", {action: word}).then(function(){
      toast("Queued: " + word + " for " + name, "ok");
      refreshCurrent();
    });
  });
};

ACT.del = function(el){
  var name = el.getAttribute("data-name");
  return confirmBox({title: "Delete " + name + "?", text: "The virtual machine, its disk and its IPv4 address assignment are removed. This cannot be undone.", ok: "Delete server", danger: true, typed: name})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/vps/" + encodeURIComponent(el.getAttribute("data-id")) + "/action", {action: "delete"}).then(function(){
        toast("Deleting " + name + ". It leaves the list in a moment", "ok");
        go(isAdmin() && S.server && S.server.owner !== S.me.id ? "#/admin/servers" : "#/servers");
      });
    });
};

ACT.pass = function(el){
  return api("GET", "/api/vps/" + encodeURIComponent(el.getAttribute("data-id")) + "/password").then(function(r){
    showSecret("Root password", r.password || "not set", "Keep it private. Anyone with this password controls the server.");
  });
};

function termQueued(id, title, jid){
  var T = termState(id);
  T.lines.push({k: "prompt", text: "# " + title});
  T.lines.push({k: "job", jid: jid, st: "pending", out: ""});
  S.termForce = true;
  termPaint();
}

ACT.apt = function(el){
  var id = el.getAttribute("data-id"), mode = el.getAttribute("data-mode");
  var pk = pkgName(S.server || {});
  return api("POST", "/api/vps/" + encodeURIComponent(id) + "/apt", {mode: mode}).then(function(r){
    termQueued(id, pk + " " + mode, r.job);
    toast("Queued " + pk + " " + mode, "ok");
  });
};

ACT.passwd = function(el){
  var id = el.getAttribute("data-id");
  return confirmBox({title: "Reset the root password?", text: "A new strong password is generated and set on the server. The old password stops working when the change finishes.", ok: "Reset password", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/vps/" + encodeURIComponent(id) + "/password-reset").then(function(r){
        showSecret("New root password", r.root_password, "Save it now. It is shown only once. The console shows the change as it runs.");
        termQueued(id, "change root password", r.job);
      });
    });
};

ACT["pass-copy"] = function(el){
  return api("GET", "/api/vps/" + encodeURIComponent(el.getAttribute("data-id")) + "/password").then(function(r){
    copyText(r.password || "");
    toast("Root password copied", "ok");
  });
};

ACT.days = function(el){
  S.create.days = Number(el.getAttribute("data-days")) || 30;
  $$("#days-seg .chip").forEach(function(c){
    c.classList.toggle("on", Number(c.getAttribute("data-days")) === S.create.days);
  });
  drawSummary();
};

ACT.theme = function(el){
  try { localStorage.setItem("hero-theme", el.getAttribute("data-theme-id")); } catch(e){}
  $$(".pmenu[open]").forEach(function(d){ d.removeAttribute("open"); });
  document.documentElement.setAttribute("data-theme", el.getAttribute("data-theme-id"));
  applyTheme();
};

ACT["theme-pick"] = function(el){
  $$("#s-themes button").forEach(function(b){ b.classList.toggle("on", b === el); });
  document.documentElement.setAttribute("data-theme", el.getAttribute("data-theme-id"));
};

ACT.menu = function(){ navOpen(true); };
ACT["menu-close"] = function(){ navOpen(false); };

ACT["term-clear"] = function(){
  if(!S.termId){ return; }
  termState(S.termId).lines = [];
  termPaint();
};

ACT["extend-go"] = function(el){
  var id = el.getAttribute("data-id");
  var days = Number(($("#ex-days") || {}).value);
  if(!(days >= 1 && days <= 3650)){ toast("Enter 1 to 3650 days", "warn"); return; }
  return confirmBox({title: "Extend validity by " + days + (days === 1 ? " day" : " days") + "?", text: "The end date moves forward from its current end. A server that was stopped at expiry still needs a Start.", ok: "Extend"})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/vps/" + encodeURIComponent(id) + "/extend", {days: days}).then(function(){
        toast("Validity extended by " + days + " days", "ok");
        return pServer(id, "plan");
      });
    });
};

ACT["plan-go"] = function(el){
  var id = el.getAttribute("data-id");
  var body = {vcpu: Number($("#pl-cpu").value), ram_mb: Number($("#pl-ram").value), disk_gb: Number($("#pl-disk").value)};
  return confirmBox({title: "Apply the new plan?", text: "The panel changes this server's CPU, memory or disk. Some changes need a restart. Progress shows in the Console.", ok: "Apply plan"})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/vps/" + encodeURIComponent(id) + "/resize", body).then(function(r){
        toast("Plan change queued", "ok");
        goTab(id, "console");
        setTimeout(function(){ termQueued(id, "change plan", r.job); }, 700);
      });
    });
};

ACT["job-log"] = function(el){
  var vid = el.getAttribute("data-id"), jid = el.getAttribute("data-job");
  return api("GET", "/api/vps/" + encodeURIComponent(vid) + "/jobs/" + encodeURIComponent(jid) + "/log").then(function(r){
    var text = r.log || "No output was recorded for this job.";
    var html = text.split("\n").map(function(t){ return '<div class="con-raw ' + consoleClass(t) + '">' + esc(t) + '</div>'; }).join("");
    modal('<h3>' + icon("terminal", "sm") + esc(cap(r.action)) + ' output</h3>'
      + '<p class="muted small" style="margin:6px 0 12px">' + esc(cap(r.status)) + ', ' + esc(fmtTime(r.created)) + '</p>'
      + '<div class="con-raw-box">' + html + '</div>'
      + '<div class="actions"><button class="btn ghost" data-close type="button">Close</button>'
      + '<button class="btn" type="button" data-copy="' + esc(text) + '">' + icon("copy", "sm") + 'Copy output</button></div>');
  });
};

ACT["sess-revoke"] = function(el){
  return api("POST", "/api/account/sessions/" + encodeURIComponent(el.getAttribute("data-sid")) + "/revoke").then(function(){
    toast("Device signed out", "ok");
    refreshCurrent();
  });
};

ACT["sess-others"] = function(){
  return confirmBox({title: "Sign out other devices?", text: "Every other browser or device signed into your account will be asked to sign in again.", ok: "Sign out others", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/account/sessions/revoke-others").then(function(){
        toast("Other devices signed out", "ok");
        refreshCurrent();
      });
    });
};

ACT.quick = function(el){
  S.create.os = el.getAttribute("data-os");
};

ACT.kind = function(el){
  S.create.kind = el.getAttribute("data-k");
  S.create.os = "";
  drawType();
};

ACT.os = function(el){
  S.create.os = el.getAttribute("data-id");
  $$("#os-grid .os").forEach(function(x){ x.classList.toggle("on", x.getAttribute("data-id") === S.create.os); });
  drawSummary();
};

function syncSpec(){
  var C = S.create;
  if($("#c-cpu")){ C.cpu = Number($("#c-cpu").value) || 1; C.ram = Number($("#c-ram").value) || 1024; C.disk = Number($("#c-disk").value) || 20; }
  drawSummary();
}

ACT["re-os"] = function(el){
  S.reOs = el.getAttribute("data-id");
  $$('[data-act="re-os"]').forEach(function(x){ x.classList.toggle("on", x.getAttribute("data-id") === S.reOs); });
  updateReinstall();
};

function updateReinstall(){
  var btn = $("#re-go"), inp = $("#re-confirm");
  if(!btn || !inp || !S.server){ return; }
  btn.disabled = !(S.reOs && inp.value === S.server.name);
}

ACT["re-go"] = function(el){
  var v = S.server;
  var os = (S.os || []).filter(function(o){ return o.id === S.reOs; })[0];
  return confirmBox({title: "Reinstall " + v.name + " with " + (os ? os.name : "the chosen OS") + "?", text: "Everything on this server will be erased and a fresh image installed. A new root password is generated.", ok: "Reinstall", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/vps/" + encodeURIComponent(v.id) + "/reinstall", {os_id: S.reOs, confirm: v.name}).then(function(r){
        showSecret("Reinstall started", r.root_password, "The new root password is shown once. The console shows the install as it runs.", function(){ S.shown = null; goTab(v.id, "console"); });
      });
    });
};

ACT["node-token"] = function(el){
  var name = el.getAttribute("data-name") || "node";
  return confirmBox({title: "Rotate the join token?", text: "The old token stops working immediately. You will need to re-run the install command on that node.", ok: "Rotate token", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/nodes/" + encodeURIComponent(el.getAttribute("data-id")) + "/token").then(function(t){
        modal('<h3>' + icon("terminal", "sm") + 'Join command for ' + esc(t.name) + '</h3><p class="muted" style="margin:6px 0 0">Run this as root on the new server. The token is shown only here, so copy it now.</p>'
          + '<div class="cmd">' + esc(t.join) + '</div><div class="actions"><button class="btn ghost" data-close type="button">Close</button><button class="btn" type="button" data-copy="' + esc(t.join) + '">' + icon("copy", "sm") + 'Copy command</button></div>');
      });
    });
};

ACT["node-bridge"] = function(el){
  var id = el.getAttribute("data-id");
  var br = $("#br-" + id).value.trim();
  return api("POST", "/api/nodes/" + encodeURIComponent(id) + "/bridge", {bridge: br}).then(function(){ toast("Bridge saved", "ok"); });
};

ACT["node-del"] = function(el){
  var name = el.getAttribute("data-name");
  return confirmBox({title: "Remove node " + name + "?", text: "The node is removed from the panel. Its agent stops receiving jobs.", ok: "Remove node", danger: true, typed: name})
    .then(function(ok){
      if(!ok){ return; }
      return api("DELETE", "/api/nodes/" + encodeURIComponent(el.getAttribute("data-id"))).then(function(){
        toast("Node removed", "ok");
        refreshCurrent();
      });
    });
};

ACT["ip-del"] = function(el){
  return confirmBox({title: "Remove this address?", text: "The address is removed from the pool.", ok: "Remove", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("DELETE", "/api/ips/" + encodeURIComponent(el.getAttribute("data-id"))).then(function(){
        toast("Address removed", "ok");
        refreshCurrent();
      });
    });
};

ACT["user-status"] = function(el){
  var to = el.getAttribute("data-to"), name = el.getAttribute("data-name");
  var go2 = to === "suspended"
    ? confirmBox({title: "Suspend " + name + "?", text: "They cannot sign in until you activate the account again. Their servers keep running.", ok: "Suspend", danger: true})
    : Promise.resolve(true);
  return go2.then(function(ok){
    if(!ok){ return; }
    return api("POST", "/api/users/" + encodeURIComponent(el.getAttribute("data-id")) + "/status", {status: to === "suspended" ? "disabled" : "active"}).then(function(){
      toast("Account " + (to === "suspended" ? "suspended" : "activated"), "ok");
      refreshCurrent();
    });
  });
};

ACT["user-role"] = function(el){
  var to = el.getAttribute("data-to"), name = el.getAttribute("data-name");
  return confirmBox({title: (to === "admin" ? "Make " : "Demote ") + name + (to === "admin" ? " an administrator?" : " to customer?"), text: to === "admin" ? "They will get full access to the admin area." : "They lose access to the admin area.", ok: "Confirm", danger: to !== "admin"})
    .then(function(ok){
      if(!ok){ return; }
      return api("POST", "/api/users/" + encodeURIComponent(el.getAttribute("data-id")) + "/role", {role: to}).then(function(){
        toast("Role updated", "ok");
        refreshCurrent();
      });
    });
};

ACT["user-pass"] = function(el){
  var name = el.getAttribute("data-name");
  return askValue({title: "Reset password for " + name, label: "New password", type: "password", ph: "At least 8 characters", min: 8, ok: "Set password"})
    .then(function(pw){
      if(pw === null){ return; }
      return api("POST", "/api/users/" + encodeURIComponent(el.getAttribute("data-id")) + "/password", {password: pw}).then(function(){
        toast("Password changed for " + name, "ok");
      });
    });
};

ACT["user-del"] = function(el){
  var name = el.getAttribute("data-name");
  return confirmBox({title: "Delete account " + name + "?", text: "The account is removed permanently. Remove its servers first, the panel refuses otherwise.", ok: "Delete account", danger: true, typed: name})
    .then(function(ok){
      if(!ok){ return; }
      return api("DELETE", "/api/users/" + encodeURIComponent(el.getAttribute("data-id"))).then(function(){
        toast("Account deleted", "ok");
        go("#/admin/users");
      });
    });
};

ACT["for-user"] = function(el){
  S.create.owner = el.getAttribute("data-id");
  S.create.os = "";
  go("#/create");
};

ACT["bg-pick"] = function(){
  var f = $("#bg-file");
  if(f){ f.click(); }
};

ACT["bg-del"] = function(){
  return confirmBox({title: "Remove the background?", text: "The default animated backdrop comes back for everyone.", ok: "Remove", danger: true})
    .then(function(ok){
      if(!ok){ return; }
      return api("DELETE", "/api/settings/background").then(function(d){
        S.pub = Object.assign(S.pub || {}, d);
        applyPublic();
        toast("Background removed", "ok");
        refreshCurrent();
      });
    });
};

ACT["sync"] = function(){
  return api("POST", "/api/sync").then(function(){ toast("Sync requested from all nodes", "ok"); });
};

function handleAct(el){
  var act = el.getAttribute("data-act");
  var fn = ACT[act];
  if(!fn){ return; }
  var result = fn(el);
  if(result && typeof result.then === "function"){
    result.catch(function(err){
      if(err && err.status === 401){ showAuth(); return; }
      toast((err && err.message) || "Request failed", "bad");
    });
  }
}

function handleSubmit(form){
  var kind = form.getAttribute("data-form");
  var btn = form.querySelector('button[type="submit"]');
  if(btn){ btn.disabled = true; }
  var done = function(){ if(btn){ btn.disabled = false; } };
  var fail = function(err){
    if(err && err.status === 401){ showAuth(); return; }
    toast((err && err.message) || "Request failed", "bad");
  };
  var p;
  if(kind === "user-add"){
    p = api("POST", "/api/users", {username: $("#nu-user").value.trim(), name: $("#nu-name").value.trim(), email: $("#nu-email").value.trim(), password: $("#nu-pass").value}).then(function(){
      var m = topModal(); if(m){ m.close(); }
      toast("User added", "ok");
      return pUsers();
    });
  } else if(kind === "create"){
    var C = S.create;
    C.name = $("#c-name").value.trim();
    C.node = $("#c-node").value;
    syncSpec();
    var body = {name: C.name, kind: C.kind, node_id: C.node, os_id: C.os, vcpu: Number($("#c-cpu").value), ram_mb: Number($("#c-ram").value), disk_gb: Number($("#c-disk").value)};
    body.days = Number(C.days) || 30;
    if(C.plan){ body.plan_id = C.plan; }
    var owner = $("#c-owner");
    if(owner && owner.value && owner.value !== S.me.id){ body.owner_id = owner.value; }
    if(!C.os){ toast("Choose an operating system", "warn"); done(); return; }
    p = api("POST", "/api/vps", body).then(function(res){
      C.name = "";
      C.owner = "";
      showSecret("Server is being built", res.root_password, "Save this root password now. You can see it again later from the server page.", function(){
        go("#/servers/" + res.id);
      });
    });
  } else if(kind === "node"){
    p = api("POST", "/api/nodes", {name: $("#nn-name").value.trim()}).then(function(res){
      modal('<h3>' + icon("terminal", "sm") + 'Join command for ' + esc(res.name) + '</h3><p class="muted" style="margin:6px 0 0">Run this as root on the new server. The token is shown only here, so copy it now.</p>'
        + '<div class="cmd">' + esc(res.join) + '</div><div class="actions"><button class="btn ghost" data-close type="button">Close</button><button class="btn" type="button" data-copy="' + esc(res.join) + '">' + icon("copy", "sm") + 'Copy command</button></div>');
      $("#nn-name").value = "";
      var m = topModal(), t = setInterval(function(){ if(!m || !m.isConnected){ clearInterval(t); dispatch(); } }, 300);
    });
  } else if(kind === "ips"){
    p = api("POST", "/api/ips", {node_id: $("#ip-node").value, text: $("#ip-text").value}).then(function(res){
      if(res.errors && res.errors.length){ toast("Added " + res.added + ". Some lines failed: " + res.errors[0], "warn"); }
      else { toast("Added " + res.added + " address(es)", "ok"); }
      $("#ip-text").value = (res.errors || []).map(function(x){ return x.split(" -> ")[0]; }).join("\n");
      if(!res.errors || !res.errors.length){ refreshCurrent(); }
    });
  } else if(kind === "wall"){
    var boxes = $$(".wall-node");
    var chosen = boxes.filter(function(x){ return x.checked; }).map(function(x){ return x.value; });
    var all = boxes.length && chosen.length === boxes.length;
    p = api("POST", "/api/wall", {message: $("#w-msg").value.trim(), nodes: all ? "all" : chosen}).then(function(res){
      toast("Sent to " + res.sent_to + (res.sent_to === 1 ? " node" : " nodes"), "ok");
      refreshCurrent();
    });
  } else if(kind === "password"){
    var n1 = $("#a-new").value, n2 = $("#a-new2").value;
    if(n1 !== n2){ toast("The new passwords do not match", "warn"); done(); return; }
    p = api("POST", "/api/account/password", {old: $("#a-old").value, new: n1}).then(function(){
      form.reset();
      toast("Password updated", "ok");
    });
  } else if(kind === "profile"){
    p = api("POST", "/api/account/profile", {name: $("#p-name").value.trim(), email: $("#p-email").value.trim()}).then(function(){
      toast("Profile saved", "ok");
      return api("GET", "/api/me").then(function(me){ S.me = me; $("#me-name").textContent = me.username; });
    });
  } else if(kind === "settings"){
    p = api("POST", "/api/settings", {panel_name: $("#s-name").value.trim(), registration: $("#s-reg").checked, max_vps: Number($("#s-max").value), bg_opacity: Number($("#s-op").value), ipv4_order_url: $("#s-ipv4").value.trim(), lxc_customers: $("#s-lxc").checked, theme: ($("#s-themes .on") || document.body).getAttribute("data-theme-id") || "sunset"}).then(function(res){
      S.pub = Object.assign(S.pub || {}, res);
      try { localStorage.removeItem("hero-theme"); } catch(e){}
      $("#side-name").innerHTML = esc(res.name) + '<small id="side-ver">Control panel</small>';
      applyPublic();
      toast("Settings saved", "ok");
    });
  }
  else if(kind === "plan"){
    var pid = form.getAttribute("data-id");
    p = api("POST", "/api/admin/plans" + (pid ? "/" + pid : ""), {name: $("#pn-name").value, price: $("#pn-price").value, vcpu: Number($("#pn-cpu").value), ram_mb: Number($("#pn-ram").value), disk_gb: Number($("#pn-disk").value), active: $("#pn-on").checked}).then(function(){
      form.closest(".modal").close(false);
      toast("Plan saved", "ok");
      return pPlans();
    });
  } else if(kind === "ticket"){
    p = api("POST", "/api/tickets", {subject: $("#t-sub").value, body: $("#t-body").value, vps_id: $("#t-vps").value}).then(function(res){ toast("Ticket sent", "ok"); go("#/support/" + res.id); });
  } else if(kind === "reply"){
    p = api("POST", "/api/tickets/" + form.getAttribute("data-id") + "/reply", {body: $("#t-reply").value}).then(function(){ $("#t-reply").value = ""; toast("Reply sent", "ok"); return pTicket(form.getAttribute("data-id")); });
  } else if(kind === "notice"){
    p = api("POST", "/api/admin/notice", {on: $("#n-on").checked, level: $("#n-level .on").getAttribute("data-v"), text: $("#n-text").value}).then(function(n){ toast(n.on ? "Announcement is live" : "Announcement saved, not shown", "ok"); });
  }
  if(!p){ done(); return; }
  p.then(done, function(err){ done(); fail(err); });
}

/* ================= global listeners ================= */
document.addEventListener("click", function(e){
  var rb = e.target.closest(".btn");
  if(rb && !rb.disabled){
    var rect = rb.getBoundingClientRect();
    var sz = Math.max(rect.width, rect.height);
    var rp = document.createElement("span");
    rp.className = "ripple";
    rp.style.width = rp.style.height = sz + "px";
    rp.style.left = (e.clientX - rect.left - sz / 2) + "px";
    rp.style.top = (e.clientY - rect.top - sz / 2) + "px";
    rb.appendChild(rp);
    setTimeout(function(){ rp.remove(); }, 700);
  }
  var cp = e.target.closest("[data-copy]");
  if(cp){ copyText(cp.getAttribute("data-copy")); return; }
  var eye = e.target.closest("[data-eye]");
  if(eye){
    var inp = document.getElementById(eye.getAttribute("data-eye"));
    if(inp){ inp.type = inp.type === "password" ? "text" : "password"; }
    return;
  }
  var tab = e.target.closest("[data-auth]");
  if(tab){
    var login = tab.getAttribute("data-auth") === "login";
    $("#tab-login").classList.toggle("on", login);
    $("#tab-reg").classList.toggle("on", !login);
    $("#form-login").classList.toggle("hidden", !login);
    $("#form-reg").classList.toggle("hidden", login);
    $("#err-login").classList.remove("show");
    $("#err-reg").classList.remove("show");
    return;
  }
  var a = e.target.closest("[data-act]");
  if(a && !a.disabled){
    // "quick" links keep their href so the browser navigates to the create page after the choice is stored
    if(a.getAttribute("data-act") !== "quick"){ e.preventDefault(); }
    handleAct(a);
  }
});

document.addEventListener("submit", function(e){
  var f = e.target;
  if(!f.getAttribute || !f.getAttribute("data-form")){ return; }
  e.preventDefault();
  handleSubmit(f);
});

document.addEventListener("input", function(e){
  var t = e.target;
  if(t.getAttribute && t.getAttribute("data-filter")){
    var key = t.getAttribute("data-key");
    var f = S.f[key] || (S.f[key] = {q: ""});
    f[t.getAttribute("data-filter")] = t.value;
    listDraw(key);
    return;
  }
  if(t.id === "re-confirm"){ updateReinstall(); }
  if(t.id === "s-op"){ $("#s-op-v").textContent = t.value + "%"; }
  if(t.id && /^pl-/.test(t.id) && S.server){ planPreview(); }
});

document.addEventListener("change", function(e){
  var t = e.target;
  if(t.id === "bg-file"){
    var picked = t.files && t.files[0];
    t.value = "";
    uploadBg(picked);
    return;
  }
  var mode = t.getAttribute && t.getAttribute("data-change");
  if(mode === "filter"){
    var key = t.getAttribute("data-key");
    var f = S.f[key] || (S.f[key] = {q: ""});
    f[t.getAttribute("data-f")] = t.value;
    listDraw(key);
  } else if(mode === "os"){
    var on = t.checked;
    api("POST", "/api/os/" + encodeURIComponent(t.getAttribute("data-id")) + "/toggle", {enabled: on}).then(function(){
      toast("Image " + (on ? "visible to customers" : "hidden from customers"), "ok");
      refreshCurrent();
    }).catch(function(err){
      t.checked = !on;
      toast(err.message, "bad");
    });
  }
});

document.addEventListener("keydown", function(e){
  if(e.key === "Escape"){
    var m = topModal();
    if(m && m.close){ m.close(false); }
  }
});

window.addEventListener("hashchange", function(){
  if(S.me){ dispatch(); }
});

/* ================= sign-in and register ================= */
$("#form-login").addEventListener("submit", function(e){
  e.preventDefault();
  $("#err-login").classList.remove("show");
  var btn = $("#btn-login");
  btn.disabled = true;
  btn.textContent = "Signing in...";
  api("POST", "/api/login", {username: $("#l-user").value.trim(), password: $("#l-pass").value})
    .then(function(){ $("#l-pass").value = ""; return enter(); })
    .catch(function(err){ $("#err-login").textContent = err.message; $("#err-login").classList.add("show"); })
    .then(function(){ btn.disabled = false; btn.textContent = "Sign in"; });
});

function paintMeter(){
  var pw = $("#r-pass").value;
  var score = 0;
  if(pw.length >= 8){ score++; }
  if(pw.length >= 12){ score++; }
  if(/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw)){ score++; }
  if(/[^A-Za-z0-9]/.test(pw)){ score++; }
  var s = pw ? Math.max(1, score) : 0;
  var labels = ["", "Weak", "Fair", "Good", "Strong"];
  var colors = ["", "#ef4444", "#f59e0b", "#22d3ee", "#22c55e"];
  $$("#meter i").forEach(function(b, i){ b.style.background = i < s ? colors[s] : ""; });
  var t = $("#meter-txt");
  t.textContent = pw ? (labels[s] + (pw.length < 8 ? " - needs at least 8 characters" : "")) : "At least 8 characters. Mix letters, numbers and symbols.";
  t.style.color = pw && s ? colors[s] : "";
}
$("#r-pass").addEventListener("input", paintMeter);

$("#form-reg").addEventListener("submit", function(e){
  e.preventDefault();
  $("#err-reg").classList.remove("show");
  var p1 = $("#r-pass").value, p2 = $("#r-pass2").value;
  var fail = function(msg){ $("#err-reg").textContent = msg; $("#err-reg").classList.add("show"); };
  if(p1 !== p2){ fail("The two passwords do not match."); return; }
  if(p1.length < 8){ fail("Password must be at least 8 characters."); return; }
  var btn = $("#btn-reg");
  btn.disabled = true;
  btn.textContent = "Creating account...";
  api("POST", "/api/register", {name: $("#r-name").value.trim(), username: $("#r-user").value.trim(), email: $("#r-email").value.trim(), password: p1})
    .then(function(){ $("#r-pass").value = ""; $("#r-pass2").value = ""; return enter(); })
    .catch(function(err){ fail(err.message); })
    .then(function(){ btn.disabled = false; btn.textContent = "Create account"; });
});

function enter(){
  return api("GET", "/api/me").then(function(me){
    S.me = me;
    enterApp();
  });
}

/* ================= plans, support, announcement ================= */
function planSpec(p){ return p.vcpu + " vCPU, " + gb(p.ram_mb) + " memory, " + p.disk_gb + " GB disk"; }

function pPlans(){
  return api("GET", "/api/plans").then(function(rows){
    S.plans = rows;
    setCrumbs([{t: "Administration"}, {t: "Plans", cur: true}]);
    var only = !!(S.pub && S.pub.plans_only);
    var cards = rows.map(function(p){
      return '<article class="plan' + (p.active ? "" : " off") + '"><div class="spread"><b class="pn">' + esc(p.name) + '</b><span class="pill sm ' + (p.active ? "ok" : "") + '">' + (p.active ? "Visible" : "Hidden") + '</span></div>'
        + '<div class="pp">' + (p.price ? esc(p.price) : '<span class="dim">No price set</span>') + '</div>'
        + '<ul><li>' + icon("cpu", "sm") + esc(p.vcpu) + ' vCPU</li><li>' + icon("memory", "sm") + gb(p.ram_mb) + ' memory</li><li>' + icon("disk", "sm") + esc(p.disk_gb) + ' GB disk</li></ul>'
        + '<div class="row"><button class="btn ghost sm" type="button" data-act="plan-edit" data-id="' + esc(p.id) + '">' + icon("pencil", "sm") + 'Edit</button><button class="icon-btn bad" type="button" data-act="plan-del" data-id="' + esc(p.id) + '" data-name="' + esc(p.name) + '" title="Delete plan" aria-label="Delete plan ' + esc(p.name) + '">' + icon("trash") + '</button></div></article>';
    }).join("");
    $("#view").innerHTML = pageHead("Plans", "Ready-made sizes that customers pick when they create a server", '<button class="btn" type="button" data-act="plan-edit">' + icon("plus", "sm") + 'Add plan</button>')
      + '<div class="panel spread" style="margin-bottom:18px"><div><div class="b">Customers can only use plans</div><div class="small muted">When this is off, customers can also type any CPU, memory and disk size themselves.</div></div>'
      + '<label class="toggle"><input type="checkbox" id="plans-only"' + (only ? " checked" : "") + ' aria-label="Customers can only use plans"><span></span></label></div>'
      + (rows.length ? '<div class="plans">' + cards + '</div>' : '<div class="panel">' + emptyState("box", "No plans yet. Add one, and it appears on the Create server page.") + '</div>');
    $("#plans-only").addEventListener("change", function(){
      var on = this.checked, el = this;
      api("POST", "/api/admin/plans-only", {on: on}).then(function(){
        S.pub.plans_only = on;
        toast(on ? "Customers now choose from plans" : "Customers can type their own size", "ok");
      }).catch(function(e){ el.checked = !on; onError(e); });
    });
  });
}

ACT["plan-edit"] = function(el){
  var p = (S.plans || []).filter(function(x){ return x.id === el.getAttribute("data-id"); })[0] || {name: "", vcpu: 2, ram_mb: 2048, disk_gb: 40, price: "", active: 1};
  var f = function(id, label, type, val, extra){ return '<div class="field" style="margin:0"><label class="lbl" for="' + id + '">' + label + '</label><input id="' + id + '" type="' + type + '" value="' + esc(val) + '" ' + (extra || "") + '></div>'; };
  modal('<h3>' + (p.id ? "Edit plan" : "Add plan") + '</h3><form data-form="plan" data-id="' + esc(p.id || "") + '" class="stack" style="gap:15px;margin-top:20px">'
    + '<div class="specs" style="grid-template-columns:1fr 1fr">' + f("pn-name", "Name", "text", p.name, 'maxlength="40" required placeholder="Gold"') + f("pn-price", "Price shown", "text", p.price, 'maxlength="30" placeholder="&#8377;499 / month"') + '</div>'
    + '<div class="specs">' + f("pn-cpu", "vCPU", "number", p.vcpu, 'min="1" max="64" required') + f("pn-ram", "Memory (MB)", "number", p.ram_mb, 'min="256" max="1048576" required') + f("pn-disk", "Disk (GB)", "number", p.disk_gb, 'min="1" max="2000" required') + '</div>'
    + '<label class="check" style="margin:0;align-self:start"><input type="checkbox" id="pn-on"' + (p.active ? " checked" : "") + '>Show to customers</label>'
    + '<div class="small muted">The price is only text. The panel does not take payments. Changing a plan does not change servers that already exist.</div>'
    + '<div class="actions" style="margin:4px 0 0"><button class="btn ghost" data-close type="button">Cancel</button><button class="btn" type="submit">Save plan</button></div></form>');
};

ACT["plan-del"] = function(el){
  return confirmBox({title: "Delete the plan " + el.getAttribute("data-name") + "?", text: "Customers can no longer choose it. Servers that already exist keep running.", ok: "Delete plan", danger: true}).then(function(ok){
    if(!ok){ return; }
    return api("DELETE", "/api/admin/plans/" + el.getAttribute("data-id")).then(function(){ toast("Plan deleted", "ok"); return pPlans(); });
  });
};

ACT["pick-plan"] = function(el){
  var id = el.getAttribute("data-id"), p = (S.plans || []).filter(function(x){ return x.id === id; })[0];
  S.create.plan = p ? p.id : "";
  if(p){ S.create.cpu = p.vcpu; S.create.ram = p.ram_mb; S.create.disk = p.disk_gb; }
  drawSizes();
  drawSummary();
};

function drawSizes(){
  var box = $("#sizes"), C = S.create, plans = (S.plans || []).filter(function(p){ return p.active; });
  if(!box){ return; }
  var only = !!(S.pub && S.pub.plans_only) && !isAdmin();
  if(!plans.some(function(p){ return p.id === C.plan; })){ C.plan = only && plans.length ? plans[0].id : ""; }
  if(only && plans.length){
    var cur = plans.filter(function(p){ return p.id === C.plan; })[0];
    C.cpu = cur.vcpu; C.ram = cur.ram_mb; C.disk = cur.disk_gb;
  }
  box.innerHTML = (plans.length ? '<div class="pickplans">' + plans.map(function(p){
      return '<button type="button" class="pick' + (p.id === C.plan ? " on" : "") + '" data-act="pick-plan" data-id="' + esc(p.id) + '"><b>' + esc(p.name) + '</b><span>' + esc(p.vcpu) + ' vCPU, ' + gb(p.ram_mb) + '<br>' + esc(p.disk_gb) + ' GB disk</span>' + (p.price ? '<em>' + esc(p.price) + '</em>' : '') + '</button>';
    }).join("") + (only ? "" : '<button type="button" class="pick' + (C.plan ? "" : " on") + '" data-act="pick-plan" data-id=""><b>Custom</b><span>Type your own<br>CPU, memory and disk</span></button>') + '</div>' : "")
    + (only && !plans.length ? '<div class="note">' + icon("info") + '<span>No plan is available right now. Contact support.</span></div>' : "")
    + '<div class="specs' + (C.plan || only ? " hidden" : "") + '" style="' + (plans.length ? "margin-top:16px" : "") + '">'
    + '<div><label class="lbl" for="c-cpu">vCPU</label><input id="c-cpu" type="number" min="1" max="64" value="' + esc(C.cpu) + '"></div>'
    + '<div><label class="lbl" for="c-ram">Memory (MB)</label><input id="c-ram" type="number" min="256" max="1048576" step="256" value="' + esc(C.ram) + '"></div>'
    + '<div><label class="lbl" for="c-disk">Disk (GB)</label><input id="c-disk" type="number" min="1" max="2000" value="' + esc(C.disk) + '"></div></div>';
}

/* support */
function ticketPill(s){
  return '<span class="pill sm ' + (s === "open" ? "warn" : (s === "answered" ? "ok" : "")) + '">' + (s === "open" ? "Waiting for support" : (s === "answered" ? "Answered" : "Closed")) + '</span>';
}

function ticketRows(rows, base, admin){
  return rows.map(function(t){
    return '<a class="trow" href="' + base + t.id + '"><span class="tn">#' + t.id + '</span><div class="grow"><b>' + esc(t.subject) + '</b><span class="small muted">' + (admin ? esc(t.username || "deleted user") + ", " : "") + (t.vps_name ? esc(t.vps_name) + ", " : "") + t.msgs + (t.msgs === 1 ? " message" : " messages") + ', updated ' + esc(ago(t.updated)) + '</span></div>' + ticketPill(t.status) + icon("arrow", "sm") + '</a>';
  }).join("");
}

function pSupport(){
  return Promise.all([api("GET", "/api/tickets"), api("GET", "/api/vps")]).then(function(r){
    var rows = r[0], vps = r[1].filter(function(v){ return v.owner === S.me.id; });
    setCrumbs([{t: "Workspace"}, {t: "Support", cur: true}]);
    $("#view").innerHTML = pageHead("Support", "Write to the team and read the answers here", "")
      + '<div class="grid3"><div class="panel flush"><div class="panel-h"><h4>Your tickets</h4></div><div style="padding-bottom:8px">' + (rows.length ? ticketRows(rows, "#/support/") : emptyState("chat", "You have not written to support yet.")) + '</div></div>'
      + '<div class="panel">' + panelHead("pencil", "New ticket")
      + '<form data-form="ticket" class="stack" style="gap:15px"><div class="field" style="margin:0"><label class="lbl" for="t-sub">Subject</label><input id="t-sub" type="text" maxlength="120" required placeholder="What do you need help with?"></div>'
      + '<div class="field" style="margin:0"><label class="lbl" for="t-vps">Server</label><select id="t-vps"><option value="">Not about one server</option>' + vps.map(function(v){ return '<option value="' + esc(v.id) + '">' + esc(v.name) + '</option>'; }).join("") + '</select></div>'
      + '<div class="field" style="margin:0"><label class="lbl" for="t-body">Message</label><textarea id="t-body" maxlength="4000" required placeholder="Tell us what happened and what you tried"></textarea><div class="hint">Do not write passwords here.</div></div>'
      + '<button class="btn" type="submit">Send ticket</button></form></div></div>';
  });
}

function pTickets(){
  return api("GET", "/api/tickets?all").then(function(rows){
    setCrumbs([{t: "Administration"}, {t: "Support tickets", cur: true}]);
    var f = S.f.tickets || {}, n = function(s){ return rows.filter(function(t){ return t.status === s; }).length; };
    $("#view").innerHTML = pageHead("Support tickets", n("open") + " waiting for an answer", "")
      + '<div class="find"><div><input type="search" data-filter="q" data-key="tickets" aria-label="Search tickets" placeholder="Search by subject, customer or server" value="' + esc(f.q || "") + '"></div><div class="filters" id="bar-tickets"></div></div><div class="panel flush" id="list-tickets"></div>';
    registerList("tickets", {
      rows: rows,
      filter: function(t, f){
        if(f.state && f.state !== "all" && t.status !== f.state){ return false; }
        return !f.q || [t.id, t.subject, t.username, t.vps_name].join(" ").toLowerCase().indexOf(f.q.toLowerCase()) >= 0;
      },
      bar: function(f){ return chip("tickets", "state", "all", "All", rows.length, f) + chip("tickets", "state", "open", "Waiting", n("open"), f) + chip("tickets", "state", "answered", "Answered", n("answered"), f) + chip("tickets", "state", "closed", "Closed", n("closed"), f); },
      table: function(list){ return list.length ? ticketRows(list, "#/admin/tickets/", true) : emptyState("check", rows.length ? "No tickets match." : "No tickets. Customers have not needed help yet."); }
    });
  });
}

function pTicket(id){
  var staff = S.route.k === "admin/tickets";
  return api("GET", "/api/tickets/" + encodeURIComponent(id)).then(function(t){
    var back = staff ? "#/admin/tickets" : "#/support";
    setCrumbs([{t: staff ? "Administration" : "Workspace"}, {t: staff ? "Support tickets" : "Support", href: back}, {t: "#" + t.id, cur: true}]);
    $("#view").innerHTML = pageHead(esc(t.subject), (staff ? "From " + esc(t.username || "deleted user") + ". " : "") + (t.vps_name ? "About " + (staff || t.vps_id ? '<a class="crumb-link" style="text-decoration:underline" href="#/servers/' + esc(t.vps_id) + '">' + esc(t.vps_name) + '</a>. ' : "") : "") + "Opened " + esc(ago(t.created)) + ".",
        ticketPill(t.status) + (t.status !== "closed" ? '<button class="btn ghost" type="button" data-act="ticket-close" data-id="' + t.id + '">' + icon("check", "sm") + 'Close ticket</button>' : ""))
      + '<div class="chat">' + t.messages.map(function(m){
          var mine = staff ? m.staff : !m.staff;
          return '<div class="msg' + (mine ? " mine" : "") + '"><div class="small">' + (m.staff ? "Support" + (staff ? " (" + esc(m.author) + ")" : "") : esc(m.author)) + ', ' + esc(ago(m.created)) + '</div><p>' + esc(m.body) + '</p></div>';
        }).join("") + '</div>'
      + '<form data-form="reply" data-id="' + t.id + '" class="panel stack" style="gap:14px;max-width:860px"><label class="lbl" style="margin:0" for="t-reply">' + (t.status === "closed" ? "Reply to open this ticket again" : "Reply") + '</label><textarea id="t-reply" maxlength="4000" required></textarea><div><button class="btn" type="submit">Send reply</button></div></form>';
  });
}

ACT["ticket-close"] = function(el){
  return api("POST", "/api/tickets/" + el.getAttribute("data-id") + "/close", {}).then(function(){ toast("Ticket closed", "ok"); return pTicket(el.getAttribute("data-id")); });
};

/* announcement */
function noticeHtml(n){
  if(!n || !n.on || !n.text){ return ""; }
  return '<div class="note ' + esc(n.level) + ' notice">' + icon(n.level === "bad" || n.level === "warn" ? "alert" : (n.level === "ok" ? "check" : "wall")) + '<span>' + esc(n.text) + '</span></div>';
}

function pNotice(){
  return api("GET", "/api/notice").then(function(n){
    setCrumbs([{t: "Administration"}, {t: "Announcement", cur: true}]);
    var kinds = [["info", "News"], ["ok", "Good news"], ["warn", "Maintenance"], ["bad", "Problem"]];
    $("#view").innerHTML = pageHead("Announcement", "One message at the top of every customer's dashboard", "")
      + '<div class="grid2"><form data-form="notice" class="panel stack" style="gap:20px"><div class="spread"><div><div class="b">Show the announcement</div><div class="small muted">Everyone who is signed in sees it.</div></div><label class="toggle"><input type="checkbox" id="n-on"' + (n.on ? " checked" : "") + ' aria-label="Show the announcement"><span></span></label></div>'
      + '<div><span class="lbl">Type</span><div class="row" id="n-level">' + kinds.map(function(k){ return '<button type="button" class="chip' + (n.level === k[0] ? " on" : "") + '" data-act="notice-level" data-v="' + k[0] + '">' + k[1] + '</button>'; }).join("") + '</div></div>'
      + '<div class="field" style="margin:0"><label class="lbl" for="n-text">Message</label><textarea id="n-text" maxlength="400" placeholder="Maintenance tonight from 2:00 to 2:30. Servers may restart once.">' + esc(n.text) + '</textarea><div class="hint">Up to 400 characters.</div></div>'
      + '<div><button class="btn" type="submit">Save announcement</button></div></form>'
      + '<div class="panel">' + panelHead("eye", "Preview") + '<div id="n-prev"></div></div></div>';
    drawNotice();
    $("#n-text").addEventListener("input", drawNotice);
    $("#n-on").addEventListener("change", drawNotice);
  });
}

function drawNotice(){
  var on = $("#n-on").checked;
  $("#n-prev").innerHTML = (noticeHtml({on: true, level: $("#n-level .on").getAttribute("data-v"), text: $("#n-text").value.trim()}) || '<div class="muted">Write a message to see it here.</div>')
    + (on ? "" : '<div class="small muted" style="margin-top:12px">It is switched off, so customers do not see it.</div>');
}

ACT["notice-level"] = function(el){
  $$("#n-level .chip").forEach(function(c){ c.classList.toggle("on", c === el); });
  drawNotice();
};

/* suspend, bulk actions, export */
ACT.suspend = function(el){
  var on = el.getAttribute("data-on") === "1", name = el.getAttribute("data-name");
  return confirmBox(on ? {title: "Suspend " + name + "?", text: "The server stops now. The customer cannot start, reinstall or use its console until you lift the suspension. The data stays.", ok: "Suspend server", danger: true}
    : {title: "Lift the suspension of " + name + "?", text: "The customer can start and use the server again. It does not start by itself.", ok: "Lift suspension"}).then(function(ok){
    if(!ok){ return; }
    return api("POST", "/api/vps/" + encodeURIComponent(el.getAttribute("data-id")) + "/suspend", {on: on}).then(function(){
      toast(on ? name + " is suspended" : name + " can be used again", "ok");
      return pServer(el.getAttribute("data-id"), S.tab);
    });
  });
};

function shownSel(){
  var seen = {};
  $$("#list-all [data-sel]").forEach(function(c){ var id = c.getAttribute("data-sel"); if(id !== "all" && S.sel && S.sel[id]){ seen[id] = 1; } });
  return Object.keys(seen);
}

function drawBulk(){
  var ids = shownSel(), box = $("#bulk");
  if(!box){ return; }
  box.classList.toggle("hidden", !ids.length);
  box.innerHTML = '<b>' + ids.length + (ids.length === 1 ? " server" : " servers") + ' selected</b><span class="row" style="gap:8px">'
    + [["start", "Start"], ["stop", "Stop"], ["restart", "Restart"], ["extend", "Add 30 days"], ["suspend", "Suspend"], ["unsuspend", "Lift suspension"]].map(function(a){ return '<button class="btn ghost sm" type="button" data-act="bulk" data-do="' + a[0] + '">' + a[1] + '</button>'; }).join("")
    + '<button class="btn ghost sm" type="button" data-act="bulk-clear">Clear</button></span>';
}

ACT["bulk-clear"] = function(){ S.sel = {}; listDraw("all"); drawBulk(); };

ACT.bulk = function(el){
  var ids = shownSel(), act = el.getAttribute("data-do"), n = ids.length + (ids.length === 1 ? " server" : " servers");
  return confirmBox({title: el.textContent + ": " + n + "?", text: {start: "Servers that are off start now.", stop: "Running servers shut down now.", restart: "Running servers restart now.", extend: "Each server gets 30 more days.", suspend: "Running servers stop, and their owners cannot use them until you lift the suspension.", unsuspend: "Owners can use these servers again."}[act], ok: el.textContent, danger: act === "stop" || act === "suspend"}).then(function(ok){
    if(!ok){ return; }
    return api("POST", "/api/admin/bulk", {ids: ids, action: act, days: 30}).then(function(r){
      toast("Done for " + r.done + (r.done === 1 ? " server" : " servers") + (r.skipped.length ? ". Skipped " + r.skipped.length + ", already in that state" : ""), r.done ? "ok" : "warn");
      S.sel = {};
      return pAllServers();
    });
  });
};

document.addEventListener("change", function(e){
  var t = e.target;
  if(t.matches && t.matches("[data-sel]")){
    S.sel = S.sel || {};
    if(t.getAttribute("data-sel") === "all"){
      $$("#list-all [data-sel]").forEach(function(c){
        if(c === t){ return; }
        c.checked = t.checked;
        if(t.checked){ S.sel[c.getAttribute("data-sel")] = 1; } else { delete S.sel[c.getAttribute("data-sel")]; }
      });
    } else if(t.checked){ S.sel[t.getAttribute("data-sel")] = 1; } else { delete S.sel[t.getAttribute("data-sel")]; }
    drawBulk();
    t.blur();
  }
});

function csvSave(name, heads, rows){
  var cell = function(x){
    x = String(x == null ? "" : x);
    if(/^[=+\-@\t\r]/.test(x)){ x = "'" + x; }   // a spreadsheet must not run a cell as a formula
    return '"' + x.replace(/"/g, '""') + '"';
  };
  var a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob(["\ufeff" + [heads].concat(rows).map(function(r){ return r.map(cell).join(","); }).join("\r\n")], {type: "text/csv"}));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(function(){ URL.revokeObjectURL(a.href); }, 2000);
  toast("Saved " + name, "ok");
}

ACT["csv-servers"] = function(){
  csvSave("hero-cloud-servers.csv", ["Name", "Owner", "Type", "System", "Node", "vCPU", "Memory MB", "Disk GB", "IPv4", "State", "Suspended", "Created", "Valid until"], S.lists.all.rows.map(function(v){
    var day = function(t){ return t ? new Date(t * 1000).toISOString().slice(0, 10) : ""; };
    return [v.name, v.owner_name, KIND_LABEL[v.kind] || v.kind, v.os, v.node_name, v.vcpu, v.ram_mb, v.disk_gb, v.ip, v.state, v.suspended ? "yes" : "no", day(v.created), day(v.expires_at)];
  }));
};

ACT["user-add"] = function(){
  var f = function(id, label, type, extra){ return '<div class="field" style="margin:0"><label class="lbl" for="' + id + '">' + label + '</label><input id="' + id + '" type="' + type + '" ' + extra + '></div>'; };
  modal('<h3>Add user</h3><form data-form="user-add" class="stack" style="gap:14px;margin-top:18px">'
    + f("nu-user", "Username", "text", 'maxlength="32" required autocomplete="off"') + f("nu-name", "Full name (optional)", "text", 'maxlength="60"')
    + f("nu-email", "Email (optional)", "email", 'maxlength="120" autocomplete="off"') + f("nu-pass", "Password (8 characters or more)", "password", 'minlength="8" required autocomplete="new-password"')
    + '<div class="actions"><button class="btn ghost" data-close type="button">Cancel</button><button class="btn" type="submit">Add user</button></div></form>', function(m){ $("#nu-user", m).focus(); });
};

ACT["csv-users"] = function(){
  csvSave("hero-cloud-users.csv", ["Username", "Name", "Email", "Role", "Status", "Servers", "Joined"], S.lists.users.rows.map(function(u){
    return [u.username, u.name, u.email, u.role, u.status, u.vps_count, new Date(u.created * 1000).toISOString().slice(0, 10)];
  }));
};

/* ================= console keyboard and focus ================= */
document.addEventListener("focusin", function(e){
  var el = e.target;
  if(el && el.getAttribute && el.getAttribute("data-term") === "user"){ setTimeout(function(){ el.select(); }, 0); }
});
document.addEventListener("keydown", function(e){
  var el = e.target;
  var kind = el && el.getAttribute && el.getAttribute("data-term");
  if(!kind){ return; }
  if(e.key === "Enter"){ e.preventDefault(); termEnter(el); return; }
  if(kind === "cmd" && S.termId && (e.key === "ArrowUp" || e.key === "ArrowDown")){
    var T = termState(S.termId);
    var idx = T.hi == null ? T.hist.length : T.hi;
    idx = Math.max(0, Math.min(T.hist.length, idx + (e.key === "ArrowUp" ? -1 : 1)));
    T.hi = idx;
    e.preventDefault();
    el.value = T.hist[idx] || "";
  }
});
document.addEventListener("click", function(e){
  var t = e.target;
  if(!t || !t.closest || t.closest("button, a, input") || !t.closest("#con-body, #term-in")){ return; }
  var inp = document.querySelector("#term-in [data-term]");
  if(inp && !window.getSelection().toString()){ inp.focus(); }
});

/* ================= desktop: command palette, keyboard shortcuts, collapsible sidebar ================= */
ICON.pcSide = '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="M9 4v16"/>';
ICON.pcKeys = '<rect x="2" y="6" width="20" height="12" rx="3"/><path d="M6 10h.01M10 10h.01M14 10h.01M18 10h.01M7 14h10"/>';

var pcMac = /Mac|iPhone|iPad/.test(navigator.platform || "");
var pcModKey = pcMac ? "\u2318" : "Ctrl";
var pcWide = window.matchMedia("(min-width: 1100px)");
var PC = {uid: null, gen: 0, vps: null, users: null, tickets: null, modal: null, help: null, sub: null, items: [], at: 0, moved: false, back: null, went: false, g: 0};

var pcStore = function(k, v){
  try {
    if(v === undefined){ return localStorage.getItem(k); }
    localStorage.setItem(k, v);
  } catch(e){}
  return null;
};

/* what the palette knows belongs to one signed-in account only */
function pcForget(){
  PC.gen++;
  PC.uid = S.me ? S.me.id : null;
  PC.vps = PC.users = PC.tickets = null;
  PC.sub = null;
}

/* ---------- recently opened (only ids are stored, names always come from the server) ---------- */
function pcRecent(){
  if(!S.me){ return []; }
  try {
    var a = JSON.parse(pcStore("hero-pc-recent-" + S.me.id) || "[]");
    return Array.isArray(a) ? a : [];
  } catch(e){ return []; }
}
function pcHereId(){
  var r = S.route;
  if(!r){ return ""; }
  if(r.k === "servers" && r.arg){ return "s:" + r.arg; }
  return r.arg ? "" : "p:" + r.k;
}
function pcRemember(){
  var id = pcHereId();
  if(!id || !S.me){ return; }
  var a = pcRecent().filter(function(x){ return x !== id; });
  a.unshift(id);
  pcStore("hero-pc-recent-" + S.me.id, JSON.stringify(a.slice(0, 8)));
}

/* ---------- data ---------- */
function pcLoad(){
  if(!S.me){ return; }
  if(PC.uid !== S.me.id){ pcForget(); }
  var gen = PC.gen;
  var get = function(key, path){
    api("GET", path).then(function(rows){
      if(gen !== PC.gen){ return; }
      PC[key] = rows;
      pcDraw();
    }).catch(function(e){
      if(gen !== PC.gen){ return; }
      if(e && e.status === 401){ showAuth(); return; }
      PC[key] = PC[key] || [];
      pcDraw();
    });
  };
  get("vps", "/api/vps");
  if(isAdmin()){
    get("users", "/api/users");
    get("tickets", "/api/tickets?all");
  } else {
    get("tickets", "/api/tickets");
  }
}

/* ---------- matching ---------- */
function pcToken(tok, text){
  var at = text.indexOf(tok), i, k, hit = [];
  var edge = function(p){ return p === 0 || /[^a-z0-9]/.test(text.charAt(p - 1)); };
  if(at >= 0){
    for(i = 0; i < tok.length; i++){ hit.push(at + i); }
    return {score: 100 - Math.min(at, 40) + (at === 0 ? 40 : (edge(at) ? 25 : 0)), hit: hit};
  }
  if(tok.length < 2){ return null; }
  // letters in order, starting at a word, and close together
  for(var s = 0; s < text.length; s++){
    if(text.charAt(s) !== tok.charAt(0) || !edge(s)){ continue; }
    hit = [s];
    for(k = 1, i = s + 1; k < tok.length && i < text.length; i++){
      if(text.charAt(i) === tok.charAt(k)){ hit.push(i); k++; }
    }
    if(k === tok.length){
      var span = hit[hit.length - 1] - s + 1;
      if(span <= tok.length * 3){ return {score: 40 - (span - tok.length), hit: hit}; }
    }
  }
  return null;
}

function pcMatch(tokens, it){
  var title = it.title.toLowerCase(), extra = String(it.keys || "").toLowerCase(), score = 0, hit = [];
  for(var i = 0; i < tokens.length; i++){
    var m = pcToken(tokens[i], title);
    if(m){ score += m.score; hit = hit.concat(m.hit); }
    else if(tokens[i].length > 1 && (tokens[i].length > 3 ? extra.indexOf(tokens[i]) >= 0 : (" " + extra).indexOf(" " + tokens[i]) >= 0)){ score += 25; }
    else { return null; }
  }
  return {score: score - title.length / 10, hit: hit};
}

function pcMark(text, hit){
  var set = {}, out = "", open = false;
  (hit || []).forEach(function(i){ set[i] = 1; });
  for(var i = 0; i < text.length; i++){
    if(!!set[i] !== open){ out += open ? "</mark>" : "<mark>"; open = !open; }
    out += esc(text.charAt(i));
  }
  return out + (open ? "</mark>" : "");
}

/* ---------- entries ---------- */
var pcTile = function(name, tone){ return '<span class="pc-ic' + (tone ? " " + tone : "") + '">' + icon(name, "sm") + '</span>'; };

function pcGoto(hash){
  PC.went = true;
  go(hash);
  window.scrollTo(0, 0);
}

function pcPages(){
  var admin = isAdmin();
  return NAV.filter(function(n){ return !n.sec && (!n.admin || admin); }).map(function(n){
    return {id: "p:" + n.k, title: n.label, sub: n.admin ? "Administration" : "", keys: n.k + (n.admin ? " admin" : ""), ic: pcTile(n.ic), run: function(){ pcGoto(n.href); }};
  });
}

function pcState(v){
  return v.suspended ? '<span class="pill sm bad">Suspended</span>' : statePill(v.state);
}

function pcServers(){
  return (PC.vps || []).map(function(v){
    return {
      id: "s:" + v.id, title: String(v.name), more: v.id,
      sub: [v.os, v.ip || "no IPv4", isAdmin() ? v.owner_name : ""].filter(Boolean).join("  \u00b7  "),
      keys: [v.os, v.ip, v.kind, KIND_LABEL[v.kind], v.state, v.node_name, isAdmin() ? v.owner_name : ""].join(" "),
      ic: badgeName(v.os, "sm"), right: pcState(v),
      run: function(){ pcGoto("#/servers/" + encodeURIComponent(v.id)); }
    };
  });
}

/* same rules as the buttons on the server page and in the lists; the panel checks them again */
function pcWhyNot(v, word){
  if(v.state === "creating"){ return "Still being built"; }
  if(word === "start" && v.state === "running"){ return "Already running"; }
  if(word !== "start" && v.state !== "running"){ return "Server is not running"; }
  if(word !== "stop" && !isAdmin()){
    if(v.suspended){ return "Server is suspended"; }
    if(v.expires_at && v.expires_at < Date.now() / 1000){ return "Validity has ended"; }
  }
  return "";
}

/* hands over to the page's own action, so the request, message and error handling are the same */
function pcPower(v, word){
  var el = document.createElement("button");
  el.setAttribute("data-act", "vps");
  el.setAttribute("data-id", v.id);
  el.setAttribute("data-do", word);
  var shown = S.server;
  S.server = v;          // ACT.vps reads the server's name from here
  handleAct(el);
  S.server = shown;
}

var PC_VERBS = [
  {w: "console", label: "Open console", ic: "terminal", find: "console terminal shell ssh login"},
  {w: "start", label: "Start", ic: "start", tone: "go", find: "start boot power on"},
  {w: "restart", label: "Restart", ic: "restart", find: "restart reboot power"},
  {w: "stop", label: "Stop", ic: "stop", tone: "warn", find: "stop shutdown power off"}
];

function pcActions(v, inSub){
  return PC_VERBS.map(function(a){
    var why = a.w === "console" ? "" : pcWhyNot(v, a.w);
    return {
      id: "a:" + a.w + ":" + v.id, verb: a, title: inSub ? a.label : a.label + " " + v.name, sub: why || (inSub ? "" : cap(v.state)),
      keys: a.find, ic: pcTile(a.ic, a.tone), off: !!why,
      run: function(){ if(a.w === "console"){ PC.went = true; goTab(v.id, "console"); window.scrollTo(0, 0); } else { pcPower(v, a.w); } }
    };
  });
}

function pcCommands(){
  var list = [{id: "c:create", title: "Create a new server", keys: "add deploy new vps", ic: pcTile("plus"), run: function(){ pcGoto("#/create"); }}];
  if(!isAdmin()){
    list.push({id: "c:ticket", title: "Write to support", keys: "new ticket help question", ic: pcTile("pencil"), run: function(){
      pcGoto("#/support");
      var tries = 0, t = setInterval(function(){
        var f = $("#t-sub");
        if(f){ f.focus(); }
        if(f || ++tries > 30){ clearInterval(t); }
      }, 100);
    }});
  }
  var now = document.documentElement.getAttribute("data-theme");
  THEMES.forEach(function(t){
    list.push({id: "c:theme-" + t[0], title: "Theme: " + t[1], sub: t[2], keys: "switch change colour color appearance dark light", ic: '<span class="pc-ic"><span class="sw ' + t[0] + '"></span></span>',
      right: t[0] === now ? '<span class="pc-tick">' + icon("check", "sm") + '<span class="pc-sr">current</span></span>' : "",
      run: function(){
        var el = document.createElement("button");
        el.setAttribute("data-theme-id", t[0]);
        ACT.theme(el);
      }});
  });
  if(pcWide.matches){
    list.push({id: "c:side", title: document.body.classList.contains("pc-rail") ? "Expand sidebar" : "Collapse sidebar", keys: "menu navigation wide focus", ic: pcTile("pcSide"), run: function(){ pcRail(); }});
  }
  list.push({id: "c:keys", title: "Keyboard shortcuts", keys: "help keys hotkeys", ic: pcTile("pcKeys"), run: function(){ PC.went = false; setTimeout(pcHelp, 0); }});
  list.push({id: "c:out", title: "Sign out", keys: "log out logout exit", ic: pcTile("logout"), run: function(){
    var el = document.createElement("button");
    el.setAttribute("data-act", "logout");
    handleAct(el);
  }});
  return list;
}

function pcUsers(){
  if(!isAdmin()){ return []; }
  return (PC.users || []).map(function(u){
    return {id: "u:" + u.id, title: String(u.username), sub: [u.name, u.email, u.role === "admin" ? "Administrator" : "Customer"].filter(Boolean).join("  \u00b7  "),
      keys: [u.name, u.email, u.role, "user account customer"].join(" "), ic: '<span class="pc-ic pc-av">' + esc(String(u.username).charAt(0).toUpperCase()) + '</span>',
      right: u.status === "active" ? "" : '<span class="pill sm bad">Suspended</span>',
      run: function(){ pcGoto("#/admin/users/" + encodeURIComponent(u.id)); }};
  });
}

function pcTickets(){
  var base = isAdmin() ? "#/admin/tickets/" : "#/support/";
  return (PC.tickets || []).map(function(t){
    return {id: "t:" + t.id, title: "#" + t.id + " " + t.subject, sub: [isAdmin() ? t.username : "", t.vps_name, cap(t.status)].filter(Boolean).join("  \u00b7  "),
      keys: [t.username, t.vps_name, t.status, "ticket support"].join(" "), ic: pcTile("chat"), right: ticketPill(t.status),
      run: function(){ pcGoto(base + t.id); }};
  });
}

/* ---------- what to show for the typed text ---------- */
function pcGroups(q){
  var tokens = q.toLowerCase().split(/\s+/).filter(Boolean);
  if(PC.sub){
    var v = (PC.vps || []).filter(function(x){ return x.id === PC.sub; })[0];
    if(!v){ return []; }
    var page = {id: "s:" + v.id, title: "Open server page", sub: "", ic: pcTile("server"), run: function(){ pcGoto("#/servers/" + encodeURIComponent(v.id)); }};
    var rows = [page].concat(pcActions(v, true));
    if(tokens.length){ rows = rows.filter(function(it){ var m = pcMatch(tokens, it); if(m){ it.hit = m.hit; } return m; }); }
    return [{name: String(v.name), items: rows}];
  }
  if(!tokens.length){
    var servers = pcServers(), pages = pcPages(), byId = {}, here = pcHereId();
    servers.concat(pages).forEach(function(it){ byId[it.id] = it; });
    var recent = pcRecent().filter(function(id){ return id !== here && byId[id]; }).slice(0, 4).map(function(id){ return byId[id]; });
    var shown = {};
    recent.forEach(function(it){ shown[it.id] = 1; });
    var fresh = function(it){ return !shown[it.id]; };
    return [
      {name: "Recently opened", items: recent},
      {name: isAdmin() ? "Servers" : "Your servers", items: servers.filter(fresh).slice(0, 5), more: Math.max(0, servers.filter(fresh).length - 5)},
      {name: "Go to", items: pages.filter(fresh)},
      {name: "Commands", items: pcCommands()}
    ];
  }
  // power actions appear only once an action word is typed, so a name alone never lands on one
  var wanted = function(a){
    return tokens.some(function(t){ return t.length > 1 && (a.find + " open").split(" ").some(function(w){ return w !== "open" && w.indexOf(t) === 0; }); });
  };
  var actions = [];
  (PC.vps || []).forEach(function(v){
    pcActions(v, false).forEach(function(it){ if(!it.off && wanted(it.verb)){ actions.push(it); } });
  });
  var rank = function(name, items, bias){
    var found = [];
    items.forEach(function(it){
      var m = pcMatch(tokens, it);
      if(m){ it.hit = m.hit; it.score = m.score + bias; found.push(it); }
    });
    found.sort(function(a, b){ return b.score - a.score; });
    return {name: name, items: found.slice(0, 7), more: Math.max(0, found.length - 7), top: found.length ? found[0].score : -1e9};
  };
  return [
    rank("Server actions", actions, 6),
    rank("Servers", pcServers(), 8),
    rank("Go to", pcPages(), 4),
    rank("Users", pcUsers(), 2),
    rank("Support tickets", pcTickets(), 0),
    rank("Commands", pcCommands(), 0)
  ].sort(function(a, b){ return b.top - a.top; });
}

/* ---------- the palette ---------- */
function pcDraw(){
  var m = PC.modal;
  if(!m){ return; }
  var input = $(".pc-q", m), list = $("#pc-list", m), q = input.value.trim();
  var keep = PC.moved && PC.items[PC.at] ? PC.items[PC.at].id : null;
  var groups = pcGroups(q).filter(function(g){ return g.items.length; });
  var items = [], html = "";
  groups.forEach(function(g, gi){
    html += '<div role="group" aria-labelledby="pc-g' + gi + '"><div class="pc-g" role="presentation" id="pc-g' + gi + '">' + esc(g.name) + '</div>';
    g.items.forEach(function(it){
      var n = items.push(it) - 1;
      html += '<div class="pc-o' + (it.off ? " off" : "") + '" role="option" id="pc-o' + n + '" data-n="' + n + '" aria-selected="false"' + (it.off ? ' aria-disabled="true"' : '') + '>'
        + it.ic + '<span class="pc-t"><span class="pc-n">' + pcMark(it.title, it.hit) + '</span>' + (it.sub ? '<span class="pc-s">' + esc(it.sub) + '</span>' : '') + '</span>'
        + (it.right || "") + (it.more ? '<span class="pc-more" title="Server actions (right arrow)">Actions ' + icon("arrow", "sm") + '</span>' : '') + '</div>';
    });
    if(g.more){ html += '<div class="pc-rest" role="presentation">' + g.more + ' more, keep typing to narrow the list</div>'; }
    html += '</div>';
  });
  var loading = PC.vps === null;
  if(loading){ html += '<div class="pc-rest" role="presentation">Loading your servers&hellip;</div>'; }
  else if(!items.length){ html += '<div class="pc-none" role="presentation">' + icon("search") + '<span>Nothing matches &ldquo;' + esc(q) + '&rdquo;</span></div>'; }
  var scroll = list.scrollTop;
  list.innerHTML = html;
  PC.items = items;
  var at = 0;
  if(keep){ items.forEach(function(it, i){ if(it.id === keep){ at = i; } }); }
  list.scrollTop = keep ? scroll : 0;
  pcPick(at, !!keep);
  $(".pc-live", m).textContent = items.length + (items.length === 1 ? " result" : " results");
  var v = PC.sub && (PC.vps || []).filter(function(x){ return x.id === PC.sub; })[0];
  $(".pc-crumb", m).classList.toggle("hidden", !v);
  $(".pc-crumb span", m).textContent = v ? v.name : "";
  $(".pc-f-in", m).classList.toggle("hidden", !!v);
  $(".pc-f-back", m).classList.toggle("hidden", !v);
  input.placeholder = v ? "Choose an action" : (isAdmin() ? "Search pages, servers, users, tickets or commands" : "Search pages, servers or commands");
}

function pcPick(n, scroll){
  var m = PC.modal;
  if(!m){ return; }
  var len = PC.items.length, input = $(".pc-q", m);
  PC.at = len ? (n + len) % len : 0;
  $$(".pc-o", m).forEach(function(o){ o.setAttribute("aria-selected", Number(o.getAttribute("data-n")) === PC.at ? "true" : "false"); });
  var el = $("#pc-o" + PC.at, m);
  if(el){
    input.setAttribute("aria-activedescendant", el.id);
    if(scroll){ el.scrollIntoView({block: "nearest"}); }
    if(PC.at === 0){ $("#pc-list", m).scrollTop = 0; }
  } else {
    input.removeAttribute("aria-activedescendant");
  }
}

function pcSub(id){
  PC.sub = id;
  PC.moved = false;
  var input = $(".pc-q", PC.modal);
  input.value = "";
  input.focus();
  pcDraw();
}

function pcRun(n){
  var it = PC.items[n];
  if(!it){ return; }
  if(it.off){ toast(it.sub || "Not available right now", "warn"); return; }
  PC.went = false;
  PC.modal.close("run");
  it.run();
  if(PC.went){ $("#view").focus({preventScroll: true}); }
}

function pcOpen(){
  if(!S.me || PC.modal || topModal()){ return; }
  $$(".pmenu[open]").forEach(function(d){ d.removeAttribute("open"); });
  if(PC.uid !== S.me.id){ pcForget(); }
  PC.sub = null;
  PC.moved = false;
  PC.items = [];
  PC.back = document.activeElement;
  var html = '<div class="pc-top"><span class="pc-mag">' + icon("search") + '</span>'
    + '<button type="button" class="pc-crumb hidden" tabindex="-1" aria-label="Back to search"><span></span></button>'
    + '<input class="pc-q" type="text" role="combobox" aria-expanded="true" aria-controls="pc-list" aria-autocomplete="list" aria-label="Search and commands" autocomplete="off" autocapitalize="off" spellcheck="false">'
    + '<button type="button" class="pc-esc" data-close aria-label="Close">Esc</button></div>'
    + '<div id="pc-list" role="listbox" aria-label="Results"></div>'
    + '<div class="pc-foot" aria-hidden="true"><span><kbd>&uarr;</kbd><kbd>&darr;</kbd> move</span><span><kbd>Enter</kbd> open</span><span class="pc-f-in"><kbd>&rarr;</kbd> server actions</span><span class="pc-f-back hidden"><kbd>Backspace</kbd> back</span><span class="pc-end"><kbd>?</kbd> all shortcuts</span></div>'
    + '<div class="pc-sr pc-live" role="status"></div>';
  PC.modal = modal(html, function(m){
    m.classList.add("pcp");
    $(".box", m).setAttribute("aria-label", "Search and commands");
  }, function(why){
    PC.modal = null;
    PC.sub = null;
    var b = PC.back;
    if(why !== "run" && b && b.focus && document.contains(b)){ b.focus(); }
  });
  var m = PC.modal, input = $(".pc-q", m), list = $("#pc-list", m);
  input.addEventListener("input", function(){ PC.moved = false; pcDraw(); });
  input.addEventListener("keydown", function(e){
    if(e.isComposing){ return; }
    var k = e.key, atEnd = input.selectionStart === input.value.length;
    if(k === "ArrowDown" || k === "ArrowUp"){ e.preventDefault(); PC.moved = true; pcPick(PC.at + (k === "ArrowDown" ? 1 : -1), true); }
    else if(k === "PageDown" || k === "PageUp"){ e.preventDefault(); PC.moved = true; pcPick(Math.max(0, Math.min(PC.items.length - 1, PC.at + (k === "PageDown" ? 6 : -6))), true); }
    else if(k === "Enter"){ e.preventDefault(); if(!e.repeat){ pcRun(PC.at); } }
    else if(k === "Tab"){ e.preventDefault(); }
    else if(k === "?" && !input.value){ e.preventDefault(); PC.modal.close(false); pcHelp(); }
    else if(k === "ArrowRight" && atEnd && PC.items[PC.at] && PC.items[PC.at].more){ e.preventDefault(); pcSub(PC.items[PC.at].more); }
    else if(PC.sub && !input.value && (k === "Backspace" || k === "ArrowLeft")){ e.preventDefault(); pcSub(null); }
    else if(PC.sub && k === "Escape"){ e.preventDefault(); e.stopPropagation(); pcSub(null); }
  });
  list.addEventListener("mousedown", function(e){ e.preventDefault(); });
  list.addEventListener("mousemove", function(e){
    var o = e.target.closest(".pc-o");
    if(o && Number(o.getAttribute("data-n")) !== PC.at){ PC.moved = true; pcPick(Number(o.getAttribute("data-n")), false); }
  });
  list.addEventListener("click", function(e){
    var o = e.target.closest(".pc-o");
    if(!o){ return; }
    var n = Number(o.getAttribute("data-n"));
    if(e.target.closest(".pc-more")){ pcSub(PC.items[n].more); return; }
    pcRun(n);
  });
  $(".pc-crumb", m).addEventListener("click", function(){ pcSub(null); });
  input.focus();
  pcDraw();
  pcLoad();
}

/* ---------- help sheet ---------- */
function pcGoKeys(){
  var list = [["d", "Dashboard", "#/dashboard"], ["s", "My servers", "#/servers"], ["c", "Create server", "#/create"], ["a", "Account & security", "#/account"]];
  if(isAdmin()){
    list.push(["o", "Admin overview", "#/admin"], ["u", "Users", "#/admin/users"], ["v", "All servers", "#/admin/servers"], ["t", "Support tickets", "#/admin/tickets"], ["n", "Nodes", "#/admin/nodes"]);
  } else {
    list.push(["t", "Support", "#/support"]);
  }
  return list;
}

function pcHelp(){
  if(!S.me || PC.help || topModal()){ return; }
  var back = document.activeElement;
  var row = function(keys, text){ return '<div class="pc-hr"><dt>' + keys.map(function(k){ return '<kbd>' + esc(k) + '</kbd>'; }).join(k2(keys)) + '</dt><dd>' + esc(text) + '</dd></div>'; };
  var k2 = function(keys){ return keys[0] === "g" ? '<i>then</i>' : (keys.length === 2 && keys[1] === "7" ? '<i>to</i>' : ""); };
  var general = row([pcModKey, "K"], "Search and commands") + row(["/"], "Search the list on this page") + row(["?"], "This help") + row(["Esc"], "Close a window or menu")
    + row(["1", "7"], "Switch tab on a server page") + (pcWide.matches ? row(["["], "Collapse or expand the sidebar") : "");
  var jump = pcGoKeys().map(function(g){ return row(["g", g[0]], g[1]); }).join("");
  PC.help = modal('<h3>' + icon("pcKeys", "sm") + 'Keyboard shortcuts</h3>'
    + '<div class="pc-help"><section><h4>General</h4><dl>' + general + '</dl></section><section><h4>Go to</h4><dl>' + jump + '</dl></section></div>'
    + '<p class="small dim pc-note">Single keys are off while you type and on the Console tab.</p>'
    + '<div class="actions"><button class="btn" data-close type="button">Done</button></div>', function(m){
      m.classList.add("pc-helpm");
      $(".box", m).setAttribute("aria-label", "Keyboard shortcuts");
      $(".actions [data-close]", m).focus();
      m.addEventListener("keydown", function(e){ if(e.key === "Tab"){ e.preventDefault(); $(".actions [data-close]", m).focus(); } });
    }, function(){
      PC.help = null;
      if(back && back.focus && document.contains(back)){ back.focus(); }
    });
}

/* ---------- collapsible sidebar ---------- */
function pcRailPaint(){
  var on = document.body.classList.contains("pc-rail"), b = $("#pc-railbtn");
  if(!b){ return; }
  var label = (on ? "Expand" : "Collapse") + " sidebar";
  b.setAttribute("aria-label", label);
  b.setAttribute("aria-expanded", on ? "false" : "true");
  b.title = label + "  [";
}
function pcRail(on){
  if(on === undefined){ on = !document.body.classList.contains("pc-rail"); }
  document.body.classList.toggle("pc-rail", !!on);
  pcStore("hero-pc-rail", on ? "1" : "0");
  pcTip(null);
  pcRailPaint();
}
/* names for the icons while the sidebar is narrow */
function pcTip(el){
  var t = $("#pc-tip");
  if(!el || !pcWide.matches || !document.body.classList.contains("pc-rail")){ if(t){ t.remove(); } return; }
  if(!t){
    t = document.createElement("div");
    t.id = "pc-tip";
    t.setAttribute("aria-hidden", "true");
    document.body.appendChild(t);
  }
  t.textContent = el.getAttribute("aria-label") || el.textContent.trim();
  var r = el.getBoundingClientRect();
  t.style.left = (r.right + 12) + "px";
  t.style.top = (r.top + r.height / 2) + "px";
}

/* ---------- mount ---------- */
(function(){
  var bar = $(".topbar"), right = $(".top-r");
  var rail = document.createElement("button");
  rail.type = "button";
  rail.id = "pc-railbtn";
  rail.className = "icon-btn pc-railbtn";
  rail.setAttribute("aria-controls", "side");
  rail.innerHTML = icon("pcSide");
  rail.addEventListener("click", function(){ pcRail(); });
  bar.insertBefore(rail, bar.firstChild);

  var find = document.createElement("button");
  find.type = "button";
  find.id = "pc-find";
  find.className = "pc-find";
  find.setAttribute("aria-label", "Search and commands");
  find.setAttribute("aria-haspopup", "dialog");
  find.setAttribute("aria-keyshortcuts", pcMac ? "Meta+K" : "Control+K");
  find.innerHTML = icon("search", "sm") + '<span>Search or jump to&hellip;</span><kbd>' + pcModKey + ' K</kbd>';
  find.addEventListener("click", pcOpen);
  right.insertBefore(find, right.firstChild);

  if(pcStore("hero-pc-rail") === "1"){ document.body.classList.add("pc-rail"); }
  pcRailPaint();

  var side = $("#side");
  var over = function(e){ pcTip(e.target.closest(".nav a, .foot .icon-btn")); };
  side.addEventListener("mouseover", over);
  side.addEventListener("focusin", over);
  side.addEventListener("mouseleave", function(){ pcTip(null); });
  side.addEventListener("focusout", function(){ pcTip(null); });
  side.addEventListener("scroll", function(){ pcTip(null); });
})();

var pcShowAuth = showAuth;
showAuth = function(){
  if(PC.modal){ PC.modal.close("run"); }
  if(PC.help){ PC.help.close(); }
  pcTip(null);
  pcShowAuth.apply(this, arguments);
  pcForget();
};

var pcDispatch = dispatch;
dispatch = function(){
  var out = pcDispatch.apply(this, arguments);
  pcRemember();
  return out;
};

window.addEventListener("hashchange", function(){
  if(PC.modal){ PC.modal.close("run"); }
  if(PC.help){ PC.help.close(); }
});

/* ---------- shortcuts ---------- */
function pcTyping(t){
  return !!(t && t.nodeType === 1 && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.closest(".con, .con-raw-box")));
}

function pcHint(on){
  var h = $("#pc-hint");
  clearTimeout(PC.gT);
  PC.g = on ? Date.now() : 0;
  if(h){ h.remove(); }
  if(!on){ return; }
  h = document.createElement("div");
  h.id = "pc-hint";
  h.setAttribute("role", "status");
  h.innerHTML = '<b>Go to</b>' + pcGoKeys().map(function(g){ return '<span><kbd>' + g[0] + '</kbd>' + esc(g[1]) + '</span>'; }).join("");
  document.body.appendChild(h);
  PC.gT = setTimeout(function(){ pcHint(false); }, 2500);
}

document.addEventListener("keydown", function(e){
  if(!S.me || e.defaultPrevented || e.isComposing){ return; }
  var t = e.target, k = e.key;
  if((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (k === "k" || k === "K")){
    if(t && t.closest && t.closest(".con")){ return; }   // Ctrl+K belongs to the console there
    e.preventDefault();
    if(PC.modal){ PC.modal.close(false); } else { pcOpen(); }
    return;
  }
  if(k === "Escape"){ pcHint(false); return; }
  if(e.ctrlKey || e.metaKey || e.altKey || e.repeat || pcTyping(t) || topModal()){ return; }
  if(S.route && S.route.k === "servers" && S.route.arg && S.tab === "console"){
    if(k === "?"){ e.preventDefault(); pcHelp(); }
    return;
  }
  if(PC.g && Date.now() - PC.g < 2500){
    if(k === "Shift"){ return; }
    pcHint(false);
    var hit = pcGoKeys().filter(function(g){ return g[0] === k.toLowerCase(); })[0];
    if(hit){ e.preventDefault(); go(hit[2]); window.scrollTo(0, 0); }
    return;
  }
  if(k === "?"){ e.preventDefault(); pcHelp(); }
  else if(k === "/"){
    e.preventDefault();
    var box = $('#view input[type="search"]');
    if(box){ box.focus(); box.select(); } else { pcOpen(); }
  }
  else if(k === "g"){ pcHint(true); }
  else if(k === "[" && pcWide.matches){ e.preventDefault(); pcRail(); }
  else if(/^[1-9]$/.test(k) && S.route && S.route.k === "servers" && S.route.arg && SERVER_TABS[Number(k) - 1]){
    e.preventDefault();
    goTab(S.route.arg, SERVER_TABS[Number(k) - 1][0]);
  }
});
/* ================= phone app shell: dock, bottom sheets, action bars ================= */
(function(){
  var shell = window.matchMedia("(max-width: 1000px)");   // dock and sheets
  var phone = window.matchMedia("(max-width: 760px)");    // phone page layouts

  ICON.mobMore = '<circle cx="5" cy="5" r="1.6"/><circle cx="12" cy="5" r="1.6"/><circle cx="19" cy="5" r="1.6"/><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/><circle cx="5" cy="19" r="1.6"/><circle cx="12" cy="19" r="1.6"/><circle cx="19" cy="19" r="1.6"/>';
  ICON.mobBack = '<path d="M15 5l-7 7 7 7"/>';
  ICON.mobAdd = '<path d="M12 5v14M5 12h14"/>';
  ICON.mobDots = '<circle cx="5" cy="12" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="19" cy="12" r="1.5"/>';

  /* let the page use the whole screen, and behave like an app when added to the home screen */
  var vp = $('meta[name="viewport"]');
  if(vp && vp.content.indexOf("viewport-fit") < 0){ vp.content += ",viewport-fit=cover"; }
  [["mobile-web-app-capable", "yes"], ["apple-mobile-web-app-capable", "yes"]].forEach(function(m){
    var el = document.createElement("meta");
    el.name = m[0];
    el.content = m[1];
    document.head.appendChild(el);
  });

  var buzz = function(){
    if(shell.matches && navigator.vibrate && navigator.userActivation && navigator.userActivation.isActive){ navigator.vibrate(8); }
  };

  /* ---------- fixed pieces ---------- */
  var bar = document.createElement("div");
  bar.id = "mob-bar";
  $("#app").appendChild(bar);

  var top = $(".topbar");
  var lead = document.createElement("button");
  lead.id = "mob-lead";
  lead.type = "button";
  top.insertBefore(lead, top.firstChild);
  var meBtn = document.createElement("button");
  meBtn.id = "mob-me";
  meBtn.type = "button";
  meBtn.setAttribute("aria-label", "Menu and account");
  $(".top-r").appendChild(meBtn);

  /* ---------- bottom sheet ---------- */
  var sheet = null;

  function dropSheet(){
    if(!sheet){ return; }
    var s = sheet;
    sheet = null;
    s.el.classList.add("out");
    s.el.style.pointerEvents = "none";
    document.body.classList.remove("mob-lock");
    setTimeout(function(){ s.el.remove(); }, 220);
    if(s.from && s.from.isConnected){ s.from.focus({preventScroll: true}); }
  }

  /* close and take back the history entry that lets the phone's Back button close the sheet */
  function closeSheet(){
    if(!sheet){ return; }
    dropSheet();
    if(history.state && history.state.mobSheet){ history.back(); }
  }

  function openSheet(label, html){
    dropSheet();
    var el = document.createElement("div");
    el.className = "mob-sheet";
    el.innerHTML = '<div class="mob-shade"></div><div class="mob-card" role="dialog" aria-modal="true" tabindex="-1" aria-label="' + esc(label) + '"><div class="mob-grab"></div>' + html + '</div>';
    sheet = {el: el, from: document.activeElement};
    document.body.appendChild(el);
    document.body.classList.add("mob-lock");
    if(!(history.state && history.state.mobSheet)){ history.pushState({mobSheet: 1}, ""); }
    $(".mob-card", el).focus({preventScroll: true});
    el.addEventListener("click", function(e){
      if(e.target.classList.contains("mob-shade") || e.target.closest("[data-mob-close]")){ closeSheet(); return; }
      var a = e.target.closest("a[href^='#']");
      if(a){
        e.preventDefault();
        var to = a.getAttribute("href");
        var pushed = history.state && history.state.mobSheet;
        dropSheet();
        if(pushed){
          if(location.hash === to){ history.back(); } else { location.replace(to); }
        } else { go(to); }
        return;
      }
      if(e.target.closest("button:not(:disabled)")){ buzz(); closeSheet(); }   // the panel's own click handler still runs
    });
    return el;
  }

  window.addEventListener("popstate", function(){ if(sheet){ dropSheet(); } });
  document.addEventListener("keydown", function(e){ if(e.key === "Escape" && sheet){ closeSheet(); } });

  /* drag a sheet or a dialog down to dismiss it */
  var drag = null;
  document.addEventListener("touchstart", function(e){
    drag = null;
    if(e.touches.length !== 1){ return; }
    var box = e.target.closest(".mob-card, .modal .box");
    if(!box || e.target.closest("input, textarea, select, .con-raw-box")){ return; }
    if(box.scrollTop > 0){ return; }
    var modalEl = box.closest(".modal");
    if(modalEl){
      /* never lose a password or join command that is shown only once */
      if(!phone.matches || box.querySelector(".secret, .cmd") || !box.querySelector("[data-close]")){ return; }
    }
    drag = {box: box, modal: modalEl, y: e.touches[0].clientY, d: 0};
  }, {passive: true});
  document.addEventListener("touchmove", function(e){
    if(!drag){ return; }
    drag.d = Math.max(0, e.touches[0].clientY - drag.y);
    if(drag.d > 6){
      if(e.cancelable){ e.preventDefault(); }
      drag.box.style.transition = "none";
      drag.box.style.transform = "translateY(" + drag.d + "px)";
    }
  }, {passive: false});
  var dragEnd = function(){
    if(!drag){ return; }
    var g = drag;
    drag = null;
    g.box.style.transition = "";
    if(g.d > 90){
      if(g.modal){ g.modal.close(false); } else { closeSheet(); }
    } else {
      g.box.style.transform = "";
    }
  };
  document.addEventListener("touchend", dragEnd);
  document.addEventListener("touchcancel", dragEnd);

  /* ---------- "More": every section of the panel ---------- */
  function moreSheet(){
    var html = "", open = false;
    var here = $("#nav a.on");
    $$("#nav > *").forEach(function(n){
      if(n.classList.contains("sec")){
        html += (open ? "</div>" : "") + '<h5>' + esc(n.textContent) + '</h5><div class="mob-tiles">';
        open = true;
      } else if(n.tagName === "A"){
        if(!open){ html += '<div class="mob-tiles">'; open = true; }
        var svg = n.querySelector("svg");
        var label = n.querySelector("span");
        var short = n.getAttribute("data-k") === "account" ? "Account" : (label ? label.textContent : n.textContent);
        html += '<a href="' + esc(n.getAttribute("href")) + '"' + (n === here ? ' class="on" aria-current="page"' : '') + '><i>' + (svg ? svg.outerHTML : "") + '</i><span>' + esc(short) + '</span></a>';
      }
    });
    if(open){ html += "</div>"; }
    var t = themeNow();
    var themes = '<h5>Theme</h5><div class="mob-themes">' + THEMES.map(function(x){
      return '<button type="button" data-act="theme" data-theme-id="' + x[0] + '"' + (x[0] === t ? ' class="on" aria-current="true"' : '') + '><span class="sw ' + x[0] + '"></span>' + x[1] + '</button>';
    }).join("") + '</div>';
    var name = S.me ? (S.me.name || S.me.username) : "";
    openSheet("Menu", '<div class="mob-who"><div class="avatar">' + esc(String(name || "H").charAt(0).toUpperCase()) + '</div><div class="grow"><b>' + esc(name) + '</b><span>' + (isAdmin() ? "Administrator" : "Customer") + '</span></div>'
      + '<button class="icon-btn" type="button" data-mob-close aria-label="Close">' + icon("mobAdd") + '</button></div>'
      + html + themes
      + '<button class="btn ghost block mob-out" type="button" data-act="logout">' + icon("logout", "sm") + 'Sign out</button>');
  }

  meBtn.addEventListener("click", moreSheet);

  /* menus (power, and any other list of actions) open as a sheet on a phone */
  document.addEventListener("click", function(e){
    if(!phone.matches){ return; }
    var sum = e.target.closest(".pmenu > summary");
    if(!sum){ return; }
    var list = sum.parentNode.querySelector(".pmenu-list");
    if(!list || !list.children.length || !Array.prototype.every.call(list.children, function(c){ return c.classList.contains("pm-item"); })){ return; }
    e.preventDefault();
    openSheet(sum.getAttribute("aria-label") || sum.textContent.trim() || "Actions", '<div class="mob-list">' + list.innerHTML + '</div>');
  }, true);

  /* ---------- dock ---------- */
  var renderNavBase = renderNav;
  renderNav = function(){
    renderNavBase();
    var items = [["dashboard", "Home", "dash", "#/dashboard"], ["servers", "Servers", "server", "#/servers"], ["create", "Create", "mobAdd", "#/create"],
      isAdmin() ? ["admin/tickets", "Tickets", "chat", "#/admin/tickets"] : ["support", "Support", "chat", "#/support"]];
    $("#dock").innerHTML = items.map(function(d){
      return '<a href="' + d[3] + '" data-k="' + d[0] + '"' + (d[0] === "create" ? ' class="mob-fab"' : '') + '><i>' + icon(d[2]) + '</i><span>' + d[1] + '</span></a>';
    }).join("") + '<button type="button" id="mob-more" aria-haspopup="dialog"><i>' + icon("mobMore") + '</i><span>More</span></button>';
    meBtn.textContent = String((S.me && S.me.username) || "H").charAt(0).toUpperCase();
  };
  $("#dock").addEventListener("click", function(e){
    if(e.target.closest("#mob-more")){ buzz(); moreSheet(); }
    else if(e.target.closest("a")){ buzz(); }
  });

  /* ---------- top bar: back on inner pages, logo elsewhere ---------- */
  var listPage = "#/servers";   // where Back from a server should lead

  function parentPage(){
    var p = parseHash();
    if(p[0] === "servers" && p[1]){ return listPage; }
    if(p[0] === "create"){ return "#/dashboard"; }
    if(p[0] === "support" && p[1]){ return "#/support"; }
    if(p[0] === "admin" && p[1] === "users" && p[2]){ return "#/admin/users"; }
    if(p[0] === "admin" && p[1] === "tickets" && p[2]){ return "#/admin/tickets"; }
    return "";
  }
  lead.addEventListener("click", function(){ buzz(); go(parentPage() || "#/dashboard"); });

  var setActiveBase = setActiveNav;
  var lastPath = "";
  setActiveNav = function(k){
    setActiveBase(k);
    var h = location.hash || "#/dashboard";
    if(/^#\/(dashboard|servers|admin\/servers)?\/?$/.test(h)){ listPage = h; }
    var more = $("#mob-more");
    if(more){ more.classList.toggle("on", !$("#dock a.on")); }
    var back = parentPage();
    lead.className = back ? "back" : "home";
    lead.setAttribute("aria-label", back ? "Back" : "Home");
    lead.innerHTML = back ? icon("mobBack") : '<span class="logo-mark">' + ($(".side .logo-mark") || {innerHTML: ""}).innerHTML + '</span>';
    var p = parseHash();
    var server = p[0] === "servers" && !!p[1];
    var consoleTab = server && p[2] === "console";
    document.body.classList.toggle("mob-detail", server || p[0] === "create");
    document.body.classList.toggle("mob-console", consoleTab);
    document.body.classList.remove("mob-typing");
    if(h !== lastPath){
      lastPath = h;
      if(shell.matches){ window.scrollTo(0, 0); }
    }
    if(sheet){ dropSheet(); }
    paintBar();
  };

  /* ---------- sticky action bar (server page and create page) ---------- */
  var barHtml = "";

  function serverBar(v){
    var src = function(word){ return $('#view .hero-acts [data-do="' + word + '"]'); };
    var locked = v.suspended && !isAdmin();
    var tile = function(word, ic, label, tone){
      var b = src(word);
      var off = locked || !b || b.disabled;
      return '<button type="button" class="' + (off ? "" : tone || "") + '" data-act="' + (word === "start" ? "vps" : "mob-power") + '" data-id="' + esc(v.id) + '" data-do="' + word + '"' + (off ? " disabled" : "") + '>' + icon(ic) + '<span>' + label + '</span></button>';
    };
    var on = v.state === "running";
    return (on ? tile("stop", "stop", "Stop", "warn") : tile("start", "start", "Start", "main"))
      + tile("restart", "restart", "Restart")
      + '<a class="' + (on && !locked ? "main" : "") + '" href="#/servers/' + esc(v.id) + '/console">' + icon("terminal") + '<span>Console</span></a>'
      + '<button type="button" data-mob="server-more">' + icon("mobDots") + '<span>Actions</span></button>';
  }

  function createBar(){
    var C = S.create;
    var os = (S.os || []).filter(function(o){ return o.id === C.os; })[0];
    var val = function(id, d){ var el = $(id); return el && el.value ? Number(el.value) : d; };
    var btn = $("#btn-create");
    return '<div class="mob-sum"><b>' + esc(os ? os.name : "Choose a system") + '</b><span>' + esc(val("#c-cpu", C.cpu)) + ' vCPU, ' + esc(gb(val("#c-ram", C.ram))) + ', ' + esc(val("#c-disk", C.disk)) + ' GB, ' + esc(C.days || 30) + ' days</span></div>'
      + '<button type="button" class="btn" data-mob="create"' + (btn && !btn.disabled ? "" : " disabled") + '>Create</button>';
  }

  function paintBar(){
    var p = parseHash(), html = "", cls = "";
    var v = S.server;
    if(p[0] === "servers" && p[1] && p[2] !== "console" && v && v.id === p[1] && $("#view .srv-hero")){
      html = serverBar(v);
      cls = "tiles";
    } else if(p[0] === "create" && $("#btn-create")){
      html = createBar();
      cls = "create";
    }
    if(html !== barHtml){
      barHtml = html;
      bar.innerHTML = html;
    }
    bar.className = cls;
  }

  ACT["mob-power"] = function(el){ return ACT.vps(el); };   // ACT.vps asks before stop, restart and force off

  bar.addEventListener("click", function(e){
    var b = e.target.closest("[data-mob]");
    if(e.target.closest("button, a")){ buzz(); }
    if(!b){ return; }
    var what = b.getAttribute("data-mob");
    if(what === "create"){
      var form = $('#view form[data-form="create"]');
      if(form){ form.requestSubmit($("#btn-create")); }
      return;
    }
    var v = S.server;
    var items = "";
    var kill = $('#view .hero-acts [data-do="kill"]');
    if(kill){ items += kill.outerHTML.replace("data-act=\"vps\"", "data-act=\"mob-power\""); }
    var ip = v.ip_info && v.ip_info.ip;
    if(ip){
      items += '<button class="pm-item" type="button" data-copy="' + esc(ip) + '">' + icon("copy", "sm") + 'Copy IP address</button>'
        + '<button class="pm-item" type="button" data-copy="' + esc("ssh root@" + ip) + '">' + icon("terminal", "sm") + 'Copy SSH command</button>';
    }
    items += '<a class="pm-item" href="#/support">' + icon("chat", "sm") + 'Get support</a>';
    $$('#view .hero-acts > [data-act="suspend"], #view .hero-acts > [data-act="del"]').forEach(function(x){
      var c = x.cloneNode(true);
      $$(".ripple", c).forEach(function(r){ r.remove(); });
      c.className = "pm-item" + (c.getAttribute("data-act") === "del" ? " bad" : " warn");
      items += c.outerHTML;
    });
    openSheet("Server actions", '<h4>' + esc(v.name) + '</h4><div class="mob-list">' + items + '</div>');
  });

  /* ---------- console helpers: keys a phone keyboard does not have ---------- */
  var QUICK = [["up", "\u2191"], ["down", "\u2193"], ["ls -la", "ls -la"], ["df -h", "df -h"], ["free -h", "free -h"], ["uptime", "uptime"], ["clear", "clear"], ["exit", "exit"]];

  function consoleKeys(){
    var foot = $("#term-in");
    if(!foot){ return; }
    var inp = $("[data-term]", foot);
    if(inp && !inp.hasAttribute("autocapitalize")){
      inp.setAttribute("autocapitalize", "off");
      inp.setAttribute("autocorrect", "off");
      inp.setAttribute("spellcheck", "false");
      inp.setAttribute("enterkeyhint", inp.getAttribute("data-term") === "cmd" ? "send" : "go");
    }
    var row = $("#mob-keys");
    if(!row){
      row = document.createElement("div");
      row.id = "mob-keys";
      row.innerHTML = QUICK.map(function(q){ return '<button type="button" data-key="' + esc(q[0]) + '"' + (q[0] === "up" ? ' aria-label="Previous command"' : q[0] === "down" ? ' aria-label="Next command"' : '') + '>' + esc(q[1]) + '</button>'; }).join("");
      var con = foot.closest(".con");
      con.parentNode.insertBefore(row, con.nextSibling);
      row.addEventListener("click", function(e){
        var b = e.target.closest("button");
        var field = $('#term-in [data-term="cmd"]');
        if(!b || !field){ return; }
        var key = b.getAttribute("data-key");
        field.focus({preventScroll: true});
        if(key === "up" || key === "down"){
          field.dispatchEvent(new KeyboardEvent("keydown", {key: key === "up" ? "ArrowUp" : "ArrowDown", bubbles: true}));
        } else {
          field.value = key;
        }
      });
    }
    var off = !$('[data-term="cmd"]', foot);   // only useful once logged in
    if(row.classList.contains("off") !== off){ row.classList.toggle("off", off); }
  }

  /* ---------- keep scrolling strips where the person left them ---------- */
  var tabKey = "", tabLeft = 0, chipLeft = {};

  function keepStrips(){
    var tabs = $("#view .tabbar");
    if(tabs && !tabs.mobSeen){
      tabs.mobSeen = true;
      var key = location.hash;
      var on = $("a.on", tabs);
      if(key === tabKey){ tabs.scrollLeft = tabLeft; }
      else if(on){
        tabs.scrollLeft = on.offsetLeft - tabs.offsetLeft - (tabs.clientWidth - on.offsetWidth) / 2;
        tabKey = key;
        tabLeft = tabs.scrollLeft;
      }
      tabs.addEventListener("scroll", function(){ tabLeft = tabs.scrollLeft; }, {passive: true});
    }
    $$("#view .filters").forEach(function(f, i){
      if(f.mobSeen){ return; }
      f.mobSeen = true;
      var key = location.hash + ":" + i;
      if(chipLeft[key]){ f.scrollLeft = chipLeft[key]; }
      f.addEventListener("scroll", function(){ chipLeft[key] = f.scrollLeft; }, {passive: true});
    });
  }

  var queued = false;
  new MutationObserver(function(){
    if(!shell.matches){ return; }
    keepStrips();
    if(queued){ return; }
    queued = true;
    Promise.resolve().then(function(){
      queued = false;
      consoleKeys();
      paintBar();
    });
  }).observe($("#view"), {childList: true, subtree: true});

  $("#view").addEventListener("input", function(){ if(shell.matches){ paintBar(); } });
  $("#view").addEventListener("change", function(){ if(shell.matches){ paintBar(); } });

  /* the whole server card opens the server */
  $("#view").addEventListener("click", function(e){
    if(!phone.matches || e.target.closest("a, button, input, label, select")){ return; }
    var card = e.target.closest(".srv");
    var link = card && $("a.n", card);
    if(link){ go(link.getAttribute("href")); }
  });

  /* while the keyboard is up, the bottom bars get out of the way */
  var typing = function(el){ return el && el.matches && el.matches("textarea, input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=file])"); };
  document.addEventListener("focusin", function(e){ if(typing(e.target)){ document.body.classList.add("mob-typing"); } });
  document.addEventListener("focusout", function(){
    setTimeout(function(){ if(!typing(document.activeElement)){ document.body.classList.remove("mob-typing"); } }, 80);
  });

  var authBase = showAuth;
  showAuth = function(){
    dropSheet();
    document.body.classList.remove("mob-detail", "mob-console", "mob-typing");
    authBase();
    ["#l-user", "#r-user", "#r-email"].forEach(function(id){ var el = $(id); if(el){ el.setAttribute("autocapitalize", "off"); el.setAttribute("autocorrect", "off"); } });
  };
})();

/* ================= boot ================= */
api("GET", "/api/public").then(function(p){ S.pub = p; applyPublic(); }).catch(function(){ applyPublic(); });
api("GET", "/api/me").then(function(me){
  S.me = me;
  enterApp();
}).catch(function(){
  showAuth();
});

})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- HTTP server
def drop_sessions(uid, keep=None):
    with SESSIONS_LOCK:
        for tok in [k for k, s in SESSIONS.items() if s["who"]["id"] == uid and k != keep]:
            SESSIONS.pop(tok, None)


# Too many tries from one address are refused for a while.
ATTEMPTS = {}
ATTEMPTS_LOCK = threading.Lock()


def throttle(key, limit, window, add=True):
    t = time.time()
    with ATTEMPTS_LOCK:
        if len(ATTEMPTS) > 5000:
            ATTEMPTS.clear()
        q = ATTEMPTS.setdefault(key, collections.deque(maxlen=200))
        while q and q[0] < t - window:
            q.popleft()
        if len(q) >= limit:
            raise ApiError(429, "too many tries. Wait a few minutes and try again")
        if add:
            q.append(t)
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "HeroCloud/" + VERSION
    timeout = 60   # a client that stops sending does not keep its thread

    def log_message(self, fmt, *args):
        return

    def _send(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj, headers=None):
        self._send(code, json.dumps(obj, default=str), headers=headers)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "bad Content-Length")
        if n < 0 or n > 1_000_000:
            raise ApiError(413, "request too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw.decode() or "{}")
        except ValueError:
            raise ApiError(400, "invalid JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "expected a JSON object")
        return data

    def _bg_admin(self, m):
        if m == "DELETE":
            old = os.path.basename(get_setting("bg_file", ""))
            if old and os.path.isfile(os.path.join(MEDIA_DIR, old)):
                os.remove(os.path.join(MEDIA_DIR, old))
            set_setting("bg_file", "")
            set_setting("bg_kind", "none")
            log("background removed by an administrator")
            return self._json(200, public_info())
        name = urlparse(self.path).query
        qs = dict(p.split("=", 1) for p in name.split("&") if "=" in p)
        orig = unquote(qs.get("name", ""))
        ext = orig.rsplit(".", 1)[-1].lower() if "." in orig else ""
        if ext not in BG_TYPES:
            raise ApiError(400, "use a JPG, PNG, WEBP, GIF, MP4 or WEBM file")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "bad Content-Length")
        if n <= 0:
            raise ApiError(400, "empty file")
        if n > BG_MAX:
            raise ApiError(413, "file is larger than 40 MB")
        data = self.rfile.read(n)
        if len(data) != n or not bg_sniff(data, ext):
            raise ApiError(400, "the file content does not match its extension")
        kind = BG_TYPES[ext][0]
        fn = "bg-" + uuid.uuid4().hex[:16] + "." + ext
        os.makedirs(MEDIA_DIR, exist_ok=True)
        with open(os.path.join(MEDIA_DIR, fn), "wb") as f:
            f.write(data)
        old = os.path.basename(get_setting("bg_file", ""))
        if old and old != fn and os.path.isfile(os.path.join(MEDIA_DIR, old)):
            os.remove(os.path.join(MEDIA_DIR, old))
        set_setting("bg_file", fn)
        set_setting("bg_kind", kind)
        log(f"background {kind} uploaded ({n // 1024} KB)")
        return self._json(200, public_info())

    def _serve_bg(self):
        kind = get_setting("bg_kind", "none")
        fn = os.path.basename(get_setting("bg_file", ""))
        fp = os.path.join(MEDIA_DIR, fn)
        if kind == "none" or not fn or not os.path.isfile(fp):
            raise ApiError(404, "no background")
        ctype = BG_TYPES[fn.rsplit(".", 1)[-1].lower()][1]
        size = os.path.getsize(fp)
        start, end, code = 0, size - 1, 200
        mm = re.fullmatch(r"bytes=(\d*)-(\d*)", self.headers.get("Range", "").strip())
        if mm and size:
            if mm.group(1):
                start = int(mm.group(1))
                end = int(mm.group(2)) if mm.group(2) else size - 1
            else:
                start = max(0, size - int(mm.group(2) or 0))
            end = min(end, size - 1)
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            code = 206
        with open(fp, "rb") as f:
            f.seek(start)
            data = f.read(end - start + 1)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Accept-Ranges", "bytes")
        if code == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _session_token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "hero_session":
                return v
        return None

    def _user(self):
        tok = self._session_token()
        if not tok:
            return None
        with SESSIONS_LOCK:
            s = SESSIONS.get(tok)
            if s and s["exp"] > time.time():
                s["last"] = time.time()
                row = DB.one("SELECT username, role, status FROM users WHERE id=?", (s["who"]["id"],))
                if row and row["status"] == "active":
                    return {"id": s["who"]["id"], "username": row["username"], "role": row["role"]}
            SESSIONS.pop(tok, None)
        return None

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")

    def _route(self, m):
        try:
            path = urlparse(self.path).path
            if path == "/" and m == "GET":
                return self._send(200, PAGE_HTML, "text/html; charset=utf-8")
            if path == "/bg" and m == "GET":
                return self._serve_bg()
            if path == "/manifest.webmanifest" and m == "GET":
                return self._send(200, json.dumps(web_manifest()), "application/manifest+json")
            if path in ("/icon-192.png", "/icon-512.png") and m == "GET":
                return self._send(200, base64.b64decode(APP_ICONS[path[6:9]]), "image/png")
            if path.startswith("/api/agent/"):
                return self._agent_api(m, path)
            if not path.startswith("/api/"):
                raise ApiError(404, "not found")
            if path == "/api/login" and m == "POST":
                return self._login()
            if path == "/api/register" and m == "POST":
                return self._register()
            if path == "/api/public" and m == "GET":
                return self._json(200, public_info())
            user = self._user()
            if not user:
                raise ApiError(401, "login required")
            if path == "/api/settings/background" and m in ("POST", "DELETE"):
                if user["role"] != "admin":
                    raise ApiError(403, "admin only")
                return self._bg_admin(m)
            return self._api(m, path, user)
        except ApiError as e:
            self._json(e.code, {"error": e.msg})
        except Exception as e:
            log(f"server error on {m} {self.path}: {e}", "error")
            self._json(500, {"error": "internal error, see panel log"})

    def _start_session(self, who):
        tok = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            t = time.time()
            SESSIONS[tok] = {"who": who, "exp": t + SESSION_TTL, "sid": sha(tok)[:16], "created": t,
                             "last": t, "ua": (self.headers.get("User-Agent", "") or "")[:160],
                             "ip": self.client_address[0]}
        self._json(200, {"ok": True, "user": who["username"], "role": who["role"]},
                   headers={"Set-Cookie": f"hero_session={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"})

    def _login(self):
        b = self._body()
        ident = str(b.get("username", "")).strip()
        ip = self.client_address[0]
        keys = ((("ip", ip), 30), (("user", ip, ident.lower()), 8))
        for key, limit in keys:
            throttle(key, limit, 900, add=False)
        row = DB.one("SELECT * FROM users WHERE username=? OR email=?", (ident, ident.lower()))
        if not row or not check_pw(str(b.get("password", "")), row["pw"]):
            for key, limit in keys:
                throttle(key, limit, 900)
            log(f"failed sign-in for '{ident[:40]}' from {ip}", "warn")
            time.sleep(1)
            raise ApiError(401, "wrong username/email or password")
        if row["status"] != "active":
            raise ApiError(403, "this account is disabled, contact the admin")
        self._start_session({"id": row["id"], "username": row["username"], "role": row["role"]})

    def _register(self):
        b = self._body()
        if get_setting("registration", "open") != "open":
            raise ApiError(403, "new registrations are closed by the admin")
        username = str(b.get("username", "")).strip()
        email = str(b.get("email", "")).strip().lower()
        name = str(b.get("name", "")).strip()[:60]
        pw = str(b.get("password", ""))
        if not valid_user(username):
            raise ApiError(400, "username: 3-32 characters, letters, digits, . _ - only")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 120:
            raise ApiError(400, "enter a valid email address")
        if len(pw) < 8:
            raise ApiError(400, "password must be at least 8 characters")
        if DB.one("SELECT id FROM users WHERE lower(username)=lower(?) OR email=?", (username, email)):
            raise ApiError(409, "this username or email is already registered")
        throttle(("reg", self.client_address[0]), 5, 3600)
        uid = uuid.uuid4().hex[:12]
        DB.q("INSERT INTO users(id,username,email,name,pw,role,status,created) VALUES(?,?,?,?,?,?,?,?)",
             (uid, username, email, name or username, hash_pw(pw), "user", "active", now()))
        log(f"new account registered: {username}")
        self._start_session({"id": uid, "username": username, "role": "user"})

    def _api(self, m, path, sess):
        user, uid, role = sess["username"], sess["id"], sess["role"]
        if is_admin_only(m, path) and role != "admin":
            raise ApiError(403, "admin only")
        b = self._body() if m == "POST" else {}
        panel_url = f"{self.headers.get('X-Forwarded-Proto', 'http')}://{self.headers.get('Host', 'localhost')}"

        if path == "/api/me" and m == "GET":
            row = DB.one("SELECT id, username, email, name, role, created FROM users WHERE id=?", (uid,))
            if not row:
                raise ApiError(401, "login required")
            return self._json(200, row)
        if path == "/api/logout" and m == "POST":
            tok = self._session_token()
            with SESSIONS_LOCK:
                SESSIONS.pop(tok, None)
            return self._json(200, {"ok": True},
                              headers={"Set-Cookie": "hero_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
        if path == "/api/overview" and m == "GET":
            return self._json(200, overview(role, uid))
        if path == "/api/os" and m == "GET":
            off = {r["id"] for r in DB.all("SELECT id FROM os_off")}
            return self._json(200, [{"id": o["id"], "name": o["name"], "kinds": o["kinds"]}
                                    for o in OS_CATALOG if o["id"] not in off])

        # nodes
        if path == "/api/nodes" and m == "GET":
            out = [node_api(n) for n in DB.all("SELECT * FROM nodes ORDER BY kind DESC, name")]
            if role != "admin":
                for n in out:
                    if isinstance(n.get("stats"), dict):
                        n["stats"].pop("vms", None)   # names and usage of other customers' servers
            return self._json(200, out)
        if path == "/api/nodes" and m == "POST":
            name = clean_name(b.get("name"))
            if DB.one("SELECT id FROM nodes WHERE name=?", (name,)):
                raise ApiError(409, "node name already exists")
            if DB.one("SELECT COUNT(*) AS c FROM nodes WHERE kind='agent'")["c"] >= MAX_NODES:
                raise ApiError(409, f"node limit reached ({MAX_NODES} nodes per panel)")
            nid = uuid.uuid4().hex[:12]
            tok = secrets.token_urlsafe(32)
            DB.q("INSERT INTO nodes(id,name,kind,token_hash,last_seen,stats,created,bridge) VALUES(?,?,?,?,?,?,?,?)",
                 (nid, name, "agent", sha(tok), 0, "{}", now(), "br0"))
            log(f"{user} added node {name}")
            return self._json(200, {"id": nid, "name": name, "token": tok, "join": join_cmd(panel_url, tok)})
        mm = re.fullmatch(r"/api/nodes/([\w-]+)/(bridge|token)", path)
        if mm and m == "POST":
            node = need_node(mm.group(1))
            if mm.group(2) == "bridge":
                br = str(b.get("bridge", "")).strip()
                if not BRIDGE_RE.match(br):
                    raise ApiError(400, "bridge: letters, digits, . _ - (max 15)")
                DB.q("UPDATE nodes SET bridge=? WHERE id=?", (br, node["id"]))
                return self._json(200, {"ok": True})
            if node["kind"] != "agent":
                raise ApiError(400, "the local node has no token")
            tok = secrets.token_urlsafe(32)
            DB.q("UPDATE nodes SET token_hash=? WHERE id=?", (sha(tok), node["id"]))
            log(f"{user} rotated token for {node['name']}")
            return self._json(200, {"name": node["name"], "token": tok, "join": join_cmd(panel_url, tok)})
        mm = re.fullmatch(r"/api/nodes/([\w-]+)", path)
        if mm and m == "DELETE":
            node = need_node(mm.group(1))
            if node["kind"] == "local":
                raise ApiError(400, "the local node cannot be removed")
            if DB.one("SELECT id FROM vps WHERE node_id=?", (node["id"],)):
                raise ApiError(409, "remove this node's VPS first")
            DB.q("DELETE FROM ips WHERE node_id=? AND vps_id IS NULL", (node["id"],))
            DB.q("DELETE FROM nodes WHERE id=?", (node["id"],))
            log(f"{user} removed node {node['name']}")
            return self._json(200, {"ok": True})

        # plans, announcement, support, bulk actions
        if path == "/api/notice" and m == "GET":
            return self._json(200, notice())
        if path == "/api/admin/notice" and m == "POST":
            on = b.get("on") in (True, 1, "1", "on")
            level = str(b.get("level", "info"))
            if level not in ("info", "ok", "warn", "bad"):
                raise ApiError(400, "unknown announcement type")
            text = clean_text(b.get("text"), 400, "Announcement") if on else str(b.get("text") or "").strip()[:400]
            for k, v in (("notice_on", "1" if on else "0"), ("notice_level", level), ("notice_text", text)):
                set_setting(k, v)
            log(f"{user} {'published' if on else 'turned off'} the announcement")
            return self._json(200, notice())
        if path == "/api/plans" and m == "GET":
            where = "" if role == "admin" else " WHERE active=1"
            return self._json(200, DB.all("SELECT * FROM plans" + where + " ORDER BY vcpu, ram_mb, disk_gb, name"))
        if path == "/api/admin/plans" and m == "POST":
            f = plan_fields(b)
            if DB.one("SELECT COUNT(*) AS c FROM plans")["c"] >= 50:
                raise ApiError(409, "plan limit reached (50)")
            pid = uuid.uuid4().hex[:12]
            DB.q("INSERT INTO plans(id,name,vcpu,ram_mb,disk_gb,price,active,created) VALUES(?,?,?,?,?,?,?,?)",
                 (pid,) + f + (now(),))
            log(f"{user} added plan {f[0]}")
            return self._json(200, {"id": pid})
        if path == "/api/admin/plans-only" and m == "POST":
            on = b.get("on") in (True, 1, "1", "on")
            if on and not DB.one("SELECT id FROM plans WHERE active=1"):
                raise ApiError(400, "add a visible plan first")
            set_setting("plans_only", "1" if on else "0")
            log(f"{user} {'limited customers to plans' if on else 'allowed custom sizes'}")
            return self._json(200, {"on": on})
        mm = re.fullmatch(r"/api/admin/plans/([\w-]+)", path)
        if mm and m in ("POST", "DELETE"):
            plan = DB.one("SELECT * FROM plans WHERE id=?", (mm.group(1),))
            if not plan:
                raise ApiError(404, "plan not found")
            if m == "DELETE":
                DB.q("DELETE FROM plans WHERE id=?", (plan["id"],))
                log(f"{user} deleted plan {plan['name']}")
            else:
                DB.q("UPDATE plans SET name=?, vcpu=?, ram_mb=?, disk_gb=?, price=?, active=? WHERE id=?",
                     plan_fields(b) + (plan["id"],))
                log(f"{user} changed plan {plan['name']}")
            return self._json(200, {"ok": True})
        if path == "/api/admin/bulk" and m == "POST":
            ids, act = b.get("ids"), str(b.get("action", ""))
            if not isinstance(ids, list) or not 1 <= len(ids) <= 200:
                raise ApiError(400, "choose 1 to 200 servers")
            if act not in ("start", "stop", "restart", "suspend", "unsuspend", "extend"):
                raise ApiError(400, "unknown action")
            days = to_int(b.get("days", 30), 1, 3650, "Days") if act == "extend" else 0
            done, skipped = 0, []
            for i in dict.fromkeys(str(x) for x in ids):
                v = DB.one("SELECT * FROM vps WHERE id=?", (i,))
                if not v:
                    continue
                if act == "extend":
                    extend_vps(v, days, user)
                elif act in ("suspend", "unsuspend"):
                    set_suspended(v, act == "suspend", user)
                elif v["state"] == "creating" or (act == "start") == (v["state"] == "running"):
                    skipped.append(v["name"])
                    continue
                else:
                    enqueue(v["node_id"], act, v["id"], {"kind": v["kind"], "name": host_name(v)})
                    log(f"{user} queued {act} on {v['name']}")
                done += 1
            return self._json(200, {"done": done, "skipped": skipped})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/suspend", path)
        if mm and m == "POST":
            v = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not v:
                raise ApiError(404, "VPS not found")
            set_suspended(v, b.get("on") in (True, 1, "1", "on"), user)
            return self._json(200, {"ok": True})
        if path == "/api/tickets" and m == "GET":
            scope, args = ("", ()) if role == "admin" and "all" in self.path.partition("?")[2] \
                else (" WHERE t.user_id=?", (uid,))
            return self._json(200, DB.all("""SELECT t.id, t.subject, t.status, t.created, t.updated,
                u.username, v.name AS vps_name, (SELECT COUNT(*) FROM ticket_msgs m WHERE m.ticket_id=t.id) AS msgs
                FROM tickets t LEFT JOIN users u ON u.id=t.user_id LEFT JOIN vps v ON v.id=t.vps_id"""
                + scope + " ORDER BY CASE t.status WHEN 'open' THEN 0 WHEN 'answered' THEN 1 ELSE 2 END, "
                "t.updated DESC LIMIT 500", args))
        if path == "/api/tickets" and m == "POST":
            subject = clean_text(b.get("subject"), 120, "Subject")
            body = clean_text(b.get("body"), 4000, "Message")
            if DB.one("SELECT COUNT(*) AS c FROM tickets WHERE user_id=? AND status<>'closed'", (uid,))["c"] >= 10:
                raise ApiError(409, "you already have 10 open tickets. Close one first")
            vid = str(b.get("vps_id") or "") or None
            if vid and not DB.one("SELECT id FROM vps WHERE id=? AND owner=?", (vid, uid)):
                raise ApiError(400, "that server is not on your account")
            with DB.lock:
                DB.q("INSERT INTO tickets(user_id,subject,vps_id,status,created,updated) VALUES(?,?,?,'open',?,?)",
                     (uid, subject, vid, now(), now()))
                tid = DB.one("SELECT MAX(id) AS i FROM tickets")["i"]
                DB.q("INSERT INTO ticket_msgs(ticket_id,author,staff,body,created) VALUES(?,?,?,?,?)",
                     (tid, user, 0, body, now()))
            log(f"{user} opened ticket #{tid}")
            return self._json(200, {"id": tid})
        mm = re.fullmatch(r"/api/tickets/(\d{1,9})(/reply|/close)?", path)
        if mm:
            t = DB.one("""SELECT t.*, u.username, v.name AS vps_name FROM tickets t LEFT JOIN users u ON u.id=t.user_id
                LEFT JOIN vps v ON v.id=t.vps_id WHERE t.id=?""", (int(mm.group(1)),))
            if not t or (role != "admin" and t["user_id"] != uid):
                raise ApiError(404, "ticket not found")
            if mm.group(2) is None and m == "GET":
                t["messages"] = DB.all("SELECT author, staff, body, created FROM ticket_msgs WHERE ticket_id=? "
                                       "ORDER BY id LIMIT 500", (t["id"],))
                return self._json(200, t)
            if mm.group(2) == "/reply" and m == "POST":
                body = clean_text(b.get("body"), 4000, "Message")
                if DB.one("SELECT COUNT(*) AS c FROM ticket_msgs WHERE ticket_id=?", (t["id"],))["c"] >= 500:
                    raise ApiError(409, "this ticket is full. Open a new one")
                staff = 1 if role == "admin" and t["user_id"] != uid else 0
                DB.q("INSERT INTO ticket_msgs(ticket_id,author,staff,body,created) VALUES(?,?,?,?,?)",
                     (t["id"], user, staff, body, now()))
                DB.q("UPDATE tickets SET status=?, updated=? WHERE id=?",
                     ("answered" if staff else "open", now(), t["id"]))
                return self._json(200, {"ok": True})
            if mm.group(2) == "/close" and m == "POST":
                DB.q("UPDATE tickets SET status='closed', updated=? WHERE id=?", (now(), t["id"]))
                log(f"{user} closed ticket #{t['id']}")
                return self._json(200, {"ok": True})

        # VPS
        if path == "/api/vps" and m == "GET":
            scope, args = ("", ()) if role == "admin" else (" WHERE v.owner = ?", (uid,))
            rows = DB.all("""SELECT v.id, v.name, v.node_id, v.kind, v.os, v.vcpu, v.ram_mb,
                v.disk_gb, v.ip, v.state, v.note, v.created, v.owner, v.expires_at, v.suspended, v.res, n.name AS node_name, u.username AS owner_name
                FROM vps v LEFT JOIN nodes n ON n.id = v.node_id LEFT JOIN users u ON u.id = v.owner"""
                + scope + " ORDER BY v.created DESC", args)
            stats = {}
            for n in DB.all("SELECT id, stats FROM nodes"):
                try:
                    stats[n["id"]] = json.loads(n["stats"] or "{}")
                except ValueError:
                    pass
            for v in rows:
                v["live"] = live_of(v, stats.get(v["node_id"]))
                v.pop("res", None)
            return self._json(200, rows)
        if path == "/api/vps" and m == "POST":
            owner = uid
            if role == "admin" and b.get("owner_id"):
                target = DB.one("SELECT id FROM users WHERE id=?", (str(b.get("owner_id")),))
                if not target:
                    raise ApiError(400, "that user does not exist")
                owner = target["id"]
            return self._json(200, vps_create(b, user, owner, role == "admin"))
        mm = re.fullmatch(r"/api/vps/([\w-]+)/(action|password)", path)
        if mm:
            vps = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not vps:
                raise ApiError(404, "VPS not found")
            if role != "admin" and vps["owner"] != uid:
                raise ApiError(404, "VPS not found")
            if mm.group(2) == "password" and m == "GET":
                return self._json(200, {"password": vps["root_pass"]})
            if mm.group(2) == "action" and m == "POST":
                act = str(b.get("action", ""))
                if act not in ("start", "stop", "restart", "kill", "delete"):
                    raise ApiError(400, "unknown action")
                if act in ("start", "restart", "delete"):
                    check_unlocked(vps, role)
                if act in ("start", "restart") and role != "admin" and vps["expires_at"] \
                        and vps["expires_at"] < now():
                    raise ApiError(409, "validity has ended. Ask the administrator to extend this server")
                if vps["state"] == "creating" and act != "delete":
                    raise ApiError(409, "still being created")
                enqueue(vps["node_id"], act, vps["id"], {"kind": vps["kind"], "name": host_name(vps)})
                if act == "delete":
                    DB.q("UPDATE vps SET note='deleting' WHERE id=?", (vps["id"],))
                log(f"{user} queued {act} on {vps['name']}")
                return self._json(200, {"ok": True})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/extend", path)
        if mm and m == "POST":
            vps = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not vps:
                raise ApiError(404, "VPS not found")
            days = to_int(b.get("days", 30), 1, 3650, "Days")
            new_end = extend_vps(vps, days, user)
            return self._json(200, {"ok": True, "expires_at": new_end})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/console-login", path)
        if mm and m == "POST":
            vps = DB.one("SELECT id, owner, root_pass FROM vps WHERE id=?", (mm.group(1),))
            if not vps or (role != "admin" and vps["owner"] != uid):
                raise ApiError(404, "VPS not found")
            user_in = str(b.get("username", "root")).strip() or "root"
            pw_in = str(b.get("password", ""))
            if user_in != "root" or not vps["root_pass"] or \
                    not hmac.compare_digest(pw_in.encode("utf-8"), str(vps["root_pass"]).encode("utf-8")):
                raise ApiError(403, "Login incorrect")
            return self._json(200, {"ok": True, "user": "root"})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/exec", path)
        if mm and m == "POST":
            vps = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not vps or (role != "admin" and vps["owner"] != uid):
                raise ApiError(404, "VPS not found")
            check_unlocked(vps, role)
            if vps["state"] != "running":
                raise ApiError(409, "start the server first")
            cmd = str(b.get("cmd", "")).strip()
            if not cmd or len(cmd) > 2000 or "\n" in cmd or "\x00" in cmd:
                raise ApiError(400, "enter one command (up to 2000 characters)")
            node = need_node(vps["node_id"])
            if not node_online(node):
                raise ApiError(409, "node is offline")
            if DB.one("SELECT id FROM jobs WHERE vps_id=? AND action='exec' AND status IN ('pending','running')",
                      (vps["id"],)):
                raise ApiError(409, "a command is still running on this server")
            jid = enqueue(node["id"], "exec", vps["id"], {"kind": vps["kind"], "name": host_name(vps),
                                                         "ip": vps["ip"], "cmd": cmd})
            log(f"{user} ran a console command on {vps['name']}")
            return self._json(200, {"ok": True, "job": jid})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/(resize|apt|password-reset)", path)
        if mm and m == "POST":
            vps = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not vps or (role != "admin" and vps["owner"] != uid):
                raise ApiError(404, "VPS not found")
            check_unlocked(vps, role)
            if vps["state"] == "creating":
                raise ApiError(409, "still being created")
            node = need_node(vps["node_id"])
            if not node_online(node):
                raise ApiError(409, "node is offline")
            op = mm.group(2)
            os_id = os_id_for(vps["os"])
            base = {"kind": vps["kind"], "name": host_name(vps), "os_id": os_id, "ip": vps["ip"]}
            if op == "resize":
                vcpu = to_int(b.get("vcpu", vps["vcpu"]), 1, 64, "vCPU")
                ram = to_int(b.get("ram_mb", vps["ram_mb"]), 256, 1048576, "RAM")
                disk = to_int(b.get("disk_gb", vps["disk_gb"]), 1, 2000, "Disk")
                if disk < vps["disk_gb"]:
                    raise ApiError(400, "disk can only grow, not shrink")
                if (vcpu, ram, disk) == (vps["vcpu"], vps["ram_mb"], vps["disk_gb"]):
                    raise ApiError(400, "nothing changed")
                payload = dict(base, vcpu=vcpu, ram_mb=ram, disk_gb=disk, old_vcpu=vps["vcpu"],
                               old_ram_mb=vps["ram_mb"], old_disk_gb=vps["disk_gb"])
                jid = enqueue(node["id"], "resize", vps["id"], payload)
                log(f"{user} changed the plan of {vps['name']} to {vcpu} vCPU, {ram} MB RAM, {disk} GB disk")
                return self._json(200, {"ok": True, "job": jid})
            if vps["state"] != "running":
                raise ApiError(409, "start the server first")
            if op == "apt":
                mode = str(b.get("mode", "update"))
                if mode not in ("update", "upgrade"):
                    raise ApiError(400, "mode must be update or upgrade")
                if not pkg_family(os_id):
                    raise ApiError(400, "package updates are not supported for this operating system")
                jid = enqueue(node["id"], "apt", vps["id"], dict(base, mode=mode))
                log(f"{user} queued apt {mode} on {vps['name']}")
                return self._json(200, {"ok": True, "job": jid})
            pw = rand_pw()
            jid = enqueue(node["id"], "passwd", vps["id"], dict(base, pw=pw))
            log(f"{user} queued a root password change on {vps['name']}")
            return self._json(200, {"ok": True, "root_password": pw, "job": jid})
        mm = re.fullmatch(r"/api/vps/([\w-]+)/jobs/([\w-]+)/log", path)
        if mm and m == "GET":
            vps = DB.one("SELECT id, owner FROM vps WHERE id=?", (mm.group(1),))
            if not vps or (role != "admin" and vps["owner"] != uid):
                raise ApiError(404, "VPS not found")
            job = DB.one("SELECT id, action, status, log, created, updated FROM jobs WHERE id=? AND vps_id=?",
                         (mm.group(2), vps["id"]))
            if not job:
                raise ApiError(404, "job not found")
            return self._json(200, {"id": job["id"], "action": job["action"], "status": job["status"],
                                    "log": job["log"] or "", "created": job["created"], "updated": job["updated"]})
        if path == "/api/sync" and m == "POST":
            rows = DB.all("SELECT id, node_id, kind, name, res FROM vps WHERE state != 'creating'")
            for r in rows:
                enqueue(r["node_id"], "status", r["id"], {"kind": r["kind"], "name": host_name(r)})
            return self._json(200, {"queued": len(rows)})

        # IPv4 pools
        if path == "/api/ips" and m == "GET":
            return self._json(200, DB.all("""SELECT i.id, i.ip, i.gateway, i.prefix, i.node_id, i.vps_id,
                n.name AS node_name, v.name AS vps_name FROM ips i
                LEFT JOIN nodes n ON n.id = i.node_id LEFT JOIN vps v ON v.id = i.vps_id
                ORDER BY i.node_id, i.id"""))
        if path == "/api/ips" and m == "POST":
            node = need_node(str(b.get("node_id", "")))
            added, errors = 0, []
            for line in str(b.get("text", "")).splitlines():
                if not line.strip():
                    continue
                parts = re.split(r"[\s,]+", line.strip())
                try:
                    if len(parts) != 3:
                        raise ValueError("expected: IP GATEWAY PREFIX")
                    ip = ipaddress.IPv4Address(parts[0])
                    gw = ipaddress.IPv4Address(parts[1])
                    pre = int(parts[2])
                    if not 1 <= pre <= 30:
                        raise ValueError("prefix must be 1-30")
                    net = ipaddress.IPv4Network(f"{gw}/{pre}", strict=False)
                    if ip not in net:
                        raise ValueError("IP is outside the gateway network")
                    if ip == gw or ip in (net.network_address, net.broadcast_address):
                        raise ValueError("this is the gateway, network or broadcast address")
                except ValueError as e:
                    errors.append(f"{line.strip()} -> {e}")
                    continue
                cur = DB.q("INSERT OR IGNORE INTO ips(node_id,ip,gateway,prefix,vps_id) VALUES(?,?,?,?,NULL)",
                           (node["id"], str(ip), str(gw), pre))
                added += cur.rowcount
            log(f"{user} added {added} IPv4 address(es) to {node['name']}")
            return self._json(200, {"added": added, "errors": errors})
        mm = re.fullmatch(r"/api/ips/(\d+)", path)
        if mm and m == "DELETE":
            row = DB.one("SELECT * FROM ips WHERE id=?", (int(mm.group(1)),))
            if not row:
                raise ApiError(404, "IP not found")
            if row["vps_id"]:
                raise ApiError(409, "IP is in use by a VPS")
            DB.q("DELETE FROM ips WHERE id=?", (row["id"],))
            return self._json(200, {"ok": True})

        # wall
        if path == "/api/wall" and m == "GET":
            return self._json(200, DB.all("SELECT message, created, by, targets FROM wall ORDER BY id DESC LIMIT 50"))
        if path == "/api/wall" and m == "POST":
            msg = str(b.get("message", "")).strip()
            if not 1 <= len(msg) <= 500:
                raise ApiError(400, "message: 1-500 characters")
            sel = b.get("nodes", "all")
            targets = [n for n in DB.all("SELECT * FROM nodes")
                       if node_online(n) and (sel == "all" or (isinstance(sel, list) and n["id"] in sel))]
            if not targets:
                raise ApiError(409, "no online node selected")
            for n in targets:
                enqueue(n["id"], "wall", None, {"message": msg})
            DB.q("INSERT INTO wall(message, created, by, targets) VALUES(?,?,?,?)",
                 (msg, now(), user, ", ".join(n["name"] for n in targets)))
            log(f"{user} sent a wall message to {len(targets)} node(s)")
            return self._json(200, {"sent_to": len(targets)})

        # users (admin)
        if path == "/api/users" and m == "GET":
            return self._json(200, DB.all("""SELECT u.id, u.username, u.email, u.name, u.role, u.status, u.created,
                (SELECT COUNT(*) FROM vps v WHERE v.owner = u.id) AS vps_count FROM users u ORDER BY u.created"""))
        if path == "/api/users" and m == "POST":
            username = str(b.get("username", "")).strip()
            email = str(b.get("email", "")).strip().lower()
            npw = str(b.get("password", ""))
            if not valid_user(username):
                raise ApiError(400, "username: 3-32 characters, letters, digits, . _ - only")
            if email and (len(email) > 120 or not EMAIL_RE.fullmatch(email)):
                raise ApiError(400, "enter a valid email address")
            if len(npw) < 8:
                raise ApiError(400, "password must be at least 8 characters")
            if DB.one("SELECT id FROM users WHERE lower(username)=lower(?) OR (email=? AND ?<>'')",
                      (username, email, email)):
                raise ApiError(409, "this username or email is already registered")
            nid = uuid.uuid4().hex[:12]
            DB.q("INSERT INTO users(id,username,email,name,pw,role,status,created) VALUES(?,?,?,?,?,?,?,?)",
                 (nid, username, email or None, str(b.get("name", "")).strip()[:60] or username,
                  hash_pw(npw), "user", "active", now()))
            log(f"{user} added account {username}")
            return self._json(200, {"id": nid})
        mm = re.fullmatch(r"/api/users/([\w-]+)/(status|role|password)", path)
        if mm and m == "POST":
            target = DB.one("SELECT * FROM users WHERE id=?", (mm.group(1),))
            if not target:
                raise ApiError(404, "user not found")
            kind = mm.group(2)
            if target["id"] == uid and kind in ("status", "role"):
                raise ApiError(400, "you cannot change your own status or role")
            if kind == "status":
                st = str(b.get("status", ""))
                if st not in ("active", "disabled"):
                    raise ApiError(400, "status must be active or disabled")
                DB.q("UPDATE users SET status=? WHERE id=?", (st, target["id"]))
            elif kind == "role":
                rl = str(b.get("role", ""))
                if rl not in ("admin", "user"):
                    raise ApiError(400, "role must be admin or user")
                DB.q("UPDATE users SET role=? WHERE id=?", (rl, target["id"]))
            else:
                npw = str(b.get("password", ""))
                if len(npw) < 8:
                    raise ApiError(400, "password must be at least 8 characters")
                DB.q("UPDATE users SET pw=? WHERE id=?", (hash_pw(npw), target["id"]))
                if target["id"] != uid:
                    drop_sessions(target["id"])
            log(f"{user} changed {kind} of {target['username']}")
            return self._json(200, {"ok": True})
        mm = re.fullmatch(r"/api/users/([\w-]+)", path)
        if mm and m == "DELETE":
            target = DB.one("SELECT * FROM users WHERE id=?", (mm.group(1),))
            if not target:
                raise ApiError(404, "user not found")
            if target["id"] == uid:
                raise ApiError(400, "you cannot delete your own account")
            if DB.one("SELECT id FROM vps WHERE owner=?", (target["id"],)):
                raise ApiError(409, "delete this user's VPS first")
            DB.q("DELETE FROM ticket_msgs WHERE ticket_id IN (SELECT id FROM tickets WHERE user_id=?)", (target["id"],))
            DB.q("DELETE FROM tickets WHERE user_id=?", (target["id"],))
            DB.q("DELETE FROM users WHERE id=?", (target["id"],))
            log(f"{user} deleted account {target['username']}")
            return self._json(200, {"ok": True})

        # system
        if path == "/api/jobs" and m == "GET":
            return self._json(200, jobs_list(150))
        if path == "/api/logs" and m == "GET":
            return self._json(200, DB.all("SELECT level, msg, created FROM logs ORDER BY id DESC LIMIT 200"))
        if path == "/api/account/password" and m == "POST":
            row = DB.one("SELECT * FROM users WHERE id=?", (uid,))
            if not row or not check_pw(str(b.get("old", "")), row["pw"]):
                raise ApiError(400, "current password is wrong")
            new = str(b.get("new", ""))
            if len(new) < 8:
                raise ApiError(400, "new password must be at least 8 characters")
            DB.q("UPDATE users SET pw=? WHERE id=?", (hash_pw(new), uid))
            drop_sessions(uid, keep=self._session_token())
            log(f"{user} changed the password")
            return self._json(200, {"ok": True})
        # account: profile and sessions
        if path == "/api/account/profile" and m == "POST":
            name = str(b.get("name", "")).strip()[:60]
            email = str(b.get("email", "")).strip().lower()
            if email and (len(email) > 120 or not EMAIL_RE.fullmatch(email)):
                raise ApiError(400, "enter a valid email address")
            if email and DB.one("SELECT id FROM users WHERE email=? AND id<>?", (email, uid)):
                raise ApiError(409, "this email is already used by another account")
            DB.q("UPDATE users SET name=?, email=? WHERE id=?", (name or user, email or None, uid))
            log(f"{user} updated the profile")
            return self._json(200, {"ok": True})
        if path == "/api/account/sessions" and m == "GET":
            cur = self._session_token()
            t = time.time()
            with SESSIONS_LOCK:
                rows = [{"sid": s["sid"], "created": s["created"], "last": s["last"], "ua": s["ua"],
                         "ip": s["ip"], "current": tok == cur}
                        for tok, s in SESSIONS.items() if s["who"]["id"] == uid and s["exp"] > t]
            rows.sort(key=lambda r: -r["last"])
            return self._json(200, rows)
        if path == "/api/account/sessions/revoke-others" and m == "POST":
            cur = self._session_token()
            with SESSIONS_LOCK:
                for tok in [k for k, s in SESSIONS.items() if s["who"]["id"] == uid and k != cur]:
                    SESSIONS.pop(tok, None)
            log(f"{user} signed out other sessions")
            return self._json(200, {"ok": True})
        mm = re.fullmatch(r"/api/account/sessions/(\w+)/revoke", path)
        if mm and m == "POST":
            with SESSIONS_LOCK:
                hit = [k for k, s in SESSIONS.items() if s["sid"] == mm.group(1) and s["who"]["id"] == uid]
                for tok in hit:
                    SESSIONS.pop(tok, None)
            if not hit:
                raise ApiError(404, "session not found")
            return self._json(200, {"ok": True})

        # admin: settings, stats, OS catalog, user detail
        if path == "/api/settings" and m == "GET":
            return self._json(200, public_info(full=True))
        if path == "/api/settings" and m == "POST":
            name = str(b.get("panel_name", "")).strip()[:40] or "Hero Cloud"
            reg = "open" if b.get("registration") in (True, "open", "on", 1, "1") else "closed"
            set_setting("panel_name", name)
            set_setting("registration", reg)
            set_setting("max_vps", str(to_int(b.get("max_vps", 10), 0, 1000, "server limit per user")))
            if "bg_opacity" in b:
                set_setting("bg_opacity", str(to_int(b.get("bg_opacity"), 0, 90, "background darkness")))
            if "theme" in b:
                if b.get("theme") not in THEMES:
                    raise ApiError(400, "unknown theme")
                set_setting("theme", b["theme"])
            if "lxc_customers" in b:
                set_setting("lxc_customers", "1" if b.get("lxc_customers") in (True, 1, "1", "on") else "0")
            if "ipv4_order_url" in b:
                url = str(b.get("ipv4_order_url", "")).strip()
                if url and (len(url) > 300 or not re.match(r"^https?://[^\s]+$", url)):
                    raise ApiError(400, "the IPv4 order link must start with http:// or https://")
                set_setting("ipv4_order_url", url)
            log(f"{user} updated the panel settings")
            return self._json(200, public_info(full=True))
        if path == "/api/admin/stats" and m == "GET":
            return self._json(200, admin_stats())
        if path == "/api/os/admin" and m == "GET":
            off = {r["id"] for r in DB.all("SELECT id FROM os_off")}
            return self._json(200, [{"id": o["id"], "name": o["name"], "kinds": o["kinds"],
                                     "enabled": o["id"] not in off} for o in OS_CATALOG])
        mm = re.fullmatch(r"/api/os/([\w-]+)/toggle", path)
        if mm and m == "POST":
            o = OS_BY_ID.get(mm.group(1))
            if not o:
                raise ApiError(404, "no such OS")
            on = b.get("enabled") in (True, "true", "on", 1, "1")
            if on:
                DB.q("DELETE FROM os_off WHERE id=?", (o["id"],))
            else:
                DB.q("INSERT OR IGNORE INTO os_off(id) VALUES(?)", (o["id"],))
            log(f"{user} {'enabled' if on else 'disabled'} {o['name']}")
            return self._json(200, {"ok": True})
        mm = re.fullmatch(r"/api/users/([\w-]+)", path)
        if mm and m == "GET":
            t = DB.one("SELECT id, username, email, name, role, status, created FROM users WHERE id=?",
                       (mm.group(1),))
            if not t:
                raise ApiError(404, "user not found")
            t["vps"] = DB.all("""SELECT v.id, v.name, v.kind, v.os, v.state, v.ip, v.created, v.expires_at, v.suspended, v.vcpu, v.ram_mb, v.disk_gb, v.node_id, v.owner, n.name AS node_name
                FROM vps v LEFT JOIN nodes n ON n.id = v.node_id WHERE v.owner=? ORDER BY v.created DESC""",
                              (t["id"],))
            return self._json(200, t)

        # VPS: detail and reinstall (owner or admin)
        mm = re.fullmatch(r"/api/vps/([\w-]+)", path)
        if mm and m == "GET":
            v = DB.one("""SELECT v.*, n.name AS node_name, u.username AS owner_name FROM vps v
                LEFT JOIN nodes n ON n.id = v.node_id LEFT JOIN users u ON u.id = v.owner WHERE v.id=?""",
                       (mm.group(1),))
            if not v or (role != "admin" and v["owner"] != uid):
                raise ApiError(404, "VPS not found")
            v.pop("root_pass", None)
            v["ip_info"] = DB.one("SELECT ip, gateway, prefix FROM ips WHERE vps_id=?", (v["id"],))
            v["jobs"] = DB.all("SELECT id, action, status, result, created, updated FROM jobs WHERE vps_id=? "
                               "ORDER BY created DESC LIMIT 30", (v["id"],))
            nrow = DB.one("SELECT stats, last_seen FROM nodes WHERE id=?", (v.get("node_id"),))
            try:
                v["node_stats"] = json.loads(nrow["stats"] or "{}") if nrow else {}
            except ValueError:
                v["node_stats"] = {}
            v["node_last_seen"] = nrow["last_seen"] if nrow else 0
            v["has_kvm"] = v["kind"] == "kvm"
            v["live"] = live_of(v, v["node_stats"])
            v["history"] = usage_history(v)
            v.pop("res", None)
            v["node_stats"].pop("vms", None)   # a customer must not see the other servers on the node
            newest = DB.one("SELECT id, action, status, log, created, updated FROM jobs WHERE vps_id=? "
                            "ORDER BY created DESC LIMIT 1", (v["id"],))
            v["console_job"] = ({k: newest[k] for k in ("id", "action", "status", "created", "updated")}
                                if newest else None)
            v["console_log"] = (newest["log"] or "")[-12000:] if newest else ""
            return self._json(200, v)
        mm = re.fullmatch(r"/api/vps/([\w-]+)/reinstall", path)
        if mm and m == "POST":
            v = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not v or (role != "admin" and v["owner"] != uid):
                raise ApiError(404, "VPS not found")
            check_unlocked(v, role)
            if role != "admin" and v["expires_at"] and v["expires_at"] < now():
                raise ApiError(409, "validity has ended. Ask the administrator to extend this server")
            if v["state"] == "creating":
                raise ApiError(409, "still being created")
            o = OS_BY_ID.get(str(b.get("os_id", "")))
            if not o or v["kind"] not in o["kinds"]:
                raise ApiError(400, "this OS is not available for this server type")
            if DB.one("SELECT id FROM os_off WHERE id=?", (o["id"],)):
                raise ApiError(400, "this OS is disabled by the admin")
            if str(b.get("confirm", "")) != v["name"]:
                raise ApiError(400, "type the server name exactly to confirm")
            node = need_node(v["node_id"])
            if not node_online(node):
                raise ApiError(409, "node is offline")
            pw = rand_pw()
            with DB.lock:
                ip = DB.one("SELECT * FROM ips WHERE vps_id=?", (v["id"],))
                if not ip and v["kind"] in ("kvm", "lxc"):
                    ip = DB.one("SELECT * FROM ips WHERE node_id=? AND vps_id IS NULL ORDER BY id LIMIT 1",
                                (node["id"],))
                    if not ip:
                        raise ApiError(409, "no free dedicated IPv4 on this node")
                    DB.q("UPDATE ips SET vps_id=? WHERE id=?", (v["id"], ip["id"]))
                    DB.q("UPDATE vps SET ip=? WHERE id=?", (ip["ip"], v["id"]))
                DB.q("UPDATE vps SET os=?, root_pass=?, state='creating', note='reinstalling' WHERE id=?",
                     (o["name"], pw, v["id"]))
            payload = build_payload(host_name(v), v["kind"], o, v["vcpu"], v["ram_mb"], v["disk_gb"], pw, ip, node)
            payload["hostname"] = v["name"]
            enqueue(node["id"], "reinstall", v["id"], payload)
            log(f"{user} reinstalled {v['name']} with {o['name']}")
            return self._json(200, {"ok": True, "root_password": pw})

        raise ApiError(404, "no such endpoint")

    def _agent_api(self, m, path):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        node = DB.one("SELECT * FROM nodes WHERE token_hash=?", (sha(tok),)) if tok else None
        if not node:
            raise ApiError(401, "bad node token")
        if path == "/api/agent/heartbeat" and m == "POST":
            b = self._body()
            stats = b.get("stats", {})
            stats = stats if isinstance(stats, dict) else {}
            txt = json.dumps(stats)
            if len(txt) > 200000:   # keep the JSON valid: drop the per-server list, never cut it
                txt = json.dumps({k: v for k, v in stats.items() if k != "vms"})
            DB.q("UPDATE nodes SET last_seen=?, stats=? WHERE id=?", (now(), txt, node["id"]))
            record_usage(node["id"], stats)
            return self._json(200, {"ok": True})
        if path == "/api/agent/log" and m == "POST":
            b = self._body()
            job = DB.one("SELECT id FROM jobs WHERE id=? AND node_id=?", (str(b.get("job_id", "")), node["id"]))
            if not job:
                raise ApiError(404, "job not found")
            append_job_log(job["id"], str(b.get("text", ""))[:8000])
            return self._json(200, {"ok": True})
        if path == "/api/agent/jobs" and m == "GET":
            return self._json(200, {"jobs": claim_jobs(node["id"])})
        if path == "/api/agent/result" and m == "POST":
            b = self._body()
            job = DB.one("SELECT * FROM jobs WHERE id=? AND node_id=?", (str(b.get("job_id", "")), node["id"]))
            if not job:
                raise ApiError(404, "job not found")
            finish_job(job, bool(b.get("ok")), str(b.get("output", "")))
            return self._json(200, {"ok": True})
        raise ApiError(404, "no such agent endpoint")


# ---------------------------------------------------------------- node agent
def agent_main(panel, token):
    base = panel.rstrip("/")
    hdr = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
           "User-Agent": f"hero-agent/{VERSION}"}
    log(f"agent starting, panel = {base}")
    outbox, out_lock = [], threading.Lock()

    def push(job_id, text):
        with out_lock:
            outbox.append({"job_id": job_id, "text": text})

    def pump():
        # heartbeat every 15 s, and live job output every 2 s, even while a long job runs
        last_beat = 0.0
        while True:
            try:
                if time.time() - last_beat >= 15:
                    http_json(base + "/api/agent/heartbeat", "POST", {"stats": node_stats()}, hdr)
                    last_beat = time.time()
                with out_lock:
                    batch, outbox[:] = outbox[:], []
                for item in batch:
                    http_json(base + "/api/agent/log", "POST", item, hdr)
            except Exception as e:
                log(f"agent pump: {e}", "warn")
            time.sleep(2)

    threading.Thread(target=pump, daemon=True).start()

    def work(job):
        ok, out = execute_job(job, push)
        for attempt in range(5):
            try:
                http_json(base + "/api/agent/result", "POST",
                          {"job_id": job["id"], "ok": ok, "output": out[-4000:]}, hdr)
                break
            except Exception as e:
                print(f"[warn] result not delivered: {e}", flush=True)
                time.sleep(3 * (attempt + 1))
        print(f"[job] {job['action']} {'ok' if ok else 'FAILED'}: {out[-160:]}", flush=True)
    pool = Dispatcher(work)
    while True:
        try:
            for job in http_json(base + "/api/agent/jobs", "GET", None, hdr).get("jobs", []):
                pool.submit(job)
        except Exception as e:
            print(f"[warn] agent: {e}", flush=True)
        time.sleep(5)


# ---------------------------------------------------------------- entry point
def cmd_serve(a):
    init_db()
    recover_jobs()
    if not DB.one("SELECT id FROM users WHERE role='admin' LIMIT 1"):
        log("no admin account yet - run the create-admin command", "warn")
    threading.Thread(target=local_worker, daemon=True).start()
    threading.Thread(target=local_heartbeat, daemon=True).start()
    try:
        srv = http.server.ThreadingHTTPServer((a.host, a.port), Handler)
    except OSError as e:
        print(f"ERROR: cannot listen on {a.host}:{a.port} - {e}. Is another program using this port?", flush=True)
        sys.exit(1)
    log(f"{APP} {VERSION} listening on http://{a.host}:{a.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_create_admin():
    init_db()
    user = os.environ.get("HERO_ADMIN_USER", "admin").strip()
    pw = os.environ.get("HERO_ADMIN_PASS", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", user):
        sys.exit("HERO_ADMIN_USER: 3-32 chars, letters, digits, . _ -")
    if len(pw) < 8:
        sys.exit("HERO_ADMIN_PASS must be at least 8 characters")
    upsert_admin(user, pw)
    print(f"admin '{user}' is ready")


# ---------------------------------------------------------------- installer
# One file does everything: packages, services, panel code, admin, firewall, checks.
DRY = os.environ.get("HERO_DRY_RUN") == "1"  # test mode: print steps, run no system commands
PANEL_DIR = "/opt/hero-cloud"
CONF = "/etc/hero-cloud"
ISSUES = []
WARNINGS = []
APT_PKGS = ["curl", "ca-certificates", "gnupg", "xz-utils", "iproute2", "procps", "qemu-utils",
            "qemu-kvm", "libvirt-daemon-system", "libvirt-clients", "virtinst", "cloud-image-utils",
            "genisoimage", "lxc", "docker.io"]
DNF_PKGS = ["curl", "ca-certificates", "gnupg2", "xz", "iproute", "procps-ng", "qemu-img", "qemu-kvm",
            "libvirt", "libvirt-daemon-kvm", "libvirt-daemon-config-network", "virt-install",
            "genisoimage", "lxc", "docker"]


def pr(msg=""):
    print(msg, flush=True)


def sp(path):
    return PREFIX + path


def sh(cmd, timeout=1800, input_text=None, show=True):
    if DRY:
        if show:
            pr("  [dry-run] " + " ".join(cmd))
        return 0, ""
    rc, out = run(cmd, timeout=timeout, input_text=input_text)
    if show:
        pr(("  ok    " if rc == 0 else "  FAIL  ") + " ".join(cmd)[:110])
        if rc != 0 and out.strip():
            pr("        " + out.strip().splitlines()[-1][:300])
    return rc, out


def problem(msg):
    ISSUES.append(msg)
    pr("  !!    " + msg)


def warning(msg):
    WARNINGS.append(msg)
    pr("  note  " + msg)


def write_file(path, content, mode=0o644):
    full = sp(path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w") as f:
        f.write(content)
    os.chmod(full, mode)
    pr(f"  ok    wrote {path}")


def os_release():
    info = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, _, v = line.strip().partition("=")
                    info[k] = v.strip('"')
    except OSError:
        pass
    return info


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("1.1.1.1", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "YOUR_SERVER_IP"


def port_open(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def is_active(unit):
    _, out = run(["systemctl", "is-active", unit], timeout=20)
    return out.strip() == "active"


def read_port():
    try:
        with open(sp(CONF + "/port")) as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 6767


def install_packages():
    if shutil.which("apt-get"):
        mgr, pkgs = "apt", APT_PKGS
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        sh(["apt-get", "update", "-y"], show=False)
        rc, _ = sh(["apt-get", "install", "-y", *pkgs])
    elif shutil.which("dnf"):
        mgr, pkgs = "dnf", DNF_PKGS
        sh(["dnf", "install", "-y", "epel-release"], show=False)
        rc, _ = sh(["dnf", "install", "-y", *pkgs])
    else:
        problem("no apt or dnf found. Supported: Ubuntu 22.04/24.04, Debian 11/12, AlmaLinux 9, Rocky 9")
        return
    if rc != 0:
        # one bad package name must not block the others: install them one by one
        missing = []
        for p in pkgs:
            cmd = ["apt-get", "install", "-y", p] if mgr == "apt" else ["dnf", "install", "-y", p]
            rc2, _ = sh(cmd, show=False)
            if rc2 != 0:
                missing.append(p)
        if missing:
            warning("not installed on this OS (that feature stays off): " + ", ".join(missing))
    if not shutil.which("docker") and mgr == "dnf":
        rc3, _ = sh(["dnf", "install", "-y", "podman", "podman-docker"])
        if rc3 == 0:
            sh(["systemctl", "enable", "--now", "podman.socket"], show=False)
            pr("  ok    Docker CLI provided by podman (BDS type works)")
    if not shutil.which("docker") and not DRY:
        warning("Docker not available: BDS (Docker) VPS type is off")
    if not shutil.which("virsh") and not DRY:
        warning("libvirt not available: KVM VPS type is off")
    if not shutil.which("lxc-create") and not DRY:
        warning("LXC not available: LXC VPS type is off")


def enable_services():
    if not shutil.which("systemctl"):
        problem("systemd (systemctl) not found. This installer needs a systemd server.")
        return
    rc, _ = sh(["systemctl", "enable", "--now", "libvirtd"], show=False)
    if rc != 0:
        rc, _ = sh(["systemctl", "enable", "--now", "virtqemud"], show=False)
    if rc != 0 and shutil.which("virsh"):
        warning("libvirt service did not start; check: systemctl status libvirtd")
    sh(["virsh", "net-autostart", "default"], show=False)
    sh(["virsh", "net-start", "default"], show=False)
    sh(["systemctl", "enable", "--now", "lxc-net"], show=False)
    sh(["systemctl", "enable", "--now", "docker"], show=False)


def install_self():
    dst = sp(PANEL_DIR + "/hero_panel.py")
    src = os.path.abspath(__file__)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.realpath(src) != os.path.realpath(dst):
        shutil.copy2(src, dst)
    os.chmod(dst, 0o755)
    pr(f"  ok    panel code in {PANEL_DIR}/hero_panel.py")


def valid_user(u):
    return re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", u) is not None


def ask_admin(cli_user):
    """Admin username and password come from the person installing, never from the code.
    Order: --admin-user / HERO_ADMIN_USER / prompt; password: HERO_ADMIN_PASS / prompt (typed twice)."""
    interactive = sys.stdin.isatty() and not DRY
    user = cli_user or os.environ.get("HERO_ADMIN_USER", "")
    if not user:
        user = (input("Admin username [admin]: ").strip() if interactive else "") or "admin"
    if not valid_user(user):
        sys.exit("admin username: 3-32 characters, letters, digits, . _ - only")
    pw = os.environ.get("HERO_ADMIN_PASS", "")
    if pw and len(pw) < 8:
        sys.exit("HERO_ADMIN_PASS must be at least 8 characters")
    if not pw and interactive:
        pw = ask_password()
    generated = False
    if not pw:
        pw = rand_pw(18)  # no terminal and no HERO_ADMIN_PASS: generate one and print it
        generated = True
    return user, pw, generated


def ask_password():
    import getpass
    while True:
        p1 = getpass.getpass("Admin password (at least 8 characters): ")
        if len(p1) < 8:
            pr("  password is too short, try again")
            continue
        if getpass.getpass("Type the password again: ") != p1:
            pr("  passwords do not match, try again")
            continue
        return p1


def setup_admin(cli_user, port):
    init_db()
    row = DB.one("SELECT username FROM users WHERE role='admin' LIMIT 1")
    if row:
        user = row["username"]
        pr(f"  ok    admin account '{user}' already exists")
        if sys.stdin.isatty() and not DRY:
            answer = input("        Set a NEW password for this account now? [y/N]: ").strip().lower()
            if answer == "y":
                pw = os.environ.get("HERO_ADMIN_PASS", "") or ask_password()
                if len(pw) < 8:
                    sys.exit("HERO_ADMIN_PASS must be at least 8 characters")
                upsert_admin(user, pw)
                write_file(CONF + "/admin.txt",
                           f"url: http://{local_ip()}:{port}\nuser: {user}\npassword: the one you set during install\n",
                           0o600)
                pr("  ok    admin password updated")
                return user, pw, False
        return None
    user, pw, generated = ask_admin(cli_user)
    upsert_admin(user, pw)
    note = f"password: {pw}\n" if generated else "password: the one you set during install\n"
    write_file(CONF + "/admin.txt",
               f"url: http://{local_ip()}:{port}\nuser: {user}\n{note}", 0o600)
    return user, pw, generated


def start_unit(unit):
    sh(["systemctl", "daemon-reload"], show=False)
    sh(["systemctl", "enable", unit], show=False)
    sh(["systemctl", "restart", unit], show=False)
    if DRY:
        pr(f"  ok    service {unit} started")
        return True
    if is_active(unit):
        pr(f"  ok    service {unit} is running")
        return True
    _, out = run(["journalctl", "-u", unit, "-n", "15", "--no-pager"], timeout=30)
    problem(f"service {unit} is not running. Last log lines:\n" + out[-800:])
    return False


def open_firewall(port):
    if shutil.which("ufw"):
        _, out = sh(["ufw", "status"], show=False)
        if "Status: active" in out:
            sh(["ufw", "allow", f"{port}/tcp"], show=False)
            pr(f"  ok    ufw: port {port} allowed")
    if shutil.which("firewall-cmd"):
        rc, _ = sh(["firewall-cmd", "--state"], show=False)
        if rc == 0:
            sh(["firewall-cmd", "--permanent", f"--add-port={port}/tcp"], show=False)
            sh(["firewall-cmd", "--reload"], show=False)
            pr(f"  ok    firewalld: port {port} allowed")
    if shutil.which("iptables"):
        rc, _ = sh(["iptables", "-C", "INPUT", "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"], show=False)
        if rc != 0:
            sh(["iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"], show=False)
            pr(f"  ok    iptables: port {port} allowed")
        sh(["netfilter-persistent", "save"], show=False)


def panel_unit(port):
    return f"""[Unit]
Description=Hero Cloud VPS Panel
After=network-online.target libvirtd.service docker.service
Wants=network-online.target

[Service]
Environment=HERO_DATA={DATA_DIR}
ExecStart={sys.executable} {PANEL_DIR}/hero_panel.py serve --host 0.0.0.0 --port {port}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""


def agent_unit():
    return f"""[Unit]
Description=Hero Cloud node agent
After=network-online.target libvirtd.service docker.service
Wants=network-online.target

[Service]
EnvironmentFile={CONF}/agent.env
ExecStart={sys.executable} {PANEL_DIR}/hero_panel.py agent
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""


def wait_port(port, seconds=25):
    for _ in range(seconds):
        if port_open("127.0.0.1", port):
            return True
        time.sleep(1)
    return False


def cmd_install(a):
    if DRY:
        pr("[DRY RUN] printing steps only, nothing is changed")
    elif os.geteuid() != 0:
        sys.exit("run as root:  sudo python3 hero_panel.py install")
    if not 1 <= a.port <= 65535:
        sys.exit("port must be 1-65535")
    if a.agent and (not a.panel or not a.token):
        sys.exit("node install needs --panel URL and --token TOKEN")
    osr = os_release()
    pr(f"Hero Cloud installer | OS: {osr.get('PRETTY_NAME', 'unknown')} | mode: {'node' if a.agent else 'panel'}")

    pr("\n[1/6] Installing packages")
    install_packages()
    pr("\n[2/6] Starting virtualization services")
    enable_services()
    pr("\n[3/6] Installing panel code")
    install_self()

    if a.agent:
        pr("\n[4/6] Node settings")
        write_file(CONF + "/agent.env",
                   f"HERO_DATA={DATA_DIR}\nHERO_PANEL={a.panel}\nHERO_TOKEN={a.token}\n", 0o600)
        pr("\n[5/6] Starting node agent")
        write_file("/etc/systemd/system/hero-agent.service", agent_unit())
        start_unit("hero-agent")
        pr("\n[6/6] Testing connection to the panel")
        if not DRY:
            try:
                http_json(a.panel.rstrip("/") + "/api/me", "GET", None, {})
                pr("  ok    panel reachable")
            except urllib.error.HTTPError:
                pr("  ok    panel reachable (login needed for the browser, that is normal)")
            except OSError as e:
                problem(f"cannot reach the panel at {a.panel}: {e}. Check the panel IP, port and firewall.")
        pr("\nNode agent installed. It shows as online in the panel within about 10 seconds.")
    else:
        pr("\n[4/6] Admin account")
        if port_open("127.0.0.1", a.port) and not is_active("hero-cloud"):
            problem(f"port {a.port} is already used by another program")
        admin = setup_admin(a.admin_user, a.port)
        write_file(CONF + "/port", f"{a.port}\n")
        pr("\n[5/6] Starting the panel service")
        write_file("/etc/systemd/system/hero-cloud.service", panel_unit(a.port))
        start_unit("hero-cloud")
        open_firewall(a.port)
        pr("\n[6/6] Checking the port")
        if DRY or wait_port(a.port):
            pr(f"  ok    port {a.port} is listening on this server")
        else:
            problem(f"port {a.port} is not listening. Run: journalctl -u hero-cloud -n 50")
        ip = local_ip()
        pr("")
        pr("=" * 60)
        pr(f"  Panel URL : http://{ip}:{a.port}")
        if admin:
            user, pw, generated = admin
            pr(f"  Username  : {user}")
            pr(f"  Password  : {pw if generated else 'the one you just set'}")
            pr(f"  Saved in  : {CONF}/admin.txt")
        else:
            pr(f"  Login     : your existing admin account (username and password unchanged)")
        pr("=" * 60)
        pr(f"  If the URL does not open from outside, allow TCP {a.port} in your hosting")
        pr("  provider's firewall / security group. Then run: python3 hero_panel.py doctor")

    if WARNINGS:
        pr("\nOptional items not ready (the rest works):")
        for w in WARNINGS:
            pr("  - " + w)
    if ISSUES:
        pr("\nPROBLEMS FOUND:")
        for i in ISSUES:
            pr("  - " + i)
        sys.exit(1)
    pr("\nInstall finished with no errors.")


def cmd_doctor():
    port = read_port()
    results = []

    def chk(name, ok, detail=""):
        results.append(ok)
        pr(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))

    pr(f"Hero Cloud doctor - panel port {port}")
    chk("running as root", os.geteuid() == 0)
    chk("panel code installed", os.path.exists(sp(PANEL_DIR + "/hero_panel.py")))
    chk("hero-cloud service running", is_active("hero-cloud"))
    chk(f"port {port} listening on this server", port_open("127.0.0.1", port))
    chk("admin credentials file", os.path.exists(sp(CONF + "/admin.txt")))
    needs = {"virsh": "KVM", "virt-install": "KVM", "qemu-img": "KVM", "cloud-localds": "KVM",
             "lxc-create": "LXC", "docker": "BDS (Docker)", "wall": "wall messages"}
    for tool, feature in needs.items():
        chk(f"tool {tool}", shutil.which(tool) is not None, f"needed for {feature}")
    if shutil.which("virsh"):
        rc, _ = run(["virsh", "-c", "qemu:///system", "list"], timeout=30)
        chk("libvirt reachable", rc == 0)
    pr(f"\nPanel URL: http://{local_ip()}:{port}")
    fails = results.count(False)
    pr(f"{len(results) - fails}/{len(results)} checks passed")
    return 0 if fails == 0 else 1


def main():
    ap = argparse.ArgumentParser(prog="hero_panel.py", description=f"{APP} VPS panel {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the web panel")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=6767)
    i = sub.add_parser("install", help="install everything and start the panel (add --agent for a node)")
    i.add_argument("--port", type=int, default=6767)
    i.add_argument("--admin-user", default="")
    i.add_argument("--agent", action="store_true")
    i.add_argument("--panel", default="")
    i.add_argument("--token", default="")
    sub.add_parser("doctor", help="check every component and the panel port")
    sub.add_parser("create-admin", help="create or reset the admin (reads HERO_ADMIN_USER / HERO_ADMIN_PASS)")
    g = sub.add_parser("agent", help="run as a remote node agent")
    g.add_argument("--panel", default=os.environ.get("HERO_PANEL", ""))
    g.add_argument("--token", default=os.environ.get("HERO_TOKEN", ""))
    sub.add_parser("version")
    a = ap.parse_args()
    if a.cmd == "serve":
        cmd_serve(a)
    elif a.cmd == "install":
        cmd_install(a)
    elif a.cmd == "doctor":
        sys.exit(cmd_doctor())
    elif a.cmd == "create-admin":
        cmd_create_admin()
    elif a.cmd == "agent":
        if not a.panel or not a.token:
            sys.exit("agent needs --panel and --token (or HERO_PANEL / HERO_TOKEN)")
        agent_main(a.panel, a.token)
    else:
        print(f"{APP} {VERSION}")


if __name__ == "__main__":
    main()
