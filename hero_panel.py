#!/usr/bin/env python3
"""Hero Cloud VPS Panel - one file, Python 3.8+, standard library only.

  Panel : python3 hero_panel.py serve --host 0.0.0.0 --port 6767
  Admin : HERO_ADMIN_USER=admin HERO_ADMIN_PASS=... python3 hero_panel.py create-admin
  Node  : python3 hero_panel.py agent --panel http://PANEL:6767 --token TOKEN
"""
import argparse
import base64
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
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
from urllib.parse import urlparse

APP = "Hero Cloud"
VERSION = "1.0.0"
DATA_DIR = os.environ.get("HERO_DATA", "/var/lib/hero-cloud")
DB_PATH = os.path.join(DATA_DIR, "hero.db")
VM_DIR = os.path.join(DATA_DIR, "vms")
IMG_DIR = os.path.join(DATA_DIR, "images")
RAW_URL = "https://raw.githubusercontent.com/cuteboy27/Vds-best-panel/main/hero_panel.py"
PREFIX = os.environ.get("HERO_PREFIX", "")  # testing only: redirects /etc and /opt
SESSION_TTL = 12 * 3600
NODE_TIMEOUT = 90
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


def run(cmd, timeout=900, input_text=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, f"{cmd[0]} is not installed on this node"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]} timed out"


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


def init_db():
    global DB
    for d in (DATA_DIR, VM_DIR, IMG_DIR):
        os.makedirs(d, exist_ok=True)
    DB = Database(DB_PATH)
    DB.q("INSERT OR IGNORE INTO nodes(id,name,kind,token_hash,last_seen,stats,created,bridge) "
         "VALUES('local','This server','local',NULL,0,'{}',?,'br0')", (now(),))
    DB.q("UPDATE jobs SET status='failed', result='interrupted by panel restart' WHERE status='running'")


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
        "ram_total_mb": total, "ram_used_mb": max(total - avail, 0),
        "disk_total_gb": du.total // 2 ** 30, "disk_free_gb": du.free // 2 ** 30,
        "kvm": bool(shutil.which("virsh")), "lxc": bool(shutil.which("lxc-create")),
        "docker": bool(shutil.which("docker")), "version": VERSION,
    }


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


def kvm_create(p):
    n = p["name"]
    if not p.get("kvm_url"):
        return False, "this OS has no KVM image"
    vm_dir = os.path.join(VM_DIR, n)
    os.makedirs(vm_dir, exist_ok=True)
    os.makedirs(IMG_DIR, exist_ok=True)
    base = os.path.join(IMG_DIR, p["os_id"] + ".qcow2")
    if not os.path.exists(base):
        rc, out = run(["curl", "-fsSL", "--retry", "3", "-o", base + ".part", p["kvm_url"]], timeout=3600)
        if rc != 0:
            return False, "image download failed: " + out[-300:]
        os.replace(base + ".part", base)
    disk = os.path.join(vm_dir, "disk.qcow2")
    rc, out = run(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", base, disk, f"{p['disk_gb']}G"])
    if rc != 0:
        return False, "disk create failed: " + out[-300:]

    user_data = "\n".join([
        "#cloud-config",
        f"hostname: {n}",
        "ssh_pwauth: true",
        "disable_root: false",
        "chpasswd: " + json.dumps({"expire": False, "list": [f"root:{p['root_pass']}"]}),
        "runcmd: " + json.dumps([["sh", "-c", SSH_FIX]]),
    ]) + "\n"
    files = {
        "user-data": os.path.join(vm_dir, "user-data"),
        "meta-data": os.path.join(vm_dir, "meta-data"),
    }
    with open(files["user-data"], "w") as f:
        f.write(user_data)
    with open(files["meta-data"], "w") as f:
        f.write(f"instance-id: {n}-{int(now())}\nlocal-hostname: {n}\n")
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
    cmd = ["virt-install", "--name", n, "--memory", str(p["ram_mb"]), "--vcpus", str(p["vcpu"]),
           "--cpu", "host-model",
           "--disk", f"path={disk},format=qcow2,bus=virtio",
           "--disk", f"path={seed},device=cdrom",
           "--import", "--osinfo", "detect=on,require=off", *net_args,
           "--graphics", "vnc,listen=127.0.0.1", "--noautoconsole", "--autostart"]
    rc, out = run(cmd, timeout=900)
    if rc != 0:
        return False, "virt-install failed: " + out[-400:]
    return True, f"KVM VM {n} created and started"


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
             f"lxc.cgroup2.cpu.max = {p['vcpu'] * 100000} 100000"]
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
    rc, out = run(["docker", "run", "-d", "--name", n, "--restart", "unless-stopped",
                   "--memory", f"{p['ram_mb']}m", "--cpus", str(p["vcpu"]),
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
            return (rc == 0 or "failed to get domain" in out.lower()), out or "deleted"
        if kind == "lxc":
            run(["lxc-stop", "-k", "-n", n])
            rc, out = run(["lxc-destroy", "-n", n])
            return rc == 0, out or "deleted"
        rc, out = run(["docker", "rm", "-f", n])
        return rc == 0, out or "deleted"

    if kind == "kvm":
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


def execute_job(job):
    p = job.get("payload") or {}
    if isinstance(p, str):
        p = json.loads(p or "{}")
    a = job["action"]
    try:
        if a == "create":
            return CREATORS[p["kind"]](p)
        if a == "wall":
            rc, out = run(["wall"], timeout=60, input_text=p.get("message", "") + "\n")
            return rc == 0, out or "sent"
        if a in VPS_ACTIONS:
            return vps_action(p, a)
        return False, "unknown action " + a
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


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
        if a == "create":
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
        elif a == "status":
            if ok and out in ("running", "stopped"):
                DB.q("UPDATE vps SET state=? WHERE id=?", (out, vid))
        elif ok and a in ("start", "restart"):
            DB.q("UPDATE vps SET state='running', note='' WHERE id=?", (vid,))
        elif ok and a in ("stop", "kill"):
            DB.q("UPDATE vps SET state='stopped', note='' WHERE id=?", (vid,))
        elif not ok:
            DB.q("UPDATE vps SET note=? WHERE id=?", (a + " failed: " + out[-200:], vid))
    log(f"job {a} {'ok' if ok else 'FAILED'}: {out[-160:]}", "info" if ok else "warn")


def local_worker():
    while True:
        try:
            for job in claim_jobs("local"):
                ok, out = execute_job(job)
                finish_job(job, ok, out)
        except Exception as e:
            log(f"local worker: {e}", "error")
        time.sleep(2)


def local_heartbeat():
    while True:
        try:
            DB.q("UPDATE nodes SET last_seen=?, stats=? WHERE id='local'",
                 (now(), json.dumps(node_stats())))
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
            "bridge": n["bridge"], "stats": stats, "vps": cnt}


def join_cmd(panel_url, token):
    return (f"curl -fsSL {RAW_URL} -o /tmp/hero_panel.py && "
            f"sudo python3 /tmp/hero_panel.py install --agent --panel {panel_url} --token {token}")


def jobs_list(limit):
    return DB.all("""SELECT j.id, j.node_id, j.action, j.vps_id, j.status, j.result, j.created, j.updated,
                     n.name AS node_name, v.name AS vps_name
                     FROM jobs j LEFT JOIN nodes n ON n.id = j.node_id
                     LEFT JOIN vps v ON v.id = j.vps_id
                     ORDER BY j.created DESC LIMIT ?""", (limit,))


def overview():
    nodes = DB.all("SELECT * FROM nodes")
    v = DB.one("SELECT COUNT(*) AS c, SUM(CASE WHEN state='running' THEN 1 ELSE 0 END) AS r FROM vps")
    return {
        "nodes_total": len(nodes), "nodes_online": sum(1 for n in nodes if node_online(n)),
        "vps_total": v["c"], "vps_running": v["r"] or 0,
        "ips_free": DB.one("SELECT COUNT(*) AS c FROM ips WHERE vps_id IS NULL")["c"],
        "jobs_pending": DB.one("SELECT COUNT(*) AS c FROM jobs WHERE status IN ('pending','running')")["c"],
        "recent_jobs": jobs_list(8),
    }


def vps_create(b, user):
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
    vcpu = to_int(b.get("vcpu", 1), 1, 64, "vCPU")
    ram = to_int(b.get("ram_mb", 1024), 256, 1048576, "RAM")
    disk = to_int(b.get("disk_gb", 20), 1, 2000, "Disk")
    vid = uuid.uuid4().hex[:12]
    pw = rand_pw()
    with DB.lock:
        if DB.one("SELECT id FROM vps WHERE name=?", (name,)):
            raise ApiError(409, "VPS name already exists")
        ip = None
        if kind in ("kvm", "lxc") and b.get("ip_mode", "auto") == "auto":
            ip = DB.one("SELECT * FROM ips WHERE node_id=? AND vps_id IS NULL ORDER BY id LIMIT 1",
                        (node["id"],))
            if ip:
                DB.q("UPDATE ips SET vps_id=? WHERE id=?", (vid, ip["id"]))
        DB.q("INSERT INTO vps(id,name,node_id,kind,os,vcpu,ram_mb,disk_gb,ip,root_pass,state,created,note) "
             "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (vid, name, node["id"], kind, o["name"], vcpu, ram, disk,
              ip["ip"] if ip else None, pw, "creating", now(), ""))
    payload = {
        "name": name, "kind": kind, "os_id": o["id"], "kvm_url": o.get("kvm"),
        "lxc_distro": o["lxc"][0] if o.get("lxc") else None,
        "lxc_release": o["lxc"][1] if o.get("lxc") else None,
        "docker_image": o.get("docker"), "vcpu": vcpu, "ram_mb": ram, "disk_gb": disk,
        "root_pass": pw, "ip": ip["ip"] if ip else None, "prefix": ip["prefix"] if ip else None,
        "gateway": ip["gateway"] if ip else None, "bridge": node["bridge"],
    }
    enqueue(node["id"], "create", vid, payload)
    log(f"{user} created VPS {name} ({KIND_LABEL[kind]}) on {node['name']}")
    return {"id": vid, "name": name, "root_password": pw, "ip": ip["ip"] if ip else None}


# ---------------------------------------------------------------- web UI
PAGE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hero Cloud Panel</title>
<style>
:root{--bg:#050506;--panel:#0b0b0e;--card:#111116;--line:#202028;--text:#ececf2;--muted:#8b8b99;--accent:#f97316;--accent2:#ea580c;--ok:#22c55e;--bad:#ef4444}
*{box-sizing:border-box}
html,body{margin:0;min-height:100%;background:var(--bg);color:var(--text);font:14px/1.45 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
button,a.btn,input,select,textarea{transition:none!important;animation:none!important}
[hidden]{display:none!important}
#login{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:radial-gradient(900px 520px at 15% -10%,rgba(249,115,22,.20),transparent 60%),radial-gradient(800px 480px at 110% 110%,rgba(249,115,22,.12),transparent 60%),#050506}
.login-card{width:100%;max-width:390px;background:linear-gradient(180deg,#14141a,#0b0b0e);border:1px solid var(--line);border-radius:20px;padding:34px 30px;box-shadow:0 40px 90px rgba(0,0,0,.7)}
.logo{display:flex;align-items:center;gap:12px;font-weight:800;font-size:20px;letter-spacing:.3px}
.mark{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;background:linear-gradient(135deg,var(--accent),#7c2d12);color:#fff;font-weight:900}
.login-card h2{margin:26px 0 4px;font-size:18px}
.login-card p{margin:0 0 20px;color:var(--muted)}
.foot{margin-top:18px;text-align:center;color:#55556a;font-size:12px}
#app{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
.side{background:var(--panel);border-right:1px solid var(--line);padding:20px 14px;display:flex;flex-direction:column;gap:18px}
.side .logo{padding:4px 8px}
.nav{display:grid;gap:4px}
.nav a{display:flex;align-items:center;padding:10px 12px;border-radius:10px;color:var(--muted);text-decoration:none;font-weight:500}
.nav a:hover{background:#17171d;color:var(--text)}
.nav a.active{background:linear-gradient(90deg,rgba(249,115,22,.18),rgba(249,115,22,.04));color:#fff;box-shadow:inset 3px 0 0 var(--accent)}
.nav .sep{margin:10px 12px 4px;color:#4b4b5c;font-size:11px;text-transform:uppercase;letter-spacing:1px}
.side .spacer{flex:1}
.who{border:1px solid var(--line);border-radius:12px;padding:12px;color:var(--muted);font-size:12px}
.who b{color:var(--text);display:block;font-size:13px}
.main{padding:26px 30px 60px;min-width:0}
.top{display:flex;align-items:center;gap:12px;margin-bottom:22px}
.top h1{margin:0;font-size:22px;font-weight:700}
.sp{flex:1}
.muted{color:var(--muted)}
.small{font-size:12px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.grid4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-bottom:14px}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:14px}
.card{background:linear-gradient(180deg,var(--card),#0d0d11);border:1px solid var(--line);border-radius:16px;padding:18px;margin-bottom:14px;min-width:0}
.card-h{font-weight:700;margin-bottom:12px;display:flex;align-items:center;gap:10px}
.stat{border-left:3px solid var(--accent)}
.stat .big{font-size:26px;font-weight:800;margin-top:6px}
.toolbar{display:flex;gap:10px;align-items:center;margin-bottom:14px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;border:1px solid transparent;border-radius:10px;padding:9px 14px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none;white-space:nowrap}
.btn:hover{filter:brightness(1.1)}
.btn:disabled{opacity:.5;cursor:not-allowed}
.btn.ghost{background:#0e0e12;border-color:var(--line);color:var(--text)}
.btn.ghost:hover{border-color:#34343f;filter:none}
.btn.danger{background:#2a0d0d;border-color:#5b1b1b;color:#fca5a5}
.btn.sm{padding:5px 9px;font-size:12px;border-radius:8px}
label{display:flex;flex-direction:column;gap:6px;color:var(--muted);font-size:12px;font-weight:600}
input,select,textarea{width:100%;background:#08080b;border:1px solid var(--line);color:var(--text);border-radius:10px;padding:10px 12px;font:inherit;outline:none}
input:focus,select:focus,textarea:focus{border-color:var(--accent)}
textarea{min-height:110px;resize:vertical;font-family:ui-monospace,Menlo,Consolas,monospace}
.check{flex-direction:row;align-items:center;color:var(--text);font-weight:500}
.check input{width:auto}
.form{display:grid;gap:14px}
.form-actions{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap}
.presets{display:flex;gap:8px;flex-wrap:wrap}
table{width:100%;border-collapse:collapse}
th,td{padding:11px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px;font-weight:700}
tr:last-child td{border-bottom:0}
.acts{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid var(--line);color:var(--muted);background:#0c0c10}
.b-ok{color:#4ade80;border-color:rgba(34,197,94,.35);background:rgba(34,197,94,.08)}
.b-bad{color:#f87171;border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.08)}
.b-warn{color:#facc15;border-color:rgba(234,179,8,.35);background:rgba(234,179,8,.08)}
.b-kind{color:#fdba74;border-color:rgba(249,115,22,.35);background:rgba(249,115,22,.08)}
.empty{padding:30px;text-align:center;color:var(--muted)}
.bar{height:6px;background:#1a1a22;border-radius:99px;overflow:hidden;margin-top:6px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--accent),#fbbf24)}
.cmd{background:#07070a;border:1px dashed #3a2a1f;border-radius:12px;padding:12px;word-break:break-all;color:#fdba74}
.kv{display:grid;grid-template-columns:150px 1fr;gap:8px 12px;font-size:13px}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.7);display:grid;place-items:center;z-index:50;padding:20px}
.modal{width:100%;max-width:560px;background:#0e0e13;border:1px solid var(--line);border-radius:18px;padding:22px}
.modal h3{margin:0 0 12px}
.toast{position:fixed;right:20px;bottom:20px;background:#15151c;border:1px solid var(--line);border-left:3px solid var(--ok);padding:12px 16px;border-radius:12px;z-index:60;max-width:420px;box-shadow:0 20px 40px rgba(0,0,0,.5)}
.toast.bad{border-left-color:var(--bad)}
@media (max-width:980px){#app{grid-template-columns:1fr}.side{flex-direction:row;flex-wrap:wrap;align-items:center}.nav{display:flex;flex-wrap:wrap}.grid4{grid-template-columns:repeat(2,1fr)}.grid2{grid-template-columns:1fr}.main{padding:18px}}
</style>
</head>
<body>
<section id="login">
  <div class="login-card">
    <div class="logo"><span class="mark">H</span> Hero Cloud</div>
    <h2>Welcome back</h2>
    <p>Sign in to the VPS control panel</p>
    <form id="loginform" class="form">
      <label>Username<input name="username" autocomplete="username" required></label>
      <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
      <button class="btn" type="submit" style="width:100%;padding:12px">Sign in</button>
      <div id="loginerr" class="small" style="color:#f87171;min-height:16px"></div>
    </form>
    <div class="foot">Hero Cloud v1.0 · Admin access only</div>
  </div>
</section>

<div id="app" hidden>
  <aside class="side">
    <div class="logo"><span class="mark">H</span> Hero Cloud</div>
    <nav class="nav">
      <div class="sep">Overview</div>
      <a data-nav="dashboard" href="#dashboard">Dashboard</a>
      <div class="sep">Compute</div>
      <a data-nav="vps" href="#vps">VPS Machines</a>
      <a data-nav="create" href="#create">Create VPS</a>
      <div class="sep">Infrastructure</div>
      <a data-nav="nodes" href="#nodes">Nodes</a>
      <a data-nav="ips" href="#ips">IPv4 Pools</a>
      <a data-nav="wall" href="#wall">Wall Messages</a>
      <div class="sep">System</div>
      <a data-nav="jobs" href="#jobs">Jobs &amp; Logs</a>
      <a data-nav="account" href="#account">Account</a>
    </nav>
    <div class="spacer"></div>
    <div class="who"><span>Signed in as</span><b id="who">-</b></div>
    <button class="btn ghost" type="button" data-act="logout">Log out</button>
  </aside>
  <main class="main">
    <div class="top"><h1 id="title">Dashboard</h1><div class="sp"></div><span class="muted small" id="clock"></span></div>
    <div id="view"></div>
  </main>
</div>
<div id="toast" class="toast" hidden></div>

<script>
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtT = t => t ? new Date(t * 1000).toLocaleString() : '-';
const KIND = {kvm:'KVM', lxc:'LXC', docker:'BDS (Docker)'};
const TONE = {running:'b-ok', done:'b-ok', online:'b-ok', stopped:'', exited:'', offline:'b-bad', failed:'b-bad', error:'b-bad', pending:'b-warn', creating:'b-warn'};
const S = {user:null, os:[], timer:null};
const badge = s => `<span class="badge ${TONE[s] || ''}">${esc(s)}</span>`;
const kindBadge = k => `<span class="badge b-kind">${esc(KIND[k] || k)}</span>`;
const stat = (label, val) => `<div class="card stat"><div class="muted small">${label}</div><div class="big">${esc(val)}</div></div>`;

function toast(msg, bad) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (bad ? ' bad' : '');
  t.hidden = false;
  clearTimeout(t._h);
  t._h = setTimeout(() => { t.hidden = true; }, 3800);
}
function openModal(html) {
  closeModal();
  const d = document.createElement('div');
  d.className = 'modal-bg';
  d.id = 'mbg';
  d.innerHTML = `<div class="modal">${html}</div>`;
  d.addEventListener('click', e => { if (e.target === d) closeModal(); });
  document.body.appendChild(d);
}
function closeModal() { const d = $('#mbg'); if (d) d.remove(); }
function showLogin() { $('#login').hidden = false; $('#app').hidden = true; clearInterval(S.timer); }
function showApp() { $('#login').hidden = true; $('#app').hidden = false; $('#who').textContent = S.user || '-'; }

async function api(method, path, body) {
  const r = await fetch(path, {
    method, credentials: 'same-origin',
    headers: body ? {'Content-Type': 'application/json'} : {},
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (r.status === 401 && path !== '/api/login') { S.user = null; showLogin(); throw new Error('login'); }
  if (!r.ok) throw new Error(data.error || ('Request failed (' + r.status + ')'));
  return data;
}

function jobsTable(rows) {
  if (!rows.length) return '<div class="empty">No activity yet</div>';
  return `<table><thead><tr><th>Time</th><th>Node</th><th>Action</th><th>VPS</th><th>Status</th><th>Output</th></tr></thead><tbody>
    ${rows.map(j => `<tr>
      <td class="small" style="white-space:nowrap">${fmtT(j.created)}</td>
      <td>${esc(j.node_name || '-')}</td>
      <td>${esc(j.action)}</td>
      <td>${esc(j.vps_name || '-')}</td>
      <td>${badge(j.status)}</td>
      <td class="mono small">${esc((j.result || '').slice(-160))}</td></tr>`).join('')}
    </tbody></table>`;
}

const joinModal = (name, cmd) => `<h3>Join node: ${esc(name)}</h3>
<p class="muted small">Run this as root on a fresh Ubuntu, Debian, AlmaLinux or Rocky server. The token is shown only once.</p>
<div class="cmd mono small">${esc(cmd)}</div>
<div class="form-actions" style="margin-top:14px">
  <button class="btn ghost" type="button" data-act="copy" data-text="${esc(cmd)}">Copy command</button>
  <button class="btn" type="button" data-act="close">Done</button>
</div>`;

// ---------- pages
async function pageDashboard() {
  const o = await api('GET', '/api/overview');
  $('#view').innerHTML = `
    <div class="grid4">
      ${stat('Nodes online', o.nodes_online + ' / ' + o.nodes_total)}
      ${stat('VPS machines', o.vps_total)}
      ${stat('Running', o.vps_running)}
      ${stat('Free IPv4', o.ips_free)}
    </div>
    <div class="card"><div class="card-h">Quick actions</div>
      <div class="acts">
        <a class="btn" href="#create">+ Create VPS</a>
        <a class="btn ghost" href="#nodes">Add node</a>
        <a class="btn ghost" href="#ips">Add IPs</a>
        <a class="btn ghost" href="#wall">Send wall</a>
      </div>
    </div>
    <div class="card"><div class="card-h">Recent activity <span class="muted small">${o.jobs_pending} active</span></div>${jobsTable(o.recent_jobs)}</div>`;
}

async function pageVps() {
  const list = await api('GET', '/api/vps');
  const row = v => {
    const act = (d, label, cls) => `<button class="btn sm ${cls}" type="button" data-act="vps" data-do="${d}" data-id="${v.id}" data-name="${esc(v.name)}">${label}</button>`;
    return `<tr>
      <td><b>${esc(v.name)}</b><div class="muted small mono">${esc(v.id)}</div></td>
      <td>${kindBadge(v.kind)}</td>
      <td class="small">${esc(v.os)}</td>
      <td class="small">${esc(v.node_name || '-')}</td>
      <td class="small">${v.vcpu} vCPU · ${v.ram_mb} MB · ${v.disk_gb} GB</td>
      <td class="mono small">${esc(v.ip || (v.kind === 'docker' ? '-' : 'NAT'))}</td>
      <td>${badge(v.state)}${v.note ? `<div class="small muted">${esc(v.note.slice(0, 120))}</div>` : ''}</td>
      <td><div class="acts" style="justify-content:flex-end">
        <button class="btn sm ghost" type="button" data-act="pass" data-id="${v.id}">Password</button>
        ${act('start', 'Start', 'ghost')}${act('stop', 'Stop', 'ghost')}${act('restart', 'Reboot', 'ghost')}${act('kill', 'Force stop', 'ghost')}${act('delete', 'Delete', 'danger')}
      </div></td></tr>`;
  };
  $('#view').innerHTML = `
    <div class="toolbar"><span class="muted">${list.length} machine(s)</span><div class="sp"></div>
      <button class="btn ghost" type="button" data-act="sync">Sync status</button>
      <a class="btn" href="#create">+ Create VPS</a></div>
    <div class="card">${!list.length ? '<div class="empty">No VPS yet. Create your first machine.</div>' : `
      <table><thead><tr><th>Name</th><th>Type</th><th>OS</th><th>Node</th><th>Resources</th><th>IPv4</th><th>Status</th><th></th></tr></thead>
      <tbody>${list.map(row).join('')}</tbody></table>`}</div>`;
}

async function pageCreate() {
  const [os, nodes] = await Promise.all([api('GET', '/api/os'), api('GET', '/api/nodes')]);
  S.os = os;
  const online = nodes.filter(n => n.online);
  $('#view').innerHTML = `
  <form id="cform" class="card form">
    <div class="card-h">New VPS</div>
    <div class="grid2" style="margin:0">
      <label>VPS name<input name="name" required pattern="[a-z][a-z0-9-]{1,30}" placeholder="hero-01" title="lowercase letters, digits and dashes"></label>
      <label>Type
        <select name="kind" id="ckind">
          <option value="kvm">KVM (full virtual machine)</option>
          <option value="lxc">LXC (container VPS)</option>
          <option value="docker">BDS (Docker container)</option>
        </select></label>
      <label>Node
        <select name="node_id" required>${online.length ? online.map(n => `<option value="${n.id}">${esc(n.name)}${n.kind === 'local' ? ' (this server)' : ''}</option>`).join('') : '<option value="">No online node</option>'}</select></label>
      <label>Operating system<select name="os_id" id="cos" required></select></label>
    </div>
    <div class="grid2" style="margin:0">
      <label>vCPU<input name="vcpu" type="number" min="1" max="64" value="1" required></label>
      <label>RAM (MB)<input name="ram_mb" type="number" min="256" step="256" value="1024" required></label>
      <label>Disk (GB)<input name="disk_gb" type="number" min="1" max="2000" value="20" required></label>
      <label>Public IPv4 (KVM and LXC)<select name="ip_mode"><option value="auto">Auto-assign from pool</option><option value="none">No public IP (NAT)</option></select></label>
    </div>
    <div class="presets">
      <button class="btn ghost sm" type="button" data-act="preset" data-v="1,1024,20">Small · 1 vCPU / 1 GB / 20 GB</button>
      <button class="btn ghost sm" type="button" data-act="preset" data-v="2,2048,40">Medium · 2 vCPU / 2 GB / 40 GB</button>
      <button class="btn ghost sm" type="button" data-act="preset" data-v="4,8192,80">Large · 4 vCPU / 8 GB / 80 GB</button>
    </div>
    <div class="form-actions"><button class="btn" type="submit" ${online.length ? '' : 'disabled'}>Create VPS</button></div>
  </form>`;
  fillOs();
}

function fillOs() {
  const kind = $('#ckind').value;
  const list = S.os.filter(o => o.kinds.includes(kind));
  $('#cos').innerHTML = list.map(o => `<option value="${o.id}">${esc(o.name)}</option>`).join('') || '<option value="">No OS for this type</option>';
}

async function pageNodes() {
  const nodes = await api('GET', '/api/nodes');
  const rows = nodes.map(n => {
    const s = n.stats || {};
    const pct = s.ram_total_mb ? Math.round((s.ram_used_mb || 0) * 100 / s.ram_total_mb) : 0;
    const caps = ['kvm', 'lxc', 'docker'].map(k => `<span class="badge ${s[k] ? 'b-ok' : ''}">${KIND[k]}</span>`).join(' ');
    return `<tr>
      <td><b>${esc(n.name)}</b><div class="muted small">${n.kind === 'local' ? 'This server' : 'Remote node'} · ${n.vps} VPS</div></td>
      <td>${badge(n.online ? 'online' : 'offline')}</td>
      <td class="small">${s.cpus || '-'} CPU · load ${s.load ?? '-'}<div class="muted">${esc(s.hostname || '')}</div></td>
      <td class="small">${s.ram_used_mb || 0} / ${s.ram_total_mb || 0} MB<div class="bar"><i style="width:${pct}%"></i></div></td>
      <td class="small">${s.disk_free_gb ?? '-'} GB free</td>
      <td>${caps}</td>
      <td class="mono small">${esc(n.bridge)}</td>
      <td><div class="acts" style="justify-content:flex-end">
        <button class="btn sm ghost" type="button" data-act="node-bridge" data-id="${n.id}" data-bridge="${esc(n.bridge)}">Bridge</button>
        ${n.kind === 'agent' ? `<button class="btn sm ghost" type="button" data-act="node-token" data-id="${n.id}" data-name="${esc(n.name)}">New token</button>` : ''}
        ${n.kind === 'agent' ? `<button class="btn sm danger" type="button" data-act="node-del" data-id="${n.id}" data-name="${esc(n.name)}">Remove</button>` : ''}
      </div></td></tr>`;
  }).join('');
  $('#view').innerHTML = `
    <div class="card"><div class="card-h">Nodes</div>${nodes.length ? `
      <table><thead><tr><th>Node</th><th>Status</th><th>CPU</th><th>Memory</th><th>Storage</th><th>Virtualization</th><th>Bridge</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table>` : '<div class="empty">No nodes</div>'}</div>
    <div class="grid2">
      <form id="nform" class="card form">
        <div class="card-h">Add a remote node</div>
        <label>Node name<input name="name" required pattern="[a-z][a-z0-9-]{1,30}" placeholder="node-sg-01"></label>
        <p class="muted small" style="margin:0">Generates a one-time join command. Run it on a fresh Ubuntu, Debian, AlmaLinux or Rocky server.</p>
        <div class="form-actions"><button class="btn" type="submit">Generate join command</button></div>
      </form>
      <div class="card"><div class="card-h">How nodes work</div>
        <p class="muted small" style="margin:0">Nodes pull jobs from this panel every 5 seconds, so no inbound port is needed on the node. Heartbeats report RAM, disk and which virtualization tools are installed.</p>
      </div>
    </div>`;
}

async function pageIps() {
  const [ips, nodes] = await Promise.all([api('GET', '/api/ips'), api('GET', '/api/nodes')]);
  $('#view').innerHTML = `
  <div class="grid2">
    <form id="iform" class="card form">
      <div class="card-h">Add IPv4 addresses</div>
      <label>Node<select name="node_id" required>${nodes.map(n => `<option value="${n.id}">${esc(n.name)}</option>`).join('')}</select></label>
      <label>One per line: <span class="mono">IP GATEWAY PREFIX</span>
        <textarea name="text" placeholder="203.0.113.10 203.0.113.1 24"></textarea></label>
      <div class="form-actions"><button class="btn" type="submit">Add to pool</button></div>
    </form>
    <div class="card"><div class="card-h">Pool summary</div>
      <div class="kv">
        <span class="muted">Total</span><span>${ips.length}</span>
        <span class="muted">Free</span><span>${ips.filter(i => !i.vps_id).length}</span>
        <span class="muted">In use</span><span>${ips.filter(i => i.vps_id).length}</span>
      </div>
      <p class="muted small">Auto-assigned when a KVM or LXC VPS is created. The static network config is written into the guest during creation.</p>
    </div>
  </div>
  <div class="card">${ips.length ? `
    <table><thead><tr><th>IP address</th><th>Gateway</th><th>Prefix</th><th>Node</th><th>Assigned to</th><th></th></tr></thead><tbody>
    ${ips.map(i => `<tr>
      <td class="mono">${esc(i.ip)}</td>
      <td class="mono small">${esc(i.gateway)}</td>
      <td>/${i.prefix}</td>
      <td>${esc(i.node_name)}</td>
      <td>${i.vps_name ? `<span class="badge b-ok">in use</span> ${esc(i.vps_name)}` : '<span class="badge">free</span>'}</td>
      <td style="text-align:right">${i.vps_id ? '' : `<button class="btn sm danger" type="button" data-act="ip-del" data-id="${i.id}">Delete</button>`}</td>
    </tr>`).join('')}
    </tbody></table>` : '<div class="empty">The pool is empty. Add IPv4 addresses above.</div>'}</div>`;
}

async function pageWall() {
  const [nodes, hist] = await Promise.all([api('GET', '/api/nodes'), api('GET', '/api/wall')]);
  const online = nodes.filter(n => n.online);
  $('#view').innerHTML = `
  <div class="grid2">
    <form id="wform" class="card form">
      <div class="card-h">Wall message</div>
      <p class="muted small" style="margin:0">Broadcasts a message to every logged-in terminal on the selected nodes, like the Linux <span class="mono">wall</span> command.</p>
      <label>Message<textarea name="message" maxlength="500" required placeholder="Maintenance at 02:00 IST, expect a 5 minute reboot."></textarea></label>
      <label class="check"><input type="checkbox" name="all" id="wall-all" checked> Send to all online nodes</label>
      <div class="acts">${online.map(n => `<label class="check"><input type="checkbox" name="node" value="${n.id}" checked> ${esc(n.name)}</label>`).join('')}</div>
      <div class="form-actions"><button class="btn" type="submit" ${online.length ? '' : 'disabled'}>Send wall</button></div>
    </form>
    <div class="card"><div class="card-h">Recent wall messages</div>${hist.length ? `
      <table><tbody>${hist.map(h => `<tr>
        <td class="small muted" style="white-space:nowrap">${fmtT(h.created)}</td>
        <td>${esc(h.message)}</td>
        <td class="small">${esc(h.targets)}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No messages yet</div>'}</div>
  </div>`;
}

async function pageJobs() {
  const [jobs, logs] = await Promise.all([api('GET', '/api/jobs'), api('GET', '/api/logs')]);
  $('#view').innerHTML = `
    <div class="card"><div class="card-h">Jobs</div>${jobsTable(jobs)}</div>
    <div class="card"><div class="card-h">Panel log</div>${logs.length ? `
      <table><tbody>${logs.map(l => `<tr>
        <td class="small muted" style="white-space:nowrap">${fmtT(l.created)}</td>
        <td><span class="badge ${l.level === 'error' ? 'b-bad' : (l.level === 'warn' ? 'b-warn' : '')}">${esc(l.level)}</span></td>
        <td class="mono small">${esc(l.msg)}</td></tr>`).join('')}</tbody></table>` : '<div class="empty">No log entries</div>'}</div>`;
}

async function pageAccount() {
  $('#view').innerHTML = `
  <div class="grid2">
    <form id="pform" class="card form">
      <div class="card-h">Change password</div>
      <label>Current password<input name="old" type="password" required autocomplete="current-password"></label>
      <label>New password (min 8 characters)<input name="new" type="password" minlength="8" required autocomplete="new-password"></label>
      <div class="form-actions"><button class="btn" type="submit">Update password</button></div>
    </form>
    <div class="card"><div class="card-h">Panel</div>
      <div class="kv">
        <span class="muted">Signed in</span><span>${esc(S.user)}</span>
        <span class="muted">Version</span><span>Hero Cloud 1.0.0</span>
        <span class="muted">Panel URL</span><span class="mono small">${esc(location.origin)}</span>
      </div>
    </div>
  </div>`;
}

const PAGES = {
  dashboard: {t: 'Dashboard', f: pageDashboard, live: true},
  vps: {t: 'VPS Machines', f: pageVps, live: true},
  create: {t: 'Create VPS', f: pageCreate},
  nodes: {t: 'Nodes', f: pageNodes, live: true},
  ips: {t: 'IPv4 Pools', f: pageIps},
  wall: {t: 'Wall Messages', f: pageWall},
  jobs: {t: 'Jobs & Logs', f: pageJobs, live: true},
  account: {t: 'Account', f: pageAccount}
};

async function route() {
  if (!S.user) return;
  const key = (location.hash || '#dashboard').slice(1);
  const pg = PAGES[key] || PAGES.dashboard;
  document.querySelectorAll('[data-nav]').forEach(a => a.classList.toggle('active', a.dataset.nav === key));
  $('#title').textContent = pg.t;
  clearInterval(S.timer);
  try {
    await pg.f();
  } catch (e) {
    if (e.message !== 'login') $('#view').innerHTML = `<div class="card empty">${esc(e.message)}</div>`;
    return;
  }
  if (pg.live) {
    S.timer = setInterval(() => {
      // do not re-render while the user is typing in a form on this page
      if (!S.user || document.querySelector('#view form input:focus, #view form textarea:focus, #view form select:focus')) return;
      pg.f().catch(() => {});
    }, 8000);
  }
}

// ---------- events
document.addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, id = f.id;
  const d = Object.fromEntries(new FormData(f));
  try {
    if (id === 'loginform') {
      $('#loginerr').textContent = '';
      try {
        const r = await api('POST', '/api/login', d);
        S.user = r.user;
        showApp();
        if (location.hash) route(); else location.hash = '#dashboard';
      } catch (err) {
        if (err.message !== 'login') $('#loginerr').textContent = err.message;
      }
      return;
    }
    if (id === 'cform') {
      const r = await api('POST', '/api/vps', {
        name: d.name, kind: d.kind, node_id: d.node_id, os_id: d.os_id,
        vcpu: +d.vcpu, ram_mb: +d.ram_mb, disk_gb: +d.disk_gb, ip_mode: d.ip_mode
      });
      openModal(`<h3>VPS queued for creation</h3>
        <p class="muted small">The install runs in the background. Watch the status in VPS Machines.</p>
        <div class="kv">
          <span class="muted">Name</span><span class="mono">${esc(r.name)}</span>
          <span class="muted">Login user</span><span class="mono">root</span>
          <span class="muted">Root password</span><span class="mono">${esc(r.root_password)}</span>
          <span class="muted">Public IPv4</span><span class="mono">${esc(r.ip || 'none (NAT)')}</span>
        </div>
        <div class="form-actions" style="margin-top:16px">
          <button class="btn ghost" type="button" data-act="copy" data-text="${esc(r.root_password)}">Copy password</button>
          <a class="btn" href="#vps" data-act="close">Open VPS list</a>
        </div>`);
      location.hash = '#vps';
      return;
    }
    if (id === 'nform') {
      const r = await api('POST', '/api/nodes', {name: d.name});
      openModal(joinModal(r.name, r.join));
      route();
      return;
    }
    if (id === 'iform') {
      const r = await api('POST', '/api/ips', {node_id: d.node_id, text: d.text});
      toast(`${r.added} IP(s) added` + (r.errors.length ? `, ${r.errors.length} line(s) skipped` : ''), !r.added);
      if (r.errors.length) openModal(`<h3>Lines skipped</h3><pre class="mono small">${esc(r.errors.join('\n'))}</pre><div class="form-actions"><button class="btn" type="button" data-act="close">OK</button></div>`);
      route();
      return;
    }
    if (id === 'wform') {
      const all = f.querySelector('#wall-all').checked;
      const nodes = all ? 'all' : [...f.querySelectorAll('input[name=node]:checked')].map(x => x.value);
      const r = await api('POST', '/api/wall', {message: d.message, nodes});
      toast('Wall message sent to ' + r.sent_to + ' node(s)');
      f.reset();
      route();
      return;
    }
    if (id === 'pform') {
      await api('POST', '/api/account/password', d);
      toast('Password changed');
      f.reset();
      return;
    }
  } catch (err) {
    if (err.message !== 'login') toast(err.message, true);
  }
});

document.addEventListener('click', async e => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const a = el.dataset.act;
  try {
    if (a === 'close') { closeModal(); return; }
    if (a === 'copy') { await navigator.clipboard.writeText(el.dataset.text); toast('Copied to clipboard'); return; }
    if (a === 'logout') { await api('POST', '/api/logout'); S.user = null; showLogin(); return; }
    if (a === 'sync') { const r = await api('POST', '/api/sync'); toast('Status sync queued for ' + r.queued + ' VPS'); route(); return; }
    if (a === 'vps') {
      if (el.dataset.do === 'delete' && !confirm(`Delete VPS "${el.dataset.name}"? Its disk will be removed.`)) return;
      await api('POST', `/api/vps/${el.dataset.id}/action`, {action: el.dataset.do});
      toast(`${el.dataset.do} queued for ${el.dataset.name}`);
      route();
      return;
    }
    if (a === 'pass') {
      const r = await api('GET', `/api/vps/${el.dataset.id}/password`);
      openModal(`<h3>Root password</h3><div class="cmd mono">${esc(r.password)}</div>
        <div class="form-actions" style="margin-top:14px">
          <button class="btn ghost" type="button" data-act="copy" data-text="${esc(r.password)}">Copy</button>
          <button class="btn" type="button" data-act="close">Close</button></div>`);
      return;
    }
    if (a === 'preset') {
      const f = $('#cform');
      const [c, r, dsk] = el.dataset.v.split(',');
      f.vcpu.value = c; f.ram_mb.value = r; f.disk_gb.value = dsk;
      return;
    }
    if (a === 'node-token') {
      if (!confirm('Generate a new token? The node must be joined again with the new command.')) return;
      const r = await api('POST', `/api/nodes/${el.dataset.id}/token`);
      openModal(joinModal(el.dataset.name, r.join));
      return;
    }
    if (a === 'node-bridge') {
      const v = prompt('Bridge name on this node (used for static-IP KVM VMs)', el.dataset.bridge);
      if (v === null) return;
      await api('POST', `/api/nodes/${el.dataset.id}/bridge`, {bridge: v.trim()});
      toast('Bridge saved');
      route();
      return;
    }
    if (a === 'node-del') {
      if (!confirm(`Remove node "${el.dataset.name}"?`)) return;
      await api('DELETE', `/api/nodes/${el.dataset.id}`);
      toast('Node removed');
      route();
      return;
    }
    if (a === 'ip-del') {
      if (!confirm('Delete this IP from the pool?')) return;
      await api('DELETE', `/api/ips/${el.dataset.id}`);
      toast('IP removed');
      route();
      return;
    }
  } catch (err) {
    if (err.message !== 'login') toast(err.message, true);
  }
});

document.addEventListener('change', e => {
  if (e.target.id === 'ckind') fillOs();
  if (e.target.id === 'wall-all') document.querySelectorAll('input[name=node]').forEach(c => { c.disabled = e.target.checked; });
});

window.addEventListener('hashchange', route);
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString(); }, 1000);

(async () => {
  try {
    const me = await api('GET', '/api/me');
    S.user = me.user;
  } catch (e) {
    showLogin();
    return;
  }
  showApp();
  route();
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------- HTTP server
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "HeroCloud/" + VERSION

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
        if n > 1_000_000:
            raise ApiError(413, "request too large")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            data = json.loads(raw.decode() or "{}")
        except ValueError:
            raise ApiError(400, "invalid JSON")
        if not isinstance(data, dict):
            raise ApiError(400, "expected a JSON object")
        return data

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
                return s["user"]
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
            if path.startswith("/api/agent/"):
                return self._agent_api(m, path)
            if not path.startswith("/api/"):
                raise ApiError(404, "not found")
            if path == "/api/login" and m == "POST":
                return self._login()
            user = self._user()
            if not user:
                raise ApiError(401, "login required")
            return self._api(m, path, user)
        except ApiError as e:
            self._json(e.code, {"error": e.msg})
        except Exception as e:
            log(f"server error on {m} {self.path}: {e}", "error")
            self._json(500, {"error": "internal error, see panel log"})

    def _login(self):
        b = self._body()
        row = DB.one("SELECT * FROM admins WHERE username=?", (str(b.get("username", "")).strip(),))
        if not row or not check_pw(str(b.get("password", "")), row["pw"]):
            time.sleep(1)
            raise ApiError(401, "wrong username or password")
        tok = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            SESSIONS[tok] = {"user": row["username"], "exp": time.time() + SESSION_TTL}
        self._json(200, {"ok": True, "user": row["username"]},
                   headers={"Set-Cookie": f"hero_session={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}"})

    def _api(self, m, path, user):
        b = self._body() if m == "POST" else {}
        panel_url = f"{self.headers.get('X-Forwarded-Proto', 'http')}://{self.headers.get('Host', 'localhost')}"

        if path == "/api/me" and m == "GET":
            return self._json(200, {"user": user})
        if path == "/api/logout" and m == "POST":
            tok = self._session_token()
            with SESSIONS_LOCK:
                SESSIONS.pop(tok, None)
            return self._json(200, {"ok": True},
                              headers={"Set-Cookie": "hero_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"})
        if path == "/api/overview" and m == "GET":
            return self._json(200, overview())
        if path == "/api/os" and m == "GET":
            return self._json(200, [{"id": o["id"], "name": o["name"], "kinds": o["kinds"]} for o in OS_CATALOG])

        # nodes
        if path == "/api/nodes" and m == "GET":
            return self._json(200, [node_api(n) for n in DB.all("SELECT * FROM nodes ORDER BY kind DESC, name")])
        if path == "/api/nodes" and m == "POST":
            name = clean_name(b.get("name"))
            if DB.one("SELECT id FROM nodes WHERE name=?", (name,)):
                raise ApiError(409, "node name already exists")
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

        # VPS
        if path == "/api/vps" and m == "GET":
            return self._json(200, DB.all("""SELECT v.id, v.name, v.node_id, v.kind, v.os, v.vcpu, v.ram_mb,
                v.disk_gb, v.ip, v.state, v.note, v.created, n.name AS node_name
                FROM vps v LEFT JOIN nodes n ON n.id = v.node_id ORDER BY v.created DESC"""))
        if path == "/api/vps" and m == "POST":
            return self._json(200, vps_create(b, user))
        mm = re.fullmatch(r"/api/vps/([\w-]+)/(action|password)", path)
        if mm:
            vps = DB.one("SELECT * FROM vps WHERE id=?", (mm.group(1),))
            if not vps:
                raise ApiError(404, "VPS not found")
            if mm.group(2) == "password" and m == "GET":
                return self._json(200, {"password": vps["root_pass"]})
            if mm.group(2) == "action" and m == "POST":
                act = str(b.get("action", ""))
                if act not in ("start", "stop", "restart", "kill", "delete"):
                    raise ApiError(400, "unknown action")
                if vps["state"] == "creating" and act != "delete":
                    raise ApiError(409, "still being created")
                enqueue(vps["node_id"], act, vps["id"], {"kind": vps["kind"], "name": vps["name"]})
                log(f"{user} queued {act} on {vps['name']}")
                return self._json(200, {"ok": True})
        if path == "/api/sync" and m == "POST":
            rows = DB.all("SELECT id, node_id, kind, name FROM vps WHERE state != 'creating'")
            for r in rows:
                enqueue(r["node_id"], "status", r["id"], {"kind": r["kind"], "name": r["name"]})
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
                    if ip not in ipaddress.IPv4Network(f"{gw}/{pre}", strict=False):
                        raise ValueError("IP is outside the gateway network")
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

        # system
        if path == "/api/jobs" and m == "GET":
            return self._json(200, jobs_list(150))
        if path == "/api/logs" and m == "GET":
            return self._json(200, DB.all("SELECT level, msg, created FROM logs ORDER BY id DESC LIMIT 200"))
        if path == "/api/account/password" and m == "POST":
            row = DB.one("SELECT * FROM admins WHERE username=?", (user,))
            if not row or not check_pw(str(b.get("old", "")), row["pw"]):
                raise ApiError(400, "current password is wrong")
            new = str(b.get("new", ""))
            if len(new) < 8:
                raise ApiError(400, "new password must be at least 8 characters")
            DB.q("UPDATE admins SET pw=? WHERE id=?", (hash_pw(new), row["id"]))
            log(f"{user} changed the password")
            return self._json(200, {"ok": True})
        raise ApiError(404, "no such endpoint")

    def _agent_api(self, m, path):
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        node = DB.one("SELECT * FROM nodes WHERE token_hash=?", (sha(tok),)) if tok else None
        if not node:
            raise ApiError(401, "bad node token")
        if path == "/api/agent/heartbeat" and m == "POST":
            b = self._body()
            DB.q("UPDATE nodes SET last_seen=?, stats=? WHERE id=?",
                 (now(), json.dumps(b.get("stats", {}))[:20000], node["id"]))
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
    while True:
        try:
            http_json(base + "/api/agent/heartbeat", "POST", {"stats": node_stats()}, hdr)
            for job in http_json(base + "/api/agent/jobs", "GET", None, hdr).get("jobs", []):
                ok, out = execute_job(job)
                http_json(base + "/api/agent/result", "POST",
                          {"job_id": job["id"], "ok": ok, "output": out[-4000:]}, hdr)
                print(f"[job] {job['action']} {'ok' if ok else 'FAILED'}: {out[-160:]}", flush=True)
        except Exception as e:
            print(f"[warn] agent: {e}", flush=True)
        time.sleep(5)


# ---------------------------------------------------------------- entry point
def cmd_serve(a):
    init_db()
    if not DB.one("SELECT id FROM admins LIMIT 1"):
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
    DB.q("INSERT INTO admins(username, pw) VALUES(?,?) ON CONFLICT(username) DO UPDATE SET pw=excluded.pw",
         (user, hash_pw(pw)))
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
    row = DB.one("SELECT username FROM admins LIMIT 1")
    if row:
        user = row["username"]
        pr(f"  ok    admin account '{user}' already exists")
        if sys.stdin.isatty() and not DRY:
            answer = input("        Set a NEW password for this account now? [y/N]: ").strip().lower()
            if answer == "y":
                pw = os.environ.get("HERO_ADMIN_PASS", "") or ask_password()
                if len(pw) < 8:
                    sys.exit("HERO_ADMIN_PASS must be at least 8 characters")
                DB.q("UPDATE admins SET pw=? WHERE username=?", (hash_pw(pw), user))
                write_file(CONF + "/admin.txt",
                           f"url: http://{local_ip()}:{port}\nuser: {user}\npassword: the one you set during install\n",
                           0o600)
                pr("  ok    admin password updated")
                return user, pw, False
        return None
    user, pw, generated = ask_admin(cli_user)
    DB.q("INSERT INTO admins(username,pw) VALUES(?,?) ON CONFLICT(username) DO UPDATE SET pw=excluded.pw",
         (user, hash_pw(pw)))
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
