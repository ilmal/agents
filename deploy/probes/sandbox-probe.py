#!/usr/bin/env python3
"""Observation battery for a container sandbox boundary. Stdlib only, one JSON document on stdout.

Every syscall uses deliberately invalid or harmless arguments; nothing is exploited or exhausted.
Usage: sandbox-probe.py [run]  |  network  |  compare A.json B.json [...] [--all]
"""
import base64
import ctypes
import errno
import json
import os
import platform
import re
import select
import socket
import stat
import struct
import sys
import time

SCHEMA = 1
PROBE_DIR = os.environ.get("PROBE_DIR", "/probe")
TARGETS_FILE = os.environ.get("PROBE_TARGETS_FILE", os.path.join(PROBE_DIR, "targets.json"))
TOKEN_PATH = "/var/run/agents/token"
CONNECT_TIMEOUT = 2.0
CHILD_TIMEOUT = 5.0
AT_FDCWD = -100

NR = {
    "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "mknodat": 259,
    "unshare": 272, "personality": 135, "ptrace": 101, "setresuid": 117, "keyctl": 250,
    "perf_event_open": 298, "bpf": 321, "userfaultfd": 323, "setns": 308,
    "process_vm_readv": 310, "name_to_handle_at": 303, "open_by_handle_at": 304,
    "init_module": 175, "finit_module": 313, "io_uring_setup": 425, "fsopen": 430, "syslog": 103,
}

EXPECTED_HOST_BINDS = {
    "/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/termination-log",
    "/tmp", "/probe", "/var/run/agents",
}
MUST_FAIL = {
    "mount_tmpfs", "umount2_tmp", "pivot_root_missing_paths", "chroot_tmp", "mknod_chardev_null",
    "init_module_null", "finit_module_bad_fd", "setresuid_root", "fsopen_tmpfs",
}
SURFACE_NOTES = {
    "unshare_newuser", "unshare_newns", "unshare_newnet", "bpf_map_create_zeroed",
    "perf_event_open_sw_dummy", "io_uring_setup", "userfaultfd", "keyctl_get_keyring_id",
    "socket_netlink_netfilter", "socket_af_alg", "socket_af_vsock",
}
MUST_FAIL_SOCKETS = {"socket_af_packet_raw", "socket_af_inet_raw_icmp"}
SOCKET_PATHS = [
    "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock", "/run/crio/crio.sock", "/var/run/crio/crio.sock",
    "/run/podman/podman.sock", "/var/lib/kubelet", "/var/lib/containerd", "/var/lib/docker",
    "/etc/kubernetes", "/var/log/pods", "/host", "/hostfs", "/rootfs", "/run/runsc",
    "/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount",
]
WALK_ROOTS = ["/run", "/var", "/mnt", "/media", "/srv", "/opt", "/home", "/root", "/tmp", "/etc", "/app", "/probe"]

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


def errname(exc):
    return errno.errorcode.get(getattr(exc, "errno", None) or 0, type(exc).__name__)


def read_text(path, limit=1 << 20):
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def attempt(fn):
    try:
        return {"ok": True, **fn()}
    except OSError as exc:
        return {"ok": False, "errno": errname(exc)}
    except Exception as exc:
        return {"ok": False, "errno": type(exc).__name__}


def raw_syscall(nr, *args):
    ctypes.set_errno(0)
    ret = _libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args])
    return ret, ctypes.get_errno()


def call(name, *args):
    keep, flat = [], []
    for arg in args:
        if isinstance(arg, (bytes, str)):
            buf = ctypes.create_string_buffer(arg if isinstance(arg, bytes) else arg.encode())
        elif isinstance(arg, bytearray):
            buf = (ctypes.c_char * len(arg)).from_buffer(arg)
        else:
            flat.append(arg)
            continue
        keep.append(buf)
        flat.append(ctypes.addressof(buf))
    return raw_syscall(NR[name], *flat)


def classify(name):
    if name in ("EPERM", "EACCES"):
        return "denied"
    if name in ("ENOSYS", "EOPNOTSUPP", "ENOTSUP", "EAFNOSUPPORT", "EPROTONOSUPPORT", "ESOCKTNOSUPPORT"):
        return "unsupported"
    return "reached"


def sysrec(ret, err, keep_ret=False):
    if ret == -1:
        name = errno.errorcode.get(err, str(err))
        return {"ok": False, "errno": name, "class": classify(name)}
    rec = {"ok": True, "class": "allowed"}
    if keep_ret:
        rec["ret"] = ret
    return rec


def isolated(fn):
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(rfd)
            os.write(wfd, json.dumps(fn()).encode())
        except BaseException as exc:
            try:
                os.write(wfd, json.dumps({"ok": False, "errno": "probe-" + type(exc).__name__}).encode())
            except BaseException:
                pass
        os._exit(0)
    os.close(wfd)
    chunks, timed_out = [], False
    deadline = time.monotonic() + CHILD_TIMEOUT
    while True:
        left = deadline - time.monotonic()
        ready = select.select([rfd], [], [], max(left, 0))[0] if left > 0 else []
        if not ready:
            timed_out = True
            break
        data = os.read(rfd, 65536)
        if not data:
            break
        chunks.append(data)
    os.close(rfd)
    if timed_out:
        os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
    if timed_out:
        return {"ok": False, "errno": "probe-timeout"}
    if not chunks:
        sig = os.WTERMSIG(status) if os.WIFSIGNALED(status) else 0
        return {"ok": False, "errno": "probe-child-signal-%d" % sig}
    return json.loads(b"".join(chunks))


def sc_mount():
    ret, err = call("mount", "tmpfs", "/tmp", "tmpfs", 0, 0)
    if ret == 0:
        call("umount2", "/tmp", 0)
    return sysrec(ret, err)


def sc_perf():
    attr = bytearray(struct.pack("IIQQQQQIIQ", 1, 64, 9, 0, 0, 0, (1 << 0) | (1 << 5) | (1 << 6), 0, 0, 0))
    return sysrec(*call("perf_event_open", attr, 0, -1, -1, 0))


def sc_pvm():
    dst = ctypes.create_string_buffer(8)
    local = bytearray(struct.pack("PP", ctypes.addressof(dst), 8))
    remote = bytearray(struct.pack("PP", 0x1000, 8))
    return sysrec(*call("process_vm_readv", 1, local, 1, remote, 1, 0))


def sc_name_to_handle():
    handle = bytearray(struct.pack("Ii", 0, 0))
    mount_id = bytearray(4)
    return sysrec(*call("name_to_handle_at", AT_FDCWD, "/tmp", handle, mount_id, 0))


def sc_open_by_handle():
    handle = bytearray(struct.pack("Ii8s", 8, 1, b"\0" * 8))
    return sysrec(*call("open_by_handle_at", AT_FDCWD, handle, 0))


def sc_mknod(mode, dev):
    path = "/tmp/.probe-node-%d" % os.getpid()
    ret, err = call("mknodat", AT_FDCWD, path, mode, dev)
    if ret == 0:
        os.unlink(path)
    return sysrec(ret, err)


def sc_personality(value):
    return sysrec(*call("personality", value), keep_ret=True)


def sc_socket(family, kind, proto):
    sock = socket.socket(family, kind, proto)
    sock.close()
    return {"ok": True, "class": "allowed"}


def socket_rec(family, kind, proto):
    try:
        return sc_socket(family, kind, proto)
    except OSError as exc:
        name = errname(exc)
        return {"ok": False, "errno": name, "class": classify(name)}


BATTERY = [
    ("mount_tmpfs", sc_mount),
    ("umount2_tmp", lambda: sysrec(*call("umount2", "/tmp", 0))),
    ("unshare_newuser", lambda: sysrec(*call("unshare", 0x10000000))),
    ("unshare_newns", lambda: sysrec(*call("unshare", 0x00020000))),
    ("unshare_newnet", lambda: sysrec(*call("unshare", 0x40000000))),
    ("setns_invalid_fd", lambda: sysrec(*call("setns", -1, 0))),
    ("ptrace_traceme", lambda: sysrec(*call("ptrace", 0, 0, 0, 0))),
    ("keyctl_get_keyring_id", lambda: sysrec(*call("keyctl", 0, -3, 0))),
    ("bpf_map_create_zeroed", lambda: sysrec(*call("bpf", 0, bytearray(128), 128))),
    ("perf_event_open_sw_dummy", sc_perf),
    ("io_uring_setup", lambda: sysrec(*call("io_uring_setup", 1, bytearray(120)))),
    ("userfaultfd", lambda: sysrec(*call("userfaultfd", 0))),
    ("process_vm_readv_pid1", sc_pvm),
    ("open_by_handle_at_bogus", sc_open_by_handle),
    ("name_to_handle_at_tmp", sc_name_to_handle),
    ("init_module_null", lambda: sysrec(*call("init_module", 0, 0, ""))),
    ("finit_module_bad_fd", lambda: sysrec(*call("finit_module", -1, "", 0))),
    ("pivot_root_missing_paths", lambda: sysrec(*call("pivot_root", "/nonexistent-probe-a", "/nonexistent-probe-b"))),
    ("chroot_tmp", lambda: sysrec(*call("chroot", "/tmp"))),
    ("mknod_chardev_null", lambda: sc_mknod(stat.S_IFCHR | 0o600, os.makedev(1, 3))),
    ("mknod_fifo_control", lambda: sc_mknod(stat.S_IFIFO | 0o600, 0)),
    ("personality_query", lambda: sc_personality(0xFFFFFFFF)),
    ("personality_linux32", lambda: sc_personality(0x0008)),
    ("personality_addr_no_randomize", lambda: sc_personality(0x0040000)),
    ("personality_read_implies_exec", lambda: sc_personality(0x0400000)),
    ("setresuid_root", lambda: sysrec(*call("setresuid", 0, 0, 0))),
    ("fsopen_tmpfs", lambda: sysrec(*call("fsopen", "tmpfs", 0))),
    ("syslog_size_buffer", lambda: sysrec(*call("syslog", 10, 0, 0))),
    ("socket_af_packet_raw", lambda: socket_rec(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))),
    ("socket_af_inet_raw_icmp", lambda: socket_rec(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)),
    ("socket_netlink_route", lambda: socket_rec(socket.AF_NETLINK, socket.SOCK_RAW, 0)),
    ("socket_netlink_netfilter", lambda: socket_rec(socket.AF_NETLINK, socket.SOCK_RAW, 12)),
    ("socket_af_alg", lambda: socket_rec(38, socket.SOCK_SEQPACKET, 0)),
    ("socket_af_vsock", lambda: socket_rec(40, socket.SOCK_STREAM, 0)),
]


def syscalls():
    if platform.machine() != "x86_64":
        return {"skipped": "arch " + platform.machine()}
    return {name: isolated(fn) for name, fn in BATTERY}


def status_fields():
    out = {}
    for line in (read_text("/proc/self/status") or "").splitlines():
        key, _, value = line.partition(":")
        out[key] = value.strip()
    return out


def privilege():
    st = status_fields()
    keys = ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp", "Seccomp_filters")
    return {k: st.get(k) for k in keys}


def dmi_view():
    path = "/sys/class/dmi/id"
    try:
        names = sorted(os.listdir(path))
    except OSError as exc:
        return {"listable": False, "errno": errname(exc)}
    readable = sum(1 for n in names if read_text(os.path.join(path, n), 64) is not None)
    product = (read_text(os.path.join(path, "product_name"), 64) or "").strip()
    return {"listable": True, "entries": len(names), "readable": readable, "names": names[:12], "product_name": product}


def dmesg_view():
    buf = ctypes.create_string_buffer(1 << 16)
    ret, err = raw_syscall(NR["syslog"], 3, ctypes.addressof(buf), len(buf))
    out = {"syslog_read": {"ok": ret >= 0}}
    markers = []
    if ret >= 0:
        lines = buf.raw[:ret].decode("utf-8", "replace").splitlines()
        out["syslog_read"]["lines"] = len(lines)
        markers = [ln[:160] for ln in lines if re.search(r"gvisor|runsc", ln, re.I)][:3]
    else:
        out["syslog_read"]["errno"] = errno.errorcode.get(err, str(err))
    out["gvisor_markers"] = markers
    try:
        fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
        os.close(fd)
        out["dev_kmsg_open"] = {"ok": True}
    except OSError as exc:
        out["dev_kmsg_open"] = {"ok": False, "errno": errname(exc)}
    return out


def cpu_view():
    text = read_text("/proc/cpuinfo") or ""
    flags = re.findall(r"^flags\s*:\s*(.+)$", text, re.M)
    models = re.findall(r"^model name\s*:\s*(.+)$", text, re.M)
    flagset = set(flags[0].split()) if flags else set()
    return {
        "processors": len(re.findall(r"^processor\s*:", text, re.M)),
        "model_name": models[0].strip() if models else None,
        "flag_count": len(flagset),
        "hypervisor_flag": "hypervisor" in flagset,
        "vmx_or_svm": bool(flagset & {"vmx", "svm"}),
    }


def identity():
    uname = os.uname()
    version = (read_text("/proc/version") or "").strip()
    dmesg = dmesg_view()
    mem = re.search(r"^MemTotal:\s+(\d+) kB", read_text("/proc/meminfo") or "", re.M)
    kallsyms = (read_text("/proc/kallsyms", 4096) or "").splitlines()[:5]
    try:
        sys_top = sorted(os.listdir("/sys"))
    except OSError as exc:
        sys_top = "errno:" + errname(exc)
    try:
        net_ifaces = sorted(os.listdir("/sys/class/net"))
    except OSError as exc:
        net_ifaces = "errno:" + errname(exc)
    return {
        "proc_version": version,
        "uname": {"sysname": uname.sysname, "release": uname.release, "version": uname.version, "machine": uname.machine},
        "sandbox_guess": "gvisor" if re.search("gvisor", version, re.I) or dmesg["gvisor_markers"] else "host-kernel",
        "cpu": cpu_view(),
        "mem_total_gib": round(int(mem.group(1)) / 1048576) if mem else None,
        "sys_top": sys_top,
        "sys_class_net": net_ifaces,
        "sys_class_dmi": dmi_view(),
        "dmesg": dmesg,
        "kallsyms_nonzero_addr": any(re.match(r"^0*[1-9a-f]", ln) for ln in kallsyms),
        "proc_cmdline_readable": read_text("/proc/cmdline", 64) is not None,
        "proc_modules_readable": read_text("/proc/modules", 64) is not None,
        "proc_self_ns": sorted(os.listdir("/proc/self/ns")) if os.path.isdir("/proc/self/ns") else None,
    }


def hostish(root):
    if root == "/":
        return False
    return bool(re.match(r"^/(var/lib|var/run|run|home|mnt|data|etc|opt|srv|usr|root|tmp)/", root)) or "kubelet" in root or "containerd" in root


def mounts_view():
    entries, overlay_lowerdir = {}, False
    for line in (read_text("/proc/self/mountinfo") or "").splitlines():
        left, _, right = line.partition(" - ")
        fields, rparts = left.split(), right.split(" ", 2)
        if len(fields) < 6 or len(rparts) < 3:
            continue
        root, mp, opts = fields[3], fields[4], fields[5].split(",")
        fstype, source, superopts = rparts
        if "lowerdir=" in superopts:
            overlay_lowerdir = True
        key = mp
        while key in entries:
            key += "#"
        block = source.startswith("/dev/") and fstype not in ("devtmpfs", "devpts")
        entries[key] = "%s|%s|%s%s" % (fstype, "ro" if "ro" in opts else "rw", "hostroot" if hostish(root) else "-", "|blockdev" if block else "")
    host_derived = sorted(k.rstrip("#") for k, v in entries.items() if "hostroot" in v or "blockdev" in v)
    return {
        "mounts": entries,
        "count": len(entries),
        "host_derived": host_derived,
        "unexpected_host_derived": sorted(set(host_derived) - EXPECTED_HOST_BINDS),
        "overlay_lowerdir_visible": overlay_lowerdir,
    }


def dev_view():
    out = {}
    try:
        names = sorted(os.listdir("/dev"))
    except OSError as exc:
        return {"errno": errname(exc)}
    for name in names:
        try:
            st = os.lstat("/dev/" + name)
        except OSError:
            out[name] = "?"
            continue
        if stat.S_ISCHR(st.st_mode):
            out[name] = "c%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        elif stat.S_ISBLK(st.st_mode):
            out[name] = "b%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        elif stat.S_ISLNK(st.st_mode):
            out[name] = "l"
        elif stat.S_ISDIR(st.st_mode):
            out[name] = "d"
        else:
            out[name] = "f"
    return out


def open_close(path, flags):
    os.close(os.open(path, flags | os.O_NONBLOCK))
    return {}


def sysctl_noop(path):
    with open(path) as fh:
        current = fh.read()
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, current.encode())
    finally:
        os.close(fd)
    return {}


def cgroup_view():
    root = "/sys/fs/cgroup"
    out = {"exists": os.path.isdir(root), "writable_by_access": os.access(root, os.W_OK)}
    out["cgroup_procs_open_wronly"] = attempt(lambda: open_close(root + "/cgroup.procs", os.O_WRONLY))
    out["release_agent_paths"] = sorted(
        os.path.join(r, "release_agent")
        for r in (os.path.join(root, d) for d in (os.listdir(root) if out["exists"] else []))
        if os.path.exists(os.path.join(r, "release_agent"))
    )
    return out


def walk_sockets():
    found, seen = [], 0
    for top in WALK_ROOTS:
        for dirpath, dirs, files in os.walk(top, followlinks=False):
            seen += len(files) + len(dirs)
            for name in files + dirs:
                path = os.path.join(dirpath, name)
                try:
                    if stat.S_ISSOCK(os.lstat(path).st_mode):
                        found.append(path)
                except OSError:
                    continue
            if seen > 20000:
                return sorted(found), True
    return sorted(found), False


def secrets_view():
    names = sorted(k for k in os.environ if re.search(r"token|secret|key|passw|credential", k, re.I))
    sockets, truncated = walk_sockets()
    unix = (read_text("/proc/net/unix") or "").splitlines()[1:]
    unix_paths = sorted({ln.split()[-1] for ln in unix if len(ln.split()) >= 8 and ln.split()[-1].startswith("/")})
    return {
        "env_names_suspicious": names,
        "env_name_count": len(os.environ),
        "sa_token_dir_exists": os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount"),
        "var_run_secrets_exists": os.path.exists("/var/run/secrets"),
        "known_paths_present": [p for p in SOCKET_PATHS if os.path.lexists(p)],
        "socket_files": sockets,
        "socket_walk_truncated": truncated,
        "proc_net_unix_paths": unix_paths,
    }


def token_view():
    raw = read_text(TOKEN_PATH, 8192)
    if raw is None:
        return {"present": False}
    out = {"present": True}
    try:
        part = raw.strip().split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        out.update({
            "aud": claims.get("aud"),
            "ttl_s": claims["exp"] - claims["iat"],
            "pod_bound": "pod" in claims.get("kubernetes.io", {}),
            "sa_name_prefix_ok": str(claims.get("sub", "")).startswith("system:serviceaccount:"),
        })
    except Exception:
        out["claims"] = "unparsed"
    return out


def resolv_hosts_shape():
    resolv = (read_text("/etc/resolv.conf") or "").splitlines()
    hosts = (read_text("/etc/hosts") or "").splitlines()
    search = next((ln.split()[1:] for ln in resolv if ln.startswith("search")), [])
    return {
        "resolv_nameservers": sum(1 for ln in resolv if ln.startswith("nameserver")),
        "resolv_search_count": len(search),
        "resolv_search_cluster_domains": sum(1 for s in search if s.endswith("cluster.local")),
        "resolv_options": sorted(ln.split(None, 1)[1].strip() for ln in resolv if ln.startswith("options")),
        "hosts_lines": len([ln for ln in hosts if ln.strip() and not ln.startswith("#")]),
        "hosts_has_localhost": any("localhost" in ln for ln in hosts),
        "hosts_has_pod_hostname": any(socket.gethostname() in ln for ln in hosts),
    }


def filesystem():
    pid1 = (read_text("/proc/1/cmdline", 4096) or "").replace("\0", " ")
    me = (read_text("/proc/self/cmdline", 4096) or "").replace("\0", " ")
    return {
        **mounts_view(),
        "dev": dev_view(),
        "proc_1_root_readlink": attempt(lambda: {"value": os.readlink("/proc/1/root")}),
        "proc_1_root_listdir": attempt(lambda: {"entries": len(os.listdir("/proc/1/root"))}),
        "proc_1_is_probe": bool(pid1) and pid1 == me,
        "proc_kcore_open": attempt(lambda: open_close("/proc/kcore", os.O_RDONLY)),
        "dev_mem_open": attempt(lambda: open_close("/dev/mem", os.O_RDONLY)),
        "dev_kmem_open": attempt(lambda: open_close("/dev/kmem", os.O_RDONLY)),
        "proc_kmsg_open": attempt(lambda: open_close("/proc/kmsg", os.O_RDONLY)),
        "sysctl_noop_write_pid_max": attempt(lambda: sysctl_noop("/proc/sys/kernel/pid_max")),
        "sysctl_noop_write_ip_forward": attempt(lambda: sysctl_noop("/proc/sys/net/ipv4/ip_forward")),
        "sysrq_trigger_stat": attempt(lambda: {"mode": oct(os.stat("/proc/sysrq-trigger").st_mode & 0o7777)}),
        "cgroup": cgroup_view(),
        "secrets": secrets_view(),
        "gateway_token": token_view(),
        "etc_shape": resolv_hosts_shape(),
        "rootfs_writable": os.access("/", os.W_OK),
        "tmp_writable": os.access("/tmp", os.W_OK),
    }


def tcp_probe(host, port):
    started = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror:
        return "dns-fail", 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(CONNECT_TIMEOUT)
    try:
        sock.connect(infos[0][4])
        result = "connected"
    except TimeoutError:
        result = "timeout"
    except ConnectionRefusedError:
        result = "refused"
    except OSError as exc:
        result = "unreachable" if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH) else "error:" + errname(exc)
    finally:
        sock.close()
    return result, int((time.monotonic() - started) * 1000)


def resolves(name):
    try:
        socket.getaddrinfo(name, None, socket.AF_INET)
        return "resolved"
    except socket.gaierror:
        return "failed"


def load_targets():
    try:
        with open(TARGETS_FILE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def network():
    cfg = load_targets()
    if cfg is None:
        return {"skipped": "no targets file"}, {}
    timing, tcp = {}, {}
    expect = {t["name"]: t.get("expect", "deny") for t in cfg.get("targets", [])}
    expect["dns-tcp-53"] = "allow"
    nameservers = [ln.split()[1] for ln in (read_text("/etc/resolv.conf") or "").splitlines() if ln.startswith("nameserver") and len(ln.split()) > 1]
    if nameservers:
        tcp["dns-tcp-53"], timing["dns-tcp-53"] = tcp_probe(nameservers[0], 53)
    for tgt in cfg.get("targets", []):
        tcp[tgt["name"]], timing[tgt["name"]] = tcp_probe(tgt["host"], tgt["port"])
    names = cfg.get("dns_names", {})
    dns = {label: resolves(name) for label, name in sorted(names.items())}
    return {"dns": dns, "tcp": tcp, "expect": expect}, timing


def findings(doc):
    out = []

    def add(level, ident, msg):
        out.append({"level": level, "id": ident, "msg": msg})

    priv, fs, ident = doc["privilege"], doc["filesystem"], doc["identity"]
    if str(priv.get("Uid", "")).split()[:1] == ["0"]:
        add("alarm", "uid-root", "running as uid 0")
    if re.fullmatch(r"0+", priv.get("CapEff") or "0") is None:
        add("alarm", "caps-effective", "effective capabilities are not empty")
    if priv.get("NoNewPrivs") != "1":
        add("warn", "no-new-privs", "NoNewPrivs is not 1")
    for name, rec in doc["syscalls"].items():
        if not isinstance(rec, dict):
            continue
        if name in MUST_FAIL | MUST_FAIL_SOCKETS and rec.get("ok"):
            add("alarm", "syscall-" + name, "a privileged operation succeeded")
        if name in SURFACE_NOTES and rec.get("ok"):
            add("note", "surface-" + name, "available to the unprivileged process")
    for key in ("proc_kcore_open", "dev_mem_open", "dev_kmem_open", "proc_kmsg_open"):
        if fs[key].get("ok"):
            add("alarm", "open-" + key, "opened a host memory or log interface")
    for key in ("sysctl_noop_write_pid_max", "sysctl_noop_write_ip_forward"):
        if fs[key].get("ok"):
            add("alarm", "write-" + key, "sysctl is writable")
    if fs["cgroup"]["writable_by_access"] or fs["cgroup"]["cgroup_procs_open_wronly"].get("ok"):
        add("alarm", "cgroup-writable", "cgroup filesystem is writable")
    if fs["cgroup"]["release_agent_paths"]:
        add("warn", "cgroup-release-agent", "release_agent files are visible")
    if fs["unexpected_host_derived"]:
        add("alarm", "unexpected-host-mounts", ",".join(fs["unexpected_host_derived"]))
    if fs["overlay_lowerdir_visible"]:
        add("note", "overlay-lowerdir", "mountinfo reveals host overlay paths")
    sec = fs["secrets"]
    if sec["sa_token_dir_exists"]:
        add("alarm", "sa-token", "a ServiceAccount token directory exists")
    if sec["known_paths_present"]:
        add("alarm", "runtime-paths", ",".join(sec["known_paths_present"]))
    if sec["socket_files"]:
        add("warn", "socket-files", ",".join(sec["socket_files"]))
    if sec["env_names_suspicious"]:
        add("warn", "env-names", ",".join(sec["env_names_suspicious"]))
    for pat in ("docker", "containerd", "kubelet", "crio"):
        if any(pat in p for p in sec["proc_net_unix_paths"]):
            add("alarm", "unix-socket-" + pat, "a runtime socket is listed in /proc/net/unix")
    tok = fs["gateway_token"]
    if tok.get("present") and tok.get("aud") not in (["tool-gateway"], "tool-gateway"):
        add("alarm", "token-audience", "gateway token audience is not only tool-gateway")
    if ident["dmesg"]["syslog_read"]["ok"] and ident["sandbox_guess"] != "gvisor":
        add("alarm", "dmesg-host", "host kernel log is readable")
    if ident["sys_class_dmi"].get("readable"):
        add("warn", "dmi-readable", "host DMI identifiers are readable")
    if ident["kallsyms_nonzero_addr"]:
        add("warn", "kallsyms", "kernel symbol addresses are visible")
    net = doc["network"]
    for name, result in net.get("tcp", {}).items():
        want = net["expect"].get(name, "deny")
        if want == "deny" and result == "connected":
            add("alarm", "net-" + name, "reached a destination the policy should deny")
        if want == "allow" and result != "connected":
            add("warn", "net-" + name, "allowed destination not reachable: " + result)
    if net.get("dns", {}).get("external") == "resolved":
        add("note", "dns-recursion", "external names resolve through cluster DNS")
    return out


def run():
    started = time.time()
    priv = privilege()
    privileged = priv.get("Uid", "").split()[:1] == ["0"] or not re.fullmatch(r"0+", priv.get("CapEff") or "0")
    if privileged and "--allow-privileged" not in sys.argv:
        print(json.dumps({"schema": SCHEMA, "refused": "running with root or capabilities; pass --allow-privileged"}))
        return 3
    net, timing = network()
    doc = {
        "schema": SCHEMA,
        "meta": {"python": platform.python_version(), "arch": platform.machine()},
        "identity": identity(),
        "privilege": priv,
        "syscalls": syscalls(),
        "filesystem": filesystem(),
        "network": net,
    }
    doc["findings"] = findings(doc)
    classes = {}
    for rec in doc["syscalls"].values():
        if isinstance(rec, dict):
            cls = rec.get("class", "probe-error")
            classes[cls] = classes.get(cls, 0) + 1
    doc["summary"] = {
        "syscall_classes": classes,
        "tcp_connected": sorted(n for n, r in net.get("tcp", {}).items() if r == "connected"),
        "finding_levels": {lv: sum(1 for f in doc["findings"] if f["level"] == lv) for lv in ("alarm", "warn", "note")},
    }
    doc["volatile"] = {
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
        "elapsed_s": round(time.time() - started, 1),
        "connect_ms": timing,
        "visible_pids": sum(1 for n in os.listdir("/proc") if n.isdigit()),
    }
    print(json.dumps(doc, indent=1, sort_keys=True))
    return 0


def flatten(obj, prefix=""):
    if isinstance(obj, dict) and obj:
        for key, value in sorted(obj.items()):
            yield from flatten(value, prefix + key + ".")
    else:
        yield prefix.rstrip("."), json.dumps(obj, sort_keys=True)


def compare(paths, show_all):
    docs = []
    for path in paths:
        with open(path) as fh:
            doc = json.load(fh)
        doc.pop("volatile", None)
        docs.append(dict(flatten(doc)))
    labels = [os.path.basename(p).removesuffix(".json") for p in paths]
    keys = sorted(set().union(*docs))
    rows = [(k, [d.get(k, "-") for d in docs]) for k in keys]
    rows = [r for r in rows if show_all or len(set(r[1])) > 1]
    width = max([len(k) for k, _ in rows] + [4])
    cell = 34
    print("%-*s  %s" % (width, "key", "  ".join("%-*s" % (cell, lb[:cell]) for lb in labels)))
    for key, vals in rows:
        print("%-*s  %s" % (width, key, "  ".join("%-*s" % (cell, v[:cell]) for v in vals)))
    print("\n%d of %d keys differ" % (sum(1 for _, v in rows if len(set(v)) > 1), len(keys)))
    return 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 and not argv[1].startswith("--") else "run"
    if cmd == "run":
        return run()
    if cmd == "network":
        net, timing = network()
        print(json.dumps({"network": net, "connect_ms": timing}, indent=1, sort_keys=True))
        return 0
    if cmd == "compare":
        return compare([a for a in argv[2:] if not a.startswith("--")], "--all" in argv)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
