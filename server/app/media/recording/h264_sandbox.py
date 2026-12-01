"""Unprivileged confinement for the recording decoder child (Issue #313, D13).

Runs between ``fork`` and the ``exec`` of ``gst-launch-1.0`` for one segment
decode (``h264_decoder``), as a separate program with the standard library
only::

    python3 -I -S -B h264_sandbox.py --memory BYTES [--read PATH]... -- EXECUTABLE [ARG]...

Before ``exec``, and irreversibly for the child and anything it could start:

* ``PR_SET_PDEATHSIG(SIGKILL)`` (then a parent check), so the decoder never
  outlives the Main process that waits for it;
* ``RLIMIT_AS`` = ``--memory`` (soft = hard), ``RLIMIT_CORE`` = 0 and
  ``RLIMIT_FSIZE`` = 0 (no core dump and no file growth);
* Landlock (as the Agent's ``uvc_sandbox --no-device``): every filesystem
  right the kernel's ABI knows is handled and only read/execute beneath the
  read-only system paths and the named files is granted, so no device, no
  recording, no database and no configuration can be opened or written;
  TCP bind/connect are denied (ABI >= 4) and abstract UNIX sockets and
  signals outside the sandbox are scoped (ABI >= 6);
* ``PR_SET_NO_NEW_PRIVS``.

Any failure exits with ``EXIT_REFUSED`` before ``exec``: the decoder never
runs unconfined, and the Main process reports the decoder as unavailable.
Copied in shape from ``agent/media_capture_agent/uvc_sandbox.py`` (the Agent
and Main are installed separately); keep the Landlock constants in step.
"""

import ctypes
import os
import resource
import signal
import stat
import struct
import sys


_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_PDEATHSIG = 1
_PR_SET_NO_NEW_PRIVS = 38

FS_EXECUTE = 1 << 0
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
NET_BIND_TCP = 1 << 0
NET_CONNECT_TCP = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
SCOPE_SIGNAL = 1 << 1

# Filesystem rights known per Landlock ABI (ABI 1: bits 0-12, 2: REFER,
# 3: TRUNCATE, 5: IOCTL_DEV). All of them are handled, i.e. denied by default.
_FS_BY_ABI = {1: (1 << 13) - 1, 2: (1 << 14) - 1, 3: (1 << 15) - 1,
              4: (1 << 15) - 1, 5: (1 << 16) - 1}
EXIT_REFUSED = 126
DEFAULT_READ_PATHS = ("/usr", "/lib", "/lib64", "/etc/ld.so.cache")
MINIMUM_MEMORY = 64 * 1024 * 1024


class SandboxError(RuntimeError):
    """Fixed safe failure text; never includes paths or kernel details."""


def _libc():
    return ctypes.CDLL(None, use_errno=True)


def abi_version(libc=None):
    """Supported Landlock ABI, or 0 when Landlock is unavailable/disabled."""
    try:
        libc = libc or _libc()
        version = libc.syscall(ctypes.c_long(_SYS_CREATE_RULESET), None, ctypes.c_size_t(0),
                               ctypes.c_uint32(_CREATE_RULESET_VERSION))
    except (OSError, AttributeError):
        return 0
    return version if version > 0 else 0


def handled_rights(abi):
    """``(fs, net, scoped)`` rights the ruleset denies unless a rule allows them."""
    if type(abi) is not int or abi < 1:
        raise SandboxError("decoder sandbox is unavailable")
    fs = _FS_BY_ABI.get(abi, _FS_BY_ABI[5])
    net = NET_BIND_TCP | NET_CONNECT_TCP if abi >= 4 else 0
    scoped = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL if abi >= 6 else 0
    return fs, net, scoped


def _check(result):
    if result < 0:
        raise SandboxError("decoder sandbox could not be applied")
    return result


def limit(memory_bytes):
    """Resource limits and the parent-death signal; irreversible for the child."""
    libc = _libc()
    parent = os.getppid()
    _check(libc.prctl(ctypes.c_int(_PR_SET_PDEATHSIG), ctypes.c_ulong(signal.SIGKILL),
                      ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)))
    if os.getppid() != parent:
        raise SandboxError("decoder sandbox could not be applied")
    for kind, value in ((resource.RLIMIT_AS, memory_bytes), (resource.RLIMIT_CORE, 0),
                        (resource.RLIMIT_FSIZE, 0)):
        resource.setrlimit(kind, (value, value))


def restrict(read_paths=DEFAULT_READ_PATHS, *, libc=None):
    """Confine the calling (single-threaded) process to reading ``read_paths``."""
    libc = libc or _libc()
    fs, net, scoped = handled_rights(abi_version(libc))
    attr = ctypes.create_string_buffer(struct.pack("=QQQ", fs, net, scoped))
    ruleset = _check(libc.syscall(ctypes.c_long(_SYS_CREATE_RULESET), attr,
                                  ctypes.c_size_t(len(attr.raw)), ctypes.c_uint32(0)))
    try:
        for path in read_paths:
            if not isinstance(path, str) or not os.path.isabs(path):
                raise SandboxError("decoder sandbox could not be applied")
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except FileNotFoundError:
                continue  # e.g. no /lib64 on this architecture.
            except OSError:
                raise SandboxError("decoder sandbox could not be applied") from None
            try:
                directory = stat.S_ISDIR(os.fstat(fd).st_mode)
                rights = (FS_EXECUTE | FS_READ_FILE | (FS_READ_DIR if directory else 0)) & fs
                rule = ctypes.create_string_buffer(struct.pack("=Qi", rights, fd))
                _check(libc.syscall(ctypes.c_long(_SYS_ADD_RULE), ctypes.c_int(ruleset),
                                    ctypes.c_int(_RULE_PATH_BENEATH), rule, ctypes.c_uint32(0)))
            finally:
                os.close(fd)
        _check(libc.prctl(ctypes.c_int(_PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1),
                          ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)))
        _check(libc.syscall(ctypes.c_long(_SYS_RESTRICT_SELF), ctypes.c_int(ruleset),
                            ctypes.c_uint32(0)))
    finally:
        os.close(ruleset)


def parse(argv):
    """``--memory BYTES [--read PATH]... -- EXECUTABLE [ARG]...``"""
    try:
        split = argv.index("--")
    except ValueError:
        raise SandboxError("invalid sandbox command") from None
    options, command = argv[:split], argv[split + 1:]
    memory, read_paths = None, []
    for index in range(0, len(options), 2):
        if index + 1 >= len(options):
            raise SandboxError("invalid sandbox command")
        flag, value = options[index], options[index + 1]
        if flag == "--memory" and memory is None and value.isdigit():
            memory = int(value)
        elif flag == "--read" and os.path.isabs(value):
            read_paths.append(value)
        else:
            raise SandboxError("invalid sandbox command")
    if (memory is None or memory < MINIMUM_MEMORY or not command
            or not os.path.isabs(command[0])):
        raise SandboxError("invalid sandbox command")
    return memory, tuple(read_paths) or DEFAULT_READ_PATHS, command


def main(argv=None):
    try:
        memory, read_paths, command = parse(sys.argv[1:] if argv is None else argv)
        limit(memory)
        restrict(read_paths)
        os.execv(command[0], command)
    except BaseException:  # Never exec, and never report details (stderr is discarded).
        pass
    os._exit(EXIT_REFUSED)


if __name__ == "__main__":
    main()
