"""Pin local package identities and the offline bundle for installed command tests."""
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from scripts.package_cli import digest, fingerprint
from scripts.verify_agent_reply import Reader


class InstalledContract:
    def __init__(self, *companions):
        main = Path(os.environ["FSS_BIN"])
        if not main.is_absolute() or main.name != "fss":
            raise ValueError("expected the absolute path to an installed fss")
        self.bins = main.parent.resolve(strict=True)
        self.pins = {name: fingerprint(self.bins / name) for name in ("fss", *companions)}
        for name, pin in self.pins.items():
            if name == "fss-mcp":
                if pin[:2] == self.pins["fss"][:2]:
                    raise ValueError("expected independent MCP executable")
            elif pin != self.pins["fss"]:
                raise ValueError("expected installed multicall hardlinks")
        self.programs = {name: digest(self.bins / name) for name in self.pins}
        with tempfile.TemporaryDirectory(prefix="fss-contract-") as work:
            def export(*flags):
                result = self.run("fss", "capabilities", *flags, cwd=work, timeout=30)
                result.check_returncode()
                return result.stdout
            bundle = export("--schema-bundle", "--json")
            self.pin = hashlib.sha256(export("--json", "--schema-bundle")).hexdigest()
            self.reader = Reader(bundle, self.pin)

    def check(self):
        for name, pin in self.pins.items():
            if fingerprint(self.bins / name) != pin:
                raise ValueError("installed program changed during test")

    def run(self, name, *args, cwd, timeout, file_limit=None, input_bytes=None, read_trace=None):
        if name not in self.pins:
            raise ValueError("unknown program")
        command = [self.bins / name, *args]
        if file_limit is not None:
            # Limit this child alone. Writes to regular files can fail while
            # both pipes remain usable for an exact refusal receipt.
            child = (
                "import os, resource, signal, sys\n"
                "limit = int(sys.argv[1])\n"
                "resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))\n"
                "signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
                "os.execv(sys.argv[2], sys.argv[2:])"
            )
            command = [sys.executable, "-I", "-B", "-c", child, str(file_limit), *command]
        if read_trace is not None:
            # Optional Linux cost evidence for generated fixtures. Record
            # descriptor paths and return counts without buffer contents.
            command = ["/usr/bin/strace", "-qq", "-f", "-s", "0", "-yy",
                       "-e", "trace=openat,read,readv,pread64,write,writev,pwrite64,connect,sendto",
                       "-o", read_trace, "--", *command]
        self.check()
        result = subprocess.run(
            command, cwd=cwd, capture_output=True, timeout=timeout,
            env=dict(PATH="", HOME=str(cwd), LC_ALL="C"), input=input_bytes,
            stdin=subprocess.DEVNULL if input_bytes is None else None,
        )
        self.check()
        return result
