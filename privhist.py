#!/usr/bin/env python3
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import yaml

SAFE_EXPORT_TYPES = {"id", "enum", "bool", "int", "shape"}
FORBIDDEN_EXPORT_TYPES = {"string", "path", "timestamp", "text", "argv"}
SENSITIVE_KEY_RE = re.compile(
    r"(pass|passwd|password|token|secret|key|api[_-]?key|auth|credential)",
    re.IGNORECASE,
)
USER_FLAG_NAMES = {"-u", "--user", "--username"}
PASSWORD_FLAG_NAMES = {
    "-p",
    "--password",
    "--pass",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
}
PATH_ARG_COMMANDS = {
    "cd",
    "ls",
    "cat",
    "rm",
    "mv",
    "cp",
    "mkdir",
    "rmdir",
    "touch",
    "nano",
    "vim",
    "vi",
    "chmod",
    "chown",
    "chgrp",
    "find",
    "ln",
    "du",
}
SAFE_LITERAL_TOKENS = {
    ".",
    "..",
    "-",
    "_",
    "src",
    "bin",
    "lib",
    "tmp",
    "var",
    "etc",
    "usr",
    "opt",
    "dev",
    "proc",
    "local",
    "home",
    "root",
    "data",
    "images",
    "share",
    "python",
    "python3",
    "bash",
    "sh",
    "git",
    "docker",
    "kubectl",
}
PACKAGE_MANAGER_COMMANDS = {
    "apt",
    "apt-get",
    "dnf",
    "yum",
    "pacman",
    "pip",
    "pip3",
    "pipx",
    "conda",
    "mamba",
    "micromamba",
    "npm",
    "yarn",
}
PACKAGE_SUBCOMMANDS = {
    "apt": {"install", "remove", "purge"},
    "apt-get": {"install", "remove", "purge"},
    "dnf": {"install", "remove", "erase"},
    "yum": {"install", "remove", "erase"},
    "pip": {"install", "uninstall"},
    "pip3": {"install", "uninstall"},
    "pipx": {"install", "uninstall"},
    "conda": {"install", "remove", "update", "create"},
    "mamba": {"install", "remove", "update", "create"},
    "micromamba": {"install", "remove", "update", "create"},
    "npm": {"install", "i", "uninstall", "remove"},
    "yarn": {"add", "remove"},
}
PACKAGE_OPTION_VALUE_FLAGS = {
    "-n",
    "--name",
    "-c",
    "--channel",
    "-p",
    "--prefix",
    "-r",
    "--requirement",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--file",
}
COMMON_FILE_EXTS = {
    "zip",
    "tar",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "txt",
    "log",
    "json",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "py",
    "sh",
    "js",
    "ts",
    "go",
    "rs",
    "c",
    "cc",
    "cpp",
    "h",
    "hpp",
    "java",
    "php",
    "sql",
    "md",
}


@dataclass
class RuntimeConfig:
    salt: str = "A"
    token_scope: str = "session"  # session|day|device
    token_rotation_hours: int = 24
    initial_cwd: str = "/"
    session_break_cmds: Tuple[str, ...] = ("reboot",)
    max_dir_tokens: int = 9999


@dataclass
class Event:
    idx: int
    line: str
    argv: List[str]
    cwd: str
    ts: Optional[dt.datetime] = None
    stdout: Optional[str] = None


@dataclass
class StdLib:
    cfg: RuntimeConfig
    dir_maps: Dict[str, Dict[str, str]] = field(
        default_factory=lambda: {"session": {}, "day": {}, "device": {}}
    )
    current_session: int = 1
    entity_maps: Dict[str, Dict[str, str]] = field(
        default_factory=lambda: {
            "session:user": {},
            "session:dir": {},
            "session:file": {},
            "session:host": {},
            "session:ident": {},
            "day:user": {},
            "day:dir": {},
            "day:file": {},
            "day:host": {},
            "day:ident": {},
            "device:user": {},
            "device:dir": {},
            "device:file": {},
            "device:host": {},
            "device:ident": {},
        }
    )

    def _hash_to_token(self, s: str) -> str:
        h = hashlib.sha256((self.cfg.salt + "||" + s).encode("utf-8")).hexdigest()
        n = int(h[:8], 16) % self.cfg.max_dir_tokens
        return f"D{n:04d}"

    def new_session(self) -> str:
        self.current_session += 1
        self.dir_maps["session"] = {}
        for k in list(self.entity_maps.keys()):
            if k.startswith("session:"):
                self.entity_maps[k] = {}
        return f"S{self.current_session}"

    def sid_passthrough(self) -> str:
        return f"S{self.current_session}"

    def verb(self, argv: List[str]) -> str:
        return (argv[0] if argv else "").strip()

    def exists(self, x: Any) -> bool:
        return x is not None and (not isinstance(x, str) or x != "")

    def cmd_family(self, argv: List[str]) -> str:
        v = self.verb(argv)
        mapping = {
            "apt": "APT",
            "apt-get": "APT",
            "dnf": "PKG",
            "yum": "PKG",
            "pacman": "PKG",
            "mysql": "MYSQL",
            "mariadb-dump": "DB_DUMP",
            "wget": "WGET",
            "curl": "CURL",
            "chmod": "CHMOD",
            "ps": "PROC",
            "kill": "KILL",
            "netstat": "NETSTAT",
            "ss": "NETSTAT",
            "nc": "NETCAT",
            "python3": "PYTHON",
            "python": "PYTHON",
            "pip": "PIP",
            "pipx": "PIPX",
            "unzip": "UNZIP",
            "tar": "ARCHIVE",
            "git": "GIT",
            "docker": "DOCKER",
            "kubectl": "KUBE",
            "ls": "LS",
            "cd": "CD",
            "pwd": "PWD",
            "rm": "RM",
            "mv": "MV",
            "cp": "CP",
            "cat": "CAT",
            "nano": "EDITOR",
            "vim": "EDITOR",
            "vi": "EDITOR",
            "service": "SERVICE",
            "systemctl": "SERVICE",
            "passwd": "PASSWD",
            "make": "BUILD",
            "insmod": "KMOD",
            "rmmod": "KMOD",
            "reboot": "REBOOT",
        }
        return mapping.get(v, "OTHER")

    def cwd_class(self, cwd: str) -> str:
        if cwd == "/" or cwd.startswith("/root"):
            return "ROOT"
        if cwd.startswith("/home") or cwd.startswith("~"):
            return "HOME"
        if cwd.startswith("/usr") or cwd.startswith("/etc") or cwd.startswith("/var"):
            return "SYSTEM"
        if cwd.startswith("/tmp"):
            return "TMP"
        return "OTHER"

    def cwd_token(self, cwd: str, scope: str = "session", preserve_shape: bool = True) -> str:
        del preserve_shape
        scope = scope or self.cfg.token_scope
        if scope not in self.dir_maps:
            raise ValueError(f"Unsupported token scope: {scope}")
        m = self.dir_maps[scope]
        if cwd not in m:
            m[cwd] = self._hash_to_token(f"{scope}::{cwd}")
        return m[cwd]

    def arg_shape(self, argv: List[str], policy: str = "no_literals") -> List[str]:
        del policy
        out: List[str] = []
        for a in argv[1:]:
            if a.startswith("-"):
                out.append("FLAG")
            elif a in (">", ">>", "<", "|", "2>", "2>&1"):
                out.append("REDIR")
            elif re.match(r"^\d+$", a):
                out.append("NUM")
            elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", a):
                out.append("IP")
            elif re.match(r"^[a-zA-Z]+://", a):
                out.append("URL")
            elif "/" in a or a.startswith("~"):
                out.append("PATH")
            else:
                out.append("IDENT")
        return out

    def _entity_token(self, kind: str, raw: str, scope: str = "session") -> str:
        pool_name = f"{scope}:{kind}"
        if pool_name not in self.entity_maps:
            raise ValueError(f"Unsupported token scope: {scope}")
        pool = self.entity_maps[pool_name]
        if raw in pool:
            return pool[raw]

        suffix_map = {"user": "U", "dir": "D", "file": "F", "host": "H", "ident": "I", "ip": "IP"}
        prefix = suffix_map.get(kind, "T")
        h = hashlib.sha256((self.cfg.salt + "||" + scope + "||" + kind + "||" + raw).encode("utf-8")).hexdigest()
        n = int(h[:8], 16) % self.cfg.max_dir_tokens
        token = f"<{kind.upper()}:{prefix}{n:04d}>"
        pool[raw] = token
        return token

    def _is_ip(self, s: str) -> bool:
        return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s))

    def _is_hostname(self, s: str) -> bool:
        return bool(re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", s))

    def _keep_or_ident(self, tok: str, scope: str, safe_literals: Set[str]) -> str:
        if tok in safe_literals:
            return tok
        if re.fullmatch(r"\d+", tok):
            return tok
        if "." in tok and "/" not in tok and not tok.startswith("."):
            base, ext = tok.rsplit(".", 1)
            if ext.lower() in COMMON_FILE_EXTS and base:
                return self._entity_token("file", base, scope=scope) + "." + ext.lower()
        if self._is_ip(tok):
            return "<IP>"
        if self._is_hostname(tok):
            return self._entity_token("host", tok, scope=scope)
        return self._entity_token("ident", tok, scope=scope)

    def _is_package_token(self, tok: str) -> bool:
        if not tok or tok.startswith("-"):
            return False
        if "/" in tok or tok.startswith("~"):
            return False
        if tok in {"|", ">", ">>", "<", "2>", "2>>", "2>&1"}:
            return False
        # Common package formats: numpy, torch==2.3.1, conda-forge::pytorch, pkg>=1.0
        return bool(re.fullmatch(r"[A-Za-z0-9_.+:-]+([<>=!~]=?[A-Za-z0-9*_.+-]+)?", tok))

    def _detect_package_install_mode(self, argv: List[str]) -> bool:
        if not argv:
            return False
        verb = argv[0]
        if verb not in PACKAGE_MANAGER_COMMANDS:
            return False
        if verb == "pacman":
            return any(x in {"-S", "-R", "-U"} for x in argv[1:4])
        # Use first non-flag token as subcommand for most managers.
        sub = None
        for t in argv[1:]:
            if not t.startswith("-"):
                sub = t
                break
        if sub is None:
            return False
        return sub in PACKAGE_SUBCOMMANDS.get(verb, set())

    def _sanitize_path(
        self,
        p: str,
        scope: str,
        path_allow_segments: Set[str],
        keep_extensions: bool,
    ) -> str:
        is_abs = p.startswith("/")
        parts = [x for x in p.split("/") if x != ""]
        out: List[str] = []

        i = 0
        while i < len(parts):
            seg = parts[i]
            if seg in {".", ".."}:
                out.append(seg)
                i += 1
                continue
            if i == 0 and seg == "home" and i + 1 < len(parts):
                out.append("home")
                out.append(self._entity_token("user", parts[i + 1], scope=scope))
                i += 2
                continue
            if seg in path_allow_segments:
                out.append(seg)
                i += 1
                continue
            if seg.startswith(".") and len(seg) > 1:
                # Keep dotfile marker while anonymizing name
                name = seg[1:]
                out.append("." + self._entity_token("dir", name, scope=scope).strip("<>"))
                i += 1
                continue
            if "." in seg and keep_extensions:
                base, ext = seg.rsplit(".", 1)
                if ext and len(ext) <= 8 and re.fullmatch(r"[A-Za-z0-9]+", ext):
                    out.append(self._entity_token("file", base or seg, scope=scope) + "." + ext.lower())
                    i += 1
                    continue
            out.append(self._entity_token("dir", seg, scope=scope))
            i += 1

        prefix = "/" if is_abs else ""
        return prefix + "/".join(out)

    def _sanitize_token(
        self,
        tok: str,
        scope: str,
        path_allow_segments: Set[str],
        keep_extensions: bool,
        safe_literals: Set[str],
    ) -> str:
        if tok in {">", ">>", "<", "|", "2>", "2>>", "2>&1", "1>", "1>>"}:
            return tok
        if self._is_ip(tok):
            return "<IP>"
        if re.match(r"^[a-zA-Z]+://", tok):
            return "<URL>"
        if "/" in tok or tok.startswith("~"):
            if tok.startswith("~/"):
                tok = "/home/USER/" + tok[2:]
            elif tok == "~":
                tok = "/home/USER"
            return self._sanitize_path(tok, scope, path_allow_segments, keep_extensions)
        return self._keep_or_ident(tok, scope, safe_literals)

    def sanitize_command(
        self,
        argv: List[str],
        cwd: str,
        scope: str = "session",
        path_allow_segments: Optional[List[str]] = None,
        redact_keys: bool = True,
        redact_password_flags: bool = True,
        keep_extensions: bool = True,
        keep_flags: bool = True,
    ) -> List[str]:
        del cwd
        if not argv:
            return []

        if scope not in {"session", "day", "device"}:
            raise ValueError(f"Unsupported token scope: {scope}")
        verb = argv[0]
        install_mode = self._detect_package_install_mode(argv)
        force_sanitize_next = False

        safe_literals = set(SAFE_LITERAL_TOKENS)
        if path_allow_segments:
            safe_literals.update(path_allow_segments)
        allow_path = set(path_allow_segments or [])

        out: List[str] = [argv[0]]
        i = 1
        while i < len(argv):
            tok = argv[i]

            if "=" in tok and not tok.startswith("--") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tok):
                key, val = tok.split("=", 1)
                if redact_keys and SENSITIVE_KEY_RE.search(key):
                    out.append(f"{key}=<SECRET>")
                else:
                    out.append(
                        f"{key}="
                        + self._sanitize_token(
                            val, scope=scope, path_allow_segments=allow_path, keep_extensions=keep_extensions, safe_literals=safe_literals
                        )
                    )
                i += 1
                continue

            if tok in USER_FLAG_NAMES and i + 1 < len(argv):
                out.append(tok if keep_flags else "<FLAG>")
                out.append(self._entity_token("user", argv[i + 1], scope=scope))
                i += 2
                continue

            if tok.startswith("--") and "=" in tok:
                flag, val = tok.split("=", 1)
                if redact_password_flags and flag in PASSWORD_FLAG_NAMES:
                    out.append((flag if keep_flags else "<FLAG>") + "=<SECRET>")
                elif redact_keys and SENSITIVE_KEY_RE.search(flag):
                    out.append((flag if keep_flags else "<FLAG>") + "=<SECRET>")
                else:
                    clean_val = self._sanitize_token(
                        val, scope=scope, path_allow_segments=allow_path, keep_extensions=keep_extensions, safe_literals=safe_literals
                    )
                    out.append((flag if keep_flags else "<FLAG>") + "=" + clean_val)
                i += 1
                continue

            if tok in PASSWORD_FLAG_NAMES and i + 1 < len(argv):
                out.append(tok if keep_flags else "<FLAG>")
                out.append("<SECRET>")
                i += 2
                continue

            if tok.startswith("-p") and len(tok) > 2 and redact_password_flags:
                out.append("-p<SECRET>" if keep_flags else "<SECRET>")
                i += 1
                continue

            if tok.startswith("-"):
                if tok in PACKAGE_OPTION_VALUE_FLAGS:
                    force_sanitize_next = True
                out.append(tok if keep_flags else "<FLAG>")
                i += 1
                continue

            if force_sanitize_next:
                force_sanitize_next = False
            elif install_mode and self._is_package_token(tok):
                out.append(tok)
                i += 1
                continue

            if verb in PATH_ARG_COMMANDS:
                out.append(self._sanitize_path(tok, scope, allow_path, keep_extensions))
            else:
                out.append(
                    self._sanitize_token(
                        tok, scope=scope, path_allow_segments=allow_path, keep_extensions=keep_extensions, safe_literals=safe_literals
                    )
                )
            i += 1

        return out


def load_yaml_spec(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    if not isinstance(spec, dict) or "pipeline" not in spec:
        raise ValueError("Invalid YAML: expected top-level 'pipeline'.")
    return spec


def validate_export_schema(spec: Dict[str, Any]) -> None:
    es = spec.get("export_schema", {})
    if not isinstance(es, dict) or not es:
        raise ValueError("export_schema must be a non-empty mapping.")
    for field, tdesc in es.items():
        if not isinstance(tdesc, dict) or "type" not in tdesc:
            raise ValueError(f"export_schema.{field} must be a mapping with 'type'.")
        t = tdesc["type"]
        if t in FORBIDDEN_EXPORT_TYPES:
            raise ValueError(f"Forbidden export type '{t}' used in field '{field}'.")
        if t not in SAFE_EXPORT_TYPES:
            raise ValueError(f"Unknown/unsafe export type '{t}' used in field '{field}'.")
    checks = spec.get("checks", {})
    for x in checks.get("forbid_export_types", []):
        if x not in FORBIDDEN_EXPORT_TYPES and x not in SAFE_EXPORT_TYPES:
            raise ValueError(f"Unknown type in forbid_export_types: {x}")


def parse_history_argv(line: str) -> List[str]:
    stripped = line.strip()
    if not stripped:
        return []
    zsh_ext = re.match(r"^:\s+\d+:\d+;(.*)$", stripped)
    if zsh_ext:
        stripped = zsh_ext.group(1)
    bash_epoch = re.match(r"^#\d{10}$", stripped)
    if bash_epoch:
        return []
    try:
        return shlex.split(stripped, posix=True)
    except ValueError:
        return stripped.split()


def parse_bash_history(
    path: Path,
    cfg: RuntimeConfig,
    stdout_by_idx: Optional[Dict[int, str]] = None,
) -> List[Event]:
    events: List[Event] = []
    cwd = cfg.initial_cwd
    with path.open("r", encoding="utf-8", errors="replace") as f:
        lines = [ln.rstrip("\n") for ln in f]

    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        argv = parse_history_argv(line)
        if not argv:
            continue
        if argv[0] == "cd":
            target = argv[1] if len(argv) > 1 else "~"
            if target == "~":
                cwd = "/home/USER"
            elif target.startswith("/"):
                cwd = target
            else:
                cwd = os.path.normpath(os.path.join(cwd, target))
        stdout = stdout_by_idx.get(i) if stdout_by_idx else None
        events.append(Event(idx=i, line=line, argv=argv, cwd=cwd, stdout=stdout))
    return events


def eval_fn(
    stdlib: StdLib,
    fn: str,
    args: List[Any],
    params: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Any:
    if not hasattr(stdlib, fn):
        raise ValueError(f"Function '{fn}' is not allowed/implemented in stdlib.")
    f = getattr(stdlib, fn)
    resolved = [ctx[a] if isinstance(a, str) and a in ctx else a for a in args]
    return f(*resolved, **(params or {}))


def run_pipeline(spec: Dict[str, Any], events: List[Event], cfg: RuntimeConfig) -> List[Dict[str, Any]]:
    validate_export_schema(spec)
    stdlib = StdLib(cfg)
    export_schema = spec["export_schema"]
    rules = spec.get("rules", [])
    outputs: List[Dict[str, Any]] = []

    for e in events:
        ctx = {"cwd": e.cwd, "argv": e.argv, "stdout": e.stdout, "idx": e.idx}
        out: Dict[str, Any] = {"idx": e.idx}

        for r in rules:
            cond = True
            if "when" in r:
                w = r["when"]
                cond = eval_fn(stdlib, w["fn"], w.get("args", []), w.get("params", {}), ctx)
            if not cond:
                continue
            for field, expr in (r.get("map") or {}).items():
                if field not in export_schema:
                    raise ValueError(f"Rule maps to unknown export field '{field}'.")
                if field in out:
                    raise ValueError(f"Conflict: field '{field}' already set for idx={e.idx}.")
                out[field] = eval_fn(stdlib, expr["fn"], expr.get("args", []), expr.get("params", {}), ctx)

        if stdlib.verb(e.argv) in cfg.session_break_cmds:
            stdlib.new_session()

        if "sid" in export_schema and "sid" not in out:
            out["sid"] = stdlib.sid_passthrough()

        outputs.append(out)
    return outputs


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def process_one(history_path: Path, spec: Dict[str, Any], cfg: RuntimeConfig, out_path: Path) -> int:
    events = parse_bash_history(history_path, cfg=cfg)
    out = run_pipeline(spec, events, cfg=cfg)
    write_jsonl(out_path, out)
    return len(out)


def cli() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Reference interpreter for unix_history_priv YAML DSL.")
    ap.add_argument("--history", help="Single history file path.")
    ap.add_argument("--history-root", help="Root dir to find many history files recursively.")
    ap.add_argument("--glob", default="*.txt", help="Glob for --history-root mode. Default: *.txt")
    ap.add_argument("--spec", required=True, help="Path to YAML DSL spec.")
    ap.add_argument("--out", help="Output JSONL path (single-file mode).")
    ap.add_argument("--out-dir", help="Output directory (batch mode).")
    ap.add_argument("--salt", default="A")
    ap.add_argument("--scope", default="session", choices=["session", "day", "device"])
    ap.add_argument("--limit", type=int, default=0, help="Batch mode: max files to process. 0 means all.")
    return ap.parse_args()


def main() -> None:
    args = cli()
    spec = load_yaml_spec(Path(args.spec))
    cfg = RuntimeConfig(salt=args.salt, token_scope=args.scope)

    if bool(args.history) == bool(args.history_root):
        raise SystemExit("Specify exactly one of --history or --history-root.")

    if args.history:
        if not args.out:
            raise SystemExit("--out is required when using --history.")
        count = process_one(Path(args.history), spec, cfg, Path(args.out))
        print(f"Wrote {count} rows -> {args.out}")
        return

    if not args.out_dir:
        raise SystemExit("--out-dir is required when using --history-root.")

    root = Path(args.history_root)
    out_dir = Path(args.out_dir)
    files = sorted(p for p in root.rglob(args.glob) if p.is_file())
    if args.limit > 0:
        files = files[: args.limit]

    processed = 0
    rows = 0
    for fp in files:
        rel = fp.relative_to(root)
        out_path = out_dir / rel.with_suffix(".jsonl")
        local_cfg = RuntimeConfig(
            salt=cfg.salt,
            token_scope=cfg.token_scope,
            token_rotation_hours=cfg.token_rotation_hours,
            initial_cwd=cfg.initial_cwd,
            session_break_cmds=cfg.session_break_cmds,
            max_dir_tokens=cfg.max_dir_tokens,
        )
        rows += process_one(fp, spec, local_cfg, out_path)
        processed += 1

    print(f"Processed files: {processed}")
    print(f"Total rows: {rows}")
    print(f"Output dir: {out_dir}")


if __name__ == "__main__":
    main()
