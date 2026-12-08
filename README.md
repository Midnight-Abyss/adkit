# adkit

**One offline command line for offensive AD and privilege-escalation reference
material.** adkit clones seven upstream knowledge bases, flattens them into a
single SQLite index, and walks a curated credential ladder from *no credentials*
to domain admin — printing every command rewritten for the tools actually
installed on your box.

[![CI](https://github.com/Midnight-Abyss/ad-for-dummies/actions/workflows/ci.yml/badge.svg)](https://github.com/Midnight-Abyss/ad-for-dummies/actions/workflows/ci.yml)
![python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)
![offline after build](https://img.shields.io/badge/network-offline%20after%20build-4c1)

![adkit ad --have hash --next renders the ladder with your lab's domain, DC and host substituted](docs/ladder.png)

## Quick start

```bash
git clone https://github.com/Midnight-Abyss/ad-for-dummies.git
cd ad-for-dummies

python3 -m pip install --user pyyaml     # only Python dependency
python3 adkit.py build                   # clones the seven sources, builds the index

python3 adkit.py ad --have no_creds --next          # where to start
```

That `build` takes ~15s on a decent link and produces a ~15 MB index; after it,
everything works with no network. Then point it at your lab:

```bash
# you hold an NT hash; show what it unlocks, filled in for GOAD's first DC
python3 adkit.py ad --have hash --next \
    --domain sevenkingdoms.local --dc 192.168.56.10 --host 192.168.56.50

python3 adkit.py search kerberoast      # full-text over all seven sources
python3 adkit.py doctor                 # is the tooling on this host?
```

`fzf` ships in `bin/fzf` (Debian package, extracted locally — no root needed).
`pick` falls back to `fzf` on `PATH` if that file is missing.

Put it on your `PATH`:

```bash
chmod +x adkit.py && ln -s "$PWD/adkit.py" ~/.local/bin/adkit
```

![adkit search kerberoast --limit 2 shows HackTricks and The Hacker Recipes side by side](docs/search.png)

## Why adkit

- **One query instead of seven tabs.** GTFOBins, LOLBAS, WADComs, HackTricks,
  PayloadsAllTheThings, InternalAllTheThings and The Hacker Recipes behind one
  FTS5 index — `adkit search`, `adkit show`, `adkit export`.
- **A ladder, not a list.** `ad --have X --next` answers "what does this
  credential get me next?", with ADCS, shadow credentials, RBCD and PKINIT paths
  WADComs does not cover.
- **Commands that fit your box.** WADComs ships `python3 getTGT.py`; adkit prints
  the `impacket-getTGT` wrapper you actually have, and labels Windows-only
  binaries instead of pretending they will run.
- **A runbook as you go.** `--save` writes a checkbox-per-transition report, and
  `session` logs every command it executes.
- **Read-only.** It queries a local database and, apart from `session`/`validate`,
  runs nothing. No telemetry, no network after `build`.

## Sources

| source | covers | entries | snippets |
| --- | --- | --- | --- |
| [GTFOBins](https://gtfobins.github.io/) | Unix binaries abused for privesc (sudo/suid/capabilities) | 478 | 822 |
| [LOLBAS](https://lolbas-project.github.io/) | Windows living-off-the-land binaries | 254 | 501 |
| [WADComs](https://wadcoms.github.io/) | Active Directory / Windows attack commands | 104 | 104 |
| [HackTricks](https://github.com/hacktricks-wiki/hacktricks) | AD, Windows and web methodology | 1,014 | 9,936 |
| [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) | payload and technique cheat sheets | 87 | 807 |
| [InternalAllTheThings](https://github.com/swisskyrepo/InternalAllTheThings) | AD and internal pentest cheatsheets | 127 | 883 |
| [The Hacker Recipes](https://github.com/The-Hacker-Recipes/The-Hacker-Recipes) | AD (ADCS, ACL, delegation, Kerberos), web, evasion, infra | 175 | 894 |

All seven are cloned into `sources/`, parsed, and flattened into a single SQLite
database at `data/adkit.db` (2,239 entries / 13,947 techniques) with full-text
search over names, descriptions and command lines. `adkit stats` prints the
totals and the pinned commit of each source:

![adkit stats prints per-source counts, pins and the most common technique kinds](docs/stats.png)

## Usage

### Start from what you have (the AD workflow)

```bash
adkit facets                      # what "have" values exist
adkit ad --have hash              # everything doable with an NTLM hash
adkit ad --have tgt --service kerberos
adkit ad --service smb --attack enumeration
adkit ad kerberoast               # free-text over AD techniques
```

`--have` accepts the WADComs vocabulary: `Username`, `Password`, `Hash`, `TGS`,
`TGT`, `PFX`, `Shell`, `PowerShell`, `No_Creds`. Matching is case-insensitive
and substring based.

### Chain to the next credential

```bash
adkit ad --have hash --next
adkit ad --have tgt --next --service SMB
adkit ad --have no_creds --next
adkit ad --have hash --next --domain sevenkingdoms.local --dc 192.168.56.10
```

Each step names the WADComs recipe that performs the transition and prints its
command, e.g. `hash -> TGT` gives `Impacket-getTGT` / `Rubeus-AskTGT`. Steps WADComs does not cover fall back to a plain command template (`hashcat -m 13100`
for `tgs -> password`). `--service` reorders the suggestions so the matching
transport (SMB, WinRM, WMI) comes first. Ladder states: `no_creds`, `username`,
`password`, `hash`, `tgt`, `tgs`, `shell`, `pfx`.

The ladder covers modern AD paths beyond WADComs: `password`/`hash`/`tgt`
reach certificate credentials (`pfx`) through ADCS (`certipy req`, ESC1/ESC4),
`certipy shadow auto` turns a writable account into its NT hash, and `hash`
reaches `shell` over RBCD (`impacket-rbcd`). These templates name the CA
(`CA_IP`, `CA_NAME`), template and target account (`TARGET`, `CONTROLLED$`,
`MACHINE$`) — placeholders you fill from your enumeration; `session` skips a
step until they are supplied.

WADComs writes its recipes against fixtures (`test.local`, `10.10.10.1`).
`--domain` and `--dc` substitute your lab's values into every printed command,
and the runbook heading records the target they were generated for:

```
python3 GetNPUsers.py test.local/ -dc-ip 10.10.10.1     # no flags
impacket-GetNPUsers sevenkingdoms.local/ -dc-ip 192.168.56.10   # --domain ... --dc ...
```

Machine-account names such as `DC01$` are left alone, and the remaining
placeholders (`user`, `PASS`, `NTHASH`, `users.txt`) are still yours to fill.

Shell transitions target a workstation, not the DC, so they take `--host`:

```bash
adkit ad --have hash --next --domain sevenkingdoms.local \
    --dc 192.168.56.10 --host 192.168.56.50
# TGT step still says -dc-ip 192.168.56.10
# Shell step becomes: evil-winrm -i 192.168.56.50 -u ...
```

`--host` fills the `HOST` placeholder in the fallback templates and replaces
the machine target in every Shell transition (psexec, wmiexec, evil-winrm,
lsassy, Snaffler). DC steps keep `--dc`.

Both flags take comma-separated lists (spaces work too), and each command is
printed once per endpoint — a three-DC GOAD run is one invocation:

```bash
adkit ad --have hash --next --domain sevenkingdoms.local \
    --dc 192.168.56.10,192.168.56.11,192.168.56.12 --host 192.168.56.50
```

### Keep a runbook of the path you take

```bash
adkit ad --have hash --next --save
adkit ad --have tgt --next --service SMB --save --runbook engagement.md
```

`--save` appends a dated `##` section to `data/runbook.md` (or `--runbook`) with
one `- [ ]` checkbox per transition, the recipe names, and the commands under
each. Tick them off as you go — the file reads as a report. Running it as you
move hash -> tgt -> tgs leaves a chronological path.

`adkit pick` logs the command you actually yank the same way, so the runbook
reflects what you really used: `--no-save` disables it, `--runbook` redirects it.

### Browse and yank a command

```bash
adkit pick                        # every entry
adkit pick kerberos               # pre-filtered
adkit pick -s wadcoms --have hash
adkit pick --no-copy              # print instead of using the clipboard
```

Two stages: pick an entry, then pick one of its commands. The right pane
previews the full command, context variants and notes. The chosen command goes
to the clipboard (`wl-copy`, `xclip`, `xsel`, `pbcopy`, `clip.exe`) and to
stdout, so `cmd=$(adkit pick)` works too.

Commands shown in the preview and the command you yank both go through the same
host rewrite the ladder uses (`python3 getTGT.py` becomes the installed
`impacket-getTGT`), and the runbook records that resolved form.

### Yank a command with a keypress (Ctrl-G)

```bash
adkit widget --shell zsh      # or bash
```

Prints a widget that opens the picker and inserts the chosen command at the
cursor. Add it to your shell once:

```bash
eval "$(adkit widget --shell zsh)"     # ~/.zshrc
```

The snippet carries the absolute interpreter and script paths, so it works
from any directory. Change the keybinding by editing `bindkey '^G'` /
`bind -x '"\C-g"'`.

### Check this host has the tooling the ladder needs

```bash
adkit doctor
adkit doctor --dc 192.168.56.10     # GOAD's first DC
```

Reports python/pyyaml/fzf/clipboard/index state, whether the PKINIT scripts
(`gettgtpkinit.py`, `getnthash.py`) resolve, then every executable the ladder
references — including the fallback templates (`certipy`, `impacket-rbcd`) —
with its resolved path, and — with `--dc` — whether 88, 389 and 445
answer. `--dc` takes a comma-separated list.

### Guided session (source -> sink)

```bash
adkit session --have no_creds --domain sevenkingdoms.local --dc 192.168.56.10 \
    --user john --hash <nthash> --users-file users.txt
adkit session --have tgt --domain sevenkingdoms.local --dc 192.168.56.10 \
    --ccache john.ccache --goal hash --yes
adkit session --have no_creds --domain sevenkingdoms.local --dc 192.168.56.10 --dry-run
```

Unlike every other command, `session` **executes** what it prints: it walks the
ladder from your starting state, runs each step, reads the output, and advances
when it finds evidence of a new credential — a ccache path, an NT hash, a
TGS hash or an SMB `(Pwn3d!)`.

- It fills `user`, `password`, `NT hash`, `ccache`, `users.txt` and `*.pfx` from
the flags, and skips steps whose values you have not supplied.
- Interactive tools (`psexec`, `wmiexec`, `evil-winrm`) and offline crackers
  (`hashcat`, `john`) are never run — do those yourself.
- Stops at `--goal tgt|hash|shell` (default `hash`), or when the ladder runs out
  of steps it can complete. Every command it runs is logged to the runbook.
- `--no-save` disables logging, `--yes` skips the per-command confirmation,
  `--dry-run` prints the plan without executing anything.
- `--crack --wordlist /usr/share/wordlists/rockyou.txt` cracks an AS-REP or TGS
  hash with hashcat (modes 18200/13100) and continues with the recovered
  password instead of stopping.

### Browser UI

```bash
adkit web                     # http://127.0.0.1:8765
```

A local page (no display server needed) where you enter domain/DC/host and what
you hold, then see the next transitions with one Run button per command. Output
and parsed evidence appear below; when the evidence means a new credential, the
page re-plans itself. It binds to loopback only and refuses any command that is
not in the plan it just rendered.

### Validate every step against the lab

```bash
adkit validate --dc 192.168.56.10,192.168.56.11,192.168.56.12 --domain sevenkingdoms.local
adkit validate --dc 192.168.56.10 --have hash
```

Probes 88/135/389/445/5985 on each DC, then walks every ladder transition and
reports `ready`, `blocked: port N`, `missing tool` or `windows-only` for the
best-fitting command, with a `ready X/Y transitions` line per DC. Exits
non-zero if anything is not ready. It only opens TCP connections — no
credentials are sent.

Ladder commands are rewritten at print time to match the host: WADComs ships
`python3 getTGT.py`, while Kali exposes `impacket-getTGT` and keeps the raw
script under `/usr/share/doc/python3-impacket/examples`. adkit prints the
wrapper that actually exists, leaves unknown scripts untouched, and labels
`.exe` entries `windows-only` instead of missing. The same rewrite applies to
every command adkit prints — ladder steps, `pick`, `search` and `show`, plus
`VAR=value`-prefixed and `;`-chained lines; `--json` keeps the upstream text.

The PKINIT scripts (`gettgtpkinit.py`, `getnthash.py`) come from
[PKINITtools](https://github.com/dirkjanm/PKINITtools); `adkit build` clones
them into `sources/pkinit`, and the `pfx` steps resolve to that absolute path.

### Look things up

```bash
adkit search certutil                      # LOLBAS + anything else that matches
adkit search "reverse shell" -s gtfobins -c suid
adkit search -k Download -p windows -n 30  # every Windows download primitive
adkit search dcsync -s hacktricks
adkit show python                          # every function + context variants
adkit show certutil --json
```

- `-s/--source` `gtfobins|lolbas|wadcoms|hacktricks|payloads|internal|hackerrecipes`
- `-p/--platform` `linux|windows`
- `-k/--kind` technique kind (`shell`, `file-read`, `Download`, `AWL Bypass`, a doc heading, …)
- `-c/--context` GTFOBins context (`sudo`, `suid`, `capabilities`, `unprivileged`)
- `--have/--service/--attack` WADComs facets
- `--json` on `search`/`show`, `export` for the whole index

### Housekeeping

```bash
adkit stats                    # counts, commit pins, top technique kinds
adkit build --refresh          # git pull every source and rebuild
adkit export -o data/ad.json   # machine-readable dump
```

## What the index contains

Each `entry` is one binary, recipe or documentation page; each `technique` is
one documented use of it:

- **GTFOBins** — functions (`shell`, `file-read`, `file-write`, `inherit`,
  `library-load`, `download`, `upload`, `reverse-shell`, …) with the contexts
  they work in, capability requirements, version bounds and per-context code
  variants. MITRE IDs come from upstream `_data/functions.yml`.
- **LOLBAS** — every `Commands` block with its category, usecase, required
  privileges and OS, plus the known `Full_Path` locations.
- **WADComs** — one command per recipe, tagged with `items` (what you already
  have), `services` and `attack_types`.
- **HackTricks / PayloadsAllTheThings / The Hacker Recipes** — one entry per
  markdown page, one technique per fenced code block, kinded by the nearest
  heading (or mkdocs `=== UNIX-like` / `=== Windows` tab). Only pages that
  contain code are indexed; blocks over 3,000 chars and non-command languages
  (mermaid, diff, json, html, …) are skipped, first 60 blocks per page.

Descriptions are the upstream text, so the tool is only as current as the
pinned commits shown by `adkit stats`. HackTricks (`src/`) and The Hacker
Recipes (`docs/src`) are cloned sparse to keep images out.

Note: PayloadsAllTheThings moved its AD pages to InternalAllTheThings, which is
indexed separately as `-s internal`. PAT still keeps its web/payload content,
so both are useful; the PAT AD entry itself is a stub.

## Scope

This is a read-only reference: it queries a local database and runs nothing.
The commands it prints are for hosts and networks you are authorized to test —
labs, CTFs, your own VMs, or a signed engagement.

## Layout

```
ad-toolkit/
├── adkit.py                       # CLI, parsers, SQLite schema, ladder (stdlib + PyYAML)
├── bin/fzf                        # bundled fzf binary
├── docs/                          # README screenshots, captured from real runs
├── .github/workflows/ci.yml       # py_compile + index-free smoke tests
├── sources/                       # shallow clones, gitignored
└── data/adkit.db                  # generated index, gitignored
```

## Tests

CI runs on every push and pull request: `py_compile` over `adkit.py`, then the
paths that need no index — `doctor`, the ladder with `--domain/--dc/--host`
substitution, the `session --dry-run` plan, the runbook writer, and the
missing-index error. The index itself is not built in CI because it needs
~440 MB of cloned sources; `adkit stats` after a local `build` is the check for
that side.

```bash
python3 -m py_compile adkit.py && python3 adkit.py ad --have hash --next
```
