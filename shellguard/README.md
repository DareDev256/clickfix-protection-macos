# ShellGuard

Part of the **ClickFix Defense Kit**.

A zsh guard that flags common download-and-execute and decode-and-execute
commands **before they run**. It explains what triggered the guard and asks
for a confirmation phrase on a block or a single Enter on a warning.

This is the load-bearing control in the kit: it blocks at the **execute** moment,
which is the last and most authoritative point in the chain.

---

## The "ClickFix" threat it stops

ClickFix / FakeCAPTCHA attacks work like this:

1. A malicious or SEO-poisoned page shows a fake "Verify you are human" CAPTCHA,
   a fake browser/AI-tool update, or a fake "fix this error" prompt.
2. The page **silently copies a shell command to your clipboard**.
3. It tells you to open Terminal, paste, and press Enter "to complete verification."
4. You paste a `curl … | sh` (or a `base64 -d | sh`, or an `eval $(curl …)`), and
   in one keystroke a macOS infostealer (AMOS / Atomic / Poseidon family) is
   downloading, running, and asking for your password.

**Why macOS doesn't save you here:** Gatekeeper, notarization, and XProtect only
inspect files carrying the `com.apple.quarantine` attribute, which is attached by
download-aware apps (Safari, Mail, Messages). A command you paste into Terminal —
or a `curl` piped straight to a shell — never gets that attribute and never
triggers a file-launch event. Gatekeeper is **structurally bypassed**, not
defeated. The macOS 26.4 Terminal paste-block is warn-only, user-overridable
("Paste Anyway"), and source-app based, so it provably misses `curl|bash` copied
from Safari. The only thing left is **you not hitting Enter on autopilot** — and
autopilot is exactly what the attack exploits.

ShellGuard breaks the autopilot. When a flagged command is about to run, it stops,
explains the risk, and makes you type a full phrase (default `I-UNDERSTAND`) on the
terminal itself. A typed phrase — not a single `y` — is intentional: one keypress
is too easy to muscle-memory through.

**Limits.** String matching cannot catch every shell trick. Runtime command
names, indirect variable or file transfers, and download and execution steps
submitted separately can get through. ShellGuard runs at the interactive zsh
prompt, so commands submitted through other shells or run from scripts can
fall outside its view. [Known gaps](./test-cases.md#known-limits)

---

## What it flags

ShellGuard checks how commands use downloaded or decoded content.

| Pattern | Example |
|---|---|
| Download piped into a shell or interpreter | `curl … \| sh`, `curl … \|& sh`, `{ curl …; } \| sh` |
| Download in a process substitution or here-string | `bash <(curl …)`, `source <(curl …)`, `curl … > >(sh)` |
| Downloaded variable used as code | `x=$(curl …); eval "$x"`, `x=$(curl …); sh <<< "$x"` |
| Downloaded or cloned file run in a later command (warn) | `curl -o f …; source f`, `git clone … && sh repo/install.sh` |
| `eval`/`exec`/`source` of a remote command substitution | `eval "$(curl -s …)"`, `exec $(wget …)` |
| base64 decode piped into a shell | `base64 -d … \| sh`, `echo <blob> \| base64 -d \| bash` |
| Inline interpreter that fetches and executes | `python3 -c '…urllib…exec(...)'` |
| Remote content piped into `osascript` (AppleScript) | `curl … \| osascript` |
| bash reverse-shell redirect | `… >& /dev/tcp/10.0.0.1/4444 0>&1` |

The 307-case macOS corpus includes commands that should stay silent, such as
cloning a repo before running `npm test`, comparing downloads with `diff`, and
passing downloaded JSON to `jq`. [Test cases](./test-cases.md)

---

## Install

```sh
cd shellguard
./install.sh
```

This appends a single, idempotent `source` line to `~/.zshrc`. Open a new terminal
(or `source ~/.zshrc`) and the guard is active.

Other forms:

```sh
./install.sh --uninstall     # cleanly remove the block from ~/.zshrc
./install.sh --rc ~/.zshrc.local   # target a different rc file
./install.sh --help
```

The installer is a plain, readable bash script. **It does not pipe anything from
the internet** — that is the exact pattern ShellGuard exists to stop, and a
security tool should never train you into the habit it's defending against.

### How it hooks in (technical)

ShellGuard binds a custom ZLE widget over `accept-line`. A ZLE widget can refuse to
run a command simply by **not** calling the builtin `accept-line` — whereas
`preexec` fires too late to cleanly abort and can't reliably read your typed
confirmation. ShellGuard reads the confirmation from `/dev/tty` (not stdin), because
inside a ZLE widget the line editor owns the keyboard.

If you already run `zsh-syntax-highlighting`, `zsh-autosuggestions`, or oh-my-zsh
(all of which wrap `accept-line`), ShellGuard **chains to** the existing widget
instead of clobbering it, so those plugins keep working. It also wraps
`bracketed-paste` to give you an *advisory* heads-up the moment a dangerous-looking
command is pasted, before you even press Enter.

---

## False-positive tuning

Over-prompting is the #1 reason people disable a guard and then ignore it. ShellGuard
ships with mitigations, all overridable in `~/.zshrc` **after** the source line.

**1. Trusted-installer allowlist.** The guard can waive eligible download-and-run
findings when it can identify literal HTTPS origins and all URLs match its trust
lists. Other reasons, including decoding into a shell and raw sockets, still
prompt.

- `CLICKFIX_ALLOW_HOSTS` — **single-tenant** hosts only, where the domain owner
  controls every byte served: `sh.rustup.rs`, `get.docker.com`,
  `install.python-poetry.org`, `get.pnpm.io`, `bun.sh`, and a few more.
- `CLICKFIX_ALLOW_URL_PREFIXES` — scheme + host + **path prefix**, for hosts the
  public can publish to: `raw.githubusercontent.com/ohmyzsh/`,
  `raw.githubusercontent.com/Homebrew/`, `raw.githubusercontent.com/nvm-sh/`.

> **Why the split.** v0.1.0 had bare `raw.githubusercontent.com` in the host
> allowlist. Any GitHub account can publish an arbitrary script there with zero
> review, so the guard was silently waving through
> `curl …/<attacker>/<repo>/main/x.sh | sh` — it was telling an attacker where to
> host the payload. **Never put a host the public can publish to in
> `CLICKFIX_ALLOW_HOSTS`.** Use the URL-prefix list, which scopes trust to a
> specific upstream project. There is deliberately no wildcard-subdomain rule.

```zsh
# in ~/.zshrc, AFTER the shellguard source line:
CLICKFIX_ALLOW_HOSTS+=( my.internal-ci.example registry.example.com )
CLICKFIX_ALLOW_URL_PREFIXES+=( raw.githubusercontent.com/my-org/ )
```

**1b. Two tiers.** `block` demands a typed phrase and is reserved for unambiguous
attack shapes. `warn` shows the banner and takes a single Enter, and is where
heuristics with real false-positive rates live (two-step download-then-run,
look-alike characters, `hdiutil attach`). The split exists so the typed phrase
never becomes muscle memory — a guard people reflexively confirm is not a guard.

> Note: payloads with **no** URL (a `base64 -d | sh` blob, a `/dev/tcp` reverse
> shell) are never auto-trusted, because there's no host to vouch for them.

**2. Per-session disable (escape hatch).** For trusted automation or a scripted
session:

```zsh
export CLICKFIX_GUARD=0      # disable for the rest of this shell
CLICKFIX_GUARD=0 some-installer-script.sh   # disable for one command
```

**3. Change the confirmation phrase.** Make it something only you would type:

```zsh
CLICKFIX_GUARD_PHRASE='yes-run-this-now'
```

**4. If something legit keeps tripping it,** prefer adding its host to the allowlist
over disabling the guard — that keeps protection on for everything else.

---

## Cost

Classification runs locally when you press Enter. ShellGuard uses no daemon,
makes no network calls, and keeps no command log.

---

## Files

| File | Purpose |
|---|---|
| `shellguard.zsh` | The guard (ZLE `accept-line` + `bracketed-paste` widgets) |
| `install.sh` | Idempotent installer / uninstaller for `~/.zshrc` |
| `test-cases.md` | Example verdicts, test commands, and known gaps |
| `README.md` | This file |

Defensive use only.
