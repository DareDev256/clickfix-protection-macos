# ShellGuard test cases

The macOS detection corpus contains 307 cases for the grammar shared by
ShellGuard and ClipSentinel. The commands below illustrate representative
verdicts. The runner passes each input as a string to `clickfix_check`.
[Full corpus](../tests/corpus.tsv)

## Block

The widget requires a typed confirmation phrase.

- Direct pipeline examples include `curl … | sh`, `{ curl …; } |& sh`,
  and `curl … | source /dev/stdin`.
- Substitution examples include `source <(curl …)`, `eval "$(curl …); main"`,
  and `sh <<< "$(base64 -d …)"`. A download redirected to `>(sh)` also blocks.
- The classifier follows simple assignments such as `x=$(curl …); eval "$x"`
  and inspects literal programs such as `sh -c "curl … | sh"`. It keeps
  full-text findings for heredoc bodies, including literal examples and
  commands routed into a shell through a pipeline or substitution.
- Other block rules cover recognizable decoder-to-shell pipelines, inline
  interpreter programs matching the network and execution checks, and raw
  `/dev/tcp` or `/dev/udp` socket paths in shell code.

## Warn

The widget displays a warning and accepts a single Enter.

- Recognized download destinations followed by a matching path in the same
  submission, such as `curl -o f …; sh < f` or `curl … | tee f; source f`.
  The classifier can compare identical variable or tilde spellings in paths.
  A second pass can recover commands after apostrophes in heredoc text.
- A remote Git clone followed by recognized execution of a file from the
  checkout. The classifier follows literal `cd` targets and recognizes standard
  virtual environment entry points created in the same submission by
  `python -m venv`, `uv venv`, or `virtualenv`.
- The checker warns when a nested construct exceeds its inspection depth.
  Other warnings cover look-alike characters, disk image mounts matching the
  staging heuristic, and downloads piped into recognized data-formatting modules.

## Silent

- A clone followed by `cd repo && npm test`.
- Downloaded JSON stored in a variable and printed into `jq`.
- A downloaded version passed as an argument, such as
  `V=$(curl …); bash -c "echo version $V"`.
- Process substitutions used as data by `diff`.
- A plain download, a clone on its own, a standalone base64 transform, or
  sample commands printed as literal text.
- An eligible installer invocation whose URLs all match the trusted HTTPS
  allowlist.

## Known limits

String matching cannot catch every shell trick. Some runtime command names,
aliases, and functions can hide a download or execution from the classifier.
Indirect data flow through shell expansions, control flow, or inline programs
can get through. The classifier can also miss output filenames supplied by a
server or built at runtime, and it has no history across separate submissions.
It cannot inspect downloaded content or follow redirects. ShellGuard checks the
interactive zsh editor, so commands run from scripts or other shells can fall
outside its view.

## Run the tests

Run from the repository root on macOS.

```zsh
zsh tests/run-corpus.zsh
zsh tests/test-zle-integration.zsh
```

The ZLE test uses a temporary interactive shell and harmless marker commands
for its abort, confirmation, and warning checks. Download-shaped fixtures
remain classifier input.
