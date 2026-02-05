# history-dsl

A reference implementation of a **privacy-preserving command history DSL**.

## What we did

We built a YAML-driven interpreter that converts shell history into safe JSONL exports:

- `privhist.py`: interpreter + safe stdlib
- `spec.yaml`: default command-template spec
- `specs/`: multiple user-style spec variants

The core change was moving from coarse command categories to a **sanitized command template** (`cmd_tpl`) that preserves command structure while replacing sensitive substrings.

## Why we did this

Simple command categorization (e.g., `APT`, `PYTHON`) loses too much context for sequence analysis.

We want to preserve:

- command verb
- flags
- ordering/shape
- safe common literals

while removing:

- usernames
- private path segments
- secrets/passwords/tokens
- sensitive identifiers

This improves utility for analysis while maintaining privacy guarantees.

## How it works

`sanitize_command(argv, cwd, ...)` in the safe stdlib:

1. tokenizes shell commands
2. detects sensitive fields (password flags, key-like env vars, user/path-like entities)
3. emits placeholders/pseudonyms (e.g., `<USER:U1234>`, `<DIR:D5678>`, `<SECRET>`)
4. enforces typed export outputs (no raw free-text fields)

The interpreter validates export schema safety and rejects unsafe export types (`string`, `path`, `timestamp`, `text`, `argv`).

## Repo layout

- `privhist.py` - interpreter and safe functions
- `spec.yaml` - default command-template pipeline
- `specs/spec_user_balanced.yaml` - balanced privacy/utility
- `specs/spec_user_strict.yaml` - stricter redaction
- `specs/spec_user_devfocus.yaml` - richer analytics fields
- `specs/spec_user_ops.yaml` - ops-oriented fields
- `scrape_histories.py` - raw history scraping helper used earlier

## How to run

Install dependency:

```bash
pip install pyyaml
```

Single file:

```bash
python3 privhist.py \
  --spec spec.yaml \
  --history ~/.bash_history \
  --out out.jsonl \
  --salt A \
  --scope session
```

Batch over a dataset:

```bash
python3 privhist.py \
  --spec specs/spec_user_balanced.yaml \
  --history-root data/raw \
  --out-dir out_specs/spec_user_balanced_A_full \
  --salt A \
  --scope session
```

## Result analysis

### 1) Same spec, different runtime salt

Running with the same YAML but different `--salt` yields different pseudonyms while preserving structure.  
Example effect: `cwd_tok` and anonymized placeholder IDs differ across salts (`A` vs `B`).

### 2) Full-corpus runs completed

For each major run on the raw corpus:

- files processed: `1826`
- rows exported: `703575`

This was reproduced for:

- default `spec.yaml` (A/B salts)
- `spec_user_balanced`
- `spec_user_strict`
- `spec_user_devfocus`
- `spec_user_ops`

### 3) Per-spec behavior differences

- **balanced**: `sid`, `cwd_tok`, `cmd_tpl`
- **strict**: `sid`, `cmd_tpl` (fewer fields, stronger minimization)
- **devfocus**: adds `cmd_family`, `cwd_class`, `arg_shape`
- **ops**: keeps `cmd_family` and `cwd_tok` with `cmd_tpl`

### 4) Local history test

Running all specs on `~/.bash_history` produced `999` rows each, with schema differences matching each spec design.

## Notes

- Outputs are intentionally ignored in git (`.gitignore`) because they may be large or derived from sensitive histories.
- The project is designed so privacy policy lives in YAML, while enforcement lives in the interpreter/stdlib.
