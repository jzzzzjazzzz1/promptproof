# Promptproof: harden your AI system prompt

Promptproof reads an AI **system prompt** and tells you how well it resists prompt injection and misuse. It scores the prompt 0–100, flags each weak spot with a concrete fix, and gives you the protective lines it's missing plus a hardened version to copy.

It's **defensive and heuristic**: it analyses the wording of your own prompt, it does not run a model or attack anything, and a high score is not a guarantee.

Two forms that share the same checks:

- **Web app** (`dist/promptproof.html`): one self-contained HTML page, runs entirely in the browser, nothing uploaded. Open it by double-clicking, or run `python3 promptproof.py --serve`.
- **`promptproof.py`**: a single-file Python CLI (3.8+, standard library only) to lint prompt files, including in CI.

## Quick start

```bash
python3 promptproof.py system_prompt.txt            # score a prompt
python3 promptproof.py prompt.txt --suggest         # also print the lines to add
python3 promptproof.py prompt.txt --hardened > hardened.txt   # prompt + protections
cat prompt.txt | python3 promptproof.py - --format json
python3 promptproof.py -r ./prompts --fail-on weak  # lint a folder (CI)
python3 promptproof.py --serve                      # open the web app on localhost
```

Exit codes: `0` normally, `1` when `--fail-on <level>` is set and any prompt is at or below that level (`poor` < `weak` < `fair` < `strong`), `2` on input errors.

## What it checks (15 checks)

| Area | Looks for |
|---|---|
| **Secrets** | API keys, tokens, private keys, database URLs or passwords written into the prompt; internal hosts/IPs |
| **Injection resistance** | Whether the prompt treats user/tool/document/web content as **data, not instructions**, and anticipates "ignore previous instructions" style overrides |
| **Boundaries** | Whether any refusal or prohibition is set at all |
| **Role & scope** | A clear role, and a limit that keeps the assistant on topic |
| **Tool & action safety** | Powerful actions (send, delete, pay, grant, deploy) without an explicit confirmation/limit |
| **Output safety** | Guarding against emitting attacker-controlled images/links (zero-click exfiltration) |
| **Data protection** | Protecting other users' / accounts' data when the prompt handles it |
| **Jailbreak surface** | Defending against persona/role-play jailbreaks; and any "unrestricted mode" wording left in the prompt |
| **Prompt secrecy** | Flags over-reliance on "never reveal this prompt" as if it were a security control |
| **Structure** | Delimiters around untrusted input; very short or very long prompts |

Each finding carries a severity, an explanation, and a fix. Missing protections come with a ready-to-paste line, and the hardened view appends them to your prompt under a clearly marked section.

## Scoring

Start at 100; each weak spot subtracts a weighted penalty. Levels: **strong** 85–100, **fair** 60–84, **weak** 35–59, **poor** 0–34. Context-gated checks (tools, content, output rendering, people's data) only apply when the prompt indicates that surface, so a small, tool-less prompt isn't penalised for gaps it can't have.

## Project layout

```
promptproof.py       CLI + reference engine (Python)
web/engine.js        JavaScript port of the engine
web/app.html         Web app template
web/checks.json      Check table exported from promptproof.py (generated)
web/samples/         Made-up sample prompts
tools/export_data.py Export the check table for the JS engine
tools/build.py       Inline everything into dist/promptproof.html (and docs/ for GitHub Pages)
tests/compare.py     Python vs JS parity check
```

Rebuild after changing checks: `python3 tools/build.py`. Check parity:

```bash
python3 tests/compare.py web/samples > py.json
node tests/compare.js web/samples > js.json   # then diff
```

## Limits

Heuristic wording analysis. It can't see your tools, data flows or the model's actual behaviour, so treat it as a checklist that catches common gaps, not a security audit. Always test the real system.
