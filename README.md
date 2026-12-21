# reverse-skill-compiler

Turn small, reviewed, merged GitHub PRs into a skill an agent can reuse. No external model or third-party Python dependencies.

```sh
python3 -m reverse_skill_compiler pr 'OWNER/REPO#123' --out generated/one
python3 -m reverse_skill_compiler repo OWNER/REPO --limit 3 --out generated
python3 -m reverse_skill_compiler offline input.json --out generated/local
python3 -m unittest -v
```

Python 3.10+. Public repositories work without credentials; optional `GITHUB_TOKEN` is sent only to GitHub's API, and redirects are disabled. Recent mode sorts by actual merge time and filters the last N merged PRs; it does not keep fetching until N qualify. Inline review notes take precedence. A substantive formal review body is accepted when inline notes do not exist. Blank approvals do not count.

## Offline schema

`{"repo":"owner/repo","pr":{"number":1,"title":"...","body":"...","merged_at":"2026-01-01T00:00:00Z","changed_files":1},"files":[{"filename":"app.py","patch":"@@ ..."}],"review_comments":[{"path":"app.py","body":"..."}]}`

Use real unified hunk headers in `patch`. Instead of `files`, use `diff` with a raw Git unified diff and include the same PR and review metadata; an isolated diff cannot establish merge or review eligibility. Output directories must not already exist.

## Output and scope

- Merged, 1–15 files; documentation, lockfile-only, typo and weak-evidence changes are skipped. The compiler uses title, description, file patches and review text as evidence, but does not copy them into outputs or execute them.
- Known patterns: Python aware UTC timestamps and monotonic elapsed time. The checker is a narrow AST-based review guard, not a proof. Run it only on relevant Python files. It does not resolve every alias, shadowed name, or deliberate compatibility exception.
- If a qualifying PR matches no unique supported pattern, output is `SKILL.md` + `CHECKLIST.md`, not an invented automatic check.
- Security-sensitive or exploit-oriented changes are outside scope. This is not a security triage tool.
- CLI exit codes: 0 emitted output; 2 skipped/ineligible; 1 operational error. Checker exit codes: 0 no matching calls, 1 found a pattern, 2 unreadable or invalid input.

## بالعربي

أداة وسكل بيحوّلوا إصلاحات صغيرة ومراجَعة على GitHub لقاعدة قابلة لإعادة الاستخدام. إذا النمط معروف، بتطلع `SKILL.md` وسكربت تحقق محلي. إذا ما في دليل كافي لقاعدة آلية، بتطلع قائمة تحقق يدوية. وضع offline بيشتغل من ملف JSON بلا شبكة أو توكن.

## Live example

[Generated skill](examples/sample-skill/SKILL.md) and [checker](examples/sample-skill/check_pattern.py) from [PR #22](https://github.com/Australian-Future-Hearing-Initiative/afhi-hearing-tests-public/pull/22). It replaces wall-clock readings with a monotonic clock when measuring elapsed intervals. Generated from the public GitHub API without credentials; checked against synthetic good and bad Python snippets. No upstream code was executed.
