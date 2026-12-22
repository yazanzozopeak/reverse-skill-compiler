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

- Merged, 1–15 files. Documentation, lockfile-only, typo changes and weakly reviewed PRs are skipped. Multiple confirmed cues can produce one compact skill.
- **Matched:** `SKILL.md` and a standalone `check_pattern.py`. The external [rules.json](rules.json) catalogs 12 Python, JS and TS rules. Extend the catalog with same-hunk before/after cues and a vetted checker ID from `check_template.py`; adding a new check behavior needs a checker and tests. Treat that local file as trusted configuration, never as PR input.
- **Unmatched:** `evidence.json` plus a prefilled `SKILL.draft.md`. Ordinary evidence contains PR title, file-level counts, bounded unified-hunk excerpts, and filtered review comments. External text is untrusted data; the draft marks unverified claims and does not treat reviewer text as instructions.
- **Defensive security:** Keywords such as security or auth no longer reject a PR. Known improvements can compile to curated remediation guidance. Unmatched security-sensitive changes get counts and a defensive summary without reproducing details. Likely credentials, exploit-oriented input and cryptanalytic material are not exported. The credential check is heuristic and never validates keys against a service.
- Python checks use AST; JS/TS checks are bounded lexical candidates, not type-aware. Scope, aliases, wrapper calls and intentional exceptions may require review. Run the checker on relevant changed files and pair it with project tests.
- CLI exit codes: 0 emitted output; 2 skipped/ineligible; 1 operational error. Checker exit codes: 0 no matching candidates, 1 candidates found, 2 unreadable or unsupported input.

## بالعربي

أداة وسكل بيحوّلوا إصلاحات صغيرة ومراجَعة على GitHub لقاعدة قابلة لإعادة الاستخدام. إذا النمط معروف، بتطلع `SKILL.md` وسكربت تحقق محلي. إذا ما في دليل كافي لقاعدة آلية، بتطلع مسودة مبنية على التغييرات وملف أدلة. وضع offline بيشتغل من ملف JSON بلا شبكة أو توكن.

## Live example

[Generated skill](examples/sample-skill/SKILL.md) and [checker](examples/sample-skill/check_pattern.py) from [PR #22](https://github.com/Australian-Future-Hearing-Initiative/afhi-hearing-tests-public/pull/22). It replaces wall-clock readings with a monotonic clock when measuring elapsed intervals. Generated from the public GitHub API without credentials; checked against synthetic good and bad Python snippets. No upstream code was executed.

## Related ZoZoPeak projects | مشاريع ZoZoPeak المرتبطة

- [Agent Skills Lab — reusable agent skills](https://github.com/yazanzozopeak/agent-skills-lab)
- [Verify Test Receipts — verify test evidence](https://github.com/yazanzozopeak/verify-test-receipts)
- [Public project directory | دليل جميع المشاريع العامة](https://github.com/yazanzozopeak/zozopeak-tools-showcase/blob/main/PROJECTS.md)

