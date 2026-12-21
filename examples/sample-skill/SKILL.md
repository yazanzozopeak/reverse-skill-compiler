---
name: monotonic-elapsed
description: Python timeout or duration code measuring elapsed time in one process.
---

# Use a monotonic clock for elapsed time

## Trigger
Python timeout or duration code measuring elapsed time in one process.

## Before and after
- Before: An elapsed-time calculation used the wall clock.
- After: The elapsed-time sampling uses a monotonic clock.

## Engineering rule
Use the same monotonic clock at both ends of a duration. Keep wall-clock time for timestamps.

## Anti-patterns
Do not persist monotonic readings as date/time values, compare across hosts, or mix clock types.

## Verify
Run `python3 check_pattern.py path/to/the_changed_file.py`. Review its limits and run project tests.

Source: https://github.com/Australian-Future-Hearing-Initiative/afhi-hearing-tests-public/pull/22. Merged PR with review evidence; no source text or executable code copied.
