# Robots fetches are budgeted attempts

Status: accepted 2026-12-05 (issue #16). The operator chose this option.

## Question

The original City of Tern fixture expected exactly two HTTP attempts. RFC-0002 says every request passes a robots check, and a robots.txt fetch is a request.

## Decision

A robots.txt fetch is an ordinary budgeted HTTP attempt, made once per origin per run. It is journaled, metered and replayed like any other attempt, and its bytes count towards `body_bytes`. A robots answer other than 200 blocks the origin (fail closed), costs one attempt and is never retried.

The fixture keeps its budget of four attempts. Its happy path now spends all four: robots and snapshot for the archive, then robots and policy page for the city. That makes 172 body bytes: two 52-byte policy bodies plus two 34-byte robots files.

## Why

A robots fetch is real network work, and RFC-0003 meters all work. A run that hid robots traffic from its budget would understate its cost, and the gym's exhaustive-cost check would stop meaning "every byte the engine pulled".

## Consequences

The fixture README and goldens state four attempts. A run with fewer attempts than allowed origins plus seeds may exhaust its budget on robots fetches alone; it then reports `budget_exhausted` rather than skipping the robots check.

## Amendment 2026-12-06: the operator may ignore robots

The operator asked for a way to ignore robots.txt. A policy may set `robots: ignore` in place of `fail_closed`. Such a run requests no robots.txt from any origin and applies no rule, so it spends no attempt on robots, and the robots-attempt rule above does not apply to it. The policy digest already freezes the choice; the run report also states it as `"robots": "ignored"`, so a reader of the evidence never has to reconstruct it (RFC-0002 SMEV-034). Fail-closed stays the only mode in the schemas' examples and in every gym and fixture policy.

This also settles what happens when a crash interrupts a robots.txt fetch (M3 resume, #51). Under `fail_closed` the interrupted fetch still blocks its origin and is never retried. An operator who would rather not lose an origin that way can choose `ignore`.
