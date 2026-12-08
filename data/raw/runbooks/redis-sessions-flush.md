---
title: redis-sessions flush
applies_to: redis-sessions
last_reviewed: 2026-10-05
---
# redis-sessions flush

## When to use this
Use this when users are stuck in a bad login state after a deploy and the session cache holds bad entries.

## Steps
1. Announce in #platform that sessions will be cleared.
2. On cache-prod-01 run `redis-cli FLUSHDB` against the sessions database.
   If cache-prod-01 does not answer, run it on the standby cache-prod-02 instead.
3. Watch the login error rate return to normal.
