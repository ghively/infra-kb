---
title: pg-payments failover
applies_to: pg-payments
system_owner: dba-team
last_reviewed: 2025-02-10
---
# pg-payments failover

## When to use this
Use this when the primary PostgreSQL node for pg-payments goes down or stops accepting writes.
Checkout payments fail within a few minutes of the primary going down.

## Who to page
Page the dba-team rotation before you start. They own pg-payments.

## Steps
1. Confirm the primary on db-prod-01 is down: run `pg_isready -h db-prod-01`.
2. Promote the replica on db-prod-02 with `pg_ctl promote`.
3. Point the pg-payments DNS name at db-prod-02.
4. Restart payments-api so it reconnects.
