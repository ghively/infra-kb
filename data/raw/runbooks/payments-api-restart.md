---
title: payments-api rolling restart
applies_to: payments-api
last_reviewed: 2026-08-20
---
# payments-api rolling restart

## When to use this
Use this when payments-api is up but slow, or after a database failover so it reconnects.

## Steps
1. Drain app-prod-01 from the load balancer and restart the payments-api service there.
2. Wait for the health check to pass, then return it to the pool.
3. Repeat on app-prod-02.
