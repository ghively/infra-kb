# Sequencer storage is full

Runs stop when the share on lab-nas-01 passes 95 percent. This note has no front
matter on purpose: infra-kb takes the title from the first heading.

## Free space

1. Log in to lab-seq-02 and move finished runs to the archive bucket.
2. Check the share on lab-nas-01 again before restarting the run.
3. If it is still full, ask on #seq-core before deleting anything.
