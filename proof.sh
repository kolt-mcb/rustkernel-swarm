#!/bin/sh
for s in 620 2026 48140601; do
  for g in mprotect mremap msync mincore madvise mlock munlock mlock2 mlockall munlockall memfd_create; do
    echo "=== seed $s $g $(date -u +%H:%M:%S)"
    python3 scripts/checks/rk.py diff $g --against ref --cases 50 --seed $s || echo "FAILED seed=$s gen=$g"
  done
done
echo "=== ALL DONE $(date -u +%H:%M:%S)"
