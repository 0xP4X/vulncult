#!/usr/bin/env python
"""Test performance tracking"""
import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "server.settings")

import django
django.setup()

from scanner.performance import get_performance_stats, reset_performance_stats
from scanner.orchestrator_optimized import run_verification_optimized

reset_performance_stats()

result = run_verification_optimized(
    'http://127.0.0.1:9999/',
    path='/',
    authorized=True,
    authorization_reference='test-attestation',
    scope='loopback',
    profile='full',
    modules=['headers'],
)

stats = get_performance_stats()
print('=== Performance Stats ===')
print(f'Scans: {stats["scans"]["total"]}')
print(f'Avg duration: {stats["scans"]["avg_ms"]:.1f}ms')
print(f'P50: {stats["scans"]["p50_ms"]}ms')
print(f'Cache hit rate: {stats["cache"]["hit_rate"]:.2%}')
print(f'Checks: {stats["checks"]}')