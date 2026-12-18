"""Shifts time.time and time.monotonic by an offset the survey can advance."""

import time

_offset = 0.0
_real_time, _real_monotonic = time.time, time.monotonic


def install():
    time.time = lambda: _real_time() + _offset
    time.monotonic = lambda: _real_monotonic() + _offset


def advance(seconds):
    global _offset
    _offset += seconds
