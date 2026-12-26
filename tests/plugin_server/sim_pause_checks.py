#!/usr/bin/env python3
"""Direct API Tick/pause/resume verification for a live dedicated server.

The dedicated server console executes a small Lua query against TheSim/TheNet;
the Python side measures the wall-clock hold externally and compares the tick
values returned by the API.
"""

from __future__ import annotations

import re
import time
from typing import Callable

STATE_RE_TEMPLATE = (
    r"\[lg_probe\] TOKEN LG_STATE tag={tag} tick=(-?[0-9]+(?:\.[0-9]+)?) "
    r"paused=(true|false) api_ok=(true|false)"
)
PAUSE_RE_TEMPLATE = (
    r"\[lg_probe\] TOKEN LG_PAUSE_SET value={value} ok=(true|false)"
)

_state_seq = 0


def _next_tag(prefix: str) -> str:
    global _state_seq
    _state_seq += 1
    return f"{prefix}{_state_seq}"


def _wait_regex(server, pattern: str, timeout: float) -> re.Match | None:
    compiled = re.compile(pattern)
    deadline = time.monotonic() + timeout
    while True:
        server.logs.poll_files()
        match = None
        for candidate in compiled.finditer(server.logs.joined()):
            match = candidate
        if match is not None:
            return match
        if not server.alive():
            server.logs.poll_files()
            for candidate in re.finditer(pattern, server.logs.joined()):
                match = candidate
            return match
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def query_state(server, prefix: str = "state", timeout: float = 10.0) -> dict | None:
    tag = _next_tag(prefix)
    code = (
        'do local sim=rawget(_G,"TheSim"); local net=rawget(_G,"TheNet"); '
        "local paused=false; local ok=pcall(function() paused=net:IsServerPaused() and true or false end); "
        "local tick=-1; if sim then tick=sim:GetTick() end; "
        f'print("[lg_probe] TOKEN LG_STATE tag={tag} tick=" .. tostring(tick) .. '
        '" paused=" .. tostring(paused) .. " api_ok=" .. tostring(ok)) end'
    )
    server.send_lua(code)
    match = _wait_regex(server, STATE_RE_TEMPLATE.format(tag=re.escape(tag)), timeout)
    if match is None:
        return None
    tick_value = float(match.group(1))
    return {
        "tag": tag,
        "tick": int(tick_value) if tick_value.is_integer() else tick_value,
        "paused": match.group(2) == "true",
        "api_ok": match.group(3) == "true",
    }


def _wait_paused(server, expected: bool, prefix: str, timeout: float) -> dict | None:
    deadline = time.monotonic() + timeout
    last = None
    while True:
        remaining = max(0.1, deadline - time.monotonic())
        state = query_state(server, prefix, min(timeout, remaining))
        if state is not None:
            last = state
            if state["api_ok"] and state["paused"] == expected:
                return state
        if time.monotonic() >= deadline:
            return last


def set_paused(server, paused: bool, timeout: float = 10.0) -> tuple[bool, str]:
    value = "true" if paused else "false"
    token = "LG_SIM_PAUSED" if paused else "LG_SIM_RESUMED"
    code = (
        'do local net=rawget(_G,"TheNet"); '
        f"local ok,err=pcall(function() net:SetServerPaused({value}) end); "
        f'print("[lg_probe] TOKEN LG_PAUSE_SET value={value} ok=" .. tostring(ok) .. '
        '" err=" .. tostring(err)) '
        f'if ok then print("[lg_probe] TOKEN {token} value={value}") end end'
    )
    server.send_lua(code)
    match = _wait_regex(server, PAUSE_RE_TEMPLATE.format(value=value), timeout)
    if match is None:
        return False, "timeout waiting for LG_PAUSE_SET"
    return match.group(1) == "true", ""


def verify_tick_pause_cycle(
    server,
    *,
    hold_seconds: float,
    tick_window: float,
    timeout: float = 10.0,
    log: Callable[[str], None] = print,
) -> list[str]:
    """Verify: Tick advances -> pause freezes Tick and stays stable -> resume advances.

    External timing is measured with time.monotonic() on the test process; the
    Tick values come directly from TheSim:GetTick() through the server console.
    """
    errors: list[str] = []

    def fail(message: str) -> None:
        errors.append(message)
        log(f"[lg] FAIL: {message}")

    pre_a = query_state(server, "pre", timeout)
    if pre_a is None:
        fail("pre-pause Tick query timed out")
        return errors
    if not pre_a["api_ok"]:
        fail("pre-pause API query failed (api_ok=false)")
        return errors
    if pre_a["paused"]:
        fail("server was already paused before the pre-pause progress check")
        return errors
    t0 = time.monotonic()
    time.sleep(tick_window)
    pre_b = query_state(server, "pre", timeout)
    elapsed_advance = time.monotonic() - t0
    if pre_b is None:
        fail("pre-pause second Tick query timed out")
        return errors
    if elapsed_advance + 0.05 < tick_window:
        fail(f"external pre-pause window too short: {elapsed_advance:.2f}s < {tick_window:.2f}s")
    if not pre_b["api_ok"] or pre_b["paused"]:
        fail("pre-pause state invalid or paused on second sample")
    if pre_b["tick"] <= pre_a["tick"]:
        fail(f"simulation Tick did not advance before pause: {pre_a['tick']} -> {pre_b['tick']}")
    log(f"[lg] Tick advance ok: {pre_a['tick']} -> {pre_b['tick']} in {elapsed_advance:.2f}s external")

    ok, err = set_paused(server, True, timeout)
    if not ok:
        fail(f"SetServerPaused(true) failed: {err}")
    paused_a = _wait_paused(server, True, "pause", timeout)
    if paused_a is None:
        fail("paused Tick query timed out")
        return errors
    if not paused_a["api_ok"] or not paused_a["paused"]:
        fail(f"IsServerPaused() did not report true after pause: {paused_a}")
    frozen_tick = paused_a["tick"]
    pause_started = time.monotonic()

    time.sleep(hold_seconds / 2.0)
    paused_mid = query_state(server, "hold", timeout)
    remaining = hold_seconds - (time.monotonic() - pause_started)
    if remaining > 0:
        time.sleep(remaining)
    paused_end = query_state(server, "hold", timeout)
    elapsed_hold = time.monotonic() - pause_started
    if elapsed_hold + 0.05 < hold_seconds:
        fail(f"external pause hold too short: {elapsed_hold:.2f}s < {hold_seconds:.2f}s")
    for label, sample in (("mid", paused_mid), ("end", paused_end)):
        if sample is None:
            fail(f"paused {label} Tick query timed out")
            continue
        if not sample["api_ok"] or not sample["paused"]:
            fail(f"pause did not stay stable at {label} sample: {sample}")
        if sample["tick"] != frozen_tick:
            fail(f"simulation Tick changed while paused ({label}): {frozen_tick} -> {sample['tick']}")
    log(f"[lg] pause stable ok: Tick={frozen_tick} for {elapsed_hold:.2f}s external")

    ok, err = set_paused(server, False, timeout)
    if not ok:
        fail(f"SetServerPaused(false) failed: {err}")
    resumed_a = _wait_paused(server, False, "resume", timeout)
    if resumed_a is None:
        fail("resumed Tick query timed out")
        return errors
    if not resumed_a["api_ok"] or resumed_a["paused"]:
        fail(f"IsServerPaused() did not report false after resume: {resumed_a}")
    r0 = time.monotonic()
    time.sleep(tick_window)
    resumed_b = query_state(server, "resume", timeout)
    elapsed_resume = time.monotonic() - r0
    if resumed_b is None:
        fail("resumed second Tick query timed out")
        return errors
    if elapsed_resume + 0.05 < tick_window:
        fail(f"external resume window too short: {elapsed_resume:.2f}s < {tick_window:.2f}s")
    if not resumed_b["api_ok"] or resumed_b["paused"]:
        fail("resume state invalid or still paused on second sample")
    if resumed_b["tick"] <= resumed_a["tick"]:
        fail(f"simulation Tick did not resume advancing: {resumed_a['tick']} -> {resumed_b['tick']}")
    log(f"[lg] Tick resume ok: {resumed_a['tick']} -> {resumed_b['tick']} in {elapsed_resume:.2f}s external")
    return errors
