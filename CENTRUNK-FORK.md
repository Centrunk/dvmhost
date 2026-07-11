# Centrunk fork of DVMProject/dvmhost

This is a **fork** of [DVMProject/dvmhost](https://github.com/DVMProject/dvmhost),
maintained by [Centrunk](https://github.com/Centrunk) for the myCTRS project.

## History

This fork originally carried a small source patch to SysView
(`src/sysview/SysViewMain.cpp`) so the myCTRS admin "live FNE activity" screen
could consume structured `call_start`/`call_end` events over SysView's existing
WebSocket (`HostWS`) — upstream only logged the voice call lifecycle via
`LogInfoEx()`.

**Upstream `r05a06_dev` has since added the same capability natively**
(`emitCallStartEndEvent()` in `SysViewMain.cpp`), wired into all 4 call modes
(P25, DMR, NXDN, analog) rather than just the 2 this fork patched, and adds a
`streamId` field the fork's version lacked. The only thing upstream's version
drops that the fork's had was `sysId`/`netId` on P25 events — confirmed unused
anywhere in the myCTRS app (stored on `FneCallEvent` but never read).

As of 2026-07-15 this fork carries **no source patch at all** — it tracks
`r05a06_dev` directly with zero diff in `src/`. Rebasing is now trivial.

## What this fork actually is now

Packaging only: a headless build + container image for SysView, which upstream
doesn't ship pre-built.

- `Dockerfile.sysview` — builds SysView **with** the TUI (`ENABLE_TUI_SUPPORT=on`
  is required for the `sysview` target to exist at all — turning it off drops the
  target), runs it **headless** via `-ws -f` (websocket mode skips the FinalCut
  TUI, which needs a TTY; foreground keeps it PID 1 for the container), as a
  **non-root** user (uid 10001).
- Image: `harbor.tatrs.org/myctrs/sysview:0.1.0`, consumed by the
  `myctrs-fne-monitor` pod (see `myctrs` repo `CLAUDE.md` / `k8s/fne-monitor/`).

## Base

- **Upstream:** `DVMProject/dvmhost`, branch `r05a06_dev` (tracked directly, not
  a pinned commit — no source delta to keep stable against).
- **Branch:** `centrunk/sysview-netevent`

## Rebasing onto a newer upstream

```
git fetch upstream && git rebase upstream/r05a06_dev
```

No conflicts expected — the fork only adds `Dockerfile.sysview` and this file,
neither of which upstream touches.
