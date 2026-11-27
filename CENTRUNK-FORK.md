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
- `.woodpecker.yaml` — every push to this branch builds the image in-cluster
  (kaniko) and publishes `harbor.tatrs.org/myctrs/sysview:<short sha>`. Nothing
  deploys it: the tag is pinned in the talos repo
  (`manifests/myctrs/base/fne-monitor.yaml`) and bumped deliberately. The image
  is consumed by the `myctrs-fne-monitor` pod.

## Base

- **Upstream:** `DVMProject/dvmhost`, branch `r05a06_dev`, **pinned to the
  commit the production FNE was built from** (currently `2b63866f`, FNE
  R06A00). SysView logs into that FNE as a peer, so the two must speak the same
  protocol version.
- **Branch:** `master` (replaces `centrunk/sysview-netevent`,
  which was based on R05A04 and still sent the deprecated `externalPeer` flag,
  so the FNE classed the monitor as a neighbor FNE instead of SysView).

## Keeping it current

Whenever the FNE image is bumped, rebase onto the FNE's build commit and push:

```
git fetch origin && git rebase <fne build commit>
git push --force-with-lease centrunk HEAD:master
```

No conflicts expected: the fork only adds `Dockerfile.sysview`,
`.woodpecker.yaml` and this file, none of which upstream touches. Then bump the
tag in the talos manifest and check the FNE's `/peer/query` reports the monitor
peer with `peerClass` SysView.
