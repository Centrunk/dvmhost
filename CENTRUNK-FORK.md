# Centrunk fork of DVMProject/dvmhost

This is a **fork** of [DVMProject/dvmhost](https://github.com/DVMProject/dvmhost),
maintained by [Centrunk](https://github.com/Centrunk) for the myCTRS project.

## What this fork is

A headless build + container image for SysView (upstream doesn't ship one),
plus **one small source patch** to SysView.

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

## Source patch: P25 call flags on call_start / call_end

`src/sysview/SysViewMain.cpp`, `p25VoiceFlags()`. Upstream's P25 `call_start` /
`call_end` WebSocket events carry no emergency or encryption state, and the
TSBK grant events that do carry `emerg`/`encry` come from the grant-demand path,
which builds them from a blank TSBK (always false). The patch decodes the flags
from the voice frames themselves and adds them to both events:

- `emergency`, `encrypted` — LDU1 link control service options (0x80 / 0x40)
- `algId` — DVM header byte 181 on the call's first frame (`HDU_VALID`), or the
  LDU2 algorithm ID; anything but `0x80` (unencrypted) also sets `encrypted`
- `group` — LDU1 LCO: `true` for group voice (0x00), `false` for unit-to-unit
  (0x03), absent otherwise

`call_start` carries what the first frame showed; `call_end` carries the flags
OR-ed over the whole call (late entry, emergency raised mid-call, LDU2 crypto).
The fields are only sent when at least one LDU frame decoded, so a consumer can
tell "clear" from "unknown". Consumed by myCTRS `fne_monitor_service`.

## Base

- **Upstream:** `DVMProject/dvmhost`, branch `master` (R06A00 release plus the
  maintenance fixes ported to it). SysView logs into the production FNE as a
  peer, so the two must speak the same protocol version — `master` is the
  release line the FNE runs.
- **Branch:** `master` of this fork. Upstream squash-merges the dev branch into
  `master`, so keep the fork's commits on top of upstream `master`.

## Keeping it current

```
git fetch origin && git rebase origin/master
git push --force-with-lease centrunk HEAD:master
```

The packaging files (`Dockerfile.sysview`, `.woodpecker.yaml`, this file) never
conflict; the `SysViewMain.cpp` patch may need a hand-merge if upstream changes
the P25 call-status block. Then bump the tag in the talos manifest and check the
FNE's `/peer/query` reports the monitor peer with `peerClass` SysView.
