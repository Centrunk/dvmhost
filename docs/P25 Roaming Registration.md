# P25 Roaming Registration

This note describes how `dvmhost` registers P25 subscriber units (SUs) homed to another
system, in the site's WACN or in another WACN, and how linked DVM FNEs authorize, track and deregister those
SUs between their home and serving systems (TIA-102.BACA-B Home and Serving RFSS roles carried
over DVM FNE messages).

## Identity model

A P25 SU is identified by its SUID: WACN ID, System ID, and 24-bit Unit ID. A roaming SU
registers with its Home System identity (TIA-102.AABD-B 6.4.1). The registering site assigns
a locally significant Working Unit ID (WUID):

- A Home SU (same WACN ID and System ID as the site) uses its Unit ID as its WUID.
- A roaming SU (a different WACN ID, System ID, or both) receives a WUID from the configured
  roaming pool (TIA-102.AABD-B 6.2). When the FNE has a system WUID pool (see "System WUIDs"
  below) the FNE chooses that WUID for every site of the system; otherwise each site chooses
  from its own pool.
- An SU of another WACN is served exactly like a roaming SU of the site's WACN. Only the forms that
  name the SU's or group's WACN change: the Unit Registration Response to an SU whose WACN ID differs
  from the site's is always the extended format (TIA-102.AABC-E 6.2.21.2), which carries its WACN ID
  and System ID; the abbreviated format (6.2.21.1) is used only when the WACN IDs match. The other
  responses already choose their form by home system (6.2.1, 6.2.6, 6.2.8, 6.2.22) and need no change.
- An SU, group or system whose WACN ID lies in BEE00 - BEEFF is never admitted, served, routed or
  listed, whatever the configuration (see the WACN restrictions in `AGENTS.md`): the host denies the
  registration (REG_DENY, extended format) and refuses the group affiliation (REFUSED) at once, and the
  FNE answers such a Serving Registration `MME_SU_REG_DISALLOWED` (`MME_SG_REG_DISALLOWED` for a group),
  drops any other request naming it and never routes toward it.

## Configuration (`protocols.p25`)

| Key | Default | Meaning |
| --- | --- | --- |
| `allowRoaming` | `false` | Allow SUs homed to other systems, in this WACN or another, to register. |
| `roamingSysIds` | `[]` | Home systems permitted to roam here: hex strings `SYSID` (a system of this WACN) or `WACN.SYSID` (a system of any WACN); empty permits any other system of any WACN except BEE00 - BEEFF. |
| `roamingWuidStart` | `0` | First WUID of the roaming pool (decimal, inclusive). |
| `roamingWuidEnd` | `0` | Last WUID of the roaming pool (decimal, inclusive). |
| `roamingAllowUnverified` | `false` | When the home system cannot be reached (timeout, no route, an FNE link without P25 roaming, a lost FNE link, or no network), admit the SU with REG_FAIL and a local WUID instead of REG_DENY. The FNE holds no registration for such an SU, so it grants it no channel and carries none of its voice (see "Group voice"). |
| `roamingGroupMap` | `[]` | Groups homed in other systems that are served on a local talkgroup: a list of `WACN.SYSID.GROUPID=TGID` entries (group home WACN ID, System ID and Group ID in hexadecimal; local talkgroup in decimal, 1 - 65534; a WACN ID in BEE00 - BEEFF is invalid). An invalid list is ignored whole. Used only with `allowRoaming`. |
| `roamingStrictGroups` | `false` | Refuse an extended Group Affiliation Request for a group that is neither homed in this system nor in `roamingGroupMap`. When `false` such a request affiliates the same-numbered local talkgroup. Used only with `allowRoaming`. |
| `roamingHomeTimeout` | `5000` | Milliseconds to wait for the home system's Serving Registration response (an engineering choice; the standards define no SU wait time). `0` is replaced by the default with a warning. |

The pool must satisfy `0 < roamingWuidStart <= roamingWuidEnd` and lie below the reserved
special WUIDs. `roamingSysIds` must be a YAML list; an absent key, an empty value, or `[]` means an empty
list (a single scalar such as `roamingSysIds: 2A5` is rejected rather than read as "any System
ID", and the error is logged only when `allowRoaming` is enabled), and every entry must be a clean hexadecimal
12-bit System ID (an optional `0x` prefix is accepted; signs, whitespace, and trailing characters
are not), optionally preceded by a 1 - 5 digit hexadecimal WACN ID and a dot (`BB801.2A5`). A System ID of
`$000`, the site's own system (a bare System ID equal to the site's, or the site's WACN ID and System ID),
and a WACN ID of `0` or in BEE00 - BEEFF are invalid. A bare System ID names a system of the site's WACN.
Any error is logged and roaming stays disabled. A warning is logged if RID ACL entries fall
inside the pool; pool WUIDs must never be assigned to home radios, and a home SU whose Unit ID
lies inside the pool is refused.

## FNE system identity (`system`)

| Key | Default | Meaning |
| --- | --- | --- |
| `systemIdentityEnforcement` | `false` | Enforce this system's P25 identity on hosts at login. While `false`, `p25NetId` and `p25SysId` are ignored. Restart required. |
| `p25NetId` | unset (example: `0`) | This system's WACN ID (hexadecimal, 1 - FFFFF). Required while enforcement is on. |
| `p25SysId` | unset (example: `0`) | This system's System ID (hexadecimal, 0 - FFF). `0` or unset accepts hosts with any System ID in the WACN and disables roaming. |
| `p25RoamingExpires` | `18000` | Seconds a home registration, or a group registration this system grants as group home, lasts. Must be greater than 14400 while roaming is available. |
| `p25RoamingGroupSystems` | absent | Other systems allowed to register this system's talkgroups (see [Group mobility between FNEs](#group-mobility-between-fnes)). Absent allows none. Read only while roaming is available; a malformed entry stops the FNE from starting. |
| `p25RoamingPeerSystems` | absent | FNE links pinned to the one other system each may claim: a list of `peerId` (decimal) with `netId` and `sysId` (hexadecimal), an optional `upstream` (`true` when `peerId` is this FNE's own peer ID on an upstream connection in `peers`, default `false`, a downstream peer) and an optional `behind` list of `netId` and `sysId` naming the other systems reachable through that link (see [FNE system identity](#fne-system-identity-system)). A pinned peer claiming another system, or an unpinned peer claiming a pinned system, logs in without roaming (1 byte RPTC ACK) and one warning names the peer and the system it claimed (for a pinned peer also the system it is pinned to); an upstream master is held to its entry the same way. Absent pins nothing and lists nothing behind any link. Read only while roaming is available; a malformed entry, a WACN ID in BEE00 - BEEFF (pinned or behind), this system's own identity (pinned or behind), a peer ID listed twice in one direction or a system listed twice behind one link stops the FNE from starting. |
| `p25RoamingUnitCall` | `0` | Unit-to-unit permission (u-ucall) stated for this system's roaming SUs: `0` none, `1` receive, `2` initiate, `3` both. Another value stops the FNE from starting. |
| `p25RoamingUnitSecure` | `false` | This system's roaming SUs can take protected unit-to-unit calls (u-sec). |
| `p25RoamingGroupCall` | `3` | Group call permission (u-gcall) stated for this system's roaming SUs: `0` none, `1` non-emergency only, `2` emergency only, `3` both. Another value stops the FNE from starting. |
| `p25RoamingCallIdleTimeout` | `40` | Seconds a roaming unit-to-unit call or group call segment is kept with nothing heard for it where another system owns its teardown. `40` - `4294967`; another value stops the FNE from starting. |
| `p25RoamingInhibitSystems` | absent | Other systems allowed to inhibit, uninhibit, detach, regroup individually (and cancel) and monitor this system's SUs (not radio check): a list of `netId` and `sysId` (hexadecimal) (see [Radio inhibit and uninhibit between systems](#radio-inhibit-and-uninhibit-between-systems)). Absent refuses every other system for those functions. An entry naming this system is accepted and has no effect. Read only while roaming is available; a malformed entry, a WACN ID or System ID of 0 or out of range, a WACN ID in BEE00 - BEEFF or a system listed twice stops the FNE from starting. |
| `p25RoamingOperatorPeers` | absent | Peer IDs (decimal) of this system's site hosts allowed to send an operator's radio inhibit or uninhibit of a roaming SU to the SU's home (see [Operator inhibit and uninhibit of a roamer](#operator-inhibit-and-uninhibit-of-a-roamer)). Absent or empty refuses every such request. Read only while roaming is available; an entry that is not a peer ID of 1 - 999999999 or a peer listed twice stops the FNE from starting. |
| `p25RoamingConfirmedGroups` | absent | Talkgroups of this system whose calls between systems are confirmed, each a map of `talkgroup` (decimal 1 - 65535) and `setupTime` (g-ccsetupT in tenths of a second, decimal 1 - 32767; 32767 waits without limit). The group home sends the value in the group service profile it gives a serving registration (see [Confirmed group calls](#confirmed-group-calls)). Absent, or a talkgroup not listed, is setup time 0: unconfirmed, as before. Read only while roaming is available; a malformed entry or a talkgroup listed twice stops the FNE from starting. |
| `p25RoamingStateFile` | absent | Path of the home state file that keeps this system's home location records and radio inhibit records across an FNE restart (see [Home state file](#home-state-file)). Absent or empty keeps them in memory only, as before. Read only while roaming is available. Restart required. |
| `p25RoamingIssiGatewaySystems` | absent | Remote ISSI systems this system's ISSI gateways may serve, each a `netId` and `sysId` (hexadecimal, outside BEE00 - BEEFF, not this system, listed once, at most 64, and not pinned to or behind an FNE link in `p25RoamingPeerSystems`). An ISSI gateway is a peer marked as one in the peer list; it is admitted only if every remote system it lists at login is listed here. Absent admits no gateway. A malformed entry stops the FNE. Read only while roaming is available. Restart required. |
| `p25RoamingIssiGatewayGuardTime` | `10` | Seconds, after the active ISSI gateway's peer timeout, before a standby gateway is made active, so that two gateways never serve at once. 1 - 300; another value stops the FNE. Read only while roaming is available. Restart required. |

The three keys give three modes:

| `systemIdentityEnforcement` | `p25NetId` | `p25SysId` | Host login check | P25 roaming |
| --- | --- | --- | --- | --- |
| `false` | ignored | ignored | none | not available |
| `true` | set | `0` or unset | WACN ID must match | not available |
| `true` | set | set | WACN ID and System ID must match | available |

With enforcement off the FNE has no P25 identity and behaves as it did before roaming; identity keys
left set are ignored and a warning is logged at startup (both absent, or `0` as in
`fne-config.example.yml`, is silent). With enforcement on, a configuration error stops the FNE from
starting: a missing, zero, malformed or out-of-range `p25NetId`, a malformed or out-of-range
`p25SysId`, or, when a System ID is set, a `p25RoamingExpires` of 14400 or less. A WACN ID in
BEE00 - BEEFF stops the FNE from starting whatever the other keys hold, enforcement included;
this protection must never be disabled (see the WACN restrictions in `AGENTS.md`). While enforcement
is on, the same range is refused from peers: a host or downstream FNE that offers a WACN ID in
BEE00 - BEEFF at login is rejected (RPTC NAK).

Exactly one FNE per system (WACN ID + System ID) may enable roaming by setting both `p25NetId` and
`p25SysId`: that FNE is the system's home, because each SU has exactly one Home RFSS found from its
WACN ID and System ID (TIA-102.BACA-B 2.1.3.1.1). Downstream FNEs of the same system must not set the
same pair. A downstream FNE that offers this FNE's own identity at login, or an upstream master that
answers with it, is logged as a warning naming the peer and the link is treated as not roaming
capable.

The identity another system's FNE offers is its own claim, so a system is held by the first link that is
up and claims it: another link claiming the same system logs in without roaming (1 byte RPTC ACK, one
warning naming both links) until the holder goes down, while the same peer logging in again replaces its
own claim. `p25RoamingPeerSystems` pins a downstream peer (or, with `upstream: true`, an upstream
connection) to one system, and a pinned system to its link. A refused link, downstream or upstream,
carries no roaming content in either direction: no ROAMING message, SUID announcement or party named by
home identity is taken from it or sent on it (see
[TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md) for the message bindings that
hold across transit FNEs).

A message from another FNE that names a serving system (a unit or group Serving Registration or
Deregistration, a group call setup toward the group home, a Group SD interest registration or
deregistration) or that speaks for a home or a calling serving system (a unit call setup, a supplementary
data request) is taken only when that system is the one the link it arrived on presented at login, or one
listed under `behind` in the link's `p25RoamingPeerSystems` entry. A downstream peer's system is known
from its RPTC login (and checked against its pin), an upstream master's from its RPTC ACK; until the link
is recorded as roaming capable it speaks for no system, and a link never speaks for this system.
Otherwise the message is refused before anything is recorded, relayed or deregistered: a registration is
answered `MME_SU_REG_DISALLOWED` (`MME_SG_REG_DISALLOWED` for a group, `MME_OBJECT_REG_DISALLOWED` for
Group SD interest), a deregistration `MME_OBJ_NOT_REG_AT_SERV`, a unit call setup `GEN_PROC_UNSUPPORTED`,
a group call setup `VCE_SG_NOT_REG`, a supplementary data request by the role it asks for (see "Roles,
checks and timers" under supplementary data), with one warning per peer at a time naming the peer, the
claimed system and the link's system. So a neighbour cannot register one of this system's units as served
by a third system, take the unit from where it is, have its calls routed to itself, or send supplementary
data in another system's name. Two directly linked systems need no configuration.

Registrations travel directly from the serving system to the home in the standard; DVM also lets them
cross a chain of FNEs. Every FNE in the chain applies the rule to the link a message arrives on, so each
hop whose inbound link is not the serving system's own needs that system under `behind`. For systems A,
B and C linked A - B - C, A lists C behind its link to B, C lists A behind its link to B, and B lists
nothing (both its neighbours are direct); the same entries cover call setups, supplementary data and
Group SD interest relayed through B. Listing the link's own system under `behind` changes nothing;
a system may be listed behind several links (redundant paths). A system listed behind a link can still
be named by that link's neighbour for any of this system's authorized units, so list only systems the
neighbour actually relays. It is local policy, which the standard permits (a home may refuse any
registration it has not authorized), not a standard mechanism.

The rule also binds the RFSS ID where the link can truthfully carry only one. A site host is one RFSS of
this system and logs in with the RFSS ID of its own configuration (`rfssConfig` RFSS ID, offered in the
RPTC `p25Roaming` object), which it puts in every roaming message it originates. Its FNE takes a unit
Serving Registration or Deregistration from it only when the serving RFSS carries that RFSS ID, a unit
call setup only when the origin does, and a supplementary data request only when the SD tag does;
otherwise the registration is answered `MME_SU_REG_DISALLOWED`, the deregistration
`MME_OBJ_NOT_REG_AT_SERV`, the setup `GEN_PROC_UNSUPPORTED` and the request is dropped, exactly as for a
host naming another system, with the same single warning naming the RFSS and the RFSS ID the link logged
in with. So a site host cannot register a roamer, deregister one, set up a unit call or tag supplementary
data as another site of this system, or as the system's group serving function (RFSS ID 0, which no host
can be): the call key (calling serving RFSS and call ID) and the SD tag, which identify and de-duplicate
requests at every FNE, stay the site's own, as does the serving RFSS a home records. A host's other roaming messages (group affiliation
reports, WUID queries, RF status) carry no RFSS ID, and none carries a Site ID, so nothing more is bound.
Another system's FNE fronts every RFSS of its system, each of which may have its own RFSS ID, plus the
group serving function, and relays for the systems behind it, so on an FNE link only the WACN ID and
System ID are bound: it may name any RFSS ID of a system it may speak for. Every record, call key and tag
it can create that way lies within that system's own identity, for which the neighbour is already
trusted, so a list of RFSS IDs per link would close nothing and is not offered.

While enforcement is on, a host that offers a `rfssConfig` WACN ID different from `p25NetId`, or a
System ID different from a non-zero `p25SysId`, is rejected at login (RPTC NAK, logged as an identity
mismatch). A host with P25 enabled and a P25 control channel (`protocols.p25.control.enable: true`)
always offers its identity (`p25Roaming` in the RPTC configuration), because the control channel
broadcasts that WACN ID and System ID over the air. With `protocols.p25.allowRoaming: true` and a valid
roaming configuration the offer also negotiates roaming; otherwise the object carries
`"roaming": false`, so the host is identity-checked but its link never carries roaming messages. A host
without a P25 control channel (conventional, DVRS or voice channel) offers its identity only with
`allowRoaming: true` and a valid roaming configuration, including a valid WUID pool; it then negotiates
roaming and is identity-checked like a control channel host. A host that offers none (P25 disabled, no
control channel and `allowRoaming` off or invalid, or an older build) is never identity-checked and can
share the FNE unchanged, but takes no part in roaming. A downstream neighbor FNE is exempt from the mismatch check because it
has an identity of its own; the neighbor decision uses the same peer class precedence (`peerClass`
over the legacy `externalPeer`) as the peer class the FNE stores for the connection. A downstream FNE
offers its own `p25NetId` and `p25SysId`, and an FNE with roaming available offers its identity to its upstream
master. The master answers in the RPTC ACK. A link carries roaming messages only when both ends
advertised roaming; a link that did not negotiate it behaves exactly as before and stays silent in
the roaming log.

## ISSI gateway FNE (`issi`)

An FNE that serves as one of its system's ISSI gateways is configured in its own top-level `issi`
section. It is a separate FNE, peered to its system's home FNE through one `peers` entry.

| Key | Default | Meaning |
| --- | --- | --- |
| `enable` | `false` | Serve as an ISSI gateway. Requires roaming in the gateway's own `system` section, with `p25NetId` and `p25SysId` set to the home FNE's identity; the FNE will not start otherwise. Restart required. |
| `homePeerId` | `0` (example: `9000990`) | `peerId` of the enabled `peers` entry that connects this FNE to its home FNE (1 - 999999999). Only that link offers the gateway; the FNE will not start without it. Restart required. |
| `systems` | absent | Remote ISSI systems served, each a `netId` and `sysId` (hexadecimal, outside BEE00 - BEEFF, not this system, listed once, 1 - 64 entries). Required while `enable` is `true`; an absent, empty or malformed list stops the FNE. Restart required. |

On the home link the gateway offers its system identity with an `isgw` object listing `systems`. The
home FNE admits it to the gateway set only when its peer list marks the gateway as one, with a
priority, and every system it lists is in the home's `p25RoamingIssiGatewaySystems`; the RPTC ACK then
answers roaming capable with `CONFIG_ACK_ISGW` set. A refused gateway gets the 1-byte ACK and logs that
it was refused. The home link is never a roaming link of the gateway FNE itself. A gateway serves no
sites of its own.

## ISSI gateway set

A system reaches other systems over ISSI through a set of up to four ISSI gateways. Each gateway is a
separate FNE, configured as above and peered downstream to the system's home FNE, and each presents the
home's system identity. The set serves every remote ISSI system its gateways list; exactly one gateway
of the set is active at a time and the others stand by. The home FNE decides which, and it alone holds
the system's home records: a gateway holds none and speaks for the system only through the home.

**Peer list.** The home's peer list marks each gateway with two columns after Allow Unit-to-Unit: ISSI
Gateway (`1`) and ISSI Gateway Priority, `1` (most preferred) to `4`. A peer marked as a gateway without
a priority of 1 - 4 is not loaded as one. The REST peer list endpoints (`issiGateway`,
`issiGatewayPriority`; see TN.1100) and the peer list editor (`peered`) show and set both columns.

**Admission.** A gateway joins the set at login when the peer list marks it, every remote system it
lists is in the home's `p25RoamingIssiGatewaySystems`, and fewer than four gateways are already
admitted. Otherwise its link logs in without roaming and the home logs the reason. A gateway that logs
in again is first removed and then admitted afresh, and a gateway leaves the set when its link closes or
times out. The link of an admitted gateway carries only the gateway's role, status and envelope messages
(TN.1000, sub-functions 0x20, 0x22 and 0x24); it is not a roaming link of either FNE.

**Election.** The home makes the most preferred ready gateway active: the lowest priority number, then
the lowest peer ID. The election does not preempt: an active gateway keeps the role when a more
preferred one logs in or becomes ready, until it leaves, reports that it is not ready, declines the role
or an operator forces a switch. Every change of the active gateway, including to none, advances a 32-bit
election epoch, which starts at 1 when the home starts and skips 0. The home sends each gateway its role
and the current epoch, and repeats it every second (`ROAM_ISSI_GATEWAY_ROLE_RETRY_MS`) until the
gateway's status reports holding that role at that epoch. A gateway reports its status when the home
admits it, on every change and in answer to every role message. It takes the active role only while it
is ready; offered it otherwise, it holds standby at the new epoch, and the home passes it over until it
next reports ready. A gateway is ready while its `issi` configuration is enabled. The home treats a
gateway as active, and carries traffic through it, only once its status confirms the active role at the
current epoch.

**Failover guard.** A gateway that lost the active role may still be serving until it says otherwise, so
the home never makes another active while one might be:

- An active gateway that leaves (its link closes or times out) cannot report standby: the next election
  waits `p25RoamingIssiGatewayGuardTime` seconds from its removal.
- An active gateway that is still connected but loses the role (not ready, declined, or a forced switch)
  ends the wait as soon as it reports standby at the new epoch, and otherwise at the guard time.
- A standby gateway that claims the active role it was not given is logged and delays the next election
  the same way, until it reports standby or the guard time passes.

**Forced switch.** An operator can force a switch with `PUT /p25/roaming/isgw/switch` or `fne
roaming-isgw-switch [peerId]` in `dvmfnemgmt`. The active gateway loses the role at once under a new
epoch, and the named gateway, or with no peer ID the most preferred other ready gateway, is made active
under the guard rules above. A target that is not an admitted, ready gateway, or is already active, is
refused. Without another ready gateway the switch is refused and the active gateway keeps the role.
`GET /p25/roaming/isgw/gateways` and `show fne roaming-isgw` report the set, the epoch and the active
gateway.

**Remote systems at the home.** The home keeps one ISSI gateway link per remote system the admitted
gateways list. It is a link of its own kind (`issiGateway` in the REST location and served reports, `ISSI` in
`dvmfnemgmt`, link 2 in the home state file) and it does not belong to any one gateway: the gateway that carries a message is
resolved when the message is sent, as the confirmed active gateway, which must list the remote system.
Every ROAMING message toward the remote system is wrapped in an envelope at the current epoch. With no
confirmed active gateway the message is not sent; a request is still retransmitted under the usual
timers, so a retransmission after the next gateway is confirmed goes through it (see [Delivery: retransmission and resynchronization](#delivery-retransmission-and-resynchronization)).
An envelope from a gateway is taken only from the confirmed active gateway, only at the current epoch,
and only for a remote system it listed; the carried message is then handled as if it had arrived on that
remote system's link. The link stays up through a failover, so home and served records behind it
survive. When a new active gateway is confirmed, every link it serves is raised again, which sends the
registrations held toward each remote system again through the new gateway. A link goes down only when
no admitted gateway lists its remote system any longer. The links currently carry mobility and
supplementary data only: they negotiate no unit or group call control.

**At the gateway.** A gateway follows its home link by its login count: every login starts it on standby
at epoch 0, and losing the link makes it drop the active role at once. A role message of an older epoch
than the one it holds (in serial number order) changes nothing and is answered with its status. A
gateway sends an envelope to its home only while it holds the active role and is ready, at the epoch it
holds, and only for a remote system it serves; it accepts one from its home only at exactly the epoch it
holds and for a remote system it serves.

## Home authorization (Serving Registration)

1. The site runs the local checks above. Failures answer REG_DENY.
2. The site sends ACK_RSP_FNE (AIV=1/EX=1, addressed to the SUID) so the SU is covered while the home
   is asked. With `ackRequests` enabled it is sent with the request as for any SU; with `ackRequests`
   disabled a roamer that passes the local checks still receives it. The site then asks the home system
   through its FNE (`ROAM_SERVING_REG`, presence Confirmed). Retries while waiting get ACK_RSP_FNE only.
3. FNEs route the request by (WACN, System ID); an unknown system goes to the roaming-capable upstream
   master, and a request is never forwarded back out the link it arrived on. The home FNE checks its RID
   ACL: a unit not listed is answered `MME_SU_UNKNOWN`, a unit listed but disabled
   `MME_SU_REG_DISALLOWED` (not authorized, never radio inhibited). It then records where the SU is
   served, and answers with `expires`, access and the radio inhibit flag. The DVM home FNE always answers
   access full; it sets the radio inhibit flag only for a unit it has recorded radio inhibited (see "Checks and
   timers" under unit-to-unit calls). The host honors the other access values if a home returns them.
   The home then deregisters the
   previous serving system (Roamed) and any P25 registration on its own sites. A P25 registration stays
   with the host the unit registered through: the unit's calls through a voice channel of that site or
   through another site's host neither move it nor untag it. A DMR or NXDN radio with the same unit
   number, an untagged registration and a traffic-learned route stay in place.
4. The site answers on air. Every message driven by the home's outcome uses the standard MFID.
   - Success with access full or emergency only: REG_ACCEPT with a WUID. Inhibited radios are then
     inhibited by WUID with the extended `EXT_FNCT_CMD` (source: the FNE address of this system). Any
     other access value is treated as no access, and a response with an
     undefined access or flags value is rejected by the codec.
   - Success with access none, and every home failure code: REG_DENY.
   - FAILED: REG_DENY, or with `roamingAllowUnverified` REG_FAIL with a local WUID. A roamer the host
     already holds is not denied: it is re-accepted with its existing WUID and stored profile (the
     radio inhibit is applied again).
5. The site refreshes the registration at 80 % of `expires` (presence Not Confirmed), or with presence
   Confirmed when the SU registers again. A refresh the home rejects releases the roamer silently; a
   refresh that fails keeps the roamer and retries after RetryTime. A Not Confirmed refresh for an SU the
   home records at a different serving RFSS is answered `MME_MUST_CONFIRM_SU_PRESENCE` and the home keeps
   its record, so a site that missed a Home Deregistration releases the roamer instead of taking it back.
   When the SU registers on air (U_REG_REQ or LOC_REG_REQ) while a Not Confirmed refresh or link-up
   resynchronization is still waiting for its answer, that registration is a new registration trigger:
   the site sends a Serving Registration with presence Confirmed in a new transaction at once
   (BACA-B-2 5.5.1(1)(a)(i)) and stops retransmitting the Not Confirmed one. The radio is answered only
   from the Confirmed transaction's outcome; an answer to the superseded transaction, including its
   `MME_MUST_CONFIRM_SU_PRESENCE`, is dropped as stale. A refusal of the Confirmed request (including a
   must-confirm answer to it) still denies, and nothing is sent again. Further retries while the
   Confirmed request waits get ACK_RSP_FNE only, and an SU inside the RetryTime hold-off is not
   superseded. Without a roaming link the retry joins the pending request, which then fails.

An unreachable home produces no message on the wire: FAILED has no encoding. A host whose own FNE link
did not negotiate roaming, or has no network, completes as FAILED immediately. Otherwise, when the
FNE has no route toward the home (or the home never answers), the FNE sends nothing to a host and the
host's `roamingHomeTimeout` produces FAILED. A request relayed from another FNE that this FNE cannot send
on (no route toward the home, the only route is back over the arriving link, or the arriving link is past
its cap) is not answered either, unit or group: the unknown answers would tell the serving side that the
object has no home there and make it give the object up, while BACA-B-2 5.5.1(4) shows an unreachable
home only by a timeout, after which the serving side keeps what it holds and may retry. So a break
anywhere in a chain of FNEs gives FAILED for a unit (a held roamer is kept) and UNREACHABLE for a group,
the same as a break on the serving FNE's own link. After FAILED the site does not ask the home again for
that SU for 10 seconds (RetryTime); an SU retry inside that window gets the FAILED policy at once.

When an FNE link is lost, the host completes its pending Serving Registrations as FAILED and keeps
its registered roamers until their WUIDs expire. On the first clock pass that sees the link capable
again, after any observed link loss, the host resynchronizes every roamer it holds with the home
(presence Not Confirmed). A roamer whose registration failed less than RetryTime (10 seconds) before
is resynchronized when that hold-off lapses, not earlier (BACA-B-2 5.5 general requirement 11).

A roamer leaving (U_DE_REG_REQ, WUID expiry, or no answer to a Forced query) is reported to the home
(`ROAM_SERVING_DEREG`). A Home Deregistration releases the WUID: Roamed does so silently and
Non-Roamed (the home removed the SU from its RID ACL, checked every 5 seconds) also sends U_REG_CMD.
A Home Deregistration is answered success whether or not the serving side still holds the SU or group
(BACA 5.5.5); a Home Query for an SU or group it does not hold is still answered `MME_SU_UNKNOWN` or
`MME_SG_UNKNOWN`.

**Confirmed Home Query.** A DVM home never sends a Confirmed query; it sends only the Forced query
above. A serving site answers a Confirmed query it receives from another home (BACA 5.5.3(2)(b)(ii)):

- A unit the site does not hold is answered `MME_SU_UNKNOWN` at once.
- For a roamer it holds, the site airs a Radio Check to the roamer's WUID (extended `EXT_FNCT_CMD` from
  the FNE address of this system, TIA-102.AABD-B 13.2) and answers the query at once with the
  provisional `MME_PROCESSING_HOME_QUERY` (`$55`). The Radio Check is repeated once a second, five
  transmissions in all (Nmax, AABD Table 17-1), and the check ends 5 seconds after it started. A
  radio-inhibited roamer is checked the same way, since it still acknowledges a Radio Check (AABD
  13.3.2).
- The roamer's acknowledgement (abbreviated or extended `EXT_FNCT_RSP`), or any other request from it
  during the check, a registration included (AABD 13.2.2), answers the query `SUCCESS`, interested.
- With no response the site answers `MME_SU_UNKNOWN` and releases the roamer as if it were
  deregistered: its registration and WUID end and no Serving Deregistration is sent, because the answer
  itself tells the home (BACA 5.5.3(2)(b)(iv)(1)). The serving FNE and every transit FNE drop their
  record of the roamer when they relay that answer, and the serving FNE frees its system WUID.
- A site that cannot air the check (no WUID for the unit, or not a control channel) answers from the
  registration it holds (`SUCCESS`).

The check lasts the host transaction time (5 s), whatever `roamingHomeTimeout` is, so the final answer
reaches the home within the FNE transaction time (10 s); no timer changes. A second query for the same
roamer while its check runs waits on that check. A retransmission is answered from the kept answer
(the provisional one until the check ends, then the final one), so no copy starts a second Radio Check.
Every FNE on the path relays the provisional answer toward the home and keeps the transaction open for
the final answer; a home that receives a provisional answer to a query it sent keeps waiting within
its transaction time. The provisional answer is not kept for retransmissions at an FNE: a copy that
arrives while the transaction is open is sent on toward the site, which answers it again.
When a roamer moves between two serving RFSSs, the home sends the Roamed Home Deregistration to the
previous one; when both sit behind the same link, the FNE that relays the new registration (the
serving FNE, not the home) sends it instead, so the two messages cannot cross on one link. A home
unit that registers on one of the home's own sites causes the home to send a Roamed Home
Deregistration to its serving system. In the other direction, a home unit that registers at a
serving system is silently released from the home site where it was registered.

Only a P25 unit registration from a host fires that release. Radios of different protocols may
share a unit number, so the host tags each unit registration announcement with its protocol (an
optional fourth byte, see TN.1000). A registration that is untagged (sent by an older host), DMR,
NXDN or learned from traffic never releases a roamer. The bulk registration snapshot carries no
protocol and never releases one either. The reverse release, at a serving registration, removes
only a P25-tagged registration on a home site, never a DMR or NXDN holder of the same unit ID.

Compatibility: a home site that runs an older host sends untagged registrations, so it never
triggers the release. The registration at the serving system then ends when it expires or when
the serving site deregisters the unit.

The FNE records no unit route for registrations that arrive over an upstream link (upstream routing
is not yet supported); the registration itself is still authorized and tracked.

The route the home records for one of its own units served by another system is kept by full SUID
only. Bare Unit ID lookups ignore it: REST and subscriber operation targets (inhibit, check, page,
message), unit-to-unit availability and routing, and unknown-destination flooding treat the unit exactly
as before roaming, so a bare-ID command is never sent to the foreign system, where the same Unit ID may
belong to a different radio. A local registration of the unit replaces the roaming route with the normal
bare route. Such a unit is reached only through unit-to-unit call control and supplementary data, which
name it by SUID and are used when the other party is a roamer or a unit of another system; a call or
supplementary data between two own units never uses them, so an own unit cannot reach an own unit served
by another system.

The FNE REST API lists the home location table (`GET /p25/roaming/locations`) and served roamers
(`GET /p25/roaming/served`) and starts a Forced query (`PUT /p25/roaming/query`, body `netId`,
`sysId` and `unitId` as integers). Errors are reported as a JSON status 400 inside an HTTP 200
response, as for every FNE REST endpoint. A roamer is identified on the network only by its SUID; its
registration and group affiliations are announced with the SUID announcement messages. An
affiliation announced by another host takes the roamer over from the host it was registered behind:
that registration and its route end until the new host announces the registration.

## Delivery: retransmission and resynchronization

ROAMING messages travel over the FNE network without delivery acknowledgement, so a mobility request or
its answer can be lost. The mobility requests follow the request retransmission and timer rules of
TIA-102.BACA-B-2 5.5 (general requirements 1 and 11, Table 58 defaults).

| Timer | Value | Use |
| --- | --- | --- |
| T1 | 500 ms | First retransmission of an unanswered request |
| T2 | 4 s | Longest interval between retransmissions; the interval doubles from T1 up to T2 (not for a call setup, below) |
| Host transaction | 5 s (`roamingHomeTimeout`) | Host gives up; retransmissions at 0.5, 1.5 and 3.5 s |
| FNE transaction | 10 s | FNE gives up; retransmissions at 0.5, 1.5, 3.5 and 7.5 s |
| Answer hold | 32 s | A receiver answers a retransmission from its kept answer for this long |
| RetryTime | 10 s | No new attempt after a timeout for this long |
| Home Deregistration attempts | 3 | Each a full transaction; the next starts RetryTime after a timeout |
| Resynchronization pace | 8 per 100 ms | Registrations sent again per FNE clock after a link comes up |

**Retransmission.** These requests are retransmitted by the host or FNE that originated them until an
answer arrives or the transaction times out: unit Serving Registration and refresh, Serving
Deregistration, Home Deregistration (Roamed and Non-Roamed), Home Query (Forced and Normal), group
Serving Registration, group Serving Deregistration, group Home Deregistration and Group SD interest
registration and deregistration. A retransmission repeats the request byte for byte, transaction ID
and hop count included. The schedule runs on the existing host and FNE clocks; no thread or
configuration key is added. A Serving Deregistration that goes unanswered until the host timeout is
treated as answered (BACA 5.5.4(4)); a new registration of the same SU stops its retransmissions.

**Receivers.** A receiver keeps each answer it gives, per link and transaction, for 32 seconds. A
retransmission (the same bytes from the same link) is answered with the same bytes and changes
nothing: no second record change, Home Deregistration of a previous serving RFSS, relay, release on
air or U_REG_CMD. A transit FNE sends a retransmission of a request it still has open on along the
same route, unchanged, and answers one arriving after it relayed the answer from its kept answer. The
same transaction ID arriving from another link is still dropped. A link going down or coming up
again discards the answers kept for it.

**Home Deregistration.** A home or serving FNE that sends a Home Deregistration retransmits it as
above; one that times out is attempted again after RetryTime, at most three attempts in all, and is
not attempted again once the SU or group registers again behind the same link. The last timeout logs
a warning naming the link and the SUID or SGID. The previous serving RFSS then keeps its record until
its own refresh is refused, until it registers again after its link to the home comes up (below), or
until the registration expires.

**Resynchronization.** When a roaming-capable FNE link toward another system comes up (a downstream
FNE logging in, or an upstream connection negotiating roaming), the FNE registers again, toward that
link, every registration it holds whose home is reached over it: each served roamer (a unit Serving
Registration in the serving RFSS's name, presence Not Confirmed, so nothing is sent on air), each of
its own registered groups, and each group Serving Registration it relayed for a serving RFSS behind
another link. A transit FNE whose link toward a home returns therefore restores what lies behind it.
A Group SD interest registration is sent again once its group's registration has been accepted again,
so the group home never refuses it for want of the group registration. Sends are paced at eight per
100 ms clock, and each registration is sent again at most once per RetryTime however often the link
flaps; a link that comes up again replaces the queue left for it. A restarted home relearns its tables
from the serving side; with a home state file it also starts from the location records it held (see
[Home state file](#home-state-file)). A home that records the SU at another
serving RFSS, or on one of its own sites, answers a Not Confirmed registration
`MME_MUST_CONFIRM_SU_PRESENCE` and keeps its record (BACA 5.5.1(2)); the FNE that sent it again then
releases the roamer behind it with a Roamed Home Deregistration, as a host does whose own refresh
draws that answer. The home side sends nothing on link up.

**Call control and supplementary data.** The same delivery applies to unit call control, group call
control and supplementary data, with the bytes, segment ID or transaction ID, and every timer
unchanged; only the copies are new.

- Unit call setup. The calling serving host retransmits its `CALL_SETUP`, and a home its in-call
  roaming `CALL_SETUP`, until a `CALL_PROGRESS` or `CALL_RESULT` arrives. The interval doubles from T1
  without the T2 limit, as the call setup (INVITE) rule BACA invokes does: copies at 0.5, 1.5, 3.5,
  7.5, 15.5 and 31.5 s inside the 32 s setup timer. Each FNE holding the segment answers a copy with
  the last `CALL_PROGRESS` or the successful `CALL_RESULT` it sent back, or, while none has come,
  sends its own setup on again along the same route.
- Unit call success. The sender of a successful `CALL_RESULT` (the called serving host, or the new
  serving host of an in-call roaming segment) retransmits it on the T1/T2 schedule until
  `CALL_CONFIRM` arrives, inside the 32 s confirmation timer. An FNE that has sent the confirmation
  sends it again; one still waiting for it relays the success again.
- Unit call end. A `CALL_RELEASE` is acknowledged hop by hop with `CALL_RELEASE_ACK` (`0x47`), which
  repeats the release octets as received, as a BYE is answered at each hop (BACA-B 6.4.4.1.1,
  6.4.4.1.2). A failed `CALL_RESULT` is acknowledged with a `CALL_CONFIRM` that names the same segment
  and carries no flags, as a final failure is acknowledged at each hop. The host or FNE that sends a
  release, or a failure after a `CALL_PROGRESS`, retransmits it on the T1/T2 schedule within its
  transaction time (host 5 s, FNE 10 s) until the next hop acknowledges it on the link it was sent on,
  then stops; the same bytes from any other link do not stop it. The call ends at the sender when it
  sends, as before, so an unacknowledged release ends in the same state. A receiver acknowledges every
  copy with the same bytes and acts once. A release that names no call it holds (already released,
  crossing a release from the far end, or never set up) is acknowledged the same way, with nothing
  else done; the "transaction does not exist" answer is not carried, because the sender stops either
  way. Once a call record is gone a copy of its setup is answered with the failure sent or dropped
  when the call ended otherwise. No copy causes a second ring, grant, call record or release on air.
- Group call. The serving FNE retransmits its `GRP_CALL_SETUP`, and the group home its invitation, on
  the call setup schedule until `GRP_CALL_RESULT` arrives, inside the 5 s setup timer (copies at 0.5,
  1.5 and 3.5 s). The group home and the serving FNE answer a copy of a setup with the answer they
  gave. A `GRP_CALL_RELEASE` is acknowledged hop by hop with `GRP_CALL_RELEASE_ACK` (`0x59`), which
  repeats the release octets as received; the FNE that sends a release retransmits it within the FNE
  transaction time until the next hop acknowledges it on that link. A transit FNE acknowledges a
  release, relays it once along the segment and retransmits its relay until acknowledged; a copy, or a
  release for a segment it no longer holds (from either end or any other link), is acknowledged and
  not relayed. A transit FNE answers a copy of a setup it relayed a failure for with that failure. PTT messages
  are unchanged: a PTT request already repeats every 500 ms (Trequest) until answered or 1 s passes. A
  `GRP_CALL_MODIFY` of a confirmed call is acknowledged and retransmitted exactly as a release, with
  `GRP_CALL_MODIFY_ACK` (`0x5B`) repeating its octets; only an acknowledgement from the link the
  modification was sent on stops it (see [Confirmed group calls](#confirmed-group-calls)).
- Supplementary data. The requesting host retransmits its `SD_REQ` on the T1/T2 schedule within its
  5 s request time until the `SD_RSP` arrives. An FNE with the transaction open sends each leg still
  waiting its own request again, unchanged; one that has answered answers again, from the
  transaction while it lingers (3.8 s) and from its kept answer for 32 s after. A destination host
  answers a copy of a delivery it holds without delivering it again. `SD_SRSP` has no answer and is
  sent once, as before.

A copy is recognized by its bytes and the link it arrives on. The same bytes from another link are a
new message and get every check a new message gets (a transit FNE's link rule included). The kept
answers and messages awaiting acknowledgement are bounded (32768 entries at an FNE, 1024 at a host),
expire after 32 s and the transaction time, and are discarded when their link goes down. When every copy is lost the timers
end the call or answer the requester exactly as before: call setup 32 s, group call setup 5 s, the
supplementary data end-to-end timers, and the call idle timer (`p25RoamingCallIdleTimeout`, 40 s by
default) for a call whose every release copy was lost. Host group affiliation reports repeat every 60 s.

**Older peers.** Mobility and supplementary data add nothing on the wire, so a peer without this
change interoperates. Call control adds the two release acknowledgements (`0x47`, `0x59`) and the
flagless `CALL_CONFIRM` after a failure; a roaming peer of the previous revision drops the
acknowledgements as unknown sub-functions and the confirm because the call record is gone, so a
sender facing it retransmits until its window ends and reaches the same end state. Toward
it: a home answers a retransmitted Serving Registration the same as before (it already did), and
answers a retransmitted deregistration that arrives after the first was processed as not registered,
which the sender ignores; a transit FNE without this change drops a retransmission while the first
copy is open, so retransmission through it does not help but does no harm; a host without this
change processes a retransmitted Forced Query again (a second U_REG_CMD) and a retransmitted Home
Deregistration again (a roamer that re-registered in the meantime would be released; the serving FNE
stops retransmitting as soon as it relays a new registration of that SU). An older FNE does not
resynchronize when a link comes up.

Call control and supplementary data copies go only over links that negotiated roaming (and, for call
control, call control between FNEs or with the host), so a peer without roaming receives none. A
roaming peer built before this change takes a copy without acting twice while it still holds the call
or transaction: it ignores a repeated unit call setup on an open segment, answers a repeated group
call setup again and answers or ignores a repeated supplementary data request. It does not keep
answers after a call or transaction ends, so a copy that reaches it later is taken as a new request,
and it does not acknowledge releases or repeat its own. Hosts and FNEs that exchange call control
should therefore run the same revision.

**Confirmed query answers.** The provisional answer to a Confirmed query is the existing 16-byte
`ROAM_QUERY_RSP` with result `$55`, which every roaming decoder accepts. A serving or transit FNE built
before this change takes it as the final answer: it ends the transaction, relays the provisional answer
and drops the final one, so the home only times out. Only a Confirmed query draws a provisional
answer, and no DVM home sends one, so nothing changes between DVM systems. A host built before this
change answers a Confirmed query `GEN_PROC_UNSUPPORTED`, as before.

## Home state file

With `p25RoamingStateFile` set, the home FNE keeps two of its tables across a restart: the home location
records of its own SUs served by another RFSS (the unit, the serving RFSS, the link toward it and the
registration's expiry) and the radio inhibit records of its own SUs (radio inhibited, or uninhibit
pending). Absent or empty, nothing is read or written and the FNE behaves as before the key existed.

**What is not kept, and why.** Everything else is rebuilt by the procedures that already run after a
restart, and keeping it would only risk a stale copy contradicting them:

- Group home records (serving RFSSs registered for this system's talkgroups): every serving FNE registers
  its groups again when its link comes up (Resynchronization above), and BACA 5.5.1(2a)(i)(2) leaves the
  group lifetime to local policy for timely database recovery after a home failure.
- Served-roamer, group serving, transit and host group affiliation records (this FNE as serving or
  transit): the sites report their roamers and affiliations again when they reconnect.
- System WUID assignments: the sites hold the WUIDs; the start-up hold-off (60 s, see
  [System WUIDs](#system-wuids)) lets their resynchronisation teach them to the FNE before it assigns any.
- Open transactions, retransmission and Home Deregistration retries, kept answers, and all call state
  (calls, segments, floors).
- The unit service profile: it is taken from the configuration at load, as for a new registration.

**Restored records.** A home location record read from the file is held *restored*. It keeps the
unit's location: a Serving Registration with presence Not Confirmed from a different serving RFSS is
answered `MME_MUST_CONFIRM_SU_PRESENCE` (BACA 5.5.1(2b)(i)(2)), so a serving RFSS that missed its Home
Deregistration before the restart cannot take the unit back. Nothing is routed or sent toward its link
until that link logs in again: a peer ID alone does not prove the far end, so the record is routed over
the link only when the link logs in roaming capable as one that may speak for the serving RFSS (the same
check a Serving Registration from that RFSS gets; for a site host link, the RFSS ID it logged in with). A
link that logs in and may not carry it (another system, no roaming) drops the record. While restored it
is not reported as a home registration to call control or supplementary data, and a Forced query is not
sent. Any accepted Serving Registration of the unit replaces it, Not Confirmed from the same serving RFSS
(the serving FNE's resynchronization) or Confirmed from any; the Roamed Home Deregistration toward the
previous serving RFSS is not sent when the record replaced was restored, since its link has not logged
in, and that serving RFSS is answered `MME_MUST_CONFIRM_SU_PRESENCE` when it registers the unit again.
A unit registering on a home site, or one the RID ACL no longer authorizes, drops a restored record
without a Home Deregistration for the same reason. A restored record expires at its saved expiry like
any other record, whether or not its link ever returns.

**Time.** Expiry is saved as the FNE's wall-clock time in milliseconds since the Unix epoch, the time base
every record already uses, so a record ages across the time the FNE was down and one that lapsed meanwhile
is not restored. An expiry later than one registration lifetime (`p25RoamingExpires`) from the load (a
clock set back, or a file from elsewhere) is shortened to it.

**Loading.** The file is untrusted input. A file that is larger than 8 MiB, has a line over 128 bytes, a
syntax error or a field outside its width, an unknown record, a version other than 1, no header or no END
line, an END line whose counts differ from the records read, more than 65536 records of either kind, or a
header naming another system identity than the configured one, is rejected whole: one error is logged and
the FNE starts with empty tables, as without the file. A record that decodes but that the configuration
does not admit is skipped with one log line (at most eight are logged one by one; the summary counts
all): Unit ID 0, a duplicate, a serving RFSS without a valid identity or in WACN BEE00 - BEEFF, this
system's own RFSS behind an upstream link, peer ID 0, a unit the RID ACL does not authorize, or a
registration already expired. A file with skipped or shortened records is written again as the tables
then stand. Radio inhibit records are restored for any Unit ID of this system, listed in the RID ACL or
not, as the inhibit itself is recorded.

**Saving.** The records are copied under the service lock and the file is written after it is released:
at most once every 5 s while the records change (from the 100 ms roaming clock), and at once at a clean
shutdown. The text is written to `<path>.tmp` in the same directory, created with owner-only read and
write permissions (a stale temporary file is removed first), and renamed over the file, so a reader sees
the old file or the new one, never part of one. The file is not flushed to disk with `fsync`: after a
power loss the file may be the previous one or, on some file systems, empty; an empty or partial file is
rejected whole at the next start. A save that fails is logged once and tried again after 5 s. At most
65536 records of each kind are written, lowest Unit ID first, with one warning. The file holds no keys,
passwords or authentication material: unit and peer IDs, RFSS identities and expiry times only.

**Format** (version 1, LF line ends, `#` comments and empty lines ignored):

```text
# DVM FNE P25 roaming home state, written by the FNE; do not edit
DVMP25ROAMSTATE,1,<WACN ID>,<System ID>
H,<Unit ID>,<serving WACN ID>,<serving System ID>,<serving RFSS ID>,<peer ID>,<link 0|1|2>,<expiry ms>
I,<Unit ID>,INHIBITED|UNINHIBIT_PENDING
END,<H record count>,<I record count>
```

Identities are hexadecimal (5, 3 and 2 digits when written); Unit IDs, peer IDs, counts and the expiry are
decimal. The units of the `H` and `I` lines are of the system the header names. The link field is 0 for a
downstream peer, 1 for an upstream master link and 2 for an ISSI gateway link, whose peer ID is then the
remote system key (WACN ID shifted left 12 bits, plus the System ID).

## Admission order

With `allowRoaming` enabled, a unit registration request is admitted in this order:

1. Different WACN ID: REG_DENY (extended format).
2. Home SU: existing behavior (RID ACL, `requireLLAForReg`, automatic inhibit). A home Unit ID
   inside the roaming pool is answered with REG_REFUSED.
3. Roaming SU:
   - Home WACN ID in BEE00 - BEEFF: REG_DENY, whatever the configuration.
   - System ID `$000`: REG_DENY.
   - Home system (WACN ID and System ID) not in a non-empty `roamingSysIds`: REG_DENY.
   - Pool exhausted: REG_DENY.
   - Otherwise the home system authorizes the SU (see Home authorization below) and the outcome
     is REG_ACCEPT with the SU's Home System ID, Unit ID, and assigned WUID, REG_DENY, or REG_FAIL.

With `allowRoaming` disabled none of the above applies: the request is handled as before roaming
existed and the SUID is not examined. A request presenting another WACN ID with this site's System
ID is admitted as a home SU, and a request presenting another System ID is answered with REG_DENY
by the original System ID check (no WUID is assigned).

Roaming SUs are not checked against this site's RID ACL, are never automatically inhibited by this
site's ACL, and are not LLA-authenticated even when `requireLLAForReg` is enabled. With
`inhibitUnauthorized` on, a denial never inhibits a pool WUID, held or lapsed (a roamer keying up
under a WUID the site no longer holds is denied only), nor an address the site knows as a roaming
SU's: a radio inhibit is sent only when directed (TIA-102.AABD-B 13.3). A site that has the
roaming WUID range configured (`roamingWuidStart`/`roamingWuidEnd`) keeps it for this purpose even
where roaming is off or its setup fails, so an address inside it is never inhibited automatically.
A control channel host with roaming in effect also asks its FNE, at login, for the roaming WUID
ranges of the system (`"wuidRanges": 1` in its RPTC `p25Roaming` object). The FNE answers right after
the login with `ROAM_HOST_WUID_RANGES` (0x17): its system WUID pool and the pool every roaming site host
logged in to it stated at its login (a control channel host states its pool with its `systemWuid`
offer, whether or not the FNE then assigns its WUIDs), joined where they overlap or adjoin, at most 16
ranges. The FNE sends the ranges again to every host that asked whenever they change while its link is
up (a site with a pool logs in, logs in again without one, or goes away); the system pool itself is
set only when the FNE starts. A denial never inhibits an address in a range the FNE reported, so a
visitor given its WUID by another site or by the FNE (one that moved here without registering, for
example) is denied but not inhibited. Ranges belong to the login that brought them: a host that logs
in again keeps none until its FNE reports them again, and a host whose FNE reports none (an FNE built
before this, or one without roaming) keeps only its own configured range, exactly as before. Three
cases remain outside the guard, and `inhibitUnauthorized` should stay off where they apply: a host
built before the ranges, or one running with roaming off whose configured range does not hold every
pool of the system (neither asks); a control channel host built before system WUIDs, which states no
pool, so no other site learns its range; and sites served by another FNE, whose pools this FNE does
not know. An FNE that knows more than 16 disjoint ranges reports the lowest 16 and logs a warning. The
local checks
rely only on the WACN ID and `roamingSysIds`; the home system's RID ACL decides whether the unit is
allowed.

Roaming admission failures deliberately use REG_DENY rather than REG_REFUSED. An SU receiving
REG_REFUSED may enter the "Invalid ID" state and wait for user input (TIA-102.AABD-B 6.4.1.2),
which could strand a public-safety radio on a system that will not serve it. REG_DENY makes the
SU mark the site as denied and resume control channel hunting, so it finds its home system
without user action.

## Roaming SU service at a site

Roaming SUs are authorized by their home system. Group voice is carried to the network under the
SU's home identity (see "Group voice"), within this system and across FNE links to other systems;
unit-to-unit calls with a roaming or foreign party are set up by call control (see "Unit-to-unit
call control between systems"). Known gaps are collected under [Known limitations and unverified
behaviour](#known-limitations-and-unverified-behaviour). At the site:

- Group affiliation, location registration, and de-registration are processed locally. A roamer
  registered through its home is announced to the FNE by SUID (group affiliations name the local
  talkgroup); a roamer admitted unverified (REG_FAIL) is not. These requests also restart the WUID
  validity timer.
- Data, telephone interconnect and extended function requests from a roaming SU, and any other
  service not listed in this section, are denied with `DENY_SYS_UNSUPPORTED_SVC`. A roamer may cancel
  only its own unit-to-unit call; other Cancel Service Requests (apart from the emergency alarm
  cancellation below) are denied the same way. Unit-to-unit voice requests are denied the same way
  when the FNE link did not negotiate unit call control.
- An abbreviated Group Affiliation Request names a group of the site's WACN by its System ID
  (TIA-102.AABC-D 6.1.9.1). From a roaming SU, a System ID other than the site's names a group
  homed in another system of this WACN; it is translated and registered like an extended request,
  as described under "Groups homed in other systems". With the site's System ID it is a group of this
  system.
- PDU-borne SNDCP control data (for example context activation) and conventional data
  registration from a pool WUID are logged as denied. No local SNDCP state is created and nothing
  is forwarded. The host answers the two requests that expect a response, as the FNE does for an
  own unit, addressed to the roamer's WUID as a confirmed data packet of one block: an SN-Context
  Activation Request gets its own acknowledgement and then an SN-Context Activation Reject
  (TIA-102.BAEB-C 5.2.5.3, 6.3.3) with reject code 1, SU Not Provisioned for PDS (Table 27), the
  code the FNE gives an own unit it does not provision; codes 5 and 6 say the site or system
  offers no packet data, which is not so for its own units. A Packet Data Registration Request -
  Connect gets a Registration Response - Denied (TIA-102.BAEJ-A 3.1.2, 4.2.3). A registration
  disconnect and an SN-Context Deactivation Request have no response (BAEJ-A 4.2.4, BAEB-C
  5.2.6.2) and are dropped. Nothing of these exchanges goes to the network.
- Emergency alarms (and their cancellation), call alerts, short messages, status updates and
  radio monitor requests from a roaming SU are supplementary data between systems. A control
  channel sends them to the FNE as `ROAM_SD_REQ` when roaming is negotiated, and denies them with
  `DENY_SYS_UNSUPPORTED_SVC` otherwise. They are never forwarded as a trunking block (see
  "Supplementary data host behavior").
- Every `ACK_RSP_FNE` the site sources to a roaming SU names that SU alone, by its home WACN ID,
  System ID and Unit ID (AIV=1, EX=1, TIA-102.AABC-E 6.2.1.1): the acknowledgement of a pending
  supplementary data or unit-to-unit request, of a cancellation, of an emergency alarm, of a location
  registration, and the one sent in place of a deny when deny responses are disabled. It is never
  sent to the network. A Home SU's acknowledgements are unchanged.
- Operator commands of the host REST interface (`PUT /p25/rid`) to a roaming SU's WUID take the
  extended format (TIA-102.AABC-E 6.2.4, 6.2.6): `page` (`CALL_ALRT`) and `check`, `inhibit` and
  `uninhibit` (`EXT_FNCT_CMD`) name the SU by its home identity and the source by the FNE address
  of this system with this system's WACN ID and System ID; `page` and `check` are aired at once and
  are not sent to the network. To a Home SU they are unchanged. `inhibit` and `uninhibit` to a roamer
  are not aired by the site on its own: they are sent to the roamer's home as an r-inh / r-uinh
  `ROAM_SD_REQ` from this system's General FNE address and reach the roamer as the home's delivery
  to this site, which airs, repeats and records them as for any r-inh / r-uinh (see "Operator
  inhibit and uninhibit of a roamer"). The individual regroup commands (`dyn-regrp`,
  `dyn-regrp-cancel`, `dyn-regrp-lock`, `dyn-regrp-unlock`) are refused for a roaming SU with an
  error and nothing is aired. `group-aff-req` uses the abbreviated format, as the site's own affiliation
  query to a roamer does: the query comes from this system and the queried SU is located in it, which is
  the case the abbreviated format covers (AABC 6.2.7.1). `unit-reg` has one format.
- Acknowledgement, status query, authentication, and radio monitor responses from a roaming SU
  are ignored (logged only in verbose mode).
- A roaming SU's answer to a Group Affiliation Query is handled as a Home SU's answer
  (TIA-102.AABD-B 6.7.3.2), without the RID ACL: its Group Address is the working talkgroup this
  site assigned, compared with the affiliation held for the WUID, and its announcement group is
  compared with the one the SU was given (for a group homed elsewhere, the group's own while the
  group is registered). A match is acknowledged with `ACK_RSP_FNE` naming the SU by its home
  identity (AIV=1, EX=1) and refreshes its registration; a mismatch draws `DENY_RSP` and a Unit
  Registration Command.
- A request from an unassigned pool WUID (including the responses above) is answered with a
  Unit Registration Command.
- Unit-addressed requests from Home SUs to a pool WUID (call alert, status and message updates,
  radio monitor) are sent as supplementary data when roaming is negotiated. Otherwise they are
  denied with `DENY_SYS_UNSUPPORTED_SVC`. They are never mirrored to the network as a trunking
  block.
  A unit-to-unit voice request to a pool WUID goes to call control, and is denied the same way
  without it. Acknowledgement, status query, and extended function
  responses addressed to a pool WUID are consumed locally and not forwarded. Unit-to-unit voice
  and PDUs (including the source of an extended-address PDU) that carry a pool WUID are not
  written to the network, and periodic registration and affiliation announcements omit pool
  WUIDs.
- U_DE_REG_REQ carries the SU's SUID, not its WUID (TIA-102.AABC-D 6.1.17). A request whose SUID
  belongs to a registered roaming SU releases that SU's WUID; it is acknowledged with the SU's own
  WACN ID and System ID and is not subject to the RID ACL or automatic inhibit. ACK_RSP_FNE to a
  roaming or foreign U_REG_REQ likewise names the requesting SUID and does not refresh any
  registration timer. A requesting SUID's WACN ID or System ID of 0 is echoed as 0. A U_DE_REG_REQ
  carrying the site's WACN ID and System ID with a Unit ID inside the roaming pool is not a roaming
  SU's SUID; it is logged and ignored and never releases a WUID.

WUIDs are released on de-registration and WUID validity expiry (`wuidValidity`). The pool is held
in memory; a restart clears it and roaming SUs re-register. When unit registration timeouts are
disabled (`disableUnitRegTimeout`, or `wuidValidity` 255), WUIDs of roaming SUs that leave without
de-registering are never released and the pool can be exhausted; a warning is logged at startup.

A forced de-registration (for example over REST) that runs between WUID allocation and unit
registration of the same roaming SU can leave the SU registered without a WUID mapping. The window
is small, and the next request from the SU is answered with a Unit Registration Command.

### System WUIDs

Every site broadcasts location registration area 0, so the whole system is one registration area and
a radio that moves between sites keeps its WUID and expects it to still name it (TIA-102.AABD-B 6.2,
6.5.1.2). A WUID must therefore name one roaming SU at a time across all sites of the system. Sites
that each choose from their own pool do not know each other's choices: two roamers at two sites can be
given the same WUID, and a radio arriving at the other site under that WUID would be served as the
other unit. The FNE therefore assigns the WUIDs of roaming SUs for the whole system when it has a system
WUID pool:

| Key (`system`) | Default | Meaning |
| --- | --- | --- |
| `p25RoamingWuidStart` | `0` | First WUID of the system WUID pool (decimal, inclusive). |
| `p25RoamingWuidEnd` | `0` | Last WUID of the system WUID pool (decimal, inclusive, at most 16777211). |

Both 0 (or absent) means no system pool: every site assigns from its own pool exactly as before. Any
other pair must satisfy `1 <= p25RoamingWuidStart <= p25RoamingWuidEnd <= 16777211`, otherwise the FNE
does not start. The keys are read only while P25 roaming is available on the FNE.

- A control channel host with roaming offers at login to take its roaming WUIDs from the FNE, stating its
  own pool. The FNE accepts only when its system pool lies wholly inside that host's
  `roamingWuidStart`/`roamingWuidEnd`, so that every WUID it assigns is a pool WUID at that site and at
  the site's voice channels. A host whose pool does not hold the system pool, and a host built before
  this feature, keep assigning from their own pool; the FNE logs one warning naming the peer.
- When the FNE assigns them, the host sends with each Serving Registration the WUID it holds for the
  unit, otherwise the WUID it would take. The FNE answers the success with the WUID to use: the one the
  unit already holds anywhere in the system, otherwise the one the host offered when no other unit holds
  it, otherwise the lowest free one. The host answers the radio REG_ACCEPT with that WUID. The home
  never sees it.
- No two SUIDs ever hold one WUID at the FNE, and no SUID holds two. A roamer registering at a second
  site is answered with the WUID it already holds, and the first site is deregistered as before.
- The WUID is freed when the serving host deregisters the unit (the unit's deregistration or the host's
  WUID timer, which stays the one expiry authority), when the host answers a Home Deregistration, when
  the home refuses a registration of the unit, when the unit is next served by a site that assigns
  its own WUIDs, and when the host it is held behind announces that it no longer registers the unit
  (`ANNC_SUBFUNC_UNIT_DEREG_SUID`). A host denies a unit after a FAILED registration (home unreachable,
  no `roamingAllowUnverified`) with that announcement even when it held nothing for the unit, so a WUID
  still reserved for it behind that host (after the host restarted) is freed rather than left to name a
  unit the system does not serve. An announcement from a host the unit has left frees nothing. A freed
  WUID is assigned again only after that.
- A pool with no free WUID is answered as a site's own exhausted pool was: REG_DENY ("roaming WUID pool
  exhausted"), and the home is told the unit is not served.
- When a host link goes down or the host logs in again, the WUIDs of its units stay reserved for those
  units for 4 hours. A host that comes back sends its roamers again (see "Delivery") with the WUIDs it
  holds and gets the same WUIDs back; a unit that registers anywhere in the system meanwhile gets its
  WUID back.
- An FNE that restarts holds no assignments and learns them again from the hosts' resynchronisation:
  each host offers the WUID it holds and keeps it when no other unit claimed it first. The FNE records
  the WUID as soon as the host's report (a Serving Registration with presence not confirmed) arrives,
  not when the home answers it, so a WUID is learned even while the home cannot be reached; it is
  released by the usual rules above (the home's refusal, a deregistration, the 4 hour hold after the
  host's link goes down). A report naming a WUID outside the pool or one another unit already holds
  teaches nothing, and a unit that already holds a WUID keeps it. A host told
  another WUID in a refresh moves the unit to it and sends Unit Registration Command to the old WUID, so
  the radio registers again and learns the new one; a host given no usable WUID ends the unit's
  registration and commands it to register again.
- While its FNE link is down a host whose FNE assigns its WUIDs never takes a WUID from its own pool:
  roamers it already holds keep theirs, and a new roamer is answered REG_DENY, even with
  `roamingAllowUnverified` (REG_FAIL needs a WUID no other site holds).

**Operator guidance.** Give the FNE one system pool and give every control channel host of the system the
same `roamingWuidStart`/`roamingWuidEnd` as that pool (a larger host pool also works). In a mixed upgrade,
a host built before this feature keeps choosing from its own pool, so give it a range outside the system
pool; a roamer arriving from such a site with a WUID outside the receiving site's pool is not a pool WUID
there, and is answered as an unknown unit. Such a host states no pool at login, so its FNE cannot tell
the other sites its range: with `inhibitUnauthorized` on, an unknown unit from it can be inhibited at
another site if the WUID is outside that site's RID ACL; keep `inhibitUnauthorized` off until every
control channel host is of a build that states its pool, or keep every site's pool identical. Between
sites of this build the FNE reports every site's pool and the system pool to every control channel host
(see the automatic inhibit above), so a site whose pool is narrower than the system pool, or differs
from another site's, may keep `inhibitUnauthorized` on.

**Location registration at another site.** A radio that moves to another site of the system keeps its
WUID, its WGID and its affiliation, sends the abbreviated Location Registration under that WUID, and does
not affiliate again (TIA-102.AABD-B 6.5, 6.7). A site whose FNE assigns its WUIDs and that does not hold
the WUID:

1. answers the radio `ACK_RSP_FNE` (addressed to the WUID) and asks its FNE which unit the WUID names
   (`ROAM_HOST_WUID_QUERY`, see TN.1000). The FNE answers only a site host of its own system whose WUIDs
   it assigns, and only with a WUID assigned or reserved to a unit; it answers any other query, and a
   WUID assigned to no unit, `MME_SU_UNKNOWN`, and changes nothing. With the unit it names the group
   homed in another system the unit is affiliated to at the site serving it, from that site's group
   report. The query is retransmitted unchanged until answered or `roamingHomeTimeout` passes;
2. applies the unit registration's local checks to the unit named (another system of any WACN, never
   BEE00 - BEEFF, `roamingSysIds`, the WUID a pool WUID not held here by another unit) and, for a group homed elsewhere,
   requires this site to serve it on the radio's WGID (`roamingGroupMap`, or the same number without
   `roamingStrictGroups`). When the FNE names no such group but the radio's WGID is a talkgroup
   `roamingGroupMap` assigns to a group homed elsewhere (the report of the site the unit left is
   missing), the unit's group cannot be known and the radio is commanded to register, rather than held
   on the talkgroup as a group of this system;
3. sends the unit's Serving Registration with presence confirmed, as for a full registration: the
   serving RFSS changes, so the home is told (TIA-102.BACA-B 2.1.3.1). The success moves the FNE's
   serving record and the WUID to this site, and the site the unit left is sent a Home Deregistration
   (Roamed) and lets the unit go;
4. on a success that grants access and returns the same WUID, admits the unit under it and announces
   the unit by SUID. A group homed elsewhere is reported to the FNE and waited for, as for an
   affiliation; then the site answers `LOC_REG_RSP` `ACCEPT` echoing the group (standard MFID), which
   records the affiliation the unit keeps, and announces it by SUID. The site's talkgroup rules still
   apply to the group. When the profile says the radio is inhibited, the inhibit procedure runs after
   that answer (or after the Unit Registration Command that ends the request): an acknowledged radio
   waits for `LOC_REG_RSP` and an inhibit is not one of the answers to its request (TIA-102.AABD-B
   6.5.1.2, 6.5.1.3), while the site denies the roamer's services from the home's answer on.

The site the unit left removes its report of the unit's group homed elsewhere from the FNE as it lets the
unit go (with any other end of a roamer's registration there), instead of at its next reconciliation. A
location registration at a site that already holds the unit announces the affiliation it records by
SUID as well, talkgroup 0 when it names no group.

Anything else answers the radio Unit Registration Command (standard MFID), as before, and the radio
registers in full: a WUID the FNE binds to no unit, a refusal, an FNE built before the query (it answers
`GEN_PROC_UNSUPPORTED`), no answer, a failed check, a group not served on the radio's WGID, a Serving
Registration that is held off, fails, is refused, grants no access or returns another WUID (the host
then sends the home a Serving Deregistration as for any success it does not admit), and a group whose
registration ends in any status but registered. The one exception is the FNE's start-up hold-off
answer (see below): the site then sends the radio nothing, drops the waiting location registration,
and the radio's own retry asks the FNE again. A site that assigns its own WUIDs, and a site whose FNE
has no system pool, never ask and answer as before. A site can learn only units that already hold a WUID
in the FNE: guessing a WUID that is not assigned leads to Unit Registration Command. A full registration
of the unit while its location registration waits supersedes it and is answered as a registration.

**Start-up hold-off after an FNE restart.** An FNE that has just started knows none of the WUIDs its
sites hold until each site reconnects and sends its roamers again. For the first 60 seconds after its
roaming service starts, and only when it has a system WUID pool, the FNE therefore assigns no new WUID.
The 60 seconds cover a site noticing the restart (10 s link ping), reconnecting (10 s retry), waiting
out its RetryTime before resending its roamers (10 s) and one round trip to a home (up to 10 s), with
20 s of margin; it is the same as the 60 second dead-master timeout. It is fixed and has no
configuration key. During it:

- roamers the sites already hold are unaffected: each site's report of them is learned as it arrives
  and passed to the home as before, and a roamer that already holds a WUID (learned, or reserved for a
  site that logged in again) registers, moves and registers its location normally;
- a roamer new to the system (no WUID at the FNE) is not passed to its home at all. Its site has already
  answered the radio `ACK_RSP_FNE`; the FNE tells the site to retry later, and the site sends the radio
  nothing more. The radio keeps waiting and, when its own timer runs out, sends its registration again
  (TIA-102.AABD-B 6.4.1.2(d), 6.5.1.3(a)). The site does not start its 10 second RetryTime for this
  answer, so every retry reaches the FNE again; the first retry after the hold-off is passed to the home
  and, if the home accepts it, answered `REG_ACCEPT` with a WUID that no site holds;
- a site whose WUIDs the FNE does not assign, a site of an FNE without a system pool, and a request
  relayed by another FNE are not held off.

What a roaming user notices: after the FNE restarts, a radio new to the system may wait up to about a
minute for its registration, retrying by itself with no denial shown; radios already registered are
unaffected. A home that cannot be reached still ends in `REG_DENY` ("home system unreachable") as before.

The "retry later" answer is a DVM-local result code (`DVM_RETRY_LATER`, `$E0`, see TN.1000), not a
TIA-102 value. It passes only from an FNE to its own site host and never crosses a link between FNEs.
A site host built before this change reads it as an unknown result, that is as FAILED: the radio is
answered `REG_DENY` ("home system unreachable") and the host holds the unit off for RetryTime, so with
such a host a roamer new to the system is denied during the hold-off and tries another site or
registers again later.

**Remaining limits.** Two roamers can still share one WUID in two cases, both accepted as they are:

1. A site that reconnects to the FNE only after the hold-off has ended: until its resynchronisation
   reaches the FNE, a new roamer elsewhere can be given a WUID that site still holds. When the site's
   report arrives the FNE gives its unit another WUID, and the site moves the unit and commands the
   radio to register again, which resolves the clash.
2. A site cut off from the FNE for more than 4 hours while serving roamers: the WUIDs of its units are
   then free at the FNE and can be given to units elsewhere until the site reconnects. This does no harm
   while the site is cut off, unless one of the two radios moves to the other's site; it is left as is
   by design.

## Groups homed in other systems

An extended Group Affiliation Request names the group by its home WACN ID, System ID and Group ID
(TIA-102.AABC-D 6.1.9.2). An abbreviated request names a group of the site's WACN by its System ID
(TIA-102.AABC-D 6.1.9.1); from a roaming SU, one whose System ID is not the site's names the group
homed in that system of this WACN and is handled like an extended request for it. An abbreviated
request from any other SU is a group of this system whatever its System ID, as before. The site
assigns the working talkgroup as follows (TIA-102.AABD-B 6.7), for any requesting SU:

1. A group homed in this system keeps its Group ID as the working talkgroup and is answered in the
   abbreviated format.
2. A group listed in `roamingGroupMap` is served on the mapped local talkgroup. The response uses
   the extended format (TIA-102.AABC-D 6.2.8.2): it names the group by its home identity and
   carries the local talkgroup as the Group Address.
3. Any other group is refused (extended format, `AFF_REFUSED`) when `roamingStrictGroups` is
   enabled. Otherwise it is served on the same-numbered local talkgroup. The refused unit enters the
   "Invalid ID" state with no group (TIA-102.AABD-B 6.7.2.1, 6.7.2.2 e), so the site removes the unit's
   previous affiliation, as for every affiliation it does not accept: the removal is announced to the
   FNE (a roamer registered through its home by SUID with talkgroup 0, so the FNE holds it registered
   with no group), and an affiliation to a group homed elsewhere is withdrawn from the FNE
   (`ROAM_HOST_GRP_UNAFFIL`), which deregisters the group at its home when no other unit holds it.

Without `allowRoaming` none of this applies: an extended request is answered as it always was, in
the abbreviated format on the same-numbered local talkgroup, and `roamingGroupMap` neither renames
group voice nor maps inbound traffic.

The local talkgroup is then subject to the same talkgroup rules as any other affiliation. Working
talkgroups are not assigned from a pool. A group of cases 2 and 3 is accepted only once the FNE
holds its registration with the group home (see *Site host group reports* below): the site sends
`ACK_RSP_FNE` while it waits, and answers in the extended format when the FNE gives the group's
status.

| Group status from the FNE | Extended response | Notes |
| --- | --- | --- |
| registered | `ACCEPT` | the unit's own checks run again first |
| `MME_SG_REG_DISALLOWED` at the group home | `AFF_REFUSED` | |
| `MME_SG_UNKNOWN` at the group home | `AFF_REFUSED` | AABC GAV %11: the group address is invalid |
| unreachable, unsupported, home deregistered, rejected by the FNE | `AFF_DENY` | null group address |
| no answer within `roamingHomeTimeout`, or the FNE link lost | `AFF_DENY` | null group address |
| no FNE link that negotiated roaming, or no registration identity | `AFF_DENY` | null group address; at once |
| another group homed elsewhere holds the local talkgroup at this site | `AFF_DENY` | logged |

A response other than `ACCEPT` removes the unit's previous affiliation (TIA-102.AABD-B 6.7). A group
already registered is accepted at once. While a unit stays accepted, a group voice request on the
group is denied with `$53` (no network resources) unless the group is registered, `$31` when
`g-access` allows emergency calls only and the request is not an emergency, `$F0` when `g-ecap`
forbids an emergency request, and `$F1` when the request's protection does not match `g-sec`.

An accepted response carries, as the Announcement Group Address, the working address of the group's
`g-agroup` at this site, found by the same rules as a working talkgroup (Group ID for a group of
this system, `roamingGroupMap`, otherwise the same number unless `roamingStrictGroups`). It is null
(0) when the profile names no announcement group, when strict groups leave it without an address,
or when that address is the group's own working talkgroup or serves another group homed elsewhere
at this site. Any other response carries the site's `announcementGroup`. A Group Affiliation Query
answer from a unit accepted on such a group is checked against the same address; while the group is
not registered (its profile unknown) the address is not compared. The site has no
announcement group call handling of its own: a call on that address is an ordinary group call, as
for this system's announcement group.

`g-pri` is not applied: the site denies a group voice request when no channel is free and has no
group call queue to order. The grant's priority field carries the SU's requested service option
priority (1 - 7), and no mapping from the 1 - 10 group priority is defined. `g-rfhangt` is not
applied: the talkgroup hang time is one value from the configuration, and a voice channel learns
nothing about the call but its talkgroup and source. The remaining attributes are not applied either.

When the group home deregisters this system, or the group becomes unknown, disallowed or
unsupported, the site removes each accepted unit's affiliation and sends a Group Affiliation Query;
the unit's answer (a Home SU's and a roaming SU's alike) for a group no longer affiliated draws a
deny and a registration command (TIA-102.AABD-B 6.7.3.2), after which it registers and affiliates
again. Removing the affiliation and querying is a local choice, not a procedure the standards
define. An unreachable group home keeps the affiliations and only refuses voice until the group is
registered again.

## Group voice

A registered roaming SU may request a group voice channel. A roamer its home system authorized is
served within the returned service profile: an inhibited SU or one without access is denied with
`DENY_REQ_UNIT_NOT_AUTH`, and an emergency-only SU is served only for emergency calls. A roamer
admitted unverified (`roamingAllowUnverified`) has no profile and is not refused by the site, but its
home never accepted a registration through the FNE, so the FNE denies its grant requests and drops its
voice: it is served only by a site that grants on its own, and only on that site. Admitting it on the
network would mean trusting the site's word for an identity no home vouched for. The local RID ACL is
not applied to a roaming SU; the talkgroup rules are.

On the network the SU is named by its home identity, never by its WUID. The P25 message header
control byte carries `NET_CTRL_SRC_SUID` (`0x04`); when it is set the header System ID (octets
11 - 12) and WACN ID (octets 16 - 18) are those of the source's home system and the source
(octets 5 - 7) is its home Unit ID. A grant request names the source the same way, and so does
the grant release for a group grant the network made for it. Without the flag the header is
unchanged. The flags and the grant octets are reserved, zero unless the FNE answered P25 roaming
capable: a host whose master did not answer capable ignores the flags and applies its RID and
talkgroup access checks as before roaming, and an FNE drops flagged traffic and grant requests it does
not accept from the peer, with a rate-limited warning.

- The control channel passes the WUID mapping of the call's source to the voice channel with the
  permit, along with the pool range; a voice channel refuses any other pool WUID.
- The FNE accepts a flagged source only when P25 roaming is enabled, from a site that negotiated
  P25 roaming (or a voice channel that site announced), and never for a unit of its own system.
  From a site, a grant request or voice naming a roaming source is admitted only while the FNE holds
  the SU's served-roamer record for that site: its home accepted a Serving Registration the FNE
  relayed from that site's control channel host (a voice channel counts as its control channel's
  site). A grant request from a downstream FNE link needs the record for that link. Voice arriving
  over an FNE link to another system is that system's to admit and is not checked against the record.
  The RID ACL is not applied; a talkgroup with a RID admission list admits no roaming source.
  The source never becomes a bare Unit ID route.
- A site shows a flagged network source on air as that SU's WUID when it is registered there,
  and otherwise as source address 0: a foreign Unit ID is never placed in an on-air address field.
  When the source's home WACN ID or System ID differs from the site's, every LDU1 voice-user link
  control of the call is flagged S and followed in the next LDU1 by the Source ID Extension (LCO 9)
  carrying the source's full home identity (WACN ID, System ID and home Unit ID), at least once in
  every three link controls (TIA-102.AABD-B 7.1.5, TIA-102.AABF-D 7.3.1 and 7.3.32). In a
  unit-to-unit call this holds when either party is of another Home system, and the voice-user link
  control takes the extended form (LCO 10) whose Source ID is the talker's home Unit ID (AABD-B
  7.3.7, AABF-D 7.3.29). This does not depend on `allowExplicitSourceId`, which only adds the
  extension for other network voice whose System ID differs from the site's. A third-system talker
  on a group homed elsewhere, which the header names as 0, is aired the same way when its FNE names
  it in the talker SUID field (see "Talker of a third system"): S set, Source Address its WUID here or
  0, and the Source ID Extension with its full home identity, on every LDU1 including late entry.
  Toward a host that did not negotiate the field it is still aired as source 0 with S clear.
  RF voice of a roaming SU here is repeated with its own dual link control word: no signaling link
  control displaces the voice-user link control flagged S or the extension that follows it. The
  extension a roaming SU sends inbound (AABD-B 7.1.5, 7.3.7) names its home identity, never the
  call's source address: the host keeps the WUID as the source address of the call, airs the
  extension with the identity it holds for that WUID, and names the talker to the network by that
  identity, flagged, in every LDU1 of the call, including the one that carries the extension. An
  extension that names another identity than the one held for the WUID (the standard says
  nothing about this case) is logged and not believed: the held identity is aired and sent.
- The FNE sends a flagged header only to peers that understand the flag: roaming sites, hosts that
  sent `p25HomeIdentity`, negotiated FNE links, and SysView and console peers (SysView shows the
  party by its full identity; a console built without home identity support shows the home Unit ID
  as an ordinary source ID). Older hosts never receive it. Bridge and patch peers receive group
  voice of a roaming talker on a talkgroup of this system in local form, with the talker renamed to
  the FNE address; see [Compatibility with older peers](#compatibility-with-older-peers).

### Between systems

Group traffic crosses an FNE link by the existing talkgroup rules (including per-peer talkgroup
rewrites, which is how a group is numbered differently in each system). On an FNE link that
negotiated P25 roaming with a different system identity, the FNE keeps every source named by its
home identity:

- Traffic leaving for the other system: a unit of this system is flagged with this system's WACN
  ID and System ID; a source that is already flagged is passed unchanged.
- Traffic arriving from the other system: an unflagged source is taken to be a unit of that
  system and is flagged with the link's identity; a source flagged with this system's identity is
  one of this system's own units roaming there, and is unflagged and treated as a home unit
  (the RID ACL applies).

A voice frame (LDU1, LDU2, TDU or TDULC) over such a link that names a unit of this system as its
talker, flagged with this system's identity, is the other system's claim that the unit roams there. The
FNE believes it only when this system's home record says the unit is served through that very link
(the link a Serving Registration of the unit was accepted on). It is checked before any call control,
stream or talk spurt state is touched; a claim that is not backed is dropped with one rate limited
warning per link (the same one used for the other refused roaming claims). A talker of the link's own
system (unflagged, or flagged with the link's identity) and a talker of a third system need no home
record here. A unit that moves between two serving systems mid-call stays admitted over its previous
link for as long as the Home Deregistration the home sent that link is unanswered, so the tail of
its call there (including the terminator) is still carried; once the previous serving system has
answered, its frames for the unit are dropped. Transit chains are covered, as the home record names
the link toward the first FNE of the chain, which is the link its voice arrives on. The talker SUID
field is not involved: it is read only from a host and never from a link.

Trunking signaling (TSDU) is not translated. A group that has no serving registration from
another system is carried by the talkgroup rules on each FNE. Once a group is registered by
another system, its calls are set up through its group home (see "Group call control between
systems") and the talkgroup rules no longer send it to other systems' FNE links.

## Group mobility between FNEs

The FNE implements the group mobility roles of TIA-102.BACA-B (5.5.1, 5.5.3 - 5.5.5) over the
ROAMING function, on FNE links that negotiated P25 roaming. Each system has one group serving
function, the FNE that holds the system identity, named as RFSS ID 0. Group messages arriving on a
host link are dropped.

| Sub-function | Message | Direction |
| --- | --- | --- |
| `0x08` / `0x09` | Group Serving Registration / response | serving to group home |
| `0x0A` / `0x0B` | Group Serving Deregistration / response | serving to group home |
| `0x0C` / `0x0D` | Group Home Deregistration / response | group home to serving |
| `0x0E` / `0x0F` | Group Home Query / response | group home to serving |

A group is named by its SGID: the WACN ID and System ID of its group home and a 16-bit Group ID.
A peer whose ROAMING function predates group mobility answers these requests with
`GEN_PROC_UNSUPPORTED`, and the serving side stops until a new trigger. The octet layouts of these
messages are in [TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

**Group home.** A group is homed here when an active talkgroup rule holds its Group ID. A serving
system must be listed in `p25RoamingGroupSystems` with that talkgroup; any other system is answered
`MME_SG_REG_DISALLOWED`, and a group with no active rule `MME_SG_UNKNOWN`. The group home keeps one
record per registered serving RFSS, refreshed by each registration and dropped at
`p25RoamingExpires`, on a Serving Deregistration from the link it was learned on (otherwise
`MME_OBJ_NOT_REG_AT_SERV`), or by a Non-Roamed Home Deregistration sent when the rule turns
inactive or the system is no longer allowed (checked every 5 seconds). The group home never sends a
Home Query; a serving or transit FNE still answers or relays one it receives (a Confirmed query too:
BACA 5.5.3(2)(b)(ii)(2) leaves the active check of a group optional, so it is answered from the
affiliations held, with no provisional answer). The group service profile carries only the rule's strapping as `g-sec` (strapped:
secure only; clear: clear only); every other attribute is absent and reads as its BACA default.

```yaml
system:
    p25RoamingGroupSystems:
        - netId: "DEE00"
          sysId: "13B"
          talkgroups:
              - 1
```

**Serving.** The first affiliation to a group homed elsewhere registers it with its group home over
the link toward that system (the system's FNE link, else the default upstream link). Affiliations
are counted per peer and unit, so a repeat changes nothing; the last one, or the peer going away,
deregisters the group. A registered group is refreshed at 80 % of its expires. An announcement group
named by the profile is registered as well. `MME_SG_REG_DISALLOWED`, `GEN_PROC_UNSUPPORTED` and a
Home Deregistration stop registration until a new affiliation; `MME_SG_UNKNOWN` stops it while any
affiliation remains; no answer within 10 seconds, or no link, marks the group home unreachable and
the next attempt waits 10 seconds (RetryTime). A Home Query is answered from the affiliations held
(`SUCCESS` or `MME_SG_UNKNOWN`); a Forced query also re-registers. A group home that went unreachable
still holds off the next attempt for RetryTime when its last affiliation leaves and a new one comes.

**Site host group reports.** A site host reports each unit's affiliation to a group homed elsewhere
to its own FNE, and the FNE counts it as one affiliation of that host. These sub-functions are used
only between a host and its FNE: an FNE link never carries them, and the FNE never accepts the
answers from a host.

| Sub-function | Message | Direction | Length |
| --- | --- | --- | --- |
| `0x10` | Host Group Affiliation Report | host to FNE | 21 |
| `0x11` | Host Group Affiliation Report Response | FNE to host | 35 |
| `0x12` | Host Group Affiliation Removal (not answered) | host to FNE | 21 |
| `0x13` | Host Group Status (unsolicited) | FNE to host | 35 |

Every message starts with the version, hop count and transaction ID (bytes 0 - 5) and the SGID
(bytes 6 - 12: WACN ID, System ID, Group ID). A report or removal carries the unit's registration
identity at bytes 13 - 20 (WACN ID, System ID, Unit ID): the home SUID of a roaming SU, or this
system's identity and the unit's address. A response or status carries the group status at byte
13 (0 registering, 1 registered, 2 unreachable, 3 disallowed, 4 unknown, 5 unsupported, 6 home
deregistered, 7 rejected) and the group service profile at bytes 14 - 34, in the layout of the
Group Serving Registration response; it is all zero unless the status is registered. The octet layouts,
including the 21-byte group service profile, are in
[TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

The FNE answers each report at once with the group's current status, and pushes a status whenever
the status or profile of a group changes afterwards (never "registering") to every host holding
affiliations to it. A report for a group of this system, Group ID 0 or an invalid unit identity is
answered "rejected". A report naming another group for the same unit moves the affiliation.

The count cannot stay wrong: the host repeats each accepted report every 60 seconds and the FNE
drops a report not repeated within 180 seconds; the host checks each accepted unit's local
affiliation every second and sends a removal when it is gone (deregistration, registration expiry,
another group, site reset); a host logging in again, or its link going down, drops all of its
reports at the FNE; and a host whose roaming link returns reports every accepted unit again. An
FNE whose ROAMING function predates these messages answers a report with `GEN_PROC_UNSUPPORTED`,
which the site treats as unsupported (`AFF_DENY`).

**Transit.** An FNE between the two relays group requests like unit mobility requests, and learns
from each successful registration it relays which link leads back to the serving RFSS, so the group
home's queries and deregistrations reach it.

## Unit-to-unit call control between systems

Unit-to-unit calls with a roaming party follow the TIA-102.BACA-B 6.5 roles (calling serving,
calling home, called home, called serving) over the FNE ROAMING function. Every FNE on the path
keeps a record per call; when roles share an FNE they collapse into one record. A control channel
host is the calling serving and the called serving end (see "Host behavior").

### Unit service profile

A home that answers a Serving Registration with success sends the SU's unit profile when the link
negotiated unit call control: u-ucall (`p25RoamingUnitCall`), u-upri (absent), u-dup (half
duplex), u-sec (`p25RoamingUnitSecure`), u-availcheck (both) and u-prefsetup (availability check).
The extended response is 27 bytes; the 21-byte form carries no profile and is still accepted. A
roamer without a profile, or with u-ucall `0`, has no unit-to-unit service.

u-gcall (`p25RoamingGroupCall`, TIA-102.BACA-B 3.8.2.4) travels in the response's flags octet, in
either form, as two denial bits: bit 6 "non-emergency group calls not permitted" and bit 5
"emergency group calls not permitted". The default (`3`, both permitted) leaves both clear, so the
response is the one sent before. The bits are negotiated separately: a peer adds
`"groupCallPermission": 1` to its RPTC `p25Roaming` object and the master sets bit `0x02` in the
configuration ACK. An FNE sends the bits only toward a link that negotiated them and clears them when
it relays the response toward one that did not; an older peer would reject the octet. A serving
host without them (or behind an FNE without them) reads both permitted, as for an absent u-gcall.

A serving host enforces u-gcall on air: a roamer's group voice request (`GRP_V_REQ`) of a kind its
home does not permit is denied with reason `$11` ("requesting unit not authorized", TIA-102.AABC-E),
the reason the host already airs for a roamer its home inhibited or restricted, since the home has not
authorized the unit for that service; no reason in the table names a call type. Its group voice
without a grant takes no self-grant either. An emergency request is checked against the emergency
permission. Talk spurts on a group call already granted to another unit are not checked again, and
the FNE does not check u-gcall itself. The octet layout of the
response and of the profile is in [TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

Unit call control is negotiated at login: a peer adds `"unitCall": 1` to its RPTC `p25Roaming`
object and the master sets bit `0x20` in the configuration ACK. A link without it never receives
the extended response or a call message; a call that would need such a link fails with
`GEN_PROC_UNSUPPORTED`.

### Messages

| Sub-function | Value | Meaning |
| --- | --- | --- |
| `ROAM_CALL_SETUP` | `0x40` | Asks the next role to set up the call. |
| `ROAM_CALL_PROGRESS` | `0x41` | Ringing or RF temporarily unavailable at the called serving. |
| `ROAM_CALL_RESULT` | `0x43` | Success or a `VCE_*` failure, back toward the calling serving. |
| `ROAM_CALL_CONFIRM` | `0x44` | The calling serving holds RF; the called serving may grant. |
| `ROAM_CALL_RELEASE` | `0x46` | Ends or cancels the call in one direction. |
| `ROAM_CALL_RELEASE_ACK` | `0x47` | Acknowledges a release at one hop; repeats its octets. |

Each message names its hop segment, the call ID, the originating RFSS, and both parties by full
SUID. Each FNE allocates its own segment ID toward the next hop. The octet layouts and the flag, role,
result, progress and release values are in
[TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

### Checks and timers

The calling serving checks that it holds the calling SU's registration; the calling home checks
registration, radio inhibit, that the called home is known, that the SU is known and enabled (RID
ACL), and its u-ucall; the called home checks registration, radio inhibit, u-ucall and the RID ACL
entry (known and enabled) of the called SU and decides direct call, duplex and protection. Failures return to the calling host as the
matching `VCE_*` code.

**Not authorized.** A home unit whose RID ACL entry is present but disabled is not authorized; a missing
entry stays an unknown unit. Its Serving Registration is refused `MME_SU_REG_DISALLOWED` (BACA
5.5.1(2b)(i)(3)), with no radio inhibit flag, and nothing is aired to it. While it is still registered
somewhere its calls are refused `VCE_CALLING_SU_NOT_AUTHOR` / `VCE_CALLED_SU_NOT_AUTHOR` and its
supplementary data `SDE_CALLING_NOT_AUTH` / `SDE_CALLED_NOT_AUTH`; once it is registered nowhere they are
refused as not registered (`VCE_*_SU_NOT_REG`, `SDE_*_NR`), the earlier check in the standard order. When
an entry is disabled for a unit the home has registered elsewhere, the next RID ACL check sends a
Non-Roamed Home Deregistration (local policy, BACA 5.5.5(3)). When it is enabled again nothing is sent:
the unit registers again on its own.

**Radio inhibited.** A home records one of its units radio inhibited when a Radio Inhibit is sent to it
(TIA-102.AABD-B 13.3, 13.3.1: on sending, whether or not the unit acknowledges). A Radio Uninhibit sent to
it replaces the record with a pending uninhibit, which only the unit's acknowledgement clears (13.4,
13.4.1), and a later Radio Inhibit replaces the pending uninhibit. The sources are an inhibit or uninhibit
trunking block from one of its own sites or its own command (REST, subscriber operation), cleared by the
unit's uninhibit acknowledgement on the same path, and a roaming r-inh / r-uinh through the home as
destination home. The record belongs to the home, not to a registration, so it survives moves between
serving systems: the Serving Registration of a radio inhibited unit, at any serving system, is accepted
with the radio inhibit flag (u-radinhib, BACA-B-2 3.8.2.15), and the serving site inhibits it on air. Its
calls are refused `VCE_CALLING_SU_INHIBITED` / `VCE_CALLED_SU_INHIBITED`, and its supplementary data
`SDE_CALLING_INHIBITED` / `SDE_CALLED_INHIBITED` except radio uninhibit, radio check and radio detach,
which still reach it. A change of the record sends nothing to the serving side: the serving site that airs
the command records the condition in its own profile of the roamer (13.3.1, 13.4.1). An FNE without a
P25 roaming identity records nothing. A command from another system that names an own unit by its
full identity (the unit flagged `NET_CTRL_DST_SUID` with this system's WACN ID and System ID,
from a unit or from a console, over a link the inhibit systems list permits) is carried out as before
and is now recorded in the same way: an inhibit makes the unit radio inhibited, an uninhibit makes
its uninhibit pending, and an acknowledgement from a unit of another system clears it. The
subscriber operation record is kept for commands in this system's own form only.

**Pending radio uninhibit.** A unit with a pending uninhibit is a normal unit (13.4): its calls and
supplementary data are not refused as inhibited, and its Serving Registration carries no radio inhibit
flag, so no serving site inhibits it again. The uninhibit is started again when the unit next makes its
presence known (13.4.1):

- At the home, a Serving Registration with presence Confirmed from any serving system (a registration
  timer refresh, presence Not Confirmed, does not count, nor does a repeated request). After the answer,
  the home FNE sends an r-uinh toward the serving system it just recorded, as destination home, from the
  system's General FNE address (`$WACN.$SYS.FFFFFC`, BACD 2.1.1), retransmitted unchanged until answered
  within `SD_Called_Home_Timeout`. The serving site airs it as for any r-uinh; an acknowledgement clears
  the record, and anything else leaves it pending until the next registration. One is open per unit at
  a time; there is no retry between registrations.
- At a serving site, a roamer still registered there whose r-uinh the site aired without an
  acknowledgement is held pending by that site, which clears the radio inhibited condition in its
  profile of the roamer. The roamer's next group affiliation or location registration at that site airs
  the uninhibit again, on the delivery repeat schedule, after the answer to the request. Its
  registration is not handled there: it reaches the home, which starts the uninhibit again itself. A
  new r-inh for the roamer, its acknowledgement or its leaving the site ends the site's pending state.
  No ISSI message carries the outcome of the site's own retry to the home, so the home learns of an
  acknowledgement only at the unit's next Confirmed registration, when it sends one more uninhibit,
  which the unit acknowledges.

An own unit of this system is held pending the same way by the control channel host that aired its
uninhibit, whether the command came from the REST interface, an operator, or the FNE (the home's
retry, or a command from another system), and it is started again at the unit's next presence
(13.4.1). The host holds the unit's address only: when it airs an uninhibit for a unit registered
at the site (or its FNE command arrives for one) and no acknowledgement follows, the host airs the
same abbreviated `EXT_FNCT_CMD` uninhibit again (function `$007E`, argument the FNE address
`$FFFFFC`, target the unit) after its answer to the unit's next unit registration, group
affiliation or location registration, once per such event, until the unit acknowledges it. A new
inhibit for the unit (REST, the FNE, or the site's automatic inhibit) replaces the pending
uninhibit. This is the one air behavior added with roaming disabled: the uninhibit repeats, with the
usual two copies, at those events and at no other time. The pending state is held in the host's
memory, only by the host that aired the command, and is lost when it restarts.

**Restart.** Radio inhibited and pending uninhibit records survive an FNE restart only with a home
state file (`p25RoamingStateFile`, see [Home state file](#home-state-file)); after the restart a radio
inhibited unit is flagged again in its next registration's profile and a pending uninhibit is started
again at the unit's next registration with presence Confirmed, exactly as before the restart. Without
the file they are lost: the radio itself stays inhibited (13.3.2), but the system treats it as not
inhibited, so calls to it are attempted and go unanswered rather than refused as inhibited, and a
pending uninhibit is forgotten and not started again. An operator uninhibit still works.

A home that finds its party inhibited while the setup waits for its answer cancels the setup and fails it
with the inhibited code; once the call has been answered, it releases the call (reason "policy"). The
media resource check never fails, and one unit profile from the configuration applies to every home
unit.

| Timer | Value | Behavior |
| --- | --- | --- |
| Setup | 32 s | No answer releases the call with reason "no response"; progress restarts it. |
| Confirm | 32 s | A success not confirmed in time releases the call. |
| Tu2uhangtime | 30 s | At the called home, restarted by voice; expiry releases the call. |
| Idle | 40 s (`p25RoamingCallIdleTimeout`) | At the other roles, restarted by voice; never below 40 s. |

Two setups between the same pair collide: emergency wins, then the higher priority, then the
greater calling SUID; the loser receives `VCE_COLLIDING_CALL`. In-call roaming segments never
collide.

Unit-to-unit voice that involves a roaming party is forwarded only along an established call,
in the direction of the talking party; any other such voice is dropped with one warning per
stream. A unit-to-unit terminator (TDU or TDULC) carries no `NET_CTRL_U2U` flag, as on a call with no
roaming party, so a terminator that an established call maps (same link, same two Unit IDs) goes to
call control like the call's voice; any other terminator takes the group path. Unit-to-unit grant requests and voice channel grants or answers that involve a roaming
party are no longer routed directly to the unit's FNE link; they are left to call control.

### In-call roaming

When a party of an established call registers at a new serving RFSS (BACA-B 6.5.3 for the called
SU, 6.5.4 for the calling SU), its home moves the call; the other party's side sees no message and
keeps its segments:

1. The home finds the party at the new location by its once-a-second location check, or earlier
   when the previous serving FNE's release on the old segment arrives first. From the registration
   on, it neither takes voice from nor sends voice toward the previous serving RFSS.
2. It sends `ROAM_CALL_SETUP` toward the new serving RFSS with the in-call roaming flag (`0x08`), the
   original call ID, origin and parties, the call's duplex and protection, and its initial
   transmitter. The target role is called serving for the called SU and calling serving for the
   calling SU; for the calling SU the setup travels from the called side toward the calling side.
   Transit FNEs relay it and the serving FNE passes it to its host.
3. The new serving host answers `ROAM_CALL_RESULT` success with RF available once it can grant, or
   a failure. Progress is not expected and the home ignores it.
4. On success the home sends `ROAM_CALL_CONFIRM` on the new segment (the host grants), then
   releases the previous segment with reason "roamed" and carries voice on the new segment.
5. A failure, a refusal or release by the new serving host, a link without unit call control, or
   no answer within 32 s ends the call: the remaining hosts receive `ROAM_CALL_RELEASE` (reason
   "roamed", or "no response" on the timeout) and a pending segment is cancelled. The home does not
   retry.

A previous serving FNE that loses the party releases its segment toward its host and toward the
home with reason "roamed"; the home keeps the call. A party that moves while the call is still being
set up ends the call (both hosts receive "roamed"). Not in BACA-B and so ending the call: a party no
longer registered anywhere, and a second move before the first new segment is up. A new serving FNE
that has not registered the party answers `VCE_SU_NOT_REG_BY_CALLED_SERV`, also for the calling SU.

Differences from BACA-B: the home deregisters the previous serving RFSS when it accepts the new
registration (unit mobility), before the new segment is up, rather than after tearing down the old
segment; the previous serving FNE then tears its segment down itself. A host takes in-call roaming
segments in both serving roles (see "In-call roaming at a host"); BACA-B 6.5.3.1 does not exempt the
new serving RFSS from an availability check the call's preference asks for, but no ringing may be
sent, and the host runs none.

### Host behavior

A control channel host offers unit call control with its roaming offer at login. A call with a
roaming SU here (WUID), or a unit of another system, uses call control; a call between two own
units keeps the local availability check and grant path unchanged. Hosts never send unit-to-unit
grants, grant requests, or answer requests or responses naming a roaming or foreign unit to the
network, and a network grant or answer block naming one is not aired. No trunking block of a call
set up by call control goes to the network either, even where both units have addresses here (a
roamer of this system called at a site of its home system): a request between the two units of
such a call is answered by the call (granted on its voice channel once it is established,
acknowledged again when it repeats this host's own setup, otherwise denied `DENY_SVC_IN_USE`) and
never starts a local availability check. The host retransmits its own call control messages and
answers copies from the FNE as described under Delivery: retransmission and resynchronization.

Calling serving (a Unit-to-Unit Voice Service Request with a roaming or foreign party):

1. The request is denied on air when the link did not negotiate unit call control
   (`DENY_SYS_UNSUPPORTED_SVC`), when the calling roamer was admitted without its home's answer
   (`DENY_REQ_UNIT_NOT_REG_HOME`), when protection is asked for and its profile says u-sec is off
   (`DENY_PROTECT_OPTION_NOT_VALID`), or when a call between the same units is being set up
   (`DENY_SVC_IN_USE`). u-ucall is checked by the calling home, not here.
2. `ROAM_CALL_SETUP` is sent with role calling serving. Direct call follows the roamer's
   u-prefsetup; for an own caller it follows `unitToUnitAvailCheck`. Emergency and protection come
   from the service options; priority is u-upri when stated, else the service-options priority.
   The SU receives ACK_RSP_FNE.
3. Ringing and RF temporarily unavailable at the called site are aired as QUE_RSP (`$2F` target
   queued, `$40` channel resources unavailable). A failure result is aired as DENY_RSP (table
   below); `VCE_CALLING_SU_NOT_REG` and `VCE_CALLING_SU_UNKNOWN` also send a Unit Registration
   Command.
4. On success the host waits up to 10 s for a voice channel (QUE_RSP `$40` once), grants it with
   the first talker named by the result as source, then sends `ROAM_CALL_CONFIRM` with RF
   available. No channel in time: DENY_RSP `$54` and `ROAM_CALL_RELEASE` (cancel).
5. A Cancel Service Request, or 32 s with no result: `ROAM_CALL_RELEASE` (cancel); the timeout also
   airs DENY_RSP `$50`. A release from the network during setup airs DENY_RSP (`$52` normal or
   cancel, `$50` hang time or no response, `$27` roamed, `$53` otherwise). A general response
   rejecting the setup airs `DENY_SYS_UNSUPPORTED_SVC`.

Called serving (`ROAM_CALL_SETUP` with role called serving):

1. A called SU not registered at this site answers `VCE_SU_NOT_REG_BY_CALLED_SERV`; a called SU in
   a grant or another call answers `VCE_CALLED_SU_BUSY`; another role answers
   `GEN_PROC_UNSUPPORTED`. An in-call roaming segment follows the next section instead.
2. Without the direct flag the host sends an answer request. It is extended, naming the caller by
   SUID, unless both units are own units named by their addresses; a roamer holding a WUID here is
   named by its SUID too. Proceed continues; deny answers
   `VCE_CALLED_SU_REFUSE_CALL`; wait sends `ROAM_CALL_PROGRESS` ringing; no answer in 15 s answers
   `VCE_CALLED_SU_BUSY`. A Cancel Service Request from the called SU before the setup is answered
   (while it is alerted, or while the host waits for RF) answers `VCE_CALLED_SU_REFUSE_CALL` (BACA
   6.5.2.4(7)(b)), not a release, so the calling SU is told target refused (`$2F`). A direct call
   skips the check.
3. Success is answered only with a voice channel reserved, with RF available and the first talker.
   With no channel free the host sends progress (RF temporarily unavailable) once and waits up to
   10 s, then answers `VCE_NO_RF`.
4. The grant is aired only on `ROAM_CALL_CONFIRM` with RF available; the reservation lasts 32 s.
   A release from the network ends the call and frees the channel; nothing is aired to the
   called SU when it comes before the grant.

In-call roaming at a host (`ROAM_CALL_SETUP` with the in-call roaming flag and role called serving
for a called SU that registered here, or calling serving for a calling SU that registered here):

1. `GEN_PROC_UNSUPPORTED` when the link did not negotiate unit call control;
   `VCE_SU_NOT_REG_BY_CALLED_SERV` when the moving SU is not registered at this site (an own unit by
   its Unit ID, a roamer by its WUID), in either role; `VCE_CALLED_SU_BUSY` when either party with
   an address here takes part in another call record, holds a grant no record of this call holds,
   or is in a local availability check, in either role. A record this host holds for the same call
   (same call ID and origin), in either role or on another segment, never makes a party busy.
2. No availability check, no progress, and nothing aired to either unit while the segment is set up.
   Success is answered with a voice channel reserved, RF available and the initial transmitter the
   home chose; with no channel free the host waits up to 10 s and answers `VCE_NO_RF`.
3. `ROAM_CALL_CONFIRM` with RF available grants the channel on air with the initial transmitter as
   source (first to talk, TIA-102.AABD-B 7.3.6); no confirm is sent back in the calling role.
4. The record keeps the FNE-chosen segment ID, apart from the IDs the host chooses for its own
   setups. Afterwards the host is the called side (releases toward the calling side) or the
   calling side (releases toward the called side, and takes a release toward the calling side on
   that segment). A release before the confirm frees the reservation and airs nothing; a confirm
   that does not come within 32 s sends `ROAM_CALL_RELEASE` (no response).
5. As the previous serving host, a release with reason "roamed" is handled as any release.

At either end, a voice channel released (or a reservation lapsing) sends `ROAM_CALL_RELEASE`
(normal once connected, no response before). When both serving roles of one call are at one host
they share one voice channel. A request from either party during an established call reuses its
voice channel with the requester as talker.

| Result | DENY_RSP reason |
| --- | --- |
| `VCE_NO_RTP` | `$53` no network resources |
| `VCE_NO_RF`, `VCE_NO_RF_AT_CALLED_SERV` | `$54` no RF resources |
| `VCE_CALLING_SU_INHIBITED`, `VCE_CALLING_SU_NOT_AUTHOR` | `$11` requester not authorized |
| `VCE_CALLING_SU_NOT_REG` | `$12` requester not registered with home |
| `VCE_CALLING_SU_UNKNOWN` | `$10` requester not valid |
| `VCE_CALLED_SU_NOT_REG` | `$25` target not registered with home |
| `VCE_CALLED_SU_INHIBITED`, `VCE_CALLED_SU_NOT_AUTHOR` | `$21` target not authorized |
| `VCE_CALLED_SU_UNKNOWN` | `$20` target not valid |
| `VCE_CALLED_HOME_UNKNOWN` | `$26` target home unknown |
| `VCE_SU_NOT_REG_BY_CALLED_SERV`, `VCE_CALLED_SU_BUSY` | `$27` target currently unavailable |
| `VCE_COLLIDING_CALL` | `$55` service already being initiated |
| `VCE_CALLED_SU_REFUSE_CALL` | `$2F` target refused |
| `VCE_CANNOT_PROTECT_AUDIO`, `VCE_CANNOT_UNPROTECT_AUDIO` | `$F1` protection option not valid |
| `VCE_VOCODER_MODES_UNACCEPTED`, `GEN_PROC_UNSUPPORTED`, other | `$FF` service unsupported |

Inhibited, busy, not registered by the called serving, and vocoder results have no exact deny code
and use the closest one.

On the voice channel the permit names both parties. RF voice is written with the talker's home
Unit ID, flagged `NET_CTRL_SRC_SUID` with its home system when it is a unit of another system, and
the listener's home Unit ID, flagged `NET_CTRL_DST_SUID` only when it is a unit of another system
and the talker is not of a different one (the header carries one system). Network voice to a
roaming SU here is accepted by its home Unit ID and aired to its WUID. While either party is of
another Home system the call's voice-user link control is the extended form (LCO 10: the target's
address here, or 0, and the talker's home Unit ID as Source ID) followed by the Source ID
Extension with the talker's full identity, so a source of another system with no address here is
named by its identity alone. A host marks network voice as a unit-to-unit call from the header's `NET_CTRL_U2U` flag on
every frame, so a voice channel permitted for the call airs it, late entry included.

A single host, which carries its own control channel and voice (`control.enable: true`, `dedicated:
false`), grants its own channel and has no permit. The call record of its own grant names both
parties instead: it names the call's RF voice and terminator as above, and, when the FNE flags the
talker but names a roaming SU listener here by its bare home Unit ID, maps that listener to its WUID
as a voice channel does from its permit. A terminator of the call from the network, and the
talkgroup hang that follows network traffic, keep the grant for the other party's reply instead of
releasing it (message trunking, as a voice channel's release does at its control channel); a
dedicated control channel keeps the grant the same way when its voice channel's terminator reaches
it over the network. The grant ends when its timer expires or it is released, which releases the
call and the other site's grant.

On the FNE, call-controlled unit-to-unit voice is written toward a site host or a downstream FNE only
when `privateCallRouting.enable` is `true` on that FNE (its default is `false`) and the peer list does
not deny that peer unit-to-unit calls; voice toward an upstream master is not subject to it. The call setup
messages do not check it, so with private call routing off a call can be set up and granted but
carries no voice to that peer.

Host limitations:

- Half duplex only, which is the conformant outcome for this site. The host's voice path runs half duplex
  calls only: a voice channel has one inbound frequency, and RF voice and network voice on it exclude each
  other, so both SUs cannot transmit at once. The trunking blocks' service options carry a duplex bit
  (TIA-102.AABC-E service options, bit 5); the host airs it clear in every grant and does not read it
  from a request. As calling serving the host states half duplex in its setup (u-dup half or an absent
  value both give half duplex at a home, TIA-102.BACA-B 3.8.5.4 and Table 33). A called home answers
  half duplex for a DVM roamer, whose u-dup is half. As called serving, a setup that states full duplex
  is answered and granted half duplex with a warning, and a result stating full duplex at the calling
  serving is kept half duplex the same way: the call record, the result and the confirm never state
  full duplex. That one case deviates: TIA-102.BACA-B 6.5.2.4 (5) expects a called serving that
  cannot carry the duplex the called home chose to refuse the call, but defines no result code for it,
  so the host carries the call half duplex instead of refusing it. A DVM called home chooses full
  duplex only for a unit with u-dup full, which a DVM home never states.
- An own unit roaming in another system is not reachable from the local path; calls between two
  own units never use call control.
- In-call roaming brings the SU onto the call by an ordinary unit-to-unit grant after the confirm;
  whether subscribers follow a grant for a call they were already in after re-registering is
  unverified.
- When a party moves to the host that already serves the other party of the same call, the new
  record does not share the voice channel the first one holds (it is held for the pair as first
  named); it takes another free channel or answers `VCE_NO_RF`.

## Group call control between systems

Group calls for a group with serving registrations from other systems follow the TIA-102.BACA-B
6.6 and 7 roles over the FNE ROAMING function: the group home FNE is the hub, every system that
registered the group is a serving, and an FNE between them is a transit. Each serving's part of a
call is a segment toward the home. ISSI SIP and RTP are not used; the roles travel as ROAMING
messages and the voice as ordinary P25 frames. Group call control needs the same login
negotiation as unit call control (`"unitCall": 1`); a peer without it never receives a group call
message, and a peer that answers one with `GEN_PROC_UNSUPPORTED` is treated as unreachable.

A terminator is written on every hop of the talk spurt before the message that ends the talk spurt
(`GRP_PTT_END`) is sent on any of them, at a serving FNE for its own talker and at the group home for
its own sites' talker and for a talker of a serving, so a segment still carries the talk spurt when
the terminator reaches it. If the terminator is lost the end of the talk spurt alone still ends it at
the group home and at the other servings; a site that did not hear the terminator ends on its own
network voice timeout.

The home's own sites take part as the home's co-located serving. When the home grants the floor to
a talker at a serving of another system, it sends every own site holding the group the same group
voice grant (`IOSP_GRP_VCH`, the talker by the identity its sites see) that a grant request at one of
its own sites gives the others, so a dedicated control channel grants its voice channel for the talk
spurt. A talker at one of its own sites gets the existing grant fan-out only. A group of this system
with no serving registration from another system is routed exactly as before.

### Messages

| Sub-function | Value | Meaning |
| --- | --- | --- |
| `ROAM_GRP_CALL_SETUP` | `0x50` | Sets up a segment (serving to home, or home inviting a serving). |
| `ROAM_GRP_CALL_RESULT` | `0x51` | Success or a `VCE_*` failure for a setup. |
| `ROAM_GRP_PTT_REQUEST` | `0x52` | A serving asks the home for the floor for a talker. |
| `ROAM_GRP_PTT_GRANT` | `0x53` | The home grants the floor. |
| `ROAM_GRP_PTT_START` | `0x54` | The home announces a talk spurt to the other segments. |
| `ROAM_GRP_PTT_DENY` | `0x55` | The home refuses or takes back the floor. |
| `ROAM_GRP_PTT_END` | `0x56` | A talk spurt ended. |
| `ROAM_GRP_PTT_WAIT` | `0x57` | The home holds the floor request of a confirmed call until the servings' RF is known. |
| `ROAM_GRP_CALL_RELEASE` | `0x58` | Ends one segment or the whole call. |
| `ROAM_GRP_CALL_RELEASE_ACK` | `0x59` | Acknowledges a release at one hop; repeats its octets. |
| `ROAM_GRP_CALL_MODIFY` | `0x5A` | A serving reports a change of its RF availability for a confirmed call. |
| `ROAM_GRP_CALL_MODIFY_ACK` | `0x5B` | Acknowledges a modification at one hop; repeats its octets. |
| `ROAM_GRP_HOST_RF_STATUS` | `0x5C` | Site host to its FNE only: whether the host can grant a voice channel. |
| `ROAM_GRP_HOST_FLOOR_WAIT` | `0x5D` | FNE to a site host only: the group home holds that host's group grant request. |

`0x57`, `0x5A` and `0x5B` are sent only on links that negotiated the confirmed group call
procedures, and `0x5C` and `0x5D` only between an FNE and its own control channel hosts that
negotiated them; neither host message ever crosses an FNE link.

Every message starts with version, hop count, segment ID, call ID, the full SGID and the serving
RFSS identity (23 bytes). A setup and its result add the originating RFSS; a setup adds the
confirmed and RF-available flags and the service options (emergency `0x80`, protected `0x40`,
priority level in the low three bits). The PTT messages add the talker by full SUID and the
stream ID that will carry its voice; a PTT start or end may name an all-zero talker when it is
not known. A PTT wait has the PTT grant layout. A modification and its acknowledgement add the
originating RFSS, the RF-available flag and a 16-bit sequence number. A result on a link with the
confirmed procedures may also carry the confirmed flag. A release adds its scope (segment `0`, call `1`) and a reason (`0` normal, `1` hang time,
`2` no response, `3` link down, `4` deregistered, `5` no members; an undefined reason is read as
normal, while an undefined scope drops the message). Lengths are fixed per
message (25 to 36 bytes; the two host messages 7 and 21 bytes); a message of any other length, a zero segment, call or Group ID, an
invalid identity or reserved service option bits is dropped. The octet layouts and the flag, result,
deny reason and release values are in
[TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

### Group home

- A setup from a serving the home has not registered for the group is answered
  `VCE_SG_NOT_REG`; a group not homed here `VCE_SG_UNKNOWN`. A protected or clear call the
  group's g-sec does not allow is answered `VCE_CANNOT_PROTECT_AUDIO` or
  `VCE_CANNOT_UNPROTECT_AUDIO`.
- The first segment creates the call and the home invites every other registered serving,
  including servings that register while the call is up. A serving that answers
  `VCE_SG_UNKNOWN` is removed from the group's serving list.
- The floor is granted at once to the first request (for a confirmed group, see
  [Confirmed group calls](#confirmed-group-calls)). A busy floor is taken over by an emergency
  request over a non-emergency talker; otherwise g-intmode decides: `0` never interrupts, `1`
  interrupts only for a higher priority level, `2` always interrupts. A request g-sec, g-access or
  g-ecap does not allow is denied. On a grant every other segment receives a PTT start and the
  voice; it is never sent back to the talker's segment.
- Tgchhangtime (30 s) is restarted by voice; expiry releases every segment. A serving that leaves
  ends only its own segment.
- When the home's invitation and a serving's setup cross, the home's call wins unless the
  serving's setup is an emergency or of higher priority; the loser receives
  `VCE_COLLIDING_CALL`.

### Serving

- A talker's first voice frame is not forwarded. The FNE checks that it holds the group's
  registration and applies g-access, g-ecap and g-sec, then sets up the segment toward the group
  home and sends a PTT request with the talker's full SUID. The setup is flagged confirmed when
  g-ccsetupT is not zero; RF is reported available unless a confirmed call is set up on a link with
  the confirmed procedures (see [Confirmed group calls](#confirmed-group-calls)).
- The request is repeated every 500 ms until a grant or deny. With no answer after 1 s the talker is
  denied.
- Voice is forwarded only after the grant. A deny, a home that cannot be reached, or a setup that
  is not answered in 5 s denies the talker through the grant denial path (TDU with
  `GRANT_DEMAND | GRANT_DENIAL`); there is no local-only fallback. The denial goes to the talker's
  host and, for a group homed elsewhere, to every voice channel that host announced. For a group homed
  elsewhere, header byte 13 (reserved, never read by older hosts) carries the group home's
  `ROAM_GRP_PTT_DENY` reason (1 busy, 2 protection, 3 not allowed, 4 no segment, 5 preempted), or 0 for
  any other denial (an undefined reason received from the group home is read as 0); a denial on a group of this system carries no reason.
- `VCE_SG_NOT_REG` or `VCE_SG_UNKNOWN` makes the FNE treat the group as unregistered and send a
  new serving registration.
- PTT starts and voice from the home are delivered to this FNE's host peers that reported the
  group, and to their voice channels.
- A segment ends when the registration goes away, no host holds the group, or it is idle for
  `p25RoamingCallIdleTimeout` (40 s by default, never less). The group home owns the call's teardown
  (Tgchhangtime); the idle timer only covers a lost release, so set it above a peer home's longer hang
  time. A setup of the segment the FNE already holds, arriving as a new message (not a copy answered
  from the kept answers), restarts it, as a re-INVITE keeps a session (TIA-102.BACA-B 6.6.4). Only one
  local talk spurt per group is set up at a time.

### Transit

A transit FNE forwards the messages between the home link and the serving link, decrementing the
hop count, and forwards voice only on the stream announced by the home's grant (toward the home)
or PTT start (toward the serving). A setup toward a serving with no link is answered
`VCE_SG_UNKNOWN`; a setup with no link toward the home is dropped. A link going down releases the
segment on the other side. The confirmed procedures pass a transit FNE unchanged between two links
that negotiated them: a PTT wait toward the serving, and a modification hop by hop toward the home
(acknowledged and retransmitted at each hop). Between a link with them and a link without them, the
transit FNE drops the PTT wait and the modification, clears the confirmed flag of a result sent to
the link without them, and sends a serving's new setup from a link without them toward the home
with only the RF-available flag, so the home treats that serving as an unconfirmed participant.

### Confirmed group calls

A group whose group home lists it in `p25RoamingConfirmedGroups` has a g-ccsetupT that is not zero
in the group service profile the home gives each serving registration. A serving honours the value
it receives; it has no setting of its own. The procedures follow TIA-102.BACA-B 6.6 (6.6.1.3.1
for the home's start decision), 3.8.5.2 (c-resavail) and 7.9.1 to 7.10.2 (the PTT transmit wait and
its timers), TIA-102.BACA-B-1 6.6.1.1, 6.6.1.2 and 3.8.5.6 (the confirmed call, its emergency
exception and c-groupcalltype), and TIA-102.BACA-B-2 3.8.1.7 (g-ccsetupT). A group with setup time 0,
or a link without the procedures, keeps the unconfirmed call byte for byte.

| TIA-102.BACA-B | Here |
| --- | --- |
| g-ccsetupT (BACA-B-2 3.8.1.7) | Group service profile field: 0 unconfirmed, 1 - 32766 the setup time in tenths of a second, 32767 confirmed with no limit. A larger value is refused in configuration and on the wire. |
| c-groupcalltype (BACA-B-1 3.8.5.6) | Confirmed flag of `GRP_CALL_SETUP`. The group home's flag decides the call; either end may clear it for an emergency talk spurt (see below). |
| c-resavail in the serving's INVITE or its 200 OK (3.8.5.2) | RF-available flag of the serving's `GRP_CALL_SETUP`, or of its successful `GRP_CALL_RESULT`, sent with the confirmed flag. |
| Re-INVITE with a changed c-resavail (6.6.1.3.1, 6.6.3) | `GRP_CALL_MODIFY` from the serving, acknowledged hop by hop with `GRP_CALL_MODIFY_ACK`. |
| Tgchstartconfirmed (6.6.1.3.1) | Started at the group home by the first floor request it cannot grant at once, set to g-ccsetupT x 100 ms (none for 32767). |
| PTT Transmit Wait (7.9.1) | `GRP_PTT_WAIT` to the requesting serving; one per request, and again for each repeat of it. A grant request at one of the home's own sites gets `GRP_HOST_FLOOR_WAIT` instead. |
| WaitTimeout (7.9.5, 7.10.2, Annex B) | 5 s at the serving after a wait; the request is repeated when it expires, while Trequest and RequestTimeout are stopped. |
| Queued response on air (TIA-102.AABD-B 7.1.2) | `QUE_RSP` with reason `$40` (resource not available) for the group voice service, aired by the requester's control channel host on `GRP_HOST_FLOOR_WAIT`. |

Group home:

- RF resources are sufficient ("a sufficient number of RFSSs", 6.6.1.3.1 (1)) when every segment is
  established, every segment that negotiated the procedures and set the confirmed flag reports RF
  available, and every one of the home's own sites that holds a member of the group (a unit of this
  system or a roamer affiliated there) can grant a voice channel by its host's last
  `GRP_HOST_RF_STATUS`. A segment of a serving without the procedures counts as ready once
  established; a site that holds no member is not counted; a site whose own control channel granted a
  held talker already carries that talk spurt and is not counted; a host that never reported counts as
  available, as at a serving FNE. Only a control channel host reports, so a conventional host (no
  control channel, including a DVRS) always counts as available. A site that leaves grants to the FNE
  (`authoritative: false`, connected to an FNE that grants) never grants such a talker by itself: its
  request goes to the FNE and the talker gets the queued response. A site that grants by itself has already put the talker on a voice
  channel; that talker's voice is held until the call starts and no queued response is aired there. A call with no segment (no serving registered elsewhere) is the
  group's own sites only and is not held.
- The home's own sites take part as a serving RFSS co-located with the home, and a talker there is
  held like a talker at a serving (6.6.1.1, where the originating RFSS may be the home). A grant
  request from a site whose control channel asks the FNE (a non-authoritative control channel)
  sets the call up and invites every registered serving; while RF resources are insufficient the
  request is held and the site's host receives `GRP_HOST_FLOOR_WAIT` naming the group and the talker
  (an own unit by this system's identity, a roamer by its home identity), and airs `QUE_RSP`. When
  the call starts the request is granted as it would have been at once (the group voice grant to
  every peer); if another request is preferred it is denied busy and the host denies its unit. A
  site whose control channel grants on its own (authoritative) has no request at the FNE: its
  talker is held at its first voice, the voice is dropped until the call starts, and a denial ends
  the talker on RF.
- At the first floor request of a call: when RF resources are sufficient, the floor is decided at
  once, as for an unconfirmed call. Otherwise Tgchstartconfirmed starts and the requester is told to
  wait. When RF resources become sufficient (a result, a new setup, a modification, a site host's
  report, or a segment leaving), or Tgchstartconfirmed expires (the home then grants, 6.6.1.3.1 (3b)),
  the waiting request with the highest precedence (emergency, then priority level, then arrival) is
  decided as a first request would be and every other waiting request is denied busy (7.9.1). A
  later request while the call is held is held as well, and a repeat of a held request is told to
  wait again. A segment that leaves drops its waiting requests, a site host that leaves drops its
  own, and a PTT end or a terminator drops that talker's. A call that waits does not hang up.
- Once a talk spurt has been granted the call has started and later requests are decided at once:
  DVM takes the option of 6.6.1.3.1 (4) not to re-check RF resources.
- A request from a serving without the procedures is decided at once.
- A modification is applied only from the segment's own link and only when its sequence is newer;
  it is acknowledged either way.

Emergency (TIA-102.BACA-B-1 6.6.1.1, 6.6.1.2.1 (2), 6.6.1.2.2 (8), 3.8.5.6): DVM keeps no group
emergency state, so a talk spurt with the emergency service option stands for the group's active
emergency condition, and DVM takes the permitted choice to set such a call up unconfirmed so that the
emergency proceeds without waiting:

- A serving FNE whose emergency talk spurt starts a new segment over a link with the procedures
  clears the confirmed flag in its `GRP_CALL_SETUP` and does not hold. Over a link without the
  procedures the setup keeps its bytes as before.
- A group home that receives such a setup, or whose own site's emergency talk spurt starts the call,
  sets the call up unconfirmed: its setups to every other serving carry no confirmed flag, and no
  request of the call is held.
- An emergency request on a call already set up confirmed and still waiting is held like any other
  and preferred when the call starts.
- A serving FNE takes `GRP_PTT_WAIT` on any segment over a link with the procedures, including one it
  set up unconfirmed, since a group home may still process the call as confirmed (6.6.1.2.2 (8)(a)).

Serving FNE:

- RF is available unless a control channel host holding a member of the group last reported (with
  `GRP_HOST_RF_STATUS`) that it cannot grant a voice channel. A host without a member of the group
  is not counted, so a busy site elsewhere does not hold the call; a host that never reported counts
  as available. When some sites holding members have a channel and others do not (partial
  availability), the FNE reports RF unavailable: the call waits until every such site can carry it
  or Tgchstartconfirmed expires.
- A change while the segment is established is sent as `GRP_CALL_MODIFY` with the next sequence
  number.
- On `GRP_PTT_WAIT` the FNE stops repeating the request and starts WaitTimeout; when the request came
  from a host's group grant request, that host receives `GRP_HOST_FLOOR_WAIT` naming the group and
  the talker.

Control channel host: the host sends `GRP_HOST_RF_STATUS` once the FNE confirmed the procedures, again
on each change of voice channel availability, and every 10 s. A dedicated control channel reports a
free voice channel in its pool. A control channel host that also carries voice on its one RF channel
(not dedicated) reports available only while that channel also carries no RF or network traffic, as
it would refuse a grant then; the talkgroup hang is not counted, since it refuses only another group.
On `GRP_HOST_FLOOR_WAIT` for a group grant request it is waiting on, it airs `QUE_RSP` and restarts
its 12 s answer timer; the grant or denial follows as for an unconfirmed call. On
`GRP_HOST_FLOOR_WAIT` naming a talkgroup of its own system, which its FNE holds as the group home, it
airs `QUE_RSP` for that unit (a roamer by its WUID; a roamer not registered here is not aired); the
grant or denial follows as for any own talkgroup.

A conventional host does not offer unit call control at login, so it cannot negotiate the confirmed
procedures and sends no `GRP_HOST_RF_STATUS`; its site counts as available.

### Voice on the network

Group voice for a group homed in another system flows only on established segments, matched by
the stream ID a PTT grant or start announced; any other such voice is dropped with one warning per
stream.

| Path | Destination fields | Source fields |
| --- | --- | --- |
| Own group to own site | Local talkgroup, unflagged | Talker unflagged when a unit of this system; flagged `NET_CTRL_SRC_SUID` with its home identity otherwise |
| Any group on an FNE link, or a group homed elsewhere | `NET_CTRL_DST_SUID` (`0x02`): talkgroup is the Group ID, header System ID and WACN ID are the group's home | Flagged with the talker's home identity when it is a unit of the group's system; an own unit unflagged; toward a site, a third-system talker is sent as source 0, named in full in the talker SUID field to a host that negotiated it |

### Talker of a third system

The message header holds one system. On a group homed elsewhere it names the group's home, so a
talker of a third system (neither this system nor the group's home) has no place in it. Between FNEs
nothing more is needed: the group home names the talker of every talk spurt in full in its PTT
messages (TIA-102.BACA-B-2 4.3.4), on the segment's link. Between a site host and its FNE the talker
SUID field carries it:

- Layout: one SUID field group (WACN ID 3 octets, System ID 2, Unit ID 3, as in `ROAMING` messages)
  in the 8-octet packet pad that ends every P25 message, and in bytes 24 - 31 of a 32-byte
  `GRANT_REQ`; all zero names no talker. See TN.1000 for offsets and an example.
- Use: only on group traffic flagged `NET_CTRL_DST_SUID` alone, with header source 0, for a talker of
  a third system: the FNE's voice, grant and grant denial toward a site, and a site's voice and group
  grant request toward its FNE.
- Negotiation: a host sends `"p25TalkerSuid": true` in its RPTC; an FNE with P25 roaming answers with
  bit `0x04` of the extended ACK. A host or FNE without it sends and receives today's bytes (a zero
  pad, a 24-byte request).

Whose claim it is, and what stops a forgery:

- The talker of a talk spurt from another system is the group home's claim, made in its PTT message
  on the established segment link; the serving FNE writes the field from that, never from the voice.
  An FNE never reads or passes on a field that arrived on an FNE link, from an upstream FNE, or from a
  peer that did not negotiate it; it clears the pad and writes its own field only toward hosts that
  negotiated it.
- The talker at a site is that site's claim. The FNE takes it only from a host that negotiated the
  field and admits it only as a roamer that host serves (its serving record names that host's link),
  as for any talker a host names; a claim for a unit served elsewhere is denied. A request whose field
  names this system or the group's home, or whose Unit ID differs from bytes 11 - 13, is dropped.
- A group home or a serving system can still name any display identity for a talk spurt it already
  holds the floor for. The field grants nothing: it is display only, on a granted talk spurt, and a
  receiving host ignores a field naming its own system or the group's home.

Group voice for a group homed elsewhere travels only on segment and member hops, so bridge, patch,
SysView and console peers never receive it with a field. At the group home a third-system talker is
named in the header by its home identity (`NET_CTRL_SRC_SUID`) as before, and bridge and patch peers
get the FNE address in local form.

Hosts still send and receive group voice for a group of this system as the local talkgroup, with a
roaming talker flagged `NET_CTRL_SRC_SUID`; that path is unchanged. A group homed in another system
is never sent by a host as the local talkgroup that serves it (see "Host behavior" below).

### Group grant request

A control channel host asks for a group homed in another system with the ordinary 24-byte
`GRANT_REQ`, and for a roaming SU of a third system with 32 bytes (see "Talker of a third system"):

| Bytes | Content |
| --- | --- |
| 4 - 6, 7 - 8 | WACN ID and System ID of the group's home |
| 11 - 13 | Requester: its home Unit ID when it is a roaming SU of another system, else its Unit ID |
| 15 - 17 | Group ID (16 bits) |
| 19 | `0x40` (`ROAM_GRANT_REQ_DST`) without the unit-to-unit bit: the destination is a group of the system in bytes 4 - 8; `0x20` (`ROAM_GRANT_REQ_SRC_OWN`) when the requester is a unit of the serving system |
| 20 - 21 | Mode (P25) and service options |
| 24 - 31 | Only with `0x40` alone, on a link that negotiated the talker SUID field: the requester's full home identity when it is a roaming SU of a third system |

Example: own unit `$001234` of `$DEE00.$13B` asks for group `$0FA1` of `$DEE00.$911`:
`00 00 00 00 0D EE 00 09 11 00 00 00 12 34 00 00 0F A1 00 60 02 04 00 00`.

The FNE accepts the destination flag on a group request only beside a home system in bytes 4 - 8,
for P25, from a site that negotiated P25 roaming. Bytes 4 - 8 naming its own system make an
ordinary talkgroup grant. Any other system hands the request to group call control as the floor
request of the site's control channel host; the answer is a group voice grant (`IOSP_GRP_VCH` TSDU,
header `NET_CTRL_DST_SUID` with the group's home, talkgroup the Group ID) or a grant denial. The
request names a home system, so it is sent only on a link that negotiated P25 roaming (see
"Compatibility with older peers"); a current FNE that does not support it drops it as malformed,
and the host's answer timer denies it. Grant requests from older hosts (bytes 4 - 8 zero, byte 19
without party flags) are unchanged, and a request of 22 or 23 bytes, which has no complete bytes 4 - 8,
is processed as a request of this system.

### Host behavior

The host uses the group's home identity whenever a local talkgroup serves a group homed in another
system. It learns that from an accepted affiliation of a unit here (control channel host), a grant
it made for such a group, the voice channel permit, or, on a host without control, the
`roamingGroupMap` entry of the talkgroup.

Control channel host, a group voice request on such a talkgroup (after the existing affiliation,
registration and group service profile checks):

1. The request is never granted locally, not even by an authoritative host. The host sends the
   group grant request above and waits for the FNE. A repeated request from the same unit waits on
   the first. A queued response is aired only when the group home holds the request of a confirmed
   call (see [Confirmed group calls](#confirmed-group-calls)).
2. The FNE's group voice grant puts the talker on a voice channel of the local talkgroup (the
   channel already serving the call when it is granted). The grant is not sent to the network, and
   its release sends no `GRANT_REL`, so the same-numbered talkgroup of this system is never granted
   or released by it. A call termination for such a talkgroup is aired but not sent to the network.
3. The voice channel permit names the group with `roamGrpNetId`, `roamGrpSysId` and `roamGrpId`. A
   voice channel refuses a permit whose group fields are incomplete, out of range or name its own
   system. A voice channel that does not know these keys sends the voice as the local talkgroup;
   all hosts of a site must be updated together.
4. A second talker during the call asks the FNE the same way. A talker keying up directly on the
   voice channel during hang time starts the FNE's floor request with its voice; the FNE forwards
   that voice only after the group home grants the floor.

Denials:

| Condition | Reason | Note |
| --- | --- | --- |
| Group not registered with its home (or unreachable), group service profile checks | `$53`, `$31`, `$F0`, `$F1` | Unchanged |
| No FNE link with P25 roaming, or the network is not running | `DENY_NO_NET_RSRC_AVAIL` (`$53`) | Closest available |
| A roaming SU of a third system asks and the FNE did not negotiate the talker SUID field | `DENY_SYS_UNSUPPORTED_SVC` (`$FF`) | Closest available; it cannot be named |
| A pool WUID with no roaming SU asks | `DENY_REQ_UNIT_NOT_VALID` (`$10`) | |
| More than 64 requests waiting | `DENY_NO_NET_RSRC_AVAIL` (`$53`) | Closest available |
| No answer from the FNE in 12 s | `DENY_CALL_TIMEOUT` (`$50`) | Longer than the FNE's own setup and wait bounds |
| Grant denial from the FNE, group home reason busy, preempted or none | `DENY_PTT_COLLIDE` (`$67`) | Closest available; the existing network-denied code |
| Grant denial from the FNE, group home reason protection (g-sec) | `DENY_PROTECT_OPTION_NOT_VALID` (`$F1`) | |
| Grant denial from the FNE, group home reason not allowed (g-access, g-ecap) | `DENY_TGT_GROUP_NOT_AUTH` (`$31`) | |
| Grant denial from the FNE, group home reason no segment | `DENY_NO_NET_RSRC_AVAIL` (`$53`) | |
| FNE grant but no voice channel | `DENY_NO_RF_RSRC_AVAIL` (`$54`) | The floor held at the group home ends unused |

Network voice and grants naming such a group (`NET_CTRL_DST_SUID`, group LCO):

- The group is mapped to the local talkgroup only when units here hold it (an accepted affiliation
  at the control channel, or the permit at a voice channel). A group this site does not serve is
  ignored.
- The FNE sends no grant for a talk spurt from another site. A dedicated control channel grants a
  voice channel on the first LDU1, as for network traffic, and remembers the grant for the group. A
  single host (control channel and voice on one host) grants itself the same way and remembers the
  grant for the group as well.
- What is aired: a roaming SU registered here by its WUID, an own unit by its Unit ID, and any
  other talker (a roaming SU of the group's system not registered here, or a third-system talker
  the FNE sends as 0) as source 0. A flagged talker of a Home system other than the site's, and a
  third-system talker named in the talker SUID field, is named S with its home identity in the
  Source ID Extension, whatever `allowExplicitSourceId` says. The field is read only when the FNE
  negotiated it, only beside source 0 unflagged, and only when it names neither this system nor the
  group's home; otherwise the talker stays source 0 with S clear.

Voice from RF on such a talkgroup is sent with `NET_CTRL_DST_SUID`, talkgroup the Group ID and the
group's home system in the header; the terminator (TDU, TDULC or the deferred terminator) is named the
same way. The talker is flagged `NET_CTRL_SRC_SUID` with its home Unit ID
only when it is a roaming SU of the group's system, and is unflagged when it is an own unit. A
roaming SU of a third system is source 0 unflagged with its full home identity in the talker SUID
field, and its group voice request is a 32-byte grant request, both only when the FNE negotiated the
field; otherwise its voice is not sent and its request is denied as before. Voice of a pool WUID with
no roaming SU is not sent.

A single host does not give the legacy group grant (`legacyGroupGrnt`) to RF voice that holds no
grant on such a talkgroup, to unit-to-unit voice to a roaming SU or a unit of another system, or to
voice of a pool WUID with no roaming SU: the transmission is refused and the talker must request
the grant, so the group home keeps the floor. Own units keying up on this system's own talkgroups
still get the legacy grant.

A grant denial from the FNE ends the talker's pending request and, when this host carries the
talker on RF, stops it as an in-call traffic reject does. The FNE sends the denial to the control
channel host and its voice channels; a voice channel holding the group's permit stops its RF talker
when the denial names it and ignores it otherwise, and airs nothing. A control channel host also
airs the deny.

Conventional and DVRS hosts (no control) do not learn group registrations. On such a host a
talkgroup with a `roamingGroupMap` entry is sent, and its grant demand TDU named, by the mapped
group with `NET_CTRL_DST_SUID`; never as the local talkgroup. The FNE drops the grant demand (a
terminator with no floor request) and starts the floor request from the voice; it admits the voice
only when a serving registration for the group exists at that FNE and denies it otherwise. The
host honours the grant denial by stopping the talker's network audio; nothing is aired. A talkgroup
without a map entry is this system's own group, unchanged.

With `allowRoaming` such a host holds every mapped group without an affiliated unit: it sends
`ROAM_HOST_GRP_AFFIL` for each group once the link negotiated P25 roaming, every 60 s after that,
and again as soon as a dropped link returns, naming the group itself as the unit (SUID bytes 13 - 20:
the group's WACN ID and System ID, Group ID as Unit ID, so each group is its own report). The FNE
registers the group with its group home like any unit's report and carries the group's voice to the
host while the registration holds. The host does not use the answer: a group the home refuses is
never registered and no voice arrives. A group taken out of the map lapses at the FNE's 180 s report
expiry, and all of the host's groups go with its link.

Limitations:

- A voice channel knows a roaming SU only from its permit, so it stops a roaming SU talker only when
  the permit named that SU. A voice channel older than home identities never receives the denial;
  the FNE drops its voice.
- On a group of the home's own system, a denial or preemption at the group home reaches only the
  control channel host of the talker's site; the FNE drops the voice of a talker on a voice channel.
- Only the group home's floor decision carries a reason; a denial the serving FNE makes itself
  (unregistered group, profile check, unreachable home, timeouts) carries none and airs `$67`.
- A failed voice channel grant after the FNE's grant is not reported to the FNE: no existing release
  message reaches the FNE's group call control. The floor ends when no voice follows within 5 s.
- A conventional or DVRS host with control signaling enabled learns groups homed elsewhere only from
  units' extended affiliations; it does not report its mapped groups without them.
- No queued response is aired while the request waits.
- Behind an older FNE nothing of this reaches the network: a control channel host has no
  negotiated P25 roaming and denies the request `$53`, and voice from a voice channel or
  conventional host on such a talkgroup is dropped at the link with the compatibility warning. It
  is never sent as the local talkgroup instead.

### Not implemented

| Item | TIA-102.BACA-B | Behavior instead |
| --- | --- | --- |
| Heartbeat | 7.8.1, 7.9.10 | No heartbeat; calls and segments idle for `p25RoamingCallIdleTimeout` (40 s, four heartbeat periods, by default) end. |
| Mute and unmute | 7.9.8, 7.9.9 | Not supported. |
| Losing audio | 7.9.1 | Voice before the grant is dropped, not kept. |
| Re-checking RF at later requests | 6.6.1.3.1 (4) | A permitted choice: once a confirmed call has granted a talk spurt, later requests are decided at once. |
| Queued response at an authoritative home site | 6.6.1.1 | A control channel that grants on its own grants before the FNE sees the talker; the talker is held at the FNE with its voice dropped, but no `QUE_RSP` is aired. |
| Re-INVITE from the home, crossing re-INVITEs | 6.6.3.2, 6.6.3.3 | SIP dialog mechanics: only the serving sends a modification, and the sequence number orders crossing copies; the home never modifies, so the 491 backoff and the INVITE-over-re-INVITE rule have nothing to act on. |
| Tgchconfirmsip | 6.6.4 | SIP and RTP session mechanics (a Type 2 SDP when no RTP session exists); not run, and the idle timer (`p25RoamingCallIdleTimeout`) ends segments. |
| RF availability per group from a host | 3.8.5.2 | A host reports whether it can grant any voice channel; the FNE makes it per group by counting only hosts with a member of the group. |
| Conventional site RF status | 6.6.1.2.1 (4) | A conventional host cannot negotiate the procedures and reports nothing; its site counts as available. |
| Vocoder modes | 7.7 | Not negotiated. |
| Election time | 7.9.1 | Telection is 0; the first request is granted. |
| TEndLoss, TFirstPacketTime | 7.9.7 | A granted talk spurt with no voice for 5 s, or 1 s after its last voice, ends. |
| g-eprempt | BACA-B-2 3.8.1.5 | The attribute (ruthless or non-ruthless pre-emption of RF resources for an emergency call) is carried in the group service profile but not acted on: an emergency call gets the next available resource, never one taken from another call. It does not decide the floor: an emergency talker taking the floor from a non-emergency talker is the group call control precedence rule (7.9.1), not this attribute. |
| RequestTimeout | 7.10.1 | A request unanswered after 1 s is denied, not granted. |

## Supplementary data between systems

Supplementary data (SD) with a roaming party, or with a destination in another system, follows the
TIA-102.BACD-B SD Distribution roles over the FNE ROAMING function: calling serving, calling home,
destination home, destination serving. Adjacent roles in one FNE collapse into one transaction;
an FNE that holds no role relays the request along its system table. Supplementary data between
own units at own sites is unchanged and never uses these messages.

### Services

| BACD function | Name | Addressed to | Request octets | Response octets |
| --- | --- | --- | --- | --- |
| e-alarm (`0x01`) | Emergency Alarm | group | 0 or 2 (B-1 special information, Man-Down) | 0 |
| e-acan (`0x02`) | Emergency Alarm Cancel | group | 0 | 0 |
| e-gcan (`0x03`) | Group Emergency Cancel | group | 0 | 0 |
| c-alert (`0x04`) | Call Alert | unit | 0 | 0 |
| msg (`0x05`) | Short Message | unit or group | 2 | 0 |
| s-qry (`0x06`) | Status Query | unit | 0 | 2 |
| s-up (`0x07`) | Status Update | unit or group | 2 | 0 |
| r-um (`0x08`) | Radio Unit Monitor | unit | 1, 2 or 11 (enhanced) | 0 |
| r-chk (`0x09`) | Radio Check | unit | 0 | 0 |
| r-det (`0x0A`) | Radio Detach | unit | 0 | 0 |
| r-inh (`0x0B`) | Radio Inhibit | unit | 0 | 0 |
| r-uinh (`0x0C`) | Radio Uninhibit | unit | 0 | 0 |
| i-rgrp (`0x0D`) | Individual Regroup (B-2) | unit | 6 | 6 |
| i-rcan (`0x0E`) | Individual Regroup Cancel (B-2) | unit | 0 | 0 |

Parameter octets pass unchanged at every hop, so the Man-Down flag arrives bit-exact. Any other
function code, a request to a General FNE address (Unit ID `$FFFFFC` and above, refused with
`SDE_CALLED_UNKNOWN`), a group-addressed unit function, or a parameter count other than the
table's, is refused. Unassigned sub-functions in `0x60`-`0x6F` are answered `GEN_PROC_UNSUPPORTED`.

### Messages

| Sub-function | Value | Meaning |
| --- | --- | --- |
| `ROAM_SD_REQ` | `0x60` | SD Distribution Request toward the destination, naming the role asked of the receiver. |
| `ROAM_SD_RSP` | `0x61` | SD Distribution Response (success, `SDE_RESPONSE_TIMEOUT`, `SDE_UNSUCCESSFUL_FWD`) or a hop rejection with an `SDE_*` code. |
| `ROAM_SD_SRSP` | `0x63` | Secondary response from the destination home to every serving still waiting. |
| `ROAM_SD_INTEREST_REG` | `0x64` | Group SD interest registration (serving to group home). |
| `ROAM_SD_INTEREST_REG_RSP` | `0x65` | Its answer: success with the lifetime, `MME_OBJECT_UNKNOWN`, `MME_OBJECT_REG_DISALLOWED` or `GEN_PROC_UNSUPPORTED`. |
| `ROAM_SD_INTEREST_DEREG` | `0x66` | Group SD interest deregistration. |
| `ROAM_SD_INTEREST_DEREG_RSP` | `0x67` | Its answer: success, `MME_OBJ_NOT_REG_AT_SERV` or `GEN_PROC_UNSUPPORTED`. |

`ROAM_SD_REQ`, `ROAM_SD_RSP` and `ROAM_SD_SRSP` share one layout (49 bytes plus 0-11 parameter
octets, at most 60): version, hop count, hop transaction ID, SD tag (calling serving RFSS identity
and a 32-bit sequence), source SUID, destination flags (bit 7 = group), destination SUID or SGID,
affiliated SGID (all zero when not affiliated), function, target role or result, the destination
serving RFSS of a group request, the parameter count and the parameter octets. These are the only
ROAMING messages larger than 39 bytes; an upstream link accepts them up to 60 bytes. The octet layouts of
these messages and of the interest messages, with the function, role and result values, are in
[TN.1000](TN.1000%20-%20Network%20Stack%20Technical%20Documentation.md).

### Roles, checks and timers

| Role | Checks (failure code) |
| --- | --- |
| Calling serving | Holds the source's registration: an own unit registered at the sending host, or a roamer whose served-roamer record names the sending host and its RFSS (`SDE_CALLING_NR`). This system's General FNE address as the source is an operator's request instead: r-inh or r-uinh from a host link of this system listed in `p25RoamingOperatorPeers`, or else `SDE_CALLING_NOT_AUTH`. Fills the affiliated group. |
| Calling home | This system's General FNE address as the source only through the calling serving role at this FNE (`SDE_CALLING_NOT_AUTH`), which then passes the checks that follow. Source in the RID ACL (`SDE_CALLING_UNKNOWN`); registered over the arriving link from the tagged RFSS (`SDE_CALLING_NR`); RID ACL entry not disabled (`SDE_CALLING_NOT_AUTH`); not recorded radio inhibited (`SDE_CALLING_INHIBITED`); destination home reachable (`SDE_HOME_RFSS_UNKNOWN`). |
| Destination home (unit) | Unit in the RID ACL and not a General FNE address (`SDE_CALLED_UNKNOWN`); the radio inhibit policy below (`SDE_CALLED_NOT_AUTH`); registered (`SDE_CALLED_NR`); RID ACL entry not disabled (`SDE_CALLED_NOT_AUTH`); not recorded radio inhibited, except for radio uninhibit, radio check and radio detach (`SDE_CALLED_INHIBITED`). A radio inhibit that passes is recorded as it is sent on toward the unit, a radio uninhibit that passes is recorded pending the same way, and an acknowledged radio uninhibit clears the record. |
| Destination home (group) | Group active here (`SDE_GROUP_UNKNOWN`); at least one interested serving or own site holding the group (`SDE_NULL_TARGET`). |
| Destination serving (unit) | Holds the unit's registration (`SDE_SU_NR_AT_SERVING`). |
| Destination serving (group) | Holds a registered Group SD interest for the group (`SDE_GROUP_UNKNOWN`). |

A request from another FNE is first held to the link rule (see "FNE system identity"), at every FNE
it reaches, home or transit, before the checks above: it speaks for the calling serving RFSS (the tag)
when it asks for the calling home role, for the source's home when it asks for the destination home
role, and for the destination's home (the unit's or the group's) when it asks for the destination
serving role, and is refused unless the link presented that system or lists it under `behind`, with
`SDE_CALLING_NR`, `SDE_CALLED_NOT_AUTH`, and `SDE_SU_NR_AT_SERVING` (unit) or `SDE_GROUP_UNKNOWN`
(group) respectively. Nothing is recorded or sent on. A request naming one of this system's units as
its source therefore arrives from another FNE only asking for the calling home role, from the
system serving the unit. Responses and secondary responses are matched to the link of the leg or
hop they answer and are not checked again.

Not authorized (`SDE_*_NOT_AUTH`) is a RID ACL entry that is present but disabled, and radio inhibited
(`SDE_*_INHIBITED`) a unit the home recorded after a Radio Inhibit, as for registration and unit calls
(see "Checks and timers" under unit-to-unit calls). `SDE_CALLED_NOT_AUTH` is also raised by the link rule
above and the radio inhibit policy below. The destination home returns the first success and sends a secondary response
to every other serving still waiting; when every serving answered unsuccessfully it returns the
last unsuccessful response, and when none answered at all (every one refused or its link failed)
`SDE_TRANSPORT_FAILURE` (some refused) or `SDE_DOWNSTREAM_TIMEOUT` (all failed).

| Timer | Value | Where | Expiry |
| --- | --- | --- | --- |
| SD_End2End_Timeout | 3.8 s | Calling serving FNE | `SDE_DOWNSTREAM_TIMEOUT` to the host. |
| SD_CalledHome_Timeout | 3.5 s | Destination home | `SDE_RESPONSE_TIMEOUT` back, and as a secondary to the servings. |
| SD_CalledServing_Timeout | 3.8 s | Every FNE after answering | A secondary response is relayed only within it; repeats of the request are answered again within it, and from the kept answer for 32 s after. |
| Local timeout | 3.0 s | Destination serving FNE | A host that has not answered counts as `SDE_UNSUCCESSFUL_FWD`. |
| Relay guard | 10 s | Calling home, transit | `SDE_DOWNSTREAM_TIMEOUT` back. |

A link that goes down fails every leg on it (`SDE_DOWNSTREAM_TIMEOUT` toward the source) and
drops transactions that arrived on it. A request repeated on the same hop is answered again once
answered and sent again, unchanged, on every leg still waiting while open; the same tag arriving on
another hop for the same role is dropped with a warning. The requesting host retransmits its request
until answered (see Delivery: retransmission and resynchronization); nothing else retries.

### Radio inhibit and uninhibit between systems

Radio inhibit (r-inh), radio uninhibit (r-uinh), radio detach (r-det), individual regroup (i-rgrp),
individual regroup cancel (i-rcan) and radio unit monitor (r-um) of this system's SUs are accepted from
another system only when this system's configuration allows it: the system must be listed in
`p25RoamingInhibitSystems`, which covers exactly these six functions. Radio check (r-chk) and the
other unit functions are not covered. This is local policy: TIA-102.BACD-B leaves the destination
home's check of the requester to the home, the trunking procedures recommend inhibiting only
provisioned units, and an error from the called home is permitted. The same refusal cause and link
checks apply to all six functions, as the rows below state. On the trunking block path the same list
covers the blocks that command a radio: the radio inhibit and uninhibit extended functions (standard and
the Harris forms), radio detach, individual regroup, its cancel, the selector lock and unlock, and the
radio unit monitor command; radio check and every acknowledgement stay open.

| Where | Accepted | Refused |
| --- | --- | --- |
| Destination home of an own SU (`ROAM_SD_REQ`, a function of the six) | Requester is an own SU that passed the calling home checks at this FNE; or requester's home (its SUID WACN ID and System ID) is listed in `p25RoamingInhibitSystems` and the request arrived on the link toward that system. | `SDE_CALLED_NOT_AUTH` (`0x17`) back toward the requester. Nothing is sent toward the SU's serving system or aired, and the SU's inhibit state is not changed. |
| Destination serving of a roamer (`ROAM_SD_REQ`, a function of the six) | The request arrived on the link the roamer's Serving Registration went out on (toward its home). | `SDE_SU_NR_AT_SERVING` (`0x23`), as for an SU not registered through that link. Nothing is aired. |
| Trunking block commanding a radio (`IOSP_EXT_FNCT` inhibit, uninhibit, detach, regroup, regroup cancel, selector lock or unlock; `IOSP_RAD_MON`, `IOSP_RAD_MON_ENH`) from an FNE link to another system that negotiated roaming | Naming an own SU: the requesting system (the source's home, or the link's system for a source that is a system address) is listed and the block arrived on the link toward it. Naming a roamer: the block arrived on the link toward the roamer's home. | Dropped; not repeated anywhere. |

Each refusal logs one warning naming the link, the requester's system and SU, the target SU and the
function, rate limited per link with the FNE's other roaming ingress drops; an accepted request is
logged as before. A requester's host airs `SDE_CALLED_NOT_AUTH` as `DENY_RSP` with
`DENY_TGT_UNIT_NOT_AUTH`; a DVM host originates r-inh and r-uinh as supplementary data only for an
operator (below), which no unit requested on air, so the host only logs the refusal. A DVM home FNE
originates an r-uinh only for its own unit's pending uninhibit (see "Radio inhibited" under unit-to-unit
calls), as destination home, so it passes no requester check; the serving FNE holds it to the link rule
above. Other requests that start in this system (consoles, sites, REST to own units and `dvmfnemgmt`)
do not pass these checks and are unchanged, and so are trunking blocks over links without negotiated
roaming.

The requester's system is the SUID WACN ID and System ID stated in the request by the sending FNE.
The FNE knows only the link the request arrived on and checks that it is the link toward the
stated system; it cannot authenticate the source SU of another system beyond that. Listing a
system lets its operators disable this system's SUs until they are uninhibited.

The other unit functions (call alert, short message, status query and update, radio unit monitor,
radio check, radio detach, individual regroup) are not affected by this policy; they are held only to
the link rule, which accepts a link that lists the requester's or the roamer's home under `behind` even
when that is not the link toward it. r-inh and r-uinh pass the link rule first and then this policy.

### Operator inhibit and uninhibit of a roamer

Radio inhibit and uninhibit are functions a console or an administrator starts toward a mobile SU, an
administrator being a console with an SUID (BACD Table 1, 2.1.1.11, 2.1.1.12), and they travel through
the calling home and the SU's home, which decides on them (BACD 5.4.1 - 5.4.3). A host REST `inhibit`
or `uninhibit` (`PUT /p25/rid`) of a roamer registered at the site follows that path:

1. The host sends `ROAM_SD_REQ` with role calling serving, function r-inh or r-uinh, the roamer's home
   SUID as the destination, and this system's General FNE address (`$WACN.$SYS.FFFFFC`, BACD 2.1.1
   item 3) as the source, which stands for the operator. It is retransmitted unchanged until the FNE
   answers, as any request from the site. Nothing is aired for the request itself: no unit asked for it,
   so there is no `ACK_RSP_FNE` or `DENY_RSP`. The same request still waiting for an answer is not sent
   again.
2. The FNE, as calling serving and calling home, takes a request with that source only from a host link
   of this system (not an FNE or upstream link) whose peer ID `p25RoamingOperatorPeers` lists, and only
   for r-inh and r-uinh; it then holds the source known, registered and authorized (BACD 5.4.2(2)).
   Anything else with that source, from any link, is answered `SDE_CALLING_NOT_AUTH` (`0x16`) with one
   rate-limited warning, and nothing is recorded or sent on. This is local policy; the key is absent by
   default, so the feature is off until it is configured.
3. The roamer's home applies "Radio inhibit and uninhibit between systems" above: this system must be
   listed in its `p25RoamingInhibitSystems` and the request must arrive on the link toward this system,
   or it answers `SDE_CALLED_NOT_AUTH`. A passed r-inh is recorded at the home as it is sent toward the
   serving system, and a passed r-uinh is recorded pending the same way.
4. The home's delivery comes back to the site through the serving FNE, which takes it only from the
   roamer's home link. The site airs the extended `EXT_FNCT_CMD` naming the roamer by its home identity
   and the source by this system's General FNE address, repeats it until the roamer acknowledges it or
   the delivery time ends, records the roamer radio inhibited from an r-inh on, and holds an
   unacknowledged r-uinh pending, exactly as for any r-inh / r-uinh delivered from the FNE. The
   roamer's acknowledgement goes back to the home, which clears a pending uninhibit or keeps it for the
   roamer's next Confirmed registration (see "Pending radio uninhibit"), and then to the site that sent
   the request.

The REST reply is sent once the request is handed to the FNE; the outcome is asynchronous and is logged
at the host (`P25 ROAMING SD, operator ... acknowledged` or `... not completed ... result = $xx`) and at
each FNE on the path. A REST `inhibit` or `uninhibit` of a roamer fails with HTTP 503 and nothing is
aired when roaming is not negotiated with the FNE or the request cannot be handed to the network; there is
no fallback to airing it at the site, which would pass by the home's permission and record. An own unit
at its home is unaffected: the REST command is aired in the abbreviated format as before, and nothing is
sent to the FNE. Radio check (`check`), which BACD gives the same console-to-unit status (2.1.1.9), is
still aired at the site directly and is not sent through the home.

### Group SD interest registration

The group home sends group SD to every serving RFSS that holds a Group SD interest registration
(BACA mobility object class 4), which is separate from the group voice registration (BACA 2.1.4.1:
the Group mobility object does not apply to SD). An FNE registers interest in a group homed in
another system while its group Serving Registration for that group is registered and has members
(local policy; DVM keeps no group emergency state and is a Non-Tracking RFSS, BACA-B-1 1.4, so this
interest is how its consoles see group supplementary data), names the same serving RFSS identity, refreshes
at 80% of the returned lifetime, retries 10 s after an unanswered request (5 s), stops on
`MME_OBJECT_UNKNOWN`, `MME_OBJECT_REG_DISALLOWED` or `GEN_PROC_UNSUPPORTED` until the trigger
returns, and deregisters when the trigger ends. The group home accepts it only for a group active
here and only from a serving RFSS holding a group Serving Registration over the same link (local
authorization policy), answers with the default lifetime (18000 s), and drops it at expiry, on
deregistration, when that group registration ends, or when the link goes down. A transit FNE
relays registrations and keeps the serving RFSS's route to deliver group requests. The group home
and every transit FNE take a registration or deregistration only from a link that presented the
named serving RFSS's system or lists it under `behind` (the link rule), and otherwise answer
`MME_OBJECT_REG_DISALLOWED` or `MME_OBJ_NOT_REG_AT_SERV` without relaying it or changing a route.
Home Deregistration of interest is not sent.

The group home also delivers to its own sites holding an affiliation to the group. A serving FNE
delivers to the sites with members in its group Serving Registration.

### Emergency alarm visibility

An emergency alarm, or its cancellation, is shown to an FNE's own peers as the emergency alarm
trunking block (`ISP_EMERG_ALRM_REQ`, or `ISP_CAN_SRV_REQ` for `EMERG_ALRM_REQ`), the block a
local alarm has always produced. Supplementary data only carries it between systems.

- Originating system: the host sends the trunking block as well as `ROAM_SD_REQ`. A roamer is
  named by its home identity (`NET_CTRL_SRC_SUID`). An own unit on a group homed elsewhere is named
  plainly on the talkgroup the site serves that group on. The FNE repeats the block to its own
  peers as any local alarm: sites, consoles and SysView. It never repeats it on another system's
  link. A roamer's block is kept off because the source is flagged. An own unit's block is kept
  off when its host has reported that unit on a group homed elsewhere.
- Destination system: the group home, and every serving with a Group SD interest registration,
  writes the block itself. It goes to the host peers holding the group (at the group home, the
  sites with an affiliation to it; at a serving, the sites with members in its group Serving
  Registration) and to every console and SysView peer, once each. The block is marked inbound
  (`NET_CTRL_ISP`).
  - A group of this system is named by its talkgroup. A source of another system is flagged with
    its home identity.
  - A group of another system is named by its home identity (`NET_CTRL_DST_SUID`), as group voice
    is. The source is flagged when it is a unit of the group's system and plain when it is an own
    unit. A source of a third system has Unit ID 0 in the header, because the header holds only
    one system.
  - The special information octets are carried into the block.
  - A group emergency cancel (`e-gcan`) is shown to the console and SysView peers only, as
    `ISP_CAN_SRV_REQ` with service type group voice, the emergency bit and the group (the form of
    TIA-102.AABD-B 11.3.4.1). The sites keep no group emergency state and are not sent it. It has no
    trunking block between a site and its FNE, so it is shown also when its tag names an RFSS of this
    system.
  - An alarm whose tag names an RFSS of this system is not shown again. Its site's block already
    reached these peers.
  - The block is written even when no host holds the group, so consoles see it. Consoles see it
    even when the request is refused with `SDE_NULL_TARGET`.
- A control channel host that receives the block logs it and does not air it, as for any inbound
  network alarm.
- A conventional or DVRS host holding a group of another system by its group report is among the
  host peers at a serving FNE. It handles a block naming that group by its home identity as an
  alarm on the talkgroup the `roamingGroupMap` assigns to the group, as it handles an alarm of this
  system on that talkgroup: it logs it and airs the block with that talkgroup when the source is an
  own unit. A roamer, or a source of a third system (Unit ID 0), has no address at the site; it is
  logged as source 0 and not aired. A group without a map entry is ignored. Consoles still receive
  the block from the FNE.
- No host acts on the cancellation block, as for a cancellation of this system from the network;
  it is not aired.
- Older peers: a block that names a roamer is flagged, so an older host, bridge or patch peer never
  receives it (bridges and patches carry voice only and ignore trunking blocks in any case). Such a peer sees nothing of a roamer's alarm; it never sees the roamer as an own unit
  with the same number. It does receive an own unit's alarm, as before. Console and SysView peers
  always receive flagged blocks (see [Compatibility with older peers](#compatibility-with-older-peers)).
  A console built without home identity support therefore shows the roamer's home Unit ID as an
  ordinary source ID. Upgrade such consoles and hosts before enabling roaming where roamers raise
  alarms.

### Host contract

Both sides are in place; the host's handling is described under "Supplementary data host behavior"
below.

- Calling side: for a request whose source is a roamer, whose destination unit is foreign or
  away, or whose destination group is homed in another system, the host sends `ROAM_SD_REQ` with
  target role calling serving, its own transaction ID, the tag (its own RFSS identity and a
  sequence it increments), source and destination by full identity, the function and its
  parameter octets. The affiliated group may be zero; the FNE fills it from the host's group
  report or the unit's local affiliation. The FNE answers exactly one `ROAM_SD_RSP`.
- Called side: the FNE sends `ROAM_SD_REQ` with target role called serving for an SU (or a group)
  at the host's site. The host delivers it on air and answers one `ROAM_SD_RSP` within 3 s: success
  on the SU's acknowledgement (with the s-qry or i-rgrp response octets; for a group, once sent),
  `SDE_SU_NR_AT_SERVING` when the SU is not at the site, or `SDE_UNSUCCESSFUL_FWD` when it did not
  answer. A `ROAM_SD_SRSP` ends any retry. A host may receive a group request it originated (its
  own tag) and does not repeat it.
- The emergency functions are acknowledged on air by the host as today; the result only reports
  delivery. The host also sends the emergency alarm trunking block (see "Emergency alarm
  visibility" above).
- A group emergency cancellation (`CAN_SRV_REQ` with service type group voice and the emergency bit,
  TIA-102.AABD-B 11.3.4.1) is sent as `e-gcan` toward the group home (BACA-B-1 6.6.8.1) and
  acknowledged on air for the group voice service; no trunking block is sent for it. DVM keeps no group
  emergency state (a Non-Tracking RFSS, which may count every SU as sufficiently privileged), so the
  host sends it for any SU and changes nothing on air. An own unit's cancellation on an own talkgroup
  keeps the local acknowledgement and is also sent to the FNE, the group home, which sends it on to the
  serving systems with a Group SD interest registration (BACA-B-1 6.6.8.2) and shows it to its
  consoles; every serving FNE that receives it shows it to its own consoles. A delivered `e-gcan` is
  answered at a site without airing anything. A host without negotiated roaming handles the
  cancellation as before.
- A host that does not send `ROAM_SD_REQ` (built before the host side, or a host that is not a
  control channel) may still send supplementary data as a trunking block. Some blocks are delivered
  to this FNE's own sites only and never repeated to another system's link:
  - a block with a roaming party (a flagged source or destination, or an own unit registered in
    another system);
  - an emergency alarm or its cancellation from an own unit that its host reported on a group homed
    elsewhere.

  A flagged destination reached only through another system is dropped. One warning is logged per
  block.

| SD result | On air (to the requester) |
| --- | --- |
| Success | `ACK_RSP_FNE`, or the forwarded response (s-qry status) |
| `SDE_CALLING_NR` (`0x14`) | `DENY_REQ_UNIT_NOT_REG_HOME` |
| `SDE_CALLING_UNKNOWN` (`0x1E`) | `DENY_REQ_UNIT_NOT_VALID` |
| `SDE_CALLING_INHIBITED` (`0x13`) | `DENY_REQ_UNIT_NOT_VALID` (closest available) |
| `SDE_CALLING_NOT_AUTH` (`0x16`) | `DENY_REQ_UNIT_NOT_AUTH` (closest available) |
| `SDE_CALLED_NR` (`0x15`) | `DENY_TGT_UNIT_NOT_REG_HOME` |
| `SDE_CALLED_UNKNOWN` (`0x1F`, obsolete `0x73`) | `DENY_TGT_UNIT_NOT_VALID` |
| `SDE_CALLED_INHIBITED` (`0x1D`) | `DENY_TGT_UNIT_NOT_VALID` (closest available) |
| `SDE_CALLED_NOT_AUTH` (`0x17`) | `DENY_TGT_UNIT_NOT_AUTH` (closest available) |
| `SDE_HOME_RFSS_UNKNOWN` (`0x20`) | `DENY_TGT_HOME_UNKNOWN` (unit); `DENY_TGT_GROUP_NOT_VALID` (group, closest available) |
| `SDE_GROUP_UNKNOWN` (`0x21`, obsolete `0x72`) | `DENY_TGT_GROUP_NOT_VALID` |
| `SDE_NULL_TARGET` (`0x74`) | `DENY_TGT_GROUP_NOT_VALID` (closest available) |
| `SDE_SU_NR_AT_SERVING` (`0x23`) | `DENY_TGT_UNIT_UNAVAILABLE` (closest available) |
| `SDE_UNSUCCESSFUL_FWD` (`0x78`) | `DENY_TGT_UNIT_UNAVAILABLE` (closest available) |
| `SDE_RESPONSE_TIMEOUT` (`0x77`) | `DENY_CALL_TIMEOUT` (closest available) |
| `SDE_TRANSPORT_FAILURE` (`0x75`), `SDE_DOWNSTREAM_TIMEOUT` (`0x79`) | `DENY_NO_NET_RSRC_AVAIL` (closest available) |
| `SDE_REQUEST_UNKNOWN` (`0x70`), obsolete `0x71` | `DENY_SYS_UNSUPPORTED_SVC` (closest available) |

### Supplementary data host behavior

A control channel host serves both of its roles in `SuppDataControl`
(`src/host/p25/SuppDataControl.{h,cpp}`). It sees each inbound TSBK before the local service path.

Calling serving (requests from RF):

- A request takes this path when a party is a roamer registered here (a pool WUID), when it names
  a unit of another system by its full identity (an extended request), or, for the emergency
  functions, when the source is a roamer or the talkgroup is a group homed elsewhere that the unit
  is accepted on. A request between own units on own talkgroups keeps the local path unchanged.
- Services sent: call alert (`CALL_ALRT_REQ`), short message (`MSG_UPDT_REQ`, the 16-bit message
  as two octets), status update (`STS_UPDT_REQ`, user status then unit status), radio unit monitor
  (`RAD_MON_REQ`, one octet: the TX multiplier), emergency alarm (`EMERG_ALRM_REQ`, the two special
  information octets when either is nonzero, otherwise none), and emergency alarm cancellation
  (`CAN_SRV_REQ` for `EMERG_ALRM_REQ` naming its group).
- Checks before sending, each denied on air and never sent:
  - Roaming must be negotiated on the FNE link, or the request is denied
    `DENY_SYS_UNSUPPORTED_SVC`. It is never served as a local-only action.
    `BaseNetwork::writeMaster()` refuses the `ROAMING` function on such a link as well.
  - An own source needs the site RID ACL and a registration here.
  - A roamer needs its home's answer, or it is denied `DENY_REQ_UNIT_NOT_REG_HOME`. A roamer with
    no access, emergency-only access or inhibited is denied `DENY_REQ_UNIT_NOT_AUTH` for anything
    but the emergency functions.
  - An own talkgroup must pass the talkgroup ACL.
  - An unknown or unregistered roamer is left to the local path, which commands it to register.
- The request carries the host's transaction ID, a tag of the site's RFSS identity and a sequence
  (seeded from the clock at start-up), the full source and destination identities, and the group
  the source is affiliated to here by its home identity (zero when it has none).
- When the request is sent, the requester gets `ACK_RSP_FNE` sourced by the FNE (pending). It names
  the requester alone; a roamer is named by its home WACN ID, System ID and Unit ID (AIV=1, EX=1,
  TIA-102.AABC-E 6.2.1.1), an own unit by its address as before. The emergency functions get the same acknowledgement as a local alarm. They also go to the FNE as
  the emergency alarm trunking block that the local path writes, with a roamer named by its home
  identity, so this system's own peers see the alarm. A repeat of a pending request is
  acknowledged again but not sent again.
- On `ROAM_SD_RSP` (matched by transaction ID, tag sequence and function):
  - Success is aired as `ACK_RSP_FNE` sourced by the target unit. Between two own units it is the
    abbreviated form (additional information = the target's address here). Otherwise it is the
    extended form, which names the requester and the target by their SUIDs (Source Address "No
    unit" when the target has no address here).
  - A failure is aired as a deny with the reason from the table above.
  - A general response rejecting the request is aired as `DENY_SYS_UNSUPPORTED_SVC`.
  - With no answer within 5 s (longer than the FNE's own end-to-end timer) the request is denied
    `DENY_NO_NET_RSRC_AVAIL`.
  - For the emergency functions the result is logged only.

Destination serving (`ROAM_SD_REQ` with target role called serving):

- Unit delivery: the destination must be registered at this site, or the host answers
  `SDE_SU_NR_AT_SERVING`. The source is named by its address here: its WUID when it roams here,
  its Unit ID when it is an own unit. The OSP is abbreviated only when the source and the
  destination are both own units; otherwise it is the extended form, which names both by their
  SUIDs (a source with no address here has Source Address "No unit"). The host airs:
  - `CALL_ALRT`, `MSG_UPDT` or `STS_UPDT`, and waits for `ACK_RSP_U` from the unit for that
    service;
  - `STS_Q`, and waits for `STS_Q_RSP`; the two status octets go back as the response parameters;
  - `EXT_FNCT_CMD` check, inhibit or uninhibit, and waits for the matching `EXT_FNCT_RSP`
    acknowledgement. The extended command carries the source's Unit ID as the argument with its
    WACN ID and System ID.
- The unit may answer in either form. An extended answer matches only when it names the delivery's
  source by its SUID; one that matches no delivery is consumed and not forwarded.
- The OSP is aired again every second. The unit's acknowledgement is answered `SUCCESS`.
  Without one by 2.5 s the host answers `SDE_UNSUCCESSFUL_FWD`.
- `ROAM_SD_SRSP` ends the repeats.
- A repeated request is answered again from the stored answer for 3.8 s.
- An acknowledgement that answers a delivery is consumed. It does not reach the local path or the
  network.
- Group delivery: nothing is aired. Group supplementary data is not routed to mobile SUs, and a
  control channel does not air a network emergency alarm. If the group has a talkgroup here, the
  host logs the request (an activity log line for an emergency alarm) and answers `SUCCESS`;
  otherwise it answers `SDE_UNSUCCESSFUL_FWD`. Its own group request coming back (its own tag) is
  answered `SUCCESS` and not repeated. Consoles at the destination see the alarm because the FNE
  writes the trunking block itself (see "Emergency alarm visibility").

Host limitations:

- A console or other peer built without home identity support shows a roamer's alarm under the
  roamer's home Unit ID as an ordinary source ID; SysView shows it by the roamer's full identity.
  Older hosts, bridges and patch peers do not receive it at all (see "Emergency alarm visibility").
- The host does not encode the extended `RAD_MON_CMD`.
- The host cannot tell that an own unit is registered in another system (away). A request
  between own units keeps the local path.
- Not sent from RF:
  - status query: the inbound `STS_Q_REQ` has no local handling;
  - radio check, inhibit, uninhibit, detach and individual regroup: there is no subscriber
    originator for these. A host REST `inhibit` or `uninhibit` of a roamer is sent as r-inh / r-uinh
    for an operator (see "Operator inhibit and uninhibit of a roamer").
- Not delivered (answered `SDE_UNSUCCESSFUL_FWD`): radio detach, individual regroup and its
  cancellation, and radio unit monitor. The `RAD_MON_CMD` encoder (`IOSP_RAD_MON::encode()`) adds
  the source and target addresses into one field, so the command would not name the target.
- Hosts that share one RFSS identity keep tags apart only by their clock-seeded sequences.

### Departures from TIA-102.BACD-B

| Item | BACD | Behavior instead |
| --- | --- | --- |
| Transport | 3, 4 | DVM ROAMING messages, one transaction ID per hop, instead of SIP MESSAGE and 200 OK. A hop rejection is an `ROAM_SD_RSP` with the code. |
| SD Monitor messages | 5.5 | Not sent; the FNE logs identifiers and codes only. |
| `SDE_PREVIOUS_RESPONDER` | 5.4.3(4c) | A later success is ignored, not answered (there is no response acknowledgement). |
| `SDE_REQUEST_UNKNOWN` | 5.3.4 | An unmatched response is dropped and logged. |
| SD_CalledHome_Timeout start | 5.4.3(3b iii) | Started when the request is forwarded (there is no 200 OK). |
| Inhibit and authorization checks | 5.4.2, 5.4.3 | Authorization is the RID ACL entry being enabled; radio inhibit is the home's in-memory record (see "Checks and timers" under unit-to-unit calls). Per-function authorization has no data source at the FNE, except the radio inhibit and uninhibit policy (`SDE_CALLED_NOT_AUTH`, see [Radio inhibit and uninhibit between systems](#radio-inhibit-and-uninhibit-between-systems)) and the operator's source, this system's General FNE address, authorized only for r-inh and r-uinh from a listed host (`SDE_CALLING_NOT_AUTH`, see [Operator inhibit and uninhibit of a roamer](#operator-inhibit-and-uninhibit-of-a-roamer)). |
| General FNE destinations | 2.1.1 item 3 | Refused with `SDE_CALLED_UNKNOWN`. |
| Group short message and status update | Table 1 | Accepted on the group path like the emergency functions. |
| Group SD interest Query, Home Deregistration | BACA 5.5 | Not used. |

## Known limitations and unverified behaviour

**Verification status.** The only roaming behaviour verified over the air, on 2026-12-03, is group
voice of a roaming SU between two sites. Everything else is covered only by unit tests and the
in-process multi-FNE harness: unit-to-unit calls with a roaming or foreign party, group call control
between systems, supplementary data, emergency alarms, in-call roaming, and the corrections made
during this work. No over-the-air test across two separately configured DVM systems has been made.

The sections above describe each limitation in context. In summary:

- No roaming traffic is carried through an older host or FNE. Every host of a site (control channel,
  voice channels, conventional and DVRS) and every FNE on the path must run a build with P25 roaming
  (see [Compatibility with older peers](#compatibility-with-older-peers)).
- P25 Phase 2 is not covered: neither the FNE's Phase 2 call handler nor the host's Phase 2 voice path
  has any roaming handling.
- On the FNE, call-controlled unit-to-unit voice reaches a site only with `privateCallRouting.enable:
  true` (see "Host behavior" under unit-to-unit call control).
- One unit service profile (`p25RoamingUnitCall`, `p25RoamingUnitSecure`, `p25RoamingGroupCall`) applies
  to every unit of a system; there is no per-unit profile. u-upri is never stated. u-gcall reaches only
  serving hosts that negotiated it; any other serving treats the roamer as permitted both kinds of group
  call.
- Group priority (`g-pri`) and group hang time (`g-rfhangt`) are not applied (see "Groups homed in
  other systems"). A DVM group home states only `g-sec` in the group service profile.
- A talker of a third system (neither this system nor the group's home) cannot be named in a header:
  it is named only by the talker SUID field between a host and its FNE, which both must negotiate.
  Toward or from a host without it, a third-system roamer's group voice request on a group homed
  elsewhere is denied, its voice is not sent, and a third-system talker from the network is aired as
  source 0. Emergency alarm blocks shown from another system still name such a source as Unit ID 0.
- A failed voice channel grant after the FNE's group grant is not reported to the FNE; the floor at the
  group home ends when no voice follows within 5 s.
- The FNE holds a group grant by talkgroup and the talker's Unit ID, not its home system. A grant
  release is accepted only from the host holding the grant, but it is matched on the Unit ID alone:
  a release naming a roaming source also ends that host's grant on the talkgroup for an own unit
  with the same Unit ID, and the reverse.
- A conventional or DVRS host with control signaling enabled does not report its mapped groups; it
  learns groups homed elsewhere only from units' extended affiliations. A conventional or DVRS host
  needs `allowRoaming` with a valid WUID pool to hold its mapped groups, although it assigns no WUID.
- In-call roaming to a site that already serves the other party takes a second voice channel.
- A roaming SU's emergency alarm is not aired at a conventional or DVRS site (the roamer has no
  address there); consoles and SysView still receive it.
- Hosts do not encode the extended (SUID) form of radio unit monitor, and several supplementary data
  services are not sent from RF or not delivered (see "Supplementary data host behavior").
- A host REST `inhibit` or `uninhibit` of a roamer reports only that the request was sent; its outcome
  is in the host and FNE logs. A host REST `check` of a roamer is aired by the site directly and is not
  sent through the roamer's home.
- An own unit cannot reach an own unit served by another system, and a unit route learned over an
  upstream link is not recorded.
- Whether subscribers follow the unit-to-unit grant that brings them back onto a call after in-call
  roaming is unverified.
- The ISSI gateway set elects, fences and carries ROAMING messages between the home FNE and the active
  gateway, but a gateway does not yet speak ISSI to a remote system: an envelope the home sends is
  dropped at the gateway with a warning that it has no ISSI transport, and nothing reaches the home from
  a remote system. The ISSI gateway links negotiate no unit or group call control. A gateway is ready
  whenever its `issi` configuration is enabled, not yet when its ISSI side is serviceable. The gateway set
  has been tested only in-process and over loopback between FNEs, never against another ISSI
  implementation.

## Compatibility with older peers

An older peer is a host or FNE built without P25 roaming. It keeps working for own-system
traffic. It never receives anything specific to roaming, and roamers and groups homed in other
systems are not carried through it.

### What is negotiated

- An FNE answers the RPTC with the extended ACK (flags, WACN ID and System ID) only when it has P25
  roaming available and the peer sent `p25Roaming` or `p25HomeIdentity`. Every other peer gets the
  1 byte `$80` ACK it got before.
- `p25Roaming` is the control channel's roaming offer. P25 roaming is active on a link only after
  both sides confirm it. That covers the `ROAMING` function, the SUID announcements and, on an
  upstream FNE link, a party named by its home identity.
- `p25HomeIdentity` is a boolean login key that every current host sends. It marks a host that
  understands the `NET_CTRL_SRC_SUID` / `NET_CTRL_DST_SUID` control bits even when it offers no
  roaming (for example a conventional, DVRS or voice channel host without `allowRoaming`). Older FNEs
  ignore the key.
- `"unitCall": 1` in the `p25Roaming` object offers unit and group call control; the FNE answers with
  bit `0x20` of the extended ACK (see TN.1000).
- `"groupCallConfirmed": 1` in the `p25Roaming` object, sent with `"unitCall": 1`, offers the
  confirmed group call procedures; the FNE answers with bit `0x08` of the extended ACK only to a peer
  that offered it, and only together with bit `0x20`. A peer of an earlier revision of this branch
  sends no offer and reads no bit: its segments, and its hosts' requests, run unconfirmed (see
  [Confirmed group calls](#confirmed-group-calls)).
- `"systemWuid": 1` with `wuidStart`/`wuidEnd` in the `p25Roaming` object offers to take the host's
  roaming WUIDs from the FNE; an FNE with a system WUID pool inside that range answers with bit `0x10`
  of the extended ACK (see "System WUIDs" and TN.1000).
- `p25TalkerSuid` is a boolean login key that every current host sends. An FNE with P25 roaming
  answers it with bit `0x04` of the extended ACK; only then do the two exchange the talker SUID field
  (see "Talker of a third system"). Older FNEs ignore the key, and an older host never gets the field.
- `"groupCallPermission": 1` in the `p25Roaming` object offers the u-gcall bits of the Serving
  Registration response; the FNE answers with bit `0x02` of the extended ACK. A peer without it never
  receives the bits (see [Unit service profile](#unit-service-profile)).
- `"isgw"` in the `p25Roaming` object offers an FNE as one of its system's ISSI gateways, on its link to
  its home FNE only; the home answers with bit `0x01` of the extended ACK when it admits the gateway (see
  [ISSI gateway set](#issi-gateway-set) and TN.1000). Only that link carries the gateway messages.
- A host learns whether its FNE knows the control bits from the ACK's roaming capable bit. A
  1 byte ACK leaves it clear.

### What an older peer sees

- The base 1 byte RPTC ACK.
- Unit (de)registration announcements in the base 3 byte form. A host adds the protocol byte only
  toward an FNE that answered roaming capable.
- Own-system P25 headers, `GRANT_REQ` and `GRANT_REL` messages. These are byte-identical to
  earlier releases: control bits clear, bytes 4-8 zero.
- Nothing else: no `ROAMING` function, no SUID announcement, no flagged header (LDU, TDU, TDULC or
  TSDU), and no grant request or release naming a home system.

### What fails closed

Each case below is dropped where it would be sent. The drop logs a warning naming the link, at
most once a minute per link. The warning reads "did not negotiate P25 roaming, P25 roaming traffic
not sent".

- Host to an older FNE: voice, terminators and TSDUs of a roaming party, a roamer's grant request
  or release, `ROAMING` messages and SUID announcements. A roamer admitted before the FNE was
  replaced with an older one is still served on RF, but nothing about it reaches the network.
- FNE to an older host or downstream FNE: flagged headers, `ROAMING` messages and SUID
  announcements. SysView and console peers still receive flagged traffic, as before.
- FNE to a bridge or patch peer: the same, except group voice of a roaming talker on a talkgroup of
  this system, which it receives in local form (below).
- FNE to an older upstream FNE: the same, plus the protocol byte of the unit registration
  announcement.
- A neighbor FNE link that has not negotiated roaming receives no flagged header, even from a
  current FNE. A current FNE would drop it on receipt anyway.

**Bridge and patch peers.** No release of `dvmbridge` or `dvmpatch` offers `p25Roaming` or
`p25HomeIdentity`, and neither reads the home identity flags. The FNE recognises one at login by its
RPTC software identifier (`BRIDGE_R...` or `PATCH_R...`, sent by every C++ build), when it logs in as a
standard peer without `p25HomeIdentity`; nothing changes in the bridge or patch, so every existing
build is served. Such a peer receives group voice (LDU1, LDU2, TDU and TDULC) of a roaming talker on a
talkgroup of this system in local form: the source becomes the FNE address (`16777212`, `$FFFFFC`),
`NET_CTRL_SRC_SUID` is cleared, the header System ID and WACN ID become this system's, and the LDU1
link control source in voice frame 5 and its RS (24,12,13) parity follow the header. A bridge or
patch therefore hears the call, reports it under source `16777212`, and a patch re-originates it with
that source; where an FNE or site RID ACL is enforced, `16777212` must be in the radio ID table, as for
a bridge left at its default `sourceId`. The talkgroup rules (inclusion, exclusion, affiliation,
rewrites) decide as for any call. Still not delivered to a bridge or patch, because neither carries
them or because the FNE has no local form for them: unit-to-unit calls with a roaming party, voice on
a group homed in another system (the FNE holds no map to a local talkgroup), trunking blocks naming a
roamer, and parrot playback of a roamer's call. Audio a bridge or patch sends leaves for another
system like any own source: its default source, the FNE address, is never flagged, and an own Unit ID
is named by this system's identity.

**SysView and consoles.** SysView (`dvmsysview`) reads `NET_CTRL_SRC_SUID` and `NET_CTRL_DST_SUID`: a
party named by home identity is shown by its full identity (`$WACN.$SYS.$UNIT` or `$WACN.$SYS.$GROUP`)
and is never looked up in the local radio ID or talkgroup tables, in the call log, the call events and
the trunking block log. Its affiliation list shows a unit whose home the FNE reports as another system
by its full identity, learning this system's identity from the FNE's unit registration report. Console
peers built without home identity support still show the party by its home Unit ID or Group ID as if
it were one of this system's.

### Mixed-version matrix

| Combination | Own-system traffic | Roaming |
|---|---|---|
| Current FNE, older host | As before | Absent; that host registers SUs as it did before |
| Current host, older FNE | As before (3 byte unit registration, base headers) | Absent; roaming traffic dropped at the host |
| Current FNE, older downstream FNE | As before | Absent; nothing flagged reaches it |
| Current FNE, older upstream FNE | As before | Absent; dropped at the current FNE |
| Current FNE, current host or FNE, roaming off | As before (byte-identical) | Absent |
| Current FNE with a system WUID pool, current control channel host whose pool holds it | As before | The FNE assigns the host's roaming WUIDs |
| Current FNE with a system WUID pool, current host whose pool does not hold it | As before | The host assigns from its own pool; one warning at login |
| Current FNE with a system WUID pool, older control channel host | As before | The host assigns from its own pool; give it a range outside the system pool |
| Current FNE without a system WUID pool, or older FNE, current host | As before | The host assigns from its own pool, as before |
| Current FNE, FNE or host of an earlier roaming revision, confirmed group | As before | That link runs the group's calls unconfirmed; its servings count as ready once their segment is up, and its hosts get no queued response |
| ISSI gateway FNE, home FNE without the ISSI gateway set | As before | The home never sets bit `0x01`: the gateway logs that it was refused and serves nothing |

### Upgrade order

Upgrade the FNEs first, then the control channel hosts, then the voice channel, conventional and
DVRS hosts. Turn on `allowRoaming` and the FNE `system` identity only after every peer on the path
has been upgraded. Until then the feature stays off on links that carry older peers.

## Behavior changes on air

Visible on air even with roaming disabled:

- LOC_REG_RSP now carries the site's Site ID in its Site ID octet, which previously held the System
  ID (its low byte; a System ID above `$0FF` also carried its upper bits into the RFSS ID octet).
  This changes the on-air bytes at every site and is not specific to roaming.

With `allowRoaming` disabled, unit registration and de-registration are otherwise handled as
before, including for an SU that presents another WACN ID or System ID.

With `allowRoaming` enabled:

- An SU of another WACN, which was previously accepted as a home SU when its System ID matched the site,
  is a roaming SU like one of another system of this WACN, answered in the extended format; one whose
  WACN ID lies in BEE00 - BEEFF is always denied.
- A REG_DENY to an SU of another System ID carries the SU's own System ID and Source Address
  `$000000` (previously the site System ID and the Unit ID). The site's RID ACL and automatic
  inhibit are not applied to it.
- A U_DE_REG_REQ whose WACN ID or System ID differs from the site no longer de-registers the Home
  SU that has the same Unit ID. It is applied only to a registered roaming SU with that SUID, and
  is otherwise logged and ignored.
- A roaming SU is authorized by its home system. Without a reachable home (no FNE identity, a
  standalone host, or an FNE link without P25 roaming) it is denied by default; set
  `roamingAllowUnverified: true` to admit it locally, which answers REG_FAIL (the AABD code for
  unverified local admission) instead of REG_ACCEPT.
- A roaming SU that passes the local checks always receives ACK_RSP_FNE, even with `ackRequests: false`,
  because its answer waits for the home system.
- A Confirmed Home Query from another system's home airs up to five Radio Checks (extended
  `EXT_FNCT_CMD`) to the roamer's WUID, and a roamer that answers none is released without a message
  on air.

## Subscriber programming

An SU must accept the site's WACN ID and System ID before it transmits on the control channel
(TIA-102.AABD-B 5.4.5). For Motorola APX radios this typically requires an intra-WACN roaming
coverage type, the site control channels in the radio's control channel list, and a NAC/System ID
combination that satisfies the radio's NAC validation setting.
