// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingService.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cassert>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25RoamingService class. */

P25RoamingService::P25RoamingService(P25RoamingServiceHost* host) :
    m_host(host),
    m_mutex(),
    m_netId(0U),
    m_sysId(0U),
    m_expires(ROAM_DEFAULT_EXPIRES),
    m_links(),
    m_systems(),
    m_upstreamDefault(),
    m_home(),
    m_serving(),
    m_pending(),
    m_requestSeq(0U),
    m_random(),
    m_groupSystems(),
    m_pinnedSystems(),
    m_linkPins(),
    m_groupHome(),
    m_groupServing(),
    m_groupTransit(),
    m_lastNowMs(0U),
    m_hostGroupReports(),
    m_nextReportMember(ROAM_MAX_UNIT_ID + 1U),
    m_groupRetryHold(),
    m_groupStatusSent(),
    m_localRegWatch(),
    m_linkRecordCap(ROAM_MAX_LINK_RECORDS),
    m_deregRetry(),
    m_inhibitedUnits(),
    m_uninhibitRestarts(),
    m_resync(),
    m_resyncHold(),
    m_rx(),
    m_answers(ROAM_FNE_ANSWER_CACHE_MAX),
    m_wuidStart(0U),
    m_wuidEnd(0U),
    m_wuidOrphanHoldMs(ROAM_WUID_ORPHAN_HOLD_MS),
    m_wuids(),
    m_wuidBySuid(),
    m_wuidHoldStarted(false),
    m_wuidHoldStartMs(0U),
    m_wuidHoldOver(false),
    m_wuidRangesSent(),
    m_stateFileMutex(),
    m_statePath(),
    m_stateSerial(0U),
    m_stateSavedSerial(0U),
    m_stateSavedMs(0U),
    m_stateSaveFailed(false),
    m_stateCapWarned(false),
    m_hasRestoredHome(false)
{
    assert(host != nullptr);

    std::random_device rd;
    m_random.seed(rd());
}

/* Sets this FNE's system identity. */

void P25RoamingService::setIdentity(uint32_t netId, uint32_t sysId, uint32_t expires)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_netId = netId;
    m_sysId = sysId;
    m_expires = expires;
}

/* Sets the system WUID pool. */

void P25RoamingService::setWuidPool(uint32_t start, uint32_t end, uint64_t orphanHoldMs)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (start != m_wuidStart || end != m_wuidEnd) {
            m_wuids.clear();
            m_wuidBySuid.clear();
        }

        m_wuidStart = (start != 0U && start <= end && end <= ROAM_MAX_WUID) ? start : 0U;
        m_wuidEnd = (m_wuidStart != 0U) ? end : 0U;
        m_wuidOrphanHoldMs = orphanHoldMs;

        // the pool is set once at start-up, before any host logs in; a later change reaches the hosts up
        wuidRangesPushLocked(actions);
    }

    runActions(actions);
}

/* Gets whether the service has a system identity. */

bool P25RoamingService::enabled() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_netId != 0U && m_sysId != 0U;
}

/* Records a link that completed login. */

bool P25RoamingService::linkUp(const P25RoamingLink& link, bool capable, bool fne, uint32_t netId, uint32_t sysId, bool unitCall,
    uint8_t version, bool systemWuid, bool confirmedGroup, uint8_t rfssId, bool groupCallPermission)
{
    if (!link.valid()) {
        return false;
    }

    ActionList actions;
    std::unique_lock<std::mutex> lock(m_mutex);

    // a host that logs in again has lost, or will report again, every group affiliation it held
    if (!fne && !link.upstream) {
        hostReportsDropPeer(actions, link.peerId, m_lastNowMs);
        groupPushChanges(actions);

        // it has lost, or will register again, every roamer it served; their system WUIDs stay reserved for them
        wuidReserveLinkLocked(link);
    }

    // Each SU has one Home RFSS (BACA 2.1.3.1.1), found from the WACN ID and System ID of its SUID, so exactly one FNE
    // per system holds the identity; an FNE link (upstream master or downstream FNE) carrying it would be a second home.
    if (capable && fne && isOwnSystem(netId, sysId)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u FNE carries this system's own identity, netId = $%05X, sysId = $%03X, link is not roaming capable",
            linkName(link), link.peerId, netId, sysId);
        capable = false;
    }

    // A downstream FNE's system identity is self-declared, so a system is held by the first link that is up and claims
    //  it; a later claim by another link is refused until the holder goes down. The same link logging in again replaces
    //  its own claim. A pinned system is held over an upstream link only when that upstream connection is the one pinned
    //  to it, and an upstream connection pinned to a system holds no other (the downstream pins are applied at login).
    const uint32_t claimKey = SUID::systemKey(netId, sysId);
    if (capable && fne && netId != 0U && sysId != 0U) {
        auto held = m_systems.find(claimKey);
        auto pin = m_linkPins.find(link.key());
        if (held != m_systems.end() && !(held->second == link) && m_links.find(held->second.key()) != m_links.end()) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u claims netId = $%05X, sysId = $%03X already held by %s %u, link is not roaming capable",
                linkName(link), link.peerId, netId, sysId, linkName(held->second), held->second.peerId);
            capable = false;
        }
        else if (link.upstream && pin != m_linkPins.end() && (pin->second.netId != netId || pin->second.sysId != sysId)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u claims netId = $%05X, sysId = $%03X but is pinned to netId = $%05X, sysId = $%03X, link is not roaming capable",
                linkName(link), link.peerId, netId, sysId, pin->second.netId, pin->second.sysId);
            capable = false;
        }
        else if (link.upstream && pin == m_linkPins.end() && m_pinnedSystems.find(claimKey) != m_pinnedSystems.end()) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u claims netId = $%05X, sysId = $%03X pinned to other links, link is not roaming capable",
                linkName(link), link.peerId, netId, sysId);
            capable = false;
        }
    }

    // a reconnecting link may carry a new identity
    for (auto it = m_systems.begin(); it != m_systems.end();) {
        if (it->second == link) {
            it = m_systems.erase(it);
        }
        else {
            ++it;
        }
    }

    LinkState state;
    state.link = link;
    state.capable = capable;
    state.fne = fne;
    state.netId = netId;
    state.sysId = sysId;
    state.unitCall = capable && unitCall;
    state.version = P25Roaming::knownVersion(version) ? version : ROAM_VERSION;
    state.systemWuid = state.unitCall && !fne && !link.upstream && systemWuid && m_wuidStart != 0U;
    state.confirmedGroup = state.unitCall && confirmedGroup;
    state.rfssId = fne ? 0U : rfssId;
    state.groupCallPermission = capable && groupCallPermission;
    m_links[link.key()] = state;

    // each FNE keeps a table (WACN, System ID) -> peer link
    if (capable && fne && netId != 0U && sysId != 0U && !isOwnSystem(netId, sysId)) {
        m_systems[claimKey] = link;
    }

    // an ISSI gateway link leads to one remote system only and is never the route to the systems nothing else holds
    if (capable && link.upstream && !link.gateway && !m_upstreamDefault.valid()) {
        m_upstreamDefault = link;
    }
    else if (!capable && m_upstreamDefault == link) {
        // the default upstream reconnected without roaming
        selectUpstreamDefault();
    }

    // answers given before the far end logged in again belong to transactions it no longer holds
    m_answers.eraseLink(link.key());

    // home location records restored from the home state file wait for their link to log in before anything is routed
    if (m_hasRestoredHome) {
        bindRestoredHomeLocked(link);
    }

    // A home that restarted, or lost the link while it was down, holds nothing for the registrations it would receive
    //  over the link; they are sent again, paced on the following clocks (see resyncClock).
    if (capable && fne) {
        scheduleResync(link);
    }

    // links that did not negotiate roaming stay silent
    if (capable) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u link up, capable = %u, fne = %u, unitCall = %u, systemWuid = %u, netId = $%05X, sysId = $%03X",
            linkName(link), link.peerId, capable ? 1U : 0U, fne ? 1U : 0U, state.unitCall ? 1U : 0U, state.systemWuid ? 1U : 0U, netId, sysId);
    }

    lock.unlock();
    runActions(actions);
    return capable;
}

/* Removes a link. */

void P25RoamingService::linkDown(const P25RoamingLink& link)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a site that goes away takes its affiliations with it, whether or not its link negotiated roaming
        if (!link.upstream && link.valid()) {
            hostReportsDropPeer(actions, link.peerId, m_lastNowMs);
            groupRemoveMembers(actions, link.peerId, 0U, 0U, m_lastNowMs);
        }

        if (m_links.erase(link.key()) != 0U) {
            linkDownLocked(actions, link);
        }

        groupPushChanges(actions);

        // a host that goes away no longer states its pool to the others
        wuidRangesPushLocked(actions);
    }

    runActions(actions);
}

/* Records a site host's roaming WUID pool and sends the roaming WUID ranges of the system. */

void P25RoamingService::hostWuidRanges(const P25RoamingLink& link, bool wuidRanges, uint32_t poolStart, uint32_t poolEnd)
{
    if (!link.valid()) {
        return;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        auto it = m_links.find(link.key());
        if (it != m_links.end() && it->second.capable && !it->second.fne && !link.upstream) {
            WuidRange pool;
            pool.start = poolStart;
            pool.end = poolEnd;

            LinkState& state = it->second;
            state.wuidRanges = wuidRanges;
            state.wuidPoolStart = pool.valid() ? poolStart : 0U;
            state.wuidPoolEnd = pool.valid() ? poolEnd : 0U;
            if (!pool.valid() && (poolStart != 0U || poolEnd != 0U)) {
                LogWarning(LOG_MASTER, "P25 ROAMING, %s %u roaming WUID pool %u - %u is not valid, not reported to the other sites",
                    linkName(link), link.peerId, poolStart, poolEnd);
            }
        }

        // every host taking the ranges hears of a change; the host that logged in hears them whether or not they changed
        if (!wuidRangesPushLocked(actions) && it != m_links.end() && !m_wuidRangesSent.empty()) {
            queueWuidRangesLocked(actions, it->second, m_wuidRangesSent);
        }
    }

    runActions(actions);
}

/* Gets the roaming WUID ranges this FNE sends its site hosts. */

std::vector<WuidRange> P25RoamingService::wuidRanges() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return wuidRangesLocked();
}

/* Gets whether a link negotiated P25 roaming. */

bool P25RoamingService::isLinkCapable(const P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return linkCapableLocked(link);
}

/* Gets whether a link negotiated P25 roaming with unit call control. */

bool P25RoamingService::linkCallControl(const P25RoamingLink& link, bool& fne) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_links.find(link.key());
    if (it == m_links.end() || !it->second.capable || !it->second.unitCall) {
        return false;
    }

    fne = it->second.fne;
    return true;
}

/* Gets whether this FNE assigns the roaming WUIDs of the host behind a link. */

bool P25RoamingService::linkSystemWuid(const P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return linkSystemWuidLocked(link);
}

/* Gets whether a link negotiated the confirmed group call procedures. */

bool P25RoamingService::linkConfirmedGroup(const P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.capable && it->second.unitCall && it->second.confirmedGroup;
}

/* Gets the system WUID assigned to a roaming SU. */

bool P25RoamingService::systemWuid(const SUID& suid, uint32_t& wuid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_wuidBySuid.find(suid.pack());
    if (it == m_wuidBySuid.end()) {
        return false;
    }

    wuid = it->second;
    return true;
}

/* Gets the roaming SU a system WUID is assigned to. */

bool P25RoamingService::systemWuidOwner(uint32_t wuid, SUID& suid, bool* reserved) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_wuids.find(wuid);
    if (it == m_wuids.end()) {
        return false;
    }

    suid = SUID::unpack(it->second.suid);
    if (reserved != nullptr) {
        *reserved = it->second.reserved;
    }
    return true;
}

/* Gets the number of system WUIDs assigned or reserved. */

size_t P25RoamingService::systemWuidCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_wuids.size();
}

/* Frees the system WUID of a roaming SU whose site host no longer registers it. */

bool P25RoamingService::releaseSystemWuid(const P25RoamingLink& link, const SUID& suid)
{
    if (!link.valid() || link.upstream || !suid.valid()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    const size_t held = m_wuids.size();
    wuidReleaseLocked(suid.pack(), link, "site no longer registers the SU");
    return m_wuids.size() != held;
}

/* Gets the ROAMING protocol version negotiated on a link. */

uint8_t P25RoamingService::linkVersion(const P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_links.find(link.key());
    return (it == m_links.end()) ? ROAM_VERSION : it->second.version;
}

/* Gets this FNE's system identity. */

bool P25RoamingService::identity(uint32_t& netId, uint32_t& sysId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_netId == 0U || m_sysId == 0U) {
        return false;
    }

    netId = m_netId;
    sysId = m_sysId;
    return true;
}

/* Gets the home location record of a home SU served elsewhere. */

bool P25RoamingService::homeRecord(const SUID& suid, HomeRecord& record) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_home.find(suid.pack());
    if (it == m_home.end() || it->second.restored) {
        return false;
    }

    record = it->second;
    return true;
}

/* Determines whether this FNE, as home, records a home SU as served through a link. */

bool P25RoamingService::homeUnitServedVia(const SUID& suid, const P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const uint64_t key = suid.pack();
    auto it = m_home.find(key);
    if (it != m_home.end() && it->second.link == link && !it->second.restored) {
        return true;
    }

    // the previous serving RFSS of a unit that moved is released only once it answers the Home Deregistration
    for (const auto& entry : m_pending) {
        const Pending& pending = entry.second;
        if (!pending.ingress.valid() && pending.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG && pending.suid == key && pending.egress == link) {
            return true;
        }
    }

    return false;
}

/* Gets the served-roamer record of a roamer registered behind this FNE. */

bool P25RoamingService::servingRecord(const SUID& suid, ServingRecord& record) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_serving.find(suid.pack());
    if (it == m_serving.end()) {
        return false;
    }

    record = it->second;
    auto wuid = m_wuidBySuid.find(it->first);
    record.wuid = (wuid != m_wuidBySuid.end()) ? wuid->second : 0U;
    return true;
}

/* Gets the identity of the other system reached over an FNE link that negotiated P25 roaming. */

bool P25RoamingService::foreignSystem(const P25RoamingLink& link, uint32_t& netId, uint32_t& sysId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);

    auto it = m_links.find(link.key());
    if (it == m_links.end() || !it->second.capable || !it->second.fne) {
        return false;
    }

    if (isOwnSystem(it->second.netId, it->second.sysId)) {
        return false;
    }

    netId = it->second.netId;
    sysId = it->second.sysId;
    return true;
}

/* Processes one ROAMING message received on a link. */

void P25RoamingService::process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs)
{
    if (data == nullptr || length == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u malformed message, subFunc = $%02X, dropped", linkName(ingress), ingress.peerId, subFunc);
        return;
    }

    if (!enabled() || !isLinkCapable(ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u did not negotiate P25 roaming, subFunc = $%02X, dropped", linkName(ingress),
            ingress.peerId, subFunc);
        return;
    }

    ActionList actions;

    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (!P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, sizeof(buffer));
        if (len > 0U) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc);
            queueRoamingSend(actions, m_host, ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u unsupported version = %u, subFunc = $%02X, len = %u, dropped",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc, length);
        }

        runActions(actions);
        return;
    }

    // an unknown request is answered GEN_PROC_UNSUPPORTED; an unknown response is dropped (BACA 5.5 Gen Req 4-5)
    if (P25Roaming::messageLength(subFunc) == 0U) {
        uint8_t version = 0U;
        uint8_t hopCount = 0U;
        uint32_t txnId = 0U;
        if (P25Roaming::isRequest(subFunc) && P25Roaming::decodeHeader(data, length, version, hopCount, txnId) == RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u unsupported request subFunc = $%02X, txnId = %08X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, subFunc, txnId);
            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            rsp.txnId = txnId;
            rsp.rejectedSubFunc = subFunc;
            rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;

            std::lock_guard<std::mutex> lock(m_mutex);
            queueSend(actions, ingress, rsp);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u unknown response subFunc = $%02X, dropped", linkName(ingress), ingress.peerId, subFunc);
        }

        runActions(actions);
        return;
    }

    RoamingMessage msg;
    const RoamDecode::E status = P25Roaming::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u malformed message, subFunc = $%02X, length = %u, status = %u, dropped",
            linkName(ingress), ingress.peerId, subFunc, length, (uint32_t)status);
        return;
    }

    if (msg.hopCount == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u hop count exhausted, subFunc = $%02X, txnId = %08X, dropped", linkName(ingress),
            ingress.peerId, subFunc, msg.txnId);
        return;
    }

    // the WUID field passes only from a site host to its own FNE, on a link that negotiated system WUIDs, in a Serving
    //  Registration; an FNE answers it and never receives an answer carrying it
    if (msg.hasWuid && (msg.subFunc != NET_SUBFUNC::ROAM_SERVING_REG || !linkSystemWuid(ingress))) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X carries a WUID the link did not negotiate, length = %u, dropped",
            linkName(ingress), ingress.peerId, subFunc, length);
        return;
    }

    // home authorization and group directory lookups take their own locks, so they run before the service lock
    bool authorized = false;
    bool known = false;
    uint32_t localPeer = 0U;
    bool watchingLocalReg = false;
    uint64_t localRegSerial = 0U;
    bool groupHomed = false;
    GroupServiceProfile groupProfile;
    UnitProfile unitProfile;
    if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
        bool own = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            own = isOwnSystem(msg.suid.netId, msg.suid.sysId);

            // a home-site registration of the unit from here on may not be seen by the lookup of its home site below
            if (own) {
                LocalRegWatch& watch = m_localRegWatch[msg.suid.unitId];
                ++watch.refs;
                localRegSerial = watch.serial;
                watchingLocalReg = true;
            }
        }

        if (own) {
            authorized = m_host->isHomeUnitAuthorized(msg.suid.unitId);
            known = m_host->isHomeUnitKnown(msg.suid.unitId);
            localPeer = m_host->findLocalUnitPeer(msg.suid.unitId);
            unitProfile = m_host->homeUnitProfile(msg.suid.unitId);
        }
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG) {
        bool own = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            own = isOwnSystem(msg.sgid.netId, msg.sgid.sysId);
        }

        if (own) {
            groupHomed = m_host->findHomeGroup(msg.sgid.groupId, groupProfile) && groupProfile.valid();
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_lastNowMs = nowMs;
        wuidHoldClockLocked(nowMs);

        // the home site found before the lock is released only while no home-site registration of the unit has been
        //  seen since: a registration seen in between may be a fresh one at that very site, and is left in place
        if (watchingLocalReg) {
            auto watch = m_localRegWatch.find(msg.suid.unitId);
            if (watch != m_localRegWatch.end()) {
                if (watch->second.serial != localRegSerial && localPeer != 0U) {
                    LogWarning(LOG_MASTER, "P25 ROAMING, home unit registered on a home site while its Serving Registration was handled, home site registration at PEER %u kept, suid = $%05X.$%03X.$%06X, txnId = %08X",
                        localPeer, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
                    localPeer = 0U;
                }

                if (--watch->second.refs == 0U) {
                    m_localRegWatch.erase(watch);
                }
            }
        }

        // the link may have gone down since it was checked; nothing is created for a link already cleared
        if (m_netId == 0U || m_sysId == 0U || !linkCapableLocked(ingress)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u did not negotiate P25 roaming, subFunc = $%02X, dropped", linkName(ingress),
                ingress.peerId, subFunc);
            return;
        }

        // A site host reports its units' affiliations to its own FNE and learns the outcome; an FNE link never carries
        //  that exchange, and only the reports travel toward the FNE.
        if (P25Roaming::isHostGroup(msg.subFunc)) {
            if (linkIsFne(ingress) || !P25Roaming::isRequest(msg.subFunc)) {
                LogWarning(LOG_MASTER, "P25 ROAMING, %s %u sent host group subFunc = $%02X, txnId = %08X, dropped", linkName(ingress),
                    ingress.peerId, msg.subFunc, msg.txnId);
            }
            else {
                handleHostGroupReport(actions, ingress, msg, nowMs);
            }
        }
        // A site host asks its own FNE which SU a system WUID names; an FNE link never carries that exchange, and only the
        //  query travels toward the FNE.
        else if (P25Roaming::isHostWuid(msg.subFunc)) {
            if (linkIsFne(ingress) || !P25Roaming::isRequest(msg.subFunc)) {
                LogWarning(LOG_MASTER, "P25 ROAMING, %s %u sent host WUID subFunc = $%02X, txnId = %08X, dropped", linkName(ingress),
                    ingress.peerId, msg.subFunc, msg.txnId);
            }
            else {
                handleHostWuidQuery(actions, ingress, msg);
            }
        }
        // Group mobility runs between FNEs, one serving function per system (RFSS ID 0); a host link never carries it.
        else if (P25Roaming::isGroup(msg.subFunc) && !linkIsFne(ingress)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u host link sent group subFunc = $%02X, txnId = %08X, dropped", linkName(ingress),
                ingress.peerId, msg.subFunc, msg.txnId);
        }
        else if (P25Roaming::isRequest(msg.subFunc)) {
            // A retransmission of a request already answered here gets the same answer again and changes nothing: no
            //  second record change, deregistration of a previous serving RFSS or relay. A retransmission of a request
            //  still open toward the next FNE is sent on again by forward().
            uint8_t rspSubFunc = 0U;
            std::vector<uint8_t> rsp;
            if (m_answers.find(ingress.key(), msg.subFunc, data, length, nowMs, rspSubFunc, rsp)) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u retransmitted request subFunc = $%02X, txnId = %08X, answered again", linkName(ingress),
                    ingress.peerId, msg.subFunc, msg.txnId);
                queueRoamingSend(actions, m_host, ingress, rspSubFunc, rsp.data(), (uint32_t)rsp.size());
            }
            else {
                m_rx.active = true;
                m_rx.link = ingress;
                m_rx.subFunc = msg.subFunc;
                m_rx.txnId = msg.txnId;
                m_rx.bytes.assign(data, data + length);
                m_rx.nowMs = nowMs;

                handleRequest(actions, ingress, msg, nowMs, authorized, known, localPeer, groupHomed, groupProfile, unitProfile);

                m_rx.active = false;
                m_rx.bytes.clear();
            }
        }
        else {
            handleResponse(actions, ingress, msg, nowMs);
        }

        groupPushChanges(actions);
    }

    runActions(actions);
}

/* Expires forwarded transactions and home, group home and transit records, and runs the group serving timers. */

void P25RoamingService::clock(uint64_t nowMs)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_lastNowMs = nowMs;
        wuidHoldClockLocked(nowMs);
        wuidClockLocked(nowMs);

        std::vector<std::pair<uint32_t, Pending>> groupRegs;
        const RfssIdentity own = ownRfss(m_netId, m_sysId);
        for (auto it = m_pending.begin(); it != m_pending.end();) {
            if (nowMs >= it->second.startedMs && nowMs - it->second.startedMs >= ROAM_FNE_PENDING_TIMEOUT_MS) {
                // a Home Deregistration originated here is attempted again after RetryTime (BACA-B-2 5.5 Gen Req 11)
                if (!it->second.ingress.valid() && (it->second.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG ||
                    it->second.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG)) {
                    scheduleDeregRetry(it->second, nowMs);
                }

                if (P25Roaming::isGroup(it->second.subFunc)) {
                    const SGID sgid = SGID::unpack(it->second.suid);
                    LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X, sgid = $%05X.$%03X.$%04X, txnId = %08X expired without a response, completed as FAILED",
                        linkName(it->second.egress), it->second.egress.peerId, it->second.subFunc, sgid.netId, sgid.sysId, sgid.groupId, it->first.second);
                    if (!it->second.ingress.valid() && it->second.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && it->second.serving == own) {
                        groupRegs.push_back(std::make_pair(it->first.second, it->second));
                    }
                }
                else {
                    const SUID suid = SUID::unpack(it->second.suid);
                    LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X, suid = $%05X.$%03X.$%06X, txnId = %08X expired without a response, completed as FAILED",
                        linkName(it->second.egress), it->second.egress.peerId, it->second.subFunc, suid.netId, suid.sysId, suid.unitId, it->first.second);
                }

                it = m_pending.erase(it);
            }
            else {
                ++it;
            }
        }

        for (auto it = m_home.begin(); it != m_home.end();) {
            if (nowMs >= it->second.expiresAtMs) {
                const HomeRecord rec = it->second;
                LogInfoEx(LOG_MASTER, "P25 ROAMING, home registration expired, suid = $%05X.$%03X.$%06X", rec.suid.netId, rec.suid.sysId,
                    rec.suid.unitId);
                m_host->eraseUnitRoute(rec.suid, rec.link);
                it = m_home.erase(it);
                ++m_stateSerial;
            }
            else {
                ++it;
            }
        }

        // a serving RFSS that does not refresh before expires is no longer registered for the group (BACA 5.5.1(2a ii))
        for (auto it = m_groupHome.begin(); it != m_groupHome.end();) {
            if (nowMs >= it->second.expiresAtMs) {
                const GroupHomeRecord& rec = it->second;
                LogInfoEx(LOG_MASTER, "P25 ROAMING, group home registration expired, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X",
                    rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId, rec.serving.netId, rec.serving.sysId, rec.serving.rfssId);
                it = m_groupHome.erase(it);
            }
            else {
                ++it;
            }
        }

        for (auto it = m_groupTransit.begin(); it != m_groupTransit.end();) {
            if (nowMs >= it->second.expiresAtMs) {
                it = m_groupTransit.erase(it);
            }
            else {
                ++it;
            }
        }

        // this FNE's own group Serving Registrations that went unanswered: the group home is unreachable (BACA 5.5.1(4))
        for (const auto& reg : groupRegs) {
            groupRegistrationOutcome(actions, reg.second, reg.first, nullptr, nowMs);
        }

        for (auto it = m_groupRetryHold.begin(); it != m_groupRetryHold.end();) {
            if (nowMs >= it->second) {
                it = m_groupRetryHold.erase(it);
            }
            else {
                ++it;
            }
        }

        for (auto it = m_resyncHold.begin(); it != m_resyncHold.end();) {
            it = (nowMs >= it->second) ? m_resyncHold.erase(it) : std::next(it);
        }

        m_answers.expire(nowMs);
        retransmitClock(actions, nowMs);
        deregRetryClock(actions, nowMs);
        resyncClock(actions, nowMs);

        hostReportsExpire(actions, nowMs);
        groupClock(actions, nowMs);
        groupPushChanges(actions);
    }

    runActions(actions);

    // the home state file follows the tables, at most once per ROAM_STATE_SAVE_INTERVAL_MS (nothing without a file)
    saveState(nowMs);
}

/* Sends Non-Roamed Home Deregistration for home records whose unit the RID ACL no longer authorizes, and for group home
   records whose group left the group directory or whose serving system is no longer allowed. */

void P25RoamingService::revalidateHomeRecords(uint64_t nowMs)
{
    // RID ACL and talkgroup lookups take their own locks, so they are evaluated outside the service lock
    // A unit the RID ACL no longer lists, or now disables, is no longer authorized and is deregistered at its serving
    //  RFSS by local policy (BACA 5.5.5(3)); its next registration is refused. The flag records whether it is still
    //  listed, for the log only.
    std::vector<std::pair<uint64_t, bool>> revoked;
    for (const HomeRecord& rec : homeRecords()) {
        if (!m_host->isHomeUnitAuthorized(rec.suid.unitId)) {
            revoked.push_back(std::make_pair(rec.suid.pack(), m_host->isHomeUnitKnown(rec.suid.unitId)));
        }
    }

    std::vector<GroupRfssKey> unhomed;
    for (const GroupHomeRecord& rec : groupHomeRecords()) {
        GroupServiceProfile profile;
        if (!m_host->findHomeGroup(rec.sgid.groupId, profile) || !profile.valid()) {
            unhomed.push_back(std::make_pair(rec.sgid.pack(), rfssKey(rec.serving)));
        }
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_groupHome.begin(); it != m_groupHome.end();) {
            const GroupHomeRecord rec = it->second;
            const bool gone = std::find(unhomed.begin(), unhomed.end(), it->first) != unhomed.end();
            if (!gone && groupSystemAllowed(rec.serving.netId, rec.serving.sysId, rec.sgid.groupId)) {
                ++it;
                continue;
            }

            it = m_groupHome.erase(it);
            LogWarning(LOG_MASTER, "P25 ROAMING, group %s, Non-Roamed group Home Deregistration, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X",
                gone ? "left the group directory" : "no longer allowed at the serving system", rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId,
                rec.serving.netId, rec.serving.sysId, rec.serving.rfssId);
            sendGroupHomeRequest(actions, rec, NET_SUBFUNC::ROAM_GRP_HOME_DEREG, RoamQualifier::NON_ROAMED, nowMs);
        }
    }

    runActions(actions);

    if (revoked.empty()) {
        return;
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const std::pair<uint64_t, bool>& revoke : revoked) {
            auto it = m_home.find(revoke.first);
            if (it == m_home.end()) {
                continue;
            }

            const HomeRecord rec = it->second;
            m_home.erase(it);
            ++m_stateSerial;

            // a restored record's link has not logged in since the restart, so nothing is sent toward it
            if (rec.restored) {
                LogWarning(LOG_MASTER, "P25 ROAMING, home unit no longer authorized (%s), restored home registration dropped, suid = $%05X.$%03X.$%06X",
                    revoke.second ? "disabled in the RID ACL" : "not in the RID ACL", rec.suid.netId, rec.suid.sysId, rec.suid.unitId);
                continue;
            }

            LogWarning(LOG_MASTER, "P25 ROAMING, home unit no longer authorized (%s), Non-Roamed Home Deregistration, suid = $%05X.$%03X.$%06X",
                revoke.second ? "disabled in the RID ACL" : "not in the RID ACL", rec.suid.netId, rec.suid.sysId, rec.suid.unitId);
            sendHomeDereg(actions, rec.link, rec.suid, RoamQualifier::NON_ROAMED, nowMs);
            m_host->eraseUnitRoute(rec.suid, rec.link);
        }
    }

    runActions(actions);
}

/* Records that a Radio Inhibit was sent to one of this system's units. */

void P25RoamingService::recordRadioInhibit(uint32_t unitId)
{
    if (unitId == 0U || unitId > ROAM_MAX_UNIT_ID) {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_netId == 0U || m_sysId == 0U) {
        return;
    }

    // the condition holds from the command on, acknowledged or not (TIA-102.AABD-B 13.3); a new inhibit replaces a
    //  pending uninhibit, which is then not started again
    auto it = m_inhibitedUnits.find(unitId);
    if (it == m_inhibitedUnits.end() || it->second != InhibitState::INHIBITED) {
        m_inhibitedUnits[unitId] = InhibitState::INHIBITED;
        ++m_stateSerial;
        LogInfoEx(LOG_MASTER, "P25 ROAMING, home unit radio inhibited, suid = $%05X.$%03X.$%06X", m_netId, m_sysId, unitId);
    }

    m_uninhibitRestarts.erase(std::remove_if(m_uninhibitRestarts.begin(), m_uninhibitRestarts.end(),
        [unitId](const SUID& suid) { return suid.unitId == unitId; }), m_uninhibitRestarts.end());
}

/* Records that one of this system's units acknowledged a Radio Uninhibit. */

void P25RoamingService::recordRadioUninhibit(uint32_t unitId)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_inhibitedUnits.erase(unitId) > 0U) {
        ++m_stateSerial;
        LogInfoEx(LOG_MASTER, "P25 ROAMING, home unit no longer radio inhibited, uninhibit acknowledged, suid = $%05X.$%03X.$%06X", m_netId,
            m_sysId, unitId);
    }

    m_uninhibitRestarts.erase(std::remove_if(m_uninhibitRestarts.begin(), m_uninhibitRestarts.end(),
        [unitId](const SUID& suid) { return suid.unitId == unitId; }), m_uninhibitRestarts.end());
}

/* Records a pending Radio Uninhibit for one of this system's units. */

void P25RoamingService::recordRadioUninhibitPending(uint32_t unitId)
{
    if (unitId == 0U || unitId > ROAM_MAX_UNIT_ID) {
        return;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_netId == 0U || m_sysId == 0U) {
        return;
    }

    // the unit is a normal unit again, and without its response the uninhibit stays pending until the unit next makes
    //  its presence known (TIA-102.AABD-B 13.4, 13.4.1)
    auto it = m_inhibitedUnits.find(unitId);
    if (it == m_inhibitedUnits.end() || it->second != InhibitState::UNINHIBIT_PENDING) {
        m_inhibitedUnits[unitId] = InhibitState::UNINHIBIT_PENDING;
        ++m_stateSerial;
        LogInfoEx(LOG_MASTER, "P25 ROAMING, home unit radio uninhibit pending until acknowledged, suid = $%05X.$%03X.$%06X",
            m_netId, m_sysId, unitId);
    }
}

/* Gets whether the home considers one of its units radio inhibited. */

bool P25RoamingService::isHomeUnitInhibited(uint32_t unitId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_inhibitedUnits.find(unitId);
    return it != m_inhibitedUnits.end() && it->second == InhibitState::INHIBITED;
}

/* Gets whether the home holds a pending Radio Uninhibit for one of its units. */

bool P25RoamingService::isUninhibitPending(uint32_t unitId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_inhibitedUnits.find(unitId);
    return it != m_inhibitedUnits.end() && it->second == InhibitState::UNINHIBIT_PENDING;
}

/* Takes the units whose pending Radio Uninhibit is to be started again. */

std::vector<SUID> P25RoamingService::takeUninhibitRestarts()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<SUID> restarts;
    restarts.swap(m_uninhibitRestarts);
    return restarts;
}

/* Handles a home SU registering on one of this system's own sites. */

void P25RoamingService::localRegistration(uint32_t unitId, uint64_t nowMs)
{
    if (unitId > ROAM_MAX_UNIT_ID) {
        return;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a Serving Registration of the unit between its home site lookup and its locked handling sees this
        auto watch = m_localRegWatch.find(unitId);
        if (watch != m_localRegWatch.end()) {
            ++watch->second.serial;
        }

        if (m_netId == 0U || m_sysId == 0U) {
            return;
        }

        SUID suid;
        suid.netId = m_netId;
        suid.sysId = m_sysId;
        suid.unitId = unitId;
        auto it = m_home.find(suid.pack());
        if (it == m_home.end()) {
            return;
        }

        const HomeRecord rec = it->second;
        m_home.erase(it);
        ++m_stateSerial;

        // a restored record's link has not logged in since the restart, so nothing is sent toward it; the serving RFSS
        //  that still holds the unit is answered MME_MUST_CONFIRM_SU_PRESENCE when it registers the unit again
        if (rec.restored) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, home unit registered on a home site, restored home registration at $%05X.$%03X RFSS $%02X dropped, suid = $%05X.$%03X.$%06X",
                rec.serving.netId, rec.serving.sysId, rec.serving.rfssId, rec.suid.netId, rec.suid.sysId, rec.suid.unitId);
            return;
        }

        LogInfoEx(LOG_MASTER, "P25 ROAMING, home unit registered on a home site, Roamed Home Deregistration to $%05X.$%03X RFSS $%02X, suid = $%05X.$%03X.$%06X",
            rec.serving.netId, rec.serving.sysId, rec.serving.rfssId, rec.suid.netId, rec.suid.sysId, rec.suid.unitId);
        sendHomeDereg(actions, rec.link, rec.suid, RoamQualifier::ROAMED, nowMs);
        m_host->eraseUnitRoute(rec.suid, rec.link);
    }

    runActions(actions);
}

/* Sends a Forced query to the serving RFSS of a home SU. */

bool P25RoamingService::forcedQuery(const SUID& suid, uint64_t nowMs)
{
    if (!suid.valid()) {
        return false;
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_home.find(suid.pack());
        if (it == m_home.end() || it->second.restored) {
            return false;
        }

        const P25RoamingLink link = it->second.link;
        RoamingMessage query;
        query.subFunc = NET_SUBFUNC::ROAM_QUERY;
        query.txnId = nextTxnId(link);
        query.suid = suid;
        query.queryType = RoamQueryType::FORCED;

        Pending pending;
        pending.egress = link;
        pending.subFunc = query.subFunc;
        pending.suid = suid.pack();
        pending.startedMs = nowMs;

        LogInfoEx(LOG_MASTER, "P25 ROAMING, Forced query to %s %u, suid = $%05X.$%03X.$%06X, txnId = %08X", linkName(link), link.peerId,
            suid.netId, suid.sysId, suid.unitId, query.txnId);
        queueRequest(actions, link, query, pending, nowMs);
        m_pending[std::make_pair(link.key(), query.txnId)] = pending;
    }

    runActions(actions);
    return true;
}

/* Gets a copy of the home location table. */

std::vector<P25RoamingService::HomeRecord> P25RoamingService::homeRecords() const
{
    std::vector<HomeRecord> records;
    std::lock_guard<std::mutex> lock(m_mutex);
    records.reserve(m_home.size());
    for (const auto& entry : m_home) {
        records.push_back(entry.second);
    }
    return records;
}

/* Gets a copy of the served-roamer table. */

std::vector<P25RoamingService::ServingRecord> P25RoamingService::servingRecords() const
{
    std::vector<ServingRecord> records;
    std::lock_guard<std::mutex> lock(m_mutex);
    records.reserve(m_serving.size());
    for (const auto& entry : m_serving) {
        records.push_back(entry.second);
        auto wuid = m_wuidBySuid.find(entry.first);
        records.back().wuid = (wuid != m_wuidBySuid.end()) ? wuid->second : 0U;
    }
    return records;
}

/* Gets the number of open transactions. */

size_t P25RoamingService::pendingCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_pending.size();
}

/* Gets the number of registrations waiting to be sent again toward links that came up. */

size_t P25RoamingService::resyncBacklog() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t count = 0U;
    for (const auto& entry : m_resync) {
        count += entry.second.second.size();
    }

    return count;
}

/* Gets the link toward another P25 system. */

bool P25RoamingService::systemLink(uint32_t netId, uint32_t sysId, P25RoamingLink& link) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return systemLinkLocked(netId, sysId, link);
}

/* Sets the other systems allowed to register this system's talkgroups. */

void P25RoamingService::setGroupSystems(const std::vector<P25RoamingGroupSystem>& systems)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_groupSystems.clear();
    for (const P25RoamingGroupSystem& system : systems) {
        std::set<uint32_t>& groups = m_groupSystems[SUID::systemKey(system.netId, system.sysId)];
        groups.insert(system.talkgroups.begin(), system.talkgroups.end());
    }
}

/* Sets the systems pinned to FNE links and the systems behind each. */

void P25RoamingService::setPinnedSystems(const std::vector<P25RoamingPeerSystem>& systems)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_pinnedSystems.clear();
    m_linkPins.clear();
    for (const P25RoamingPeerSystem& system : systems) {
        m_pinnedSystems.insert(SUID::systemKey(system.netId, system.sysId));

        P25RoamingLink link;
        link.peerId = system.peerId;
        link.upstream = system.upstream;

        LinkPin pin;
        pin.netId = system.netId;
        pin.sysId = system.sysId;
        for (const RfssIdentity& other : system.behind) {
            pin.behind.insert(SUID::systemKey(other.netId, other.sysId));
        }

        m_linkPins[link.key()] = pin;
    }
}

/* Checks whether a link may speak for a P25 system. */

bool P25RoamingService::linkMaySpeakFor(const P25RoamingLink& link, uint32_t netId, uint32_t sysId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return linkMaySpeakForLocked(link, netId, sysId);
}

/* Applies linkMaySpeakFor() to a message and queues the warning for a refusal. */

bool P25RoamingService::admitLinkClaim(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t netId, uint32_t sysId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return admitLinkClaimLocked(actions, link, subFunc, netId, sysId);
}

/* Applies admitLinkClaim() to an RFSS a message names as its sender, binding a host link's RFSS ID. */

bool P25RoamingService::admitRfssClaim(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, const RfssIdentity& rfss) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return admitRfssClaimLocked(actions, link, subFunc, rfss);
}

/* Sets the per-link record cap. */

void P25RoamingService::setLinkRecordCap(uint32_t cap)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_linkRecordCap = cap;
}

/* Records the affiliation of a unit to a group homed in another system. */

bool P25RoamingService::groupAffiliation(const SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs)
{
    ActionList actions;
    bool recorded = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        recorded = groupAffiliationLocked(actions, sgid, peerId, unitId, nowMs);
        groupPushChanges(actions);
    }

    runActions(actions);
    return recorded;
}

/* Removes the affiliation of a unit to a group homed in another system. */

bool P25RoamingService::groupDeaffiliation(const SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs)
{
    ActionList actions;
    bool held = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        held = groupDeaffiliationLocked(actions, sgid, peerId, unitId, nowMs);
        groupPushChanges(actions);
    }

    runActions(actions);
    return held;
}

/* Gets this FNE's registration state and group service profile for a group homed in another system. */

bool P25RoamingService::groupRegistration(const SGID& sgid, GroupServingRecord& record) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_groupServing.find(sgid.pack());
    if (it == m_groupServing.end()) {
        return false;
    }

    record = it->second;
    return true;
}

/* Gets a copy of the group serving table. */

std::vector<P25RoamingService::GroupServingRecord> P25RoamingService::groupServingRecords() const
{
    std::vector<GroupServingRecord> records;
    std::lock_guard<std::mutex> lock(m_mutex);
    records.reserve(m_groupServing.size());
    for (const auto& entry : m_groupServing) {
        records.push_back(entry.second);
    }
    return records;
}

/* Gets the groups homed in another system that are registered and have members at this FNE's peers. */

std::vector<SGID> P25RoamingService::registeredGroupsWithMembers() const
{
    std::vector<SGID> groups;
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& entry : m_groupServing) {
        if (entry.second.state == GroupRegState::REGISTERED && !entry.second.members.empty()) {
            groups.push_back(entry.second.sgid);
        }
    }
    return groups;
}

/* Gets a copy of the group home table. */

std::vector<P25RoamingService::GroupHomeRecord> P25RoamingService::groupHomeRecords() const
{
    std::vector<GroupHomeRecord> records;
    std::lock_guard<std::mutex> lock(m_mutex);
    records.reserve(m_groupHome.size());
    for (const auto& entry : m_groupHome) {
        records.push_back(entry.second);
    }
    return records;
}

/* Gets a copy of the group transit table. */

std::vector<P25RoamingService::GroupTransitRecord> P25RoamingService::groupTransitRecords() const
{
    std::vector<GroupTransitRecord> records;
    std::lock_guard<std::mutex> lock(m_mutex);
    records.reserve(m_groupTransit.size());
    for (const auto& entry : m_groupTransit) {
        records.push_back(entry.second);
    }
    return records;
}

/* Gets a copy of the group affiliation reports held from site hosts. */

std::vector<P25RoamingService::HostGroupReport> P25RoamingService::hostGroupReports() const
{
    std::vector<HostGroupReport> reports;
    std::lock_guard<std::mutex> lock(m_mutex);
    reports.reserve(m_hostGroupReports.size());
    for (const auto& entry : m_hostGroupReports) {
        reports.push_back(entry.second);
    }
    return reports;
}

/* Gets the group affiliation report a site host holds for one unit. */

bool P25RoamingService::hostGroupReport(uint32_t peerId, const SUID& suid, HostGroupReport& report) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_hostGroupReports.find(std::make_pair(peerId, suid.pack()));
    if (it == m_hostGroupReports.end()) {
        return false;
    }

    report = it->second;
    return true;
}

/* Treats a group homed elsewhere as unregistered and registers it again. */

bool P25RoamingService::groupReregister(const SGID& sgid, uint64_t nowMs)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_groupServing.find(sgid.pack());
        if (it == m_groupServing.end()) {
            return false;
        }

        // the group home no longer counts this FNE as registered; an open registration already asks again
        if (it->second.txnId == 0U) {
            it->second.state = GroupRegState::REGISTERING;
            LogInfoEx(LOG_MASTER, "P25 ROAMING, group home refused a call as unregistered, registering again, sgid = $%05X.$%03X.$%04X",
                sgid.netId, sgid.sysId, sgid.groupId);
            groupSendRegistration(actions, it->second, nowMs);
            groupPushChanges(actions);
        }
    }

    runActions(actions);
    return true;
}

/* Gets how many times a group Serving Registration held here was sent again after a link came up and accepted. */

uint32_t P25RoamingService::groupResyncs(const SGID& sgid, const RfssIdentity& serving) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (serving == ownRfss(m_netId, m_sysId)) {
        auto it = m_groupServing.find(sgid.pack());
        return (it == m_groupServing.end()) ? 0U : it->second.resyncs;
    }

    auto it = m_groupTransit.find(std::make_pair(sgid.pack(), rfssKey(serving)));
    return (it == m_groupTransit.end()) ? 0U : it->second.resyncs;
}

/* Gets the serving RFSSs registered for a group homed here. */

std::vector<P25RoamingService::GroupHomeRecord> P25RoamingService::groupServingLinks(const SGID& sgid) const
{
    std::vector<GroupHomeRecord> records;
    const uint64_t key = sgid.pack();
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto it = m_groupHome.lower_bound(std::make_pair(key, (uint64_t)0U)); it != m_groupHome.end() && it->first.first == key; ++it) {
        records.push_back(it->second);
    }
    return records;
}

/* Deregisters a serving RFSS from a group homed here by local policy. */

bool P25RoamingService::groupHomeDeregistration(const SGID& sgid, const RfssIdentity& serving, uint64_t nowMs)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_groupHome.find(std::make_pair(sgid.pack(), rfssKey(serving)));
        if (it == m_groupHome.end()) {
            return false;
        }

        const GroupHomeRecord rec = it->second;
        m_groupHome.erase(it);
        sendGroupHomeRequest(actions, rec, NET_SUBFUNC::ROAM_GRP_HOME_DEREG, RoamQualifier::NON_ROAMED, nowMs);
    }

    runActions(actions);
    return true;
}

/* Sets the home state file. */

void P25RoamingService::setStateFile(const std::string& path)
{
    std::lock_guard<std::mutex> fileLock(m_stateFileMutex);
    std::lock_guard<std::mutex> lock(m_mutex);
    m_statePath = path;
}

/* Loads the home state file. */

bool P25RoamingService::loadState(uint64_t nowMs)
{
    std::lock_guard<std::mutex> fileLock(m_stateFileMutex);

    std::string path;
    uint32_t netId = 0U;
    uint32_t sysId = 0U;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        path = m_statePath;
        netId = m_netId;
        sysId = m_sysId;
    }

    if (path.empty() || netId == 0U || sysId == 0U) {
        return false;
    }

    // the file is untrusted input: one that cannot be read or decoded is rejected whole, and nothing is restored
    std::string text;
    std::string error;
    bool missing = false;
    if (!P25RoamingStateFile::read(path, text, missing, error)) {
        if (missing) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, home state file %s does not exist yet, starting with no home records", path.c_str());
        }
        else {
            LogError(LOG_MASTER, "P25 ROAMING, home state file %s rejected, %s, starting with no home records", path.c_str(), error.c_str());
        }
        return false;
    }

    P25RoamingStateFile::Contents contents;
    if (!P25RoamingStateFile::decode(text, contents, error)) {
        LogError(LOG_MASTER, "P25 ROAMING, home state file %s rejected, %s, starting with no home records", path.c_str(), error.c_str());
        return false;
    }

    // the configuration wins: the records of another system identity are not this home's
    if (contents.netId != netId || contents.sysId != sysId) {
        LogError(LOG_MASTER, "P25 ROAMING, home state file %s rejected, written by $%05X.$%03X, this system is $%05X.$%03X, starting with no home records",
            path.c_str(), contents.netId, contents.sysId, netId, sysId);
        return false;
    }

    // the RID ACL and the unit profile take their own locks, so they are read before the service lock
    std::vector<bool> authorized(contents.home.size(), false);
    std::vector<UnitProfile> profiles(contents.home.size());
    for (size_t i = 0U; i < contents.home.size(); i++) {
        authorized[i] = m_host->isHomeUnitAuthorized(contents.home[i].unitId);
        profiles[i] = m_host->homeUnitProfile(contents.home[i].unitId);
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_netId != netId || m_sysId != sysId) {
        return false;
    }

    uint32_t skipped = 0U;
    auto skip = [&](const char* kind, uint32_t unitId, const char* reason) {
        if (skipped < ROAM_STATE_LOG_SKIPPED) {
            LogWarning(LOG_MASTER, "P25 ROAMING, home state file %s record skipped, suid = $%05X.$%03X.$%06X, %s", kind, netId, sysId, unitId, reason);
        }
        skipped++;
    };

    // A restored registration lasts no longer than one registration this home grants from now (a clock set back, or a
    //  file from elsewhere, cannot lengthen it); the wall clock times every record, so one that lapsed while the FNE was
    //  down is not restored.
    const uint64_t latestExpiry = nowMs + ((uint64_t)m_expires * 1000U);
    uint32_t restored = 0U;
    bool shortened = false;
    std::set<uint32_t> seen;
    for (size_t i = 0U; i < contents.home.size(); i++) {
        const P25RoamingStateFile::HomeEntry& e = contents.home[i];
        SUID suid;
        suid.netId = netId;
        suid.sysId = sysId;
        suid.unitId = e.unitId;

        const char* reason = nullptr;
        if (e.unitId == 0U) {
            reason = "no unit ID";
        }
        else if (!seen.insert(e.unitId).second) {
            reason = "duplicate";
        }
        else if (!SUID::validIdentity(e.serving.netId, e.serving.sysId)) {
            reason = "serving RFSS has no valid identity";
        }
        else if (e.serving.netId >= ROAM_WACN_PROTECTED_START && e.serving.netId <= ROAM_WACN_PROTECTED_END) {
            reason = "serving WACN in BEE00 - BEEFF";
        }
        else if (e.peerId == 0U) {
            reason = "no link";
        }
        else if (isOwnSystem(e.serving.netId, e.serving.sysId) && e.upstream) {
            reason = "this system's RFSS behind an upstream link";
        }
        else if (!authorized[i]) {
            reason = "unit not authorized by the RID ACL";
        }
        else if (e.expiresAtMs <= nowMs) {
            reason = "registration expired";
        }
        else if (m_home.find(suid.pack()) != m_home.end()) {
            reason = "unit registered again since the start";
        }

        if (reason != nullptr) {
            skip("home location", e.unitId, reason);
            continue;
        }

        HomeRecord rec;
        rec.suid = suid;
        rec.serving = e.serving;
        rec.link.peerId = e.peerId;
        rec.link.upstream = e.upstream;
        rec.link.gateway = e.gateway;
        rec.expiresAtMs = std::min(e.expiresAtMs, latestExpiry);
        rec.lastTxnId = 0U;
        rec.profile = profiles[i];
        rec.restored = true;
        shortened = shortened || (rec.expiresAtMs != e.expiresAtMs);
        m_home[suid.pack()] = rec;
        m_hasRestoredHome = true;
        restored++;
    }

    uint32_t inhibits = 0U;
    seen.clear();
    for (const P25RoamingStateFile::InhibitEntry& e : contents.inhibit) {
        const char* reason = nullptr;
        if (e.unitId == 0U) {
            reason = "no unit ID";
        }
        else if (!seen.insert(e.unitId).second) {
            reason = "duplicate";
        }
        else if (m_inhibitedUnits.find(e.unitId) != m_inhibitedUnits.end()) {
            reason = "inhibit or uninhibit recorded again since the start";
        }

        if (reason != nullptr) {
            skip("radio inhibit", e.unitId, reason);
            continue;
        }

        m_inhibitedUnits[e.unitId] = e.uninhibitPending ? InhibitState::UNINHIBIT_PENDING : InhibitState::INHIBITED;
        inhibits++;
    }

    // a link already up when the file is loaded settles its records now, as it would have when it came up
    if (m_hasRestoredHome) {
        std::vector<P25RoamingLink> up;
        for (const auto& entry : m_links) {
            up.push_back(entry.second.link);
        }

        for (const P25RoamingLink& link : up) {
            bindRestoredHomeLocked(link);
        }
    }

    // a file that held records not restored, or restored differently, is written again as the tables now stand
    if (skipped > 0U || shortened) {
        ++m_stateSerial;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING, home state file %s loaded, %u home location and %u radio inhibit records restored, %u skipped",
        path.c_str(), restored, inhibits, skipped);
    return true;
}

/* Saves the home state file. */

bool P25RoamingService::saveState(uint64_t nowMs, bool force)
{
    std::lock_guard<std::mutex> fileLock(m_stateFileMutex);

    P25RoamingStateFile::Contents contents;
    std::string path;
    uint64_t serial = 0U;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_statePath.empty() || m_netId == 0U || m_sysId == 0U || m_stateSerial == m_stateSavedSerial) {
            return false;
        }

        if (!force && nowMs >= m_stateSavedMs && nowMs - m_stateSavedMs < ROAM_STATE_SAVE_INTERVAL_MS) {
            return false;
        }

        // only the records are copied under the lock; encoding and the disk write happen after it is released
        contents.netId = m_netId;
        contents.sysId = m_sysId;
        contents.home.reserve(m_home.size());
        for (const auto& entry : m_home) {
            const HomeRecord& rec = entry.second;
            P25RoamingStateFile::HomeEntry e;
            e.unitId = rec.suid.unitId;
            e.serving = rec.serving;
            e.peerId = rec.link.peerId;
            e.upstream = rec.link.upstream;
            e.gateway = rec.link.gateway;
            e.expiresAtMs = rec.expiresAtMs;
            contents.home.push_back(e);
        }

        contents.inhibit.reserve(m_inhibitedUnits.size());
        for (const auto& entry : m_inhibitedUnits) {
            P25RoamingStateFile::InhibitEntry e;
            e.unitId = entry.first;
            e.uninhibitPending = (entry.second == InhibitState::UNINHIBIT_PENDING);
            contents.inhibit.push_back(e);
        }

        serial = m_stateSerial;
        m_stateSavedMs = nowMs;
        path = m_statePath;
    }

    // lowest Unit ID first, so the file is the same for the same tables and a capped save keeps the same units
    std::sort(contents.home.begin(), contents.home.end(),
        [](const P25RoamingStateFile::HomeEntry& a, const P25RoamingStateFile::HomeEntry& b) { return a.unitId < b.unitId; });
    const bool capped = contents.home.size() > ROAM_STATE_MAX_RECORDS || contents.inhibit.size() > ROAM_STATE_MAX_RECORDS;
    const size_t homeCount = contents.home.size();
    const size_t inhibitCount = contents.inhibit.size();

    std::string error;
    const bool ok = P25RoamingStateFile::write(path, P25RoamingStateFile::encode(contents), error);

    std::lock_guard<std::mutex> lock(m_mutex);
    if (capped && !m_stateCapWarned) {
        LogWarning(LOG_MASTER, "P25 ROAMING, home state file %s holds only the first %u of %u home location and %u radio inhibit records",
            path.c_str(), ROAM_STATE_MAX_RECORDS, (uint32_t)homeCount, (uint32_t)inhibitCount);
    }

    m_stateCapWarned = capped;
    if (ok) {
        m_stateSavedSerial = serial;
        if (m_stateSaveFailed) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, home state file %s saved again", path.c_str());
        }

        m_stateSaveFailed = false;
    }
    else {
        if (!m_stateSaveFailed) {
            LogError(LOG_MASTER, "P25 ROAMING, home state file %s not saved, %s; tried again in %us", path.c_str(), error.c_str(),
                (uint32_t)(ROAM_STATE_SAVE_INTERVAL_MS / 1000U));
        }

        m_stateSaveFailed = true;
    }

    return ok;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Tests whether a WACN ID and System ID name this system. */

bool P25RoamingService::isOwnSystem(uint32_t netId, uint32_t sysId) const
{
    return m_netId != 0U && m_sysId != 0U && netId == m_netId && sysId == m_sysId;
}

/* Checks whether a link that is up may carry a home location record of a serving RFSS. */

bool P25RoamingService::homeLinkAdmitsLocked(const P25RoamingLink& link, const RfssIdentity& serving) const
{
    // the same admission a Serving Registration of the serving RFSS gets on the link (see admitRfssClaimLocked())
    if (!linkMaySpeakForLocked(link, serving.netId, serving.sysId)) {
        return false;
    }

    auto it = m_links.find(link.key());
    return it != m_links.end() && (it->second.fne || it->second.rfssId == serving.rfssId);
}

/* Settles the restored home location records naming a link that came up. */

void P25RoamingService::bindRestoredHomeLocked(const P25RoamingLink& link)
{
    uint32_t bound = 0U;
    uint32_t dropped = 0U;
    uint32_t remaining = 0U;
    for (auto it = m_home.begin(); it != m_home.end();) {
        HomeRecord& rec = it->second;
        if (!rec.restored) {
            ++it;
            continue;
        }

        if (!(rec.link == link)) {
            remaining++;
            ++it;
            continue;
        }

        // A peer ID is no proof of the far end: a record is routed over the link only when the link is up as one that
        //  may speak for the serving RFSS it names, as that RFSS's registration would have to be.
        if (homeLinkAdmitsLocked(link, rec.serving)) {
            rec.restored = false;
            m_host->setUnitRoute(rec.suid, link);
            bound++;
            ++it;
        }
        else {
            it = m_home.erase(it);
            ++m_stateSerial;
            dropped++;
        }
    }

    if (bound > 0U) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u link up, %u restored home registrations routed over it", linkName(link), link.peerId, bound);
    }

    if (dropped > 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u link up but may not speak for the serving RFSS, %u restored home registrations dropped",
            linkName(link), link.peerId, dropped);
    }

    m_hasRestoredHome = (remaining > 0U);
}

/* Checks whether a link's far end is an FNE. */

bool P25RoamingService::linkIsFne(const P25RoamingLink& link) const
{
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.fne;
}

/* Checks whether a link negotiated roaming. */

bool P25RoamingService::linkCapableLocked(const P25RoamingLink& link) const
{
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.capable;
}

/* Checks whether a link negotiated unit call control. */

bool P25RoamingService::linkUnitCallLocked(const P25RoamingLink& link) const
{
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.capable && it->second.unitCall;
}

/* Checks whether a link negotiated system WUIDs. */

bool P25RoamingService::linkSystemWuidLocked(const P25RoamingLink& link) const
{
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.capable && it->second.systemWuid;
}

/* Builds the roaming WUID ranges this FNE sends its site hosts. */

std::vector<WuidRange> P25RoamingService::wuidRangesLocked(bool* truncated) const
{
    std::vector<WuidRange> ranges;
    if (m_wuidStart != 0U) {
        WuidRange pool;
        pool.start = m_wuidStart;
        pool.end = m_wuidEnd;
        ranges.push_back(pool);
    }

    for (const auto& entry : m_links) {
        const LinkState& state = entry.second;
        if (state.capable && !state.fne && !state.link.upstream && state.wuidPoolStart != 0U) {
            WuidRange pool;
            pool.start = state.wuidPoolStart;
            pool.end = state.wuidPoolEnd;
            ranges.push_back(pool);
        }
    }

    ranges = P25Roaming::mergeWuidRanges(ranges);
    if (truncated != nullptr) {
        *truncated = ranges.size() > ROAM_HOST_WUID_RANGES_MAX;
    }

    if (ranges.size() > ROAM_HOST_WUID_RANGES_MAX) {
        ranges.resize(ROAM_HOST_WUID_RANGES_MAX);
    }

    return ranges;
}

/* Queues ROAM_HOST_WUID_RANGES to a host link. */

void P25RoamingService::queueWuidRangesLocked(ActionList& actions, const LinkState& state, const std::vector<WuidRange>& ranges) const
{
    if (!state.capable || state.fne || state.link.upstream || !state.wuidRanges) {
        return;
    }

    uint8_t buffer[MSG_ROAM_HOST_WUID_RANGES_MAX_LEN];
    const uint32_t length = P25Roaming::encodeHostWuidRanges(state.version, ranges, buffer, sizeof(buffer));
    if (length == 0U) {
        return;
    }

    queueRoamingSend(actions, m_host, state.link, NET_SUBFUNC::ROAM_HOST_WUID_RANGES, buffer, length);
}

/* Sends the roaming WUID ranges to every host link that takes them when they changed. */

bool P25RoamingService::wuidRangesPushLocked(ActionList& actions)
{
    bool truncated = false;
    const std::vector<WuidRange> ranges = wuidRangesLocked(&truncated);
    if (ranges == m_wuidRangesSent) {
        return false;
    }

    if (truncated) {
        LogWarning(LOG_MASTER, "P25 ROAMING, more than %u roaming WUID ranges known in the system, sites are told the lowest %u only",
            ROAM_HOST_WUID_RANGES_MAX, ROAM_HOST_WUID_RANGES_MAX);
    }

    m_wuidRangesSent = ranges;
    for (const auto& entry : m_links) {
        queueWuidRangesLocked(actions, entry.second, ranges);
    }

    return true;
}

/* Checks whether a link negotiated the group call permission bits. */

bool P25RoamingService::linkGroupCallPermissionLocked(const P25RoamingLink& link) const
{
    auto it = m_links.find(link.key());
    return it != m_links.end() && it->second.capable && it->second.groupCallPermission;
}

/* Assigns the system WUID of a roaming SU. */

uint32_t P25RoamingService::wuidAssignLocked(uint64_t suid, uint32_t offered, const P25RoamingLink& link)
{
    const SUID unit = SUID::unpack(suid);

    // an SU never holds two WUIDs: the one it holds follows it to the site now serving it
    auto held = m_wuidBySuid.find(suid);
    if (held != m_wuidBySuid.end()) {
        WuidBinding& binding = m_wuids[held->second];
        if (binding.reserved || !(binding.link == link)) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, system WUID %u kept for suid = $%05X.$%03X.$%06X, served behind %s %u", held->second, unit.netId,
                unit.sysId, unit.unitId, linkName(link), link.peerId);
        }

        binding.link = link;
        binding.reserved = false;
        binding.reservedAtMs = 0U;
        return held->second;
    }

    if (m_wuidStart == 0U) {
        return 0U;
    }

    // a WUID is never assigned to a second SU: the host's own choice is taken only when no SU holds or reserves it
    uint32_t wuid = 0U;
    if (offered >= m_wuidStart && offered <= m_wuidEnd && m_wuids.find(offered) == m_wuids.end()) {
        wuid = offered;
    }
    else {
        // walk the ordered assignments for the lowest gap in the pool
        uint32_t candidate = m_wuidStart;
        for (auto it = m_wuids.lower_bound(m_wuidStart); it != m_wuids.end() && it->first == candidate; ++it) {
            candidate++;
        }

        if (candidate <= m_wuidEnd) {
            wuid = candidate;
        }
    }

    if (wuid == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, system WUID pool %u - %u exhausted, suid = $%05X.$%03X.$%06X behind %s %u is answered without a WUID",
            m_wuidStart, m_wuidEnd, unit.netId, unit.sysId, unit.unitId, linkName(link), link.peerId);
        return 0U;
    }

    WuidBinding binding;
    binding.suid = suid;
    binding.link = link;
    m_wuids[wuid] = binding;
    m_wuidBySuid[suid] = wuid;
    LogInfoEx(LOG_MASTER, "P25 ROAMING, system WUID %u assigned to suid = $%05X.$%03X.$%06X behind %s %u", wuid, unit.netId, unit.sysId,
        unit.unitId, linkName(link), link.peerId);
    return wuid;
}

/* Frees the system WUID of a roaming SU. */

void P25RoamingService::wuidReleaseLocked(uint64_t suid, const P25RoamingLink& link, const char* reason)
{
    auto held = m_wuidBySuid.find(suid);
    if (held == m_wuidBySuid.end()) {
        return;
    }

    // a late message from a site the SU has left does not free the WUID it holds at its new site
    auto binding = m_wuids.find(held->second);
    if (binding != m_wuids.end() && link.valid() && !(binding->second.link == link)) {
        return;
    }

    const SUID unit = SUID::unpack(suid);
    LogInfoEx(LOG_MASTER, "P25 ROAMING, system WUID %u released, suid = $%05X.$%03X.$%06X, %s", held->second, unit.netId, unit.sysId, unit.unitId,
        reason);
    if (binding != m_wuids.end()) {
        m_wuids.erase(binding);
    }

    m_wuidBySuid.erase(held);
}

/* Marks the system WUIDs of the units behind a host link reserved. */

void P25RoamingService::wuidReserveLinkLocked(const P25RoamingLink& link)
{
    for (auto& entry : m_wuids) {
        if (entry.second.link == link && !entry.second.reserved) {
            entry.second.reserved = true;
            entry.second.reservedAtMs = m_lastNowMs;
        }
    }
}

/* Frees the reserved system WUIDs whose hold has passed. */

void P25RoamingService::wuidClockLocked(uint64_t nowMs)
{
    for (auto it = m_wuids.begin(); it != m_wuids.end();) {
        if (it->second.reserved && nowMs >= it->second.reservedAtMs && nowMs - it->second.reservedAtMs >= m_wuidOrphanHoldMs) {
            const SUID unit = SUID::unpack(it->second.suid);
            LogInfoEx(LOG_MASTER, "P25 ROAMING, system WUID %u released, suid = $%05X.$%03X.$%06X, its site did not register it again within the hold",
                it->first, unit.netId, unit.sysId, unit.unitId);
            m_wuidBySuid.erase(it->second.suid);
            it = m_wuids.erase(it);
        }
        else {
            ++it;
        }
    }
}

/* Tracks the start-up WUID hold-off. */

void P25RoamingService::wuidHoldClockLocked(uint64_t nowMs)
{
    if (m_wuidHoldOver) {
        return;
    }

    if (!m_wuidHoldStarted) {
        m_wuidHoldStarted = true;
        m_wuidHoldStartMs = nowMs;
        return;
    }

    // a wall clock stepped back must not stretch the hold-off, so it ends as well
    if (nowMs < m_wuidHoldStartMs || nowMs - m_wuidHoldStartMs >= ROAM_WUID_STARTUP_HOLD_MS) {
        m_wuidHoldOver = true;
        if (m_wuidStart != 0U) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, start-up hold-off over, new system WUIDs are assigned, %u held", (uint32_t)m_wuids.size());
        }
    }
}

/* Checks whether the start-up WUID hold-off is in effect. */

bool P25RoamingService::wuidHoldActiveLocked() const
{
    return m_wuidStart != 0U && !m_wuidHoldOver;
}

/* Learns the system WUID a site host reports it holds for a roaming SU. */

void P25RoamingService::wuidLearnReportLocked(const P25RoamingLink& ingress, const RoamingMessage& msg)
{
    // an SU holding a WUID keeps it here; where it is served is decided by the home's answer, as is any other WUID
    const uint64_t suid = msg.suid.pack();
    if (!msg.hasWuid || m_wuidStart == 0U || m_wuidBySuid.find(suid) != m_wuidBySuid.end()) {
        return;
    }

    // a WUID outside the pool, or one another SU holds or reserves, is never taken: the home's answer gives another
    if (msg.wuid < m_wuidStart || msg.wuid > m_wuidEnd || m_wuids.find(msg.wuid) != m_wuids.end()) {
        return;
    }

    WuidBinding binding;
    binding.suid = suid;
    binding.link = ingress;
    m_wuids[msg.wuid] = binding;
    m_wuidBySuid[suid] = msg.wuid;
    LogInfoEx(LOG_MASTER, "P25 ROAMING, system WUID %u learned for suid = $%05X.$%03X.$%06X from the report of %s %u", msg.wuid, msg.suid.netId,
        msg.suid.sysId, msg.suid.unitId, linkName(ingress), ingress.peerId);
}

/* Chooses a new upstream default among capable upstream links. */

void P25RoamingService::selectUpstreamDefault()
{
    m_upstreamDefault = P25RoamingLink();
    for (const auto& entry : m_links) {
        if (entry.second.capable && entry.second.link.upstream && !entry.second.link.gateway &&
            (!m_upstreamDefault.valid() || entry.second.link.peerId < m_upstreamDefault.peerId)) {
            m_upstreamDefault = entry.second.link;
        }
    }
}

/* Generates a transaction ID for a request originated here. */

uint32_t P25RoamingService::nextTxnId(const P25RoamingLink& link)
{
    // a forwarded transaction toward the same link must never be overwritten
    std::uniform_int_distribution<uint32_t> dist(1U, 0xFFFFFFFFU);
    uint32_t txnId = dist(m_random);
    while (m_pending.find(std::make_pair(link.key(), txnId)) != m_pending.end()) {
        txnId = dist(m_random);
    }

    return txnId;
}

/* Encodes a message and queues its send. */

void P25RoamingService::queueSend(ActionList& actions, const P25RoamingLink& link, const RoamingMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (!encodeFor(link, msg, bytes)) {
        return;
    }

    // the answer to the request being dispatched is kept for a retransmission of that request
    if (m_rx.active && link == m_rx.link && msg.txnId == m_rx.txnId && !P25Roaming::isRequest(msg.subFunc) &&
        (msg.subFunc == (uint8_t)(m_rx.subFunc + 1U) || (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP && msg.rejectedSubFunc == m_rx.subFunc))) {
        m_answers.store(link.key(), m_rx.subFunc, m_rx.bytes, msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_rx.nowMs);
    }

    queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Encodes a message in the version negotiated on a link. */

bool P25RoamingService::encodeFor(const P25RoamingLink& link, const RoamingMessage& msg, std::vector<uint8_t>& bytes) const
{
    RoamingMessage out = msg;
    auto it = m_links.find(link.key());
    out.version = (it == m_links.end()) ? ROAM_VERSION : it->second.version;

    uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
    const uint32_t length = P25Roaming::encode(out, buffer, sizeof(buffer));
    if (length == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING, failed to encode subFunc = $%02X, txnId = %08X", msg.subFunc, msg.txnId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + length);
    return true;
}

/* Encodes a request originated here into its transaction and queues its send. */

void P25RoamingService::queueRequest(ActionList& actions, const P25RoamingLink& link, const RoamingMessage& msg, Pending& pending, uint64_t nowMs)
{
    if (!encodeFor(link, msg, pending.bytes)) {
        return;
    }

    // the request is retransmitted unchanged until answered or timed out (BACA-B-2 5.5 Gen Req 1, Table 58 T1 and T2)
    pending.resend.start(nowMs);
    queueRoamingSend(actions, m_host, link, msg.subFunc, pending.bytes.data(), (uint32_t)pending.bytes.size());
}

/* Checks whether a request from a link fits the per-link caps. */

bool P25RoamingService::linkHasRoom(const P25RoamingLink& ingress, const RoamingMessage& msg) const
{
    uint32_t pending = 0U;
    for (const auto& entry : m_pending) {
        if (entry.second.ingress == ingress && ++pending >= m_linkRecordCap) {
            return false;
        }
    }

    // a refresh of a record already behind the link adds nothing
    if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
        auto held = m_serving.find(msg.suid.pack());
        if (held != m_serving.end() && held->second.link == ingress) {
            return true;
        }

        uint32_t served = 0U;
        for (const auto& entry : m_serving) {
            if (entry.second.link == ingress && ++served >= m_linkRecordCap) {
                return false;
            }
        }
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG) {
        auto held = m_groupTransit.find(std::make_pair(msg.sgid.pack(), rfssKey(msg.serving)));
        if (held != m_groupTransit.end() && held->second.link == ingress) {
            return true;
        }

        uint32_t transit = 0U;
        for (const auto& entry : m_groupTransit) {
            if (entry.second.link == ingress && ++transit >= m_linkRecordCap) {
                return false;
            }
        }
    }

    return true;
}

/* Queues the rate-limited warning for a request refused at a per-link cap. */

void P25RoamingService::queueCapWarning(ActionList& actions, const P25RoamingLink& ingress, uint8_t subFunc, uint32_t txnId) const
{
    // the limiter takes a TrafficNetwork lock, so it runs after the service lock is released
    P25RoamingServiceHost* host = m_host;
    const uint32_t cap = m_linkRecordCap;
    actions.push_back([host, ingress, subFunc, txnId, cap]() {
        uint32_t suppressed = 0U;
        if (host->ingressDropWarn(ingress.peerId, suppressed)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u holds %u records, subFunc = $%02X, txnId = %08X, refused (%u similar suppressed)",
                linkName(ingress), ingress.peerId, cap, subFunc, txnId, suppressed);
        }
    });
}

/* The one decision behind linkMaySpeakFor(). */

bool P25RoamingService::linkMaySpeakForLocked(const P25RoamingLink& link, uint32_t netId, uint32_t sysId) const
{
    // a link not up, or up without roaming, has presented nothing it could speak for
    auto it = m_links.find(link.key());
    if (it == m_links.end() || !it->second.capable) {
        return false;
    }

    // a site host is an RFSS of this system and never relays
    const LinkState& state = it->second;
    if (!state.fne) {
        return isOwnSystem(netId, sysId);
    }

    // an FNE link always names another system (linkUp() refuses this system's identity), and never speaks for this one
    if (isOwnSystem(netId, sysId) || !SUID::validIdentity(netId, sysId) || !SUID::validIdentity(state.netId, state.sysId) ||
        isOwnSystem(state.netId, state.sysId)) {
        return false;
    }

    // the system the far end presented at login
    if (netId == state.netId && sysId == state.sysId) {
        return true;
    }

    // a system configured behind the link, while the link presents the system its entry is pinned to
    auto pin = m_linkPins.find(link.key());
    return pin != m_linkPins.end() && pin->second.netId == state.netId && pin->second.sysId == state.sysId &&
        pin->second.behind.find(SUID::systemKey(netId, sysId)) != pin->second.behind.end();
}

/* admitLinkClaim() for a caller that holds m_mutex. */

bool P25RoamingService::admitLinkClaimLocked(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t netId, uint32_t sysId) const
{
    if (linkMaySpeakForLocked(link, netId, sysId)) {
        return true;
    }

    uint32_t linkNetId = 0U, linkSysId = 0U;
    auto it = m_links.find(link.key());
    if (it != m_links.end()) {
        linkNetId = it->second.netId;
        linkSysId = it->second.sysId;
    }

    // the limiter takes a TrafficNetwork lock, so it runs after the service locks are released
    P25RoamingServiceHost* host = m_host;
    actions.push_back([host, link, subFunc, netId, sysId, linkNetId, linkSysId]() {
        uint32_t suppressed = 0U;
        if (host->ingressDropWarn(link.peerId, suppressed)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X names system netId = $%05X, sysId = $%03X, link system netId = $%05X, sysId = $%03X, not this link's system or behind it, refused (%u similar suppressed)",
                linkName(link), link.peerId, subFunc, netId, sysId, linkNetId, linkSysId, suppressed);
        }
    });

    return false;
}

/* admitRfssClaim() for a caller that holds m_mutex. */

bool P25RoamingService::admitRfssClaimLocked(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, const RfssIdentity& rfss) const
{
    if (!admitLinkClaimLocked(actions, link, subFunc, rfss.netId, rfss.sysId)) {
        return false;
    }

    // A site host is one RFSS of this system and originates messages only as that RFSS: the RFSS ID it offered at login
    //  from its own configuration, the one it puts in every message it originates. Another system's FNE fronts every RFSS
    //  of its system and relays for the systems behind it, so nothing narrower than the system can be bound to its link.
    auto it = m_links.find(link.key());
    if (it == m_links.end() || it->second.fne || it->second.rfssId == rfss.rfssId) {
        return true;
    }

    // the limiter takes a TrafficNetwork lock, so it runs after the service locks are released
    P25RoamingServiceHost* host = m_host;
    const uint8_t linkRfssId = it->second.rfssId;
    actions.push_back([host, link, subFunc, rfss, linkRfssId]() {
        uint32_t suppressed = 0U;
        if (host->ingressDropWarn(link.peerId, suppressed)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X names RFSS $%05X.$%03X.$%02X, link logged in as RFSS $%02X, not this link's RFSS, refused (%u similar suppressed)",
                linkName(link), link.peerId, subFunc, rfss.netId, rfss.sysId, rfss.rfssId, linkRfssId, suppressed);
        }
    });

    return false;
}

/* Queues the response to a request with a result. */

void P25RoamingService::queueReply(ActionList& actions, const P25RoamingLink& link, const RoamingMessage& request, uint8_t result) const
{
    RoamingMessage rsp;
    rsp.subFunc = (uint8_t)(request.subFunc + 1U);
    rsp.txnId = request.txnId;
    rsp.suid = request.suid;
    rsp.sgid = request.sgid;
    rsp.result = result;

    if (P25Roaming::isGroup(rsp.subFunc)) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, sgid = $%05X.$%03X.$%04X, txnId = %08X, result = $%02X",
            linkName(link), link.peerId, rsp.subFunc, rsp.sgid.netId, rsp.sgid.sysId, rsp.sgid.groupId, rsp.txnId, result);
    }
    else {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, suid = $%05X.$%03X.$%06X, txnId = %08X, result = $%02X",
            linkName(link), link.peerId, rsp.subFunc, rsp.suid.netId, rsp.suid.sysId, rsp.suid.unitId, rsp.txnId, result);
    }

    queueSend(actions, link, rsp);
}

/* Builds the home's success response to a Serving Registration. */

RoamingMessage P25RoamingService::successResponse(const RoamingMessage& request, const P25RoamingLink& ingress, const UnitProfile& profile,
    bool inhibited) const
{
    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = request.txnId;
    rsp.suid = request.suid;
    rsp.result = RoamResult::SUCCESS;
    rsp.expires = m_expires;
    rsp.access = RoamAccess::FULL;
    rsp.flags = inhibited ? ROAM_FLAG_RADIO_INHIBITED : 0x00U;

    // u-gcall (BACA 3.8.2.4) is stated only toward a peer that reads its bits; an older peer rejects them, and its
    //  serving side reads the absent attribute as both permissions, as it always has
    if (linkGroupCallPermissionLocked(ingress)) {
        rsp.flags |= P25Roaming::groupCallFlags(profile.groupCall);
    }

    // a peer that did not negotiate unit call control decodes only the 21-byte form; its roamer then has no profile,
    //  which the serving side reads as BACA's absent values (no unit-to-unit permission)
    rsp.hasUnitProfile = linkUnitCallLocked(ingress);
    rsp.unitProfile = profile;
    return rsp;
}

/* Dispatches a decoded request. */

void P25RoamingService::handleRequest(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs,
    bool authorized, bool known, uint32_t localPeer, bool groupHomed, const GroupServiceProfile& groupProfile, const UnitProfile& unitProfile)
{
    // a group request from another FNE naming this system as its serving RFSS is a loop or a forgery
    if ((msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG || msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) &&
        isOwnSystem(msg.serving.netId, msg.serving.sysId) && !isOwnSystem(msg.sgid.netId, msg.sgid.sysId)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X names this system as serving RFSS, sgid = $%05X.$%03X.$%04X, txnId = %08X, dropped",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.txnId);
        return;
    }

    // A unit, group or serving RFSS of a WACN in BEE00 - BEEFF is never registered, relayed or recorded, whatever the
    //  configuration holds (see AGENTS.md); a registration is refused as disallowed, anything else is dropped.
    const bool groupRequest = P25Roaming::isGroup(msg.subFunc);
    const uint32_t objectNetId = groupRequest ? msg.sgid.netId : msg.suid.netId;
    if ((objectNetId >= ROAM_WACN_PROTECTED_START && objectNetId <= ROAM_WACN_PROTECTED_END) ||
        (msg.serving.netId >= ROAM_WACN_PROTECTED_START && msg.serving.netId <= ROAM_WACN_PROTECTED_END)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X names WACN $%05X (serving $%05X) in the protected range BEE00 - BEEFF, txnId = %08X, refused",
            linkName(ingress), ingress.peerId, msg.subFunc, objectNetId, msg.serving.netId, msg.txnId);
        if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
            queueReply(actions, ingress, msg, RoamResult::MME_SU_REG_DISALLOWED);
        }
        else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG) {
            queueReply(actions, ingress, msg, RoamResult::MME_SG_REG_DISALLOWED);
        }

        return;
    }

    // A unit Serving Registration or Deregistration names the serving RFSS that sent it. A site host is an RFSS of this
    //  system and never relays, so it names this system; one from another FNE naming this system is a loop or a forgery.
    //  Another FNE names the system it presented at login, or a system configured behind its link; any other system is
    //  refused here, at every FNE the request reaches (home or transit), before anything is recorded or relayed.
    if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG || msg.subFunc == NET_SUBFUNC::ROAM_SERVING_DEREG) {
        const bool servingOwn = isOwnSystem(msg.serving.netId, msg.serving.sysId);
        if (linkIsFne(ingress) == servingOwn) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X names serving RFSS $%05X.$%03X RFSS $%02X, which this link cannot speak for, suid = $%05X.$%03X.$%06X, txnId = %08X, dropped",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.suid.netId,
                msg.suid.sysId, msg.suid.unitId, msg.txnId);
            return;
        }

        // a registration is refused as from a serving system the home has not authorized (registration disallowed); a
        //  deregistration as from an RFSS the object is not registered at, the answer a home already gives one; a site
        //  host naming an RFSS other than the one it logged in as is refused the same way
        if (!admitRfssClaimLocked(actions, ingress, msg.subFunc, msg.serving)) {
            queueReply(actions, ingress, msg, (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG) ? RoamResult::MME_SU_REG_DISALLOWED :
                RoamResult::MME_OBJ_NOT_REG_AT_SERV);
            return;
        }
    }

    // a group Serving Registration or Deregistration names its serving RFSS the same way (group requests arrive only on
    //  FNE links); refused as above, with the group registration disallowed cause
    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG || msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) {
        if (!admitLinkClaimLocked(actions, ingress, msg.subFunc, msg.serving.netId, msg.serving.sysId)) {
            queueReply(actions, ingress, msg, (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG) ? RoamResult::MME_SG_REG_DISALLOWED :
                RoamResult::MME_OBJ_NOT_REG_AT_SERV);
            return;
        }
    }

    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_SERVING_REG:
        if (isOwnSystem(msg.suid.netId, msg.suid.sysId)) {
            handleHomeServingReg(actions, ingress, msg, nowMs, authorized, known, localPeer, unitProfile);
        }
        else {
            if (linkSystemWuidLocked(ingress)) {
                // a site's report of a roamer it already holds teaches the FNE its WUID now, not only on the home's answer
                if (msg.presence == RoamPresence::NOT_CONFIRMED) {
                    wuidLearnReportLocked(ingress, msg);
                }
                // Within the start-up hold-off a unit with no WUID would be given a fresh one, which a site that has not
                //  resynchronised yet may still hold. The request is not relayed (the home is not touched) and the host
                //  is told to let the SU try again: it sends no answer on air, so the SU keeps the ACK_RSP_FNE it has
                //  and restarts its request on its own timer (TIA-102.AABD-B 6.4.1.2(d), 6.5.1.3(a)).
                else if (wuidHoldActiveLocked() && m_wuidBySuid.find(msg.suid.pack()) == m_wuidBySuid.end()) {
                    LogWarning(LOG_MASTER, "P25 ROAMING, %s %u Serving Registration needs a new system WUID within the start-up hold-off, suid = $%05X.$%03X.$%06X, txnId = %08X, answered DVM_RETRY_LATER",
                        linkName(ingress), ingress.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
                    queueReply(actions, ingress, msg, RoamResult::DVM_RETRY_LATER);
                    break;
                }
            }

            forwardTowardHome(actions, ingress, msg, nowMs);
        }
        break;
    case NET_SUBFUNC::ROAM_SERVING_DEREG:
        if (isOwnSystem(msg.suid.netId, msg.suid.sysId)) {
            handleHomeServingDereg(actions, ingress, msg);
        }
        else {
            // the roamer is no longer served behind the ingress link
            auto it = m_serving.find(msg.suid.pack());
            if (it != m_serving.end() && it->second.link == ingress) {
                m_serving.erase(it);
            }

            // the serving host released the roamer (deregistration or its WUID timer), so its system WUID is free
            wuidReleaseLocked(msg.suid.pack(), ingress, "serving deregistration");

            forwardTowardHome(actions, ingress, msg, nowMs);
        }
        break;
    case NET_SUBFUNC::ROAM_HOME_DEREG:
    case NET_SUBFUNC::ROAM_QUERY:
        // Home Deregistration and Query travel from the home toward the serving host, so at an FNE they arrive only
        // on links facing the home (FNE links); a host link never originates them.
        if (!linkIsFne(ingress)) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u host link sent subFunc = $%02X, suid = $%05X.$%03X.$%06X, txnId = %08X, dropped",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
            break;
        }

        forwardTowardServing(actions, ingress, msg, nowMs);
        break;
    case NET_SUBFUNC::ROAM_GRP_SERVING_REG:
        if (isOwnSystem(msg.sgid.netId, msg.sgid.sysId)) {
            handleGroupHomeReg(actions, ingress, msg, nowMs, groupHomed, groupProfile);
        }
        else {
            forwardTowardHome(actions, ingress, msg, nowMs);
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_SERVING_DEREG:
        if (isOwnSystem(msg.sgid.netId, msg.sgid.sysId)) {
            handleGroupHomeDereg(actions, ingress, msg);
        }
        else {
            // the serving RFSS is no longer registered behind the ingress link
            auto it = m_groupTransit.find(std::make_pair(msg.sgid.pack(), rfssKey(msg.serving)));
            if (it != m_groupTransit.end() && it->second.link == ingress) {
                m_groupTransit.erase(it);
            }

            forwardTowardHome(actions, ingress, msg, nowMs);
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_HOME_DEREG:
    case NET_SUBFUNC::ROAM_GRP_QUERY:
        // group home requests travel from the group home toward the serving RFSS they name
        if (msg.serving == ownRfss(m_netId, m_sysId)) {
            // The group home's requests retrace the registration it accepted: they arrive on the link its successful
            //  answer came back on. A request on any other link, or before any answer was accepted, did not come from
            //  the group home that holds this FNE's registration, and is answered as for a group not served here.
            auto rec = m_groupServing.find(msg.sgid.pack());
            if (rec != m_groupServing.end() && !(rec->second.homeLink == ingress)) {
                LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X for a group whose registration was accepted over %s %u, sgid = $%05X.$%03X.$%04X, txnId = %08X, answered MME_SG_UNKNOWN",
                    linkName(ingress), ingress.peerId, msg.subFunc, linkName(rec->second.homeLink), rec->second.homeLink.peerId, msg.sgid.netId,
                    msg.sgid.sysId, msg.sgid.groupId, msg.txnId);
                queueReply(actions, ingress, msg, RoamResult::MME_SG_UNKNOWN);
                break;
            }

            if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG) {
                handleGroupServingHomeDereg(actions, ingress, msg, nowMs);
            }
            else {
                handleGroupServingQuery(actions, ingress, msg, nowMs);
            }
        }
        else {
            forwardGroupTowardServing(actions, ingress, msg, nowMs);
        }
        break;
    default:
        break;
    }
}

/* Home handling of a Serving Registration. */

void P25RoamingService::handleHomeServingReg(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs,
    bool authorized, bool known, uint32_t localPeer, const UnitProfile& profile)
{
    const uint64_t key = msg.suid.pack();
    auto existing = m_home.find(key);

    // Radio inhibited is only what an inhibit command made the unit; the profile says so (BACA 3.8.2.15). A unit with a
    //  pending uninhibit is not flagged: a flagged unit is inhibited again by its serving RFSS (TIA-102.AABD-B 13.3.1),
    //  where the home is to start the uninhibit again (13.4.1).
    auto inhibitRec = m_inhibitedUnits.find(msg.suid.unitId);
    const bool inhibited = inhibitRec != m_inhibitedUnits.end() && inhibitRec->second == InhibitState::INHIBITED;
    const bool uninhibitPending = inhibitRec != m_inhibitedUnits.end() && inhibitRec->second == InhibitState::UNINHIBIT_PENDING;

    // a duplicate of an accepted request gets the same answer and changes nothing (a restored record answers none)
    if (existing != m_home.end() && !existing->second.restored && existing->second.lastTxnId == msg.txnId && existing->second.link == ingress) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u duplicate Serving Registration, suid = $%05X.$%03X.$%06X, txnId = %08X, answered SUCCESS",
            linkName(ingress), ingress.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueSend(actions, ingress, successResponse(msg, ingress, profile, inhibited));
        return;
    }

    // only a unit the RID ACL does not list at all is not a unit of this home (BACA 5.5 Gen Req 3)
    if (!known) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u Serving Registration denied, home unit not in the RID ACL, suid = $%05X.$%03X.$%06X, txnId = %08X",
            linkName(ingress), ingress.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SU_UNKNOWN);
        return;
    }

    // A Serving Registration with presence Not Confirmed (a timer refresh or resync) for an SU the home records at a
    // different serving RFSS must confirm presence; the record stays, so a serving RFSS that missed its Home
    // Deregistration cannot take the SU back from the RFSS that holds it (BACA 5.5.1(2b)).
    if (existing != m_home.end() && msg.presence == RoamPresence::NOT_CONFIRMED && !(existing->second.serving == msg.serving)) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u Serving Registration presence Not Confirmed from $%05X.$%03X RFSS $%02X, served by $%05X.$%03X RFSS $%02X, suid = $%05X.$%03X.$%06X, txnId = %08X, answered MME_MUST_CONFIRM_SU_PRESENCE",
            linkName(ingress), ingress.peerId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, existing->second.serving.netId,
            existing->second.serving.sysId, existing->second.serving.rfssId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        return;
    }

    // The home's own sites are a serving RFSS as well: a Not Confirmed registration (a refresh, or one sent again after
    //  a link came up) for an SU registered on a home site must confirm presence, and the home-site registration stays
    //  (BACA 5.5.1(2b)(i)(2)).
    if (localPeer != 0U && msg.presence == RoamPresence::NOT_CONFIRMED) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u Serving Registration presence Not Confirmed from $%05X.$%03X RFSS $%02X for an SU registered at home site PEER %u, suid = $%05X.$%03X.$%06X, txnId = %08X, answered MME_MUST_CONFIRM_SU_PRESENCE",
            linkName(ingress), ingress.peerId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, localPeer, msg.suid.netId,
            msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        return;
    }

    // a unit the RID ACL lists but disables is not authorized: the home disallows its registration at any serving RFSS
    //  (BACA 5.5.1(2b)(i)(3)), so it is registered nowhere and nothing is sent to it
    if (!authorized) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u Serving Registration denied, home unit disabled in the RID ACL, suid = $%05X.$%03X.$%06X, txnId = %08X",
            linkName(ingress), ingress.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SU_REG_DISALLOWED);
        return;
    }

    const bool hadPrevious = (existing != m_home.end());
    HomeRecord previous;
    if (hadPrevious) {
        previous = existing->second;
    }

    HomeRecord rec;
    rec.suid = msg.suid;
    rec.serving = msg.serving;
    rec.link = ingress;
    rec.expiresAtMs = nowMs + ((uint64_t)m_expires * 1000U);
    rec.lastTxnId = msg.txnId;
    rec.profile = profile;
    m_home[key] = rec;
    ++m_stateSerial;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, Serving Registration accepted, suid = $%05X.$%03X.$%06X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X, expires = %us%s",
        msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.txnId, m_expires,
        inhibited ? ", radio inhibited" : (uninhibitPending ? ", radio uninhibit pending" : ""));
    queueSend(actions, ingress, successResponse(msg, ingress, profile, inhibited));

    // the unit made its presence known (a registration, not a refresh), so its pending uninhibit is started again
    //  after this answer, toward the serving RFSS just recorded (TIA-102.AABD-B 13.4.1)
    if (uninhibitPending && msg.presence == RoamPresence::CONFIRMED &&
        std::none_of(m_uninhibitRestarts.begin(), m_uninhibitRestarts.end(), [&](const SUID& suid) { return suid == msg.suid; })) {
        m_uninhibitRestarts.push_back(msg.suid);
    }

    // the SU is served behind the link again: a Home Deregistration still trying toward it must not release it there
    cancelHomeDereg(msg.suid, ingress);

    // A unit is registered at only one serving RFSS at a time (BACA 5.1, 5.5.1(2a)(iii)). The home deregisters the
    // previous serving RFSS only when it sits behind a different link. When both sit behind the same link, the
    // success and a Home Deregistration would share that link and could arrive in either order (UDP), so the
    // downstream FNE whose served-roamer record changes link deregisters the previous RFSS instead (handleResponse).
    // A restored record's link has not logged in since the restart, so nothing is sent toward it; the previous serving
    //  RFSS, if it still holds the unit, is answered MME_MUST_CONFIRM_SU_PRESENCE when it registers the unit again.
    if (hadPrevious && previous.link != ingress && !previous.restored) {
        sendHomeDereg(actions, previous.link, msg.suid, RoamQualifier::ROAMED, nowMs);
    }

    // internal silent Roamed deregistration of the home's own site
    if (localPeer != 0U) {
        P25RoamingLink site;
        site.peerId = localPeer;
        site.upstream = false;
        if (linkCapableLocked(site)) {
            sendHomeDereg(actions, site, msg.suid, RoamQualifier::ROAMED, nowMs);
        }

        P25RoamingServiceHost* host = m_host;
        const uint32_t unitId = msg.suid.unitId;
        actions.push_back([host, localPeer, unitId]() { host->removeLocalUnitRegistration(localPeer, unitId); });
    }

    m_host->setUnitRoute(msg.suid, ingress);
}

/* Home handling of a Serving Deregistration. */

void P25RoamingService::handleHomeServingDereg(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg)
{
    // the serving RFSS identity in the message is only trusted on the link the home record was learned from
    auto it = m_home.find(msg.suid.pack());
    if (it == m_home.end() || !(it->second.serving == msg.serving) || !(it->second.link == ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u Serving Deregistration from a non-serving RFSS $%05X.$%03X RFSS $%02X or link, suid = $%05X.$%03X.$%06X, txnId = %08X",
            linkName(ingress), ingress.peerId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.suid.netId, msg.suid.sysId,
            msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        return;
    }

    const HomeRecord rec = it->second;
    m_home.erase(it);
    ++m_stateSerial;

    m_host->eraseUnitRoute(rec.suid, rec.link);
    queueReply(actions, ingress, msg, RoamResult::SUCCESS);
}

/* Forwards a request toward the SU's home system. */

void P25RoamingService::forwardTowardHome(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    const bool group = P25Roaming::isGroup(msg.subFunc);
    const uint32_t homeNetId = group ? msg.sgid.netId : msg.suid.netId;
    const uint32_t homeSysId = group ? msg.sgid.sysId : msg.suid.sysId;

    // a home of a WACN in BEE00 - BEEFF is never reachable (see AGENTS.md); handleRequest() refuses such a request first
    P25RoamingLink egress;
    auto sys = m_systems.find(SUID::systemKey(homeNetId, homeSysId));
    if (homeNetId >= ROAM_WACN_PROTECTED_START && homeNetId <= ROAM_WACN_PROTECTED_END) {
        egress = P25RoamingLink();
    }
    else if (sys != m_systems.end()) {
        egress = sys->second;
    }
    else if (m_upstreamDefault.valid()) {
        egress = m_upstreamDefault;
    }

    // A home this FNE cannot reach is not answered at all. The unknown answers say that the answering home is not the
    //  object's home (BACA-B-2 5.5 GR 3), which makes the serving side give the object up; an unreachable home is shown
    //  only by the request timing out (BACA-B-2 5.5.1(4)), after which the serving side keeps what it holds and retries
    //  later. The standard has no answer code for it, so the originator's own timeout gives FAILED (a unit) or
    //  UNREACHABLE (a group), wherever the break in the chain is.
    if (!egress.valid() || egress == ingress) {
        if (group) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X, no route toward the group home system, sgid = $%05X.$%03X.$%04X, txnId = %08X, not answered so it times out at the originator",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.txnId);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X, no route toward the home system, suid = $%05X.$%03X.$%06X, txnId = %08X, not answered so it times out at the originator",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        }
        return;
    }

    forward(actions, ingress, egress, msg, nowMs);
}

/* Forwards a request toward the SU's serving host. */

void P25RoamingService::forwardTowardServing(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    auto it = m_serving.find(msg.suid.pack());
    if (it == m_serving.end() || it->second.link == ingress) {
        // A Home Deregistration is answered success whether or not the SU is believed present (BACA 5.5.5(2b), (3)), so a
        //  retransmission that arrives after the SU was released gets the answer the first copy got. A Query for an SU
        //  this FNE does not serve is Not Found (BACA 5.5.3(2a), 2.1.4.1.3).
        const uint8_t result = (msg.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG) ? RoamResult::SUCCESS : RoamResult::MME_SU_UNKNOWN;
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X for an SU not served behind another link, suid = $%05X.$%03X.$%06X, txnId = %08X, answered $%02X",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId, result);
        queueReply(actions, ingress, msg, result);
        return;
    }

    // The home's requests retrace the accepted registration: the home sends on the link the registration reached it on,
    //  and each FNE between relays on the link the success came back on. A request on any other link did not come from
    //  the home that accepted the SU, and is answered as for an SU not served here.
    if (it->second.homeLink.valid() && !(it->second.homeLink == ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X for an SU registered toward its home over %s %u, suid = $%05X.$%03X.$%06X, txnId = %08X, answered MME_SU_UNKNOWN",
            linkName(ingress), ingress.peerId, msg.subFunc, linkName(it->second.homeLink), it->second.homeLink.peerId, msg.suid.netId,
            msg.suid.sysId, msg.suid.unitId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SU_UNKNOWN);
        return;
    }

    forward(actions, ingress, it->second.link, msg, nowMs);
}

/* Forwards a request on an egress link and opens a transaction. */

void P25RoamingService::forward(ActionList& actions, const P25RoamingLink& ingress, const P25RoamingLink& egress, const RoamingMessage& msg, uint64_t nowMs)
{
    if (msg.hopCount <= 1U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u hop count exhausted forwarding subFunc = $%02X, txnId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.subFunc, msg.txnId);
        return;
    }

    const std::pair<uint64_t, uint32_t> key = std::make_pair(egress.key(), msg.txnId);
    auto open = m_pending.find(key);
    if (open != m_pending.end()) {
        // A retransmission from the same sender (the same bytes on the same link) of a request still open is sent on
        //  again along the same route, unchanged: the first copy may have been lost beyond this FNE. Its hop count is the
        //  first copy's, so it is not mistaken for a loop. Anything else reusing the transaction is dropped.
        if (open->second.ingress == ingress && m_rx.active && !open->second.received.empty() && open->second.received == m_rx.bytes &&
            !open->second.bytes.empty()) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, retransmitted request subFunc = $%02X, txnId = %08X from %s %u, forwarded again to %s %u", msg.subFunc,
                msg.txnId, linkName(ingress), ingress.peerId, linkName(egress), egress.peerId);
            queueRoamingSend(actions, m_host, egress, msg.subFunc, open->second.bytes.data(), (uint32_t)open->second.bytes.size());
            return;
        }

        LogWarning(LOG_MASTER, "P25 ROAMING, duplicate transaction txnId = %08X toward %s %u, dropped", msg.txnId, linkName(egress), egress.peerId);
        return;
    }

    // a link past its caps is treated as if there were no route: the request is not answered and times out at the
    //  originator as FAILED or UNREACHABLE, never as an unknown object
    if (!linkHasRoom(ingress, msg)) {
        queueCapWarning(actions, ingress, msg.subFunc, msg.txnId);
        return;
    }

    Pending pending;
    pending.ingress = ingress;
    pending.egress = egress;
    pending.subFunc = msg.subFunc;
    pending.suid = P25Roaming::isGroup(msg.subFunc) ? msg.sgid.pack() : msg.suid.pack();
    pending.startedMs = nowMs;
    pending.requestSeq = ++m_requestSeq;
    pending.serving = msg.serving;
    pending.wuid = msg.hasWuid ? msg.wuid : 0U;
    if (m_rx.active && m_rx.link == ingress && m_rx.txnId == msg.txnId) {
        pending.received = m_rx.bytes;
    }

    // the WUID stays between the site host and this FNE; the home learns of the SU only by its SUID
    RoamingMessage fwd = msg;
    fwd.hopCount = (uint8_t)(msg.hopCount - 1U);
    fwd.hasWuid = false;
    fwd.wuid = 0U;
    if (!encodeFor(egress, fwd, pending.bytes)) {
        return;
    }

    m_pending[key] = pending;
    if (P25Roaming::isGroup(msg.subFunc)) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, forward subFunc = $%02X from %s %u to %s %u, sgid = $%05X.$%03X.$%04X, txnId = %08X", msg.subFunc,
            linkName(ingress), ingress.peerId, linkName(egress), egress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.txnId);
    }
    else {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, forward subFunc = $%02X from %s %u to %s %u, suid = $%05X.$%03X.$%06X, txnId = %08X", msg.subFunc,
            linkName(ingress), ingress.peerId, linkName(egress), egress.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
    }

    // the transit does not retransmit on its own: the originator does, and forward() sends each copy on
    queueRoamingSend(actions, m_host, egress, fwd.subFunc, pending.bytes.data(), (uint32_t)pending.bytes.size());
}

/* Sends a Home Deregistration originated here and opens its transaction. */

void P25RoamingService::sendHomeDereg(ActionList& actions, const P25RoamingLink& link, const SUID& suid, uint8_t qualifier, uint64_t nowMs,
    uint32_t attempt)
{
    RoamingMessage dereg;
    dereg.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG;
    dereg.txnId = nextTxnId(link);
    dereg.suid = suid;
    dereg.qualifier = qualifier;

    Pending pending;
    pending.egress = link;
    pending.subFunc = dereg.subFunc;
    pending.suid = suid.pack();
    pending.startedMs = nowMs;
    pending.value = qualifier;
    pending.attempt = attempt;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, Home Deregistration (%s) to %s %u, suid = $%05X.$%03X.$%06X, txnId = %08X, attempt %u",
        (qualifier == RoamQualifier::ROAMED) ? "Roamed" : "Non-Roamed", linkName(link), link.peerId, suid.netId, suid.sysId, suid.unitId, dereg.txnId,
        attempt);
    queueRequest(actions, link, dereg, pending, nowMs);
    m_pending[std::make_pair(link.key(), dereg.txnId)] = pending;
}

/* Retransmits the requests originated here whose retransmission is due. */

void P25RoamingService::retransmitClock(ActionList& actions, uint64_t nowMs)
{
    for (auto& entry : m_pending) {
        Pending& pending = entry.second;
        if (pending.ingress.valid() || pending.bytes.empty() || !pending.resend.due(nowMs)) {
            continue;
        }

        // the same bytes, transaction ID included, on the link the request was sent on
        if (linkCapableLocked(pending.egress)) {
            LogDebug(LOG_MASTER, "P25 ROAMING, %s %u retransmit subFunc = $%02X, txnId = %08X, next in %ums", linkName(pending.egress),
                pending.egress.peerId, pending.subFunc, entry.first.second, pending.resend.intervalMs);
            queueRoamingSend(actions, m_host, pending.egress, pending.subFunc, pending.bytes.data(), (uint32_t)pending.bytes.size());
        }
    }
}

/* Schedules the next attempt of a Home Deregistration originated here that went unanswered. */

void P25RoamingService::scheduleDeregRetry(const Pending& pending, uint64_t nowMs)
{
    // a deregistration stopped because the object registered behind the link again ends without a warning
    const bool group = (pending.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG);
    if (pending.attempt > ROAM_HOME_DEREG_ATTEMPTS) {
        return;
    }

    if (pending.attempt == ROAM_HOME_DEREG_ATTEMPTS) {
        // given up: the previous serving RFSS keeps the object until its own refresh is refused, or until it is sent
        //  again after a link to this system comes up and refused (see unitResyncOutcome), or until it lapses
        if (group) {
            const SGID sgid = SGID::unpack(pending.suid);
            LogWarning(LOG_MASTER, "P25 ROAMING, group Home Deregistration (%s) to %s %u unanswered after %u attempts, given up, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X",
                (pending.value == RoamQualifier::ROAMED) ? "Roamed" : "Non-Roamed", linkName(pending.egress), pending.egress.peerId, pending.attempt,
                sgid.netId, sgid.sysId, sgid.groupId, pending.serving.netId, pending.serving.sysId, pending.serving.rfssId);
        }
        else {
            const SUID suid = SUID::unpack(pending.suid);
            LogWarning(LOG_MASTER, "P25 ROAMING, Home Deregistration (%s) to %s %u unanswered after %u attempts, given up, suid = $%05X.$%03X.$%06X",
                (pending.value == RoamQualifier::ROAMED) ? "Roamed" : "Non-Roamed", linkName(pending.egress), pending.egress.peerId, pending.attempt,
                suid.netId, suid.sysId, suid.unitId);
        }
        return;
    }

    for (const DeregRetry& retry : m_deregRetry) {
        if (retry.subFunc == pending.subFunc && retry.link == pending.egress && retry.subject == pending.suid &&
            (!group || retry.serving == pending.serving)) {
            return;
        }
    }

    DeregRetry retry;
    retry.subFunc = pending.subFunc;
    retry.link = pending.egress;
    retry.subject = pending.suid;
    retry.serving = pending.serving;
    retry.qualifier = pending.value;
    retry.attempt = pending.attempt;
    retry.retryAtMs = nowMs + ROAM_RETRY_TIME_MS;
    m_deregRetry.push_back(retry);
}

/* Sends the Home Deregistrations whose next attempt is due. */

void P25RoamingService::deregRetryClock(ActionList& actions, uint64_t nowMs)
{
    std::vector<DeregRetry> due;
    for (auto it = m_deregRetry.begin(); it != m_deregRetry.end();) {
        if (nowMs >= it->retryAtMs) {
            due.push_back(*it);
            it = m_deregRetry.erase(it);
        }
        else {
            ++it;
        }
    }

    for (DeregRetry& retry : due) {
        // the object registered behind the same link again: the deregistration no longer applies
        bool registeredAgain = false;
        if (retry.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG) {
            auto home = m_home.find(retry.subject);
            auto served = m_serving.find(retry.subject);
            registeredAgain = (home != m_home.end() && home->second.link == retry.link) ||
                (served != m_serving.end() && served->second.link == retry.link);
        }
        else {
            auto home = m_groupHome.find(std::make_pair(retry.subject, rfssKey(retry.serving)));
            registeredAgain = (home != m_groupHome.end() && home->second.link == retry.link);
        }

        if (registeredAgain) {
            continue;
        }

        // a link that is not up counts the attempt; the next waits RetryTime again
        if (!linkCapableLocked(retry.link)) {
            Pending missed;
            missed.egress = retry.link;
            missed.subFunc = retry.subFunc;
            missed.suid = retry.subject;
            missed.serving = retry.serving;
            missed.value = retry.qualifier;
            missed.attempt = retry.attempt + 1U;
            scheduleDeregRetry(missed, nowMs);
            continue;
        }

        if (retry.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG) {
            sendHomeDereg(actions, retry.link, SUID::unpack(retry.subject), retry.qualifier, nowMs, retry.attempt + 1U);
        }
        else {
            GroupHomeRecord rec;
            rec.sgid = SGID::unpack(retry.subject);
            rec.serving = retry.serving;
            rec.link = retry.link;
            sendGroupHomeRequest(actions, rec, NET_SUBFUNC::ROAM_GRP_HOME_DEREG, retry.qualifier, nowMs, retry.attempt + 1U);
        }
    }
}

/* Stops the Home Deregistrations of an SU toward a link it has registered behind again. */

void P25RoamingService::cancelHomeDereg(const SUID& suid, const P25RoamingLink& link)
{
    const uint64_t key = suid.pack();
    for (auto& entry : m_pending) {
        Pending& pending = entry.second;
        if (!pending.ingress.valid() && pending.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG && pending.suid == key && pending.egress == link) {
            // the transaction stays open for its answer, but is neither retransmitted nor attempted again
            pending.resend.stop();
            pending.attempt = ROAM_HOME_DEREG_ATTEMPTS + 1U;
        }
    }

    for (auto it = m_deregRetry.begin(); it != m_deregRetry.end();) {
        const bool match = it->subFunc == NET_SUBFUNC::ROAM_HOME_DEREG && it->subject == key && it->link == link;
        it = match ? m_deregRetry.erase(it) : std::next(it);
    }
}

/* Queues the registrations to send again toward an FNE link that came up. */

void P25RoamingService::scheduleResync(const P25RoamingLink& link)
{
    // A link that comes up again before its queue drained replaces the queue: the work is coalesced, not added to.
    //  Each registration is checked again when its turn comes (resyncSend).
    std::deque<ResyncItem> items;
    P25RoamingLink toward;
    for (const auto& entry : m_serving) {
        const ServingRecord& rec = entry.second;
        if (rec.link != link && systemLinkLocked(rec.suid.netId, rec.suid.sysId, toward) && toward == link) {
            ResyncItem item;
            item.kind = ResyncKind::UNIT;
            item.subject = entry.first;
            items.push_back(item);
        }
    }

    for (const auto& entry : m_groupServing) {
        const GroupServingRecord& rec = entry.second;
        if (rec.state == GroupRegState::REGISTERED && systemLinkLocked(rec.sgid.netId, rec.sgid.sysId, toward) && toward == link) {
            ResyncItem item;
            item.kind = ResyncKind::GROUP;
            item.subject = entry.first;
            items.push_back(item);
        }
    }

    for (const auto& entry : m_groupTransit) {
        const GroupTransitRecord& rec = entry.second;
        if (rec.link != link && systemLinkLocked(rec.sgid.netId, rec.sgid.sysId, toward) && toward == link) {
            ResyncItem item;
            item.kind = ResyncKind::GROUP_TRANSIT;
            item.subject = entry.first.first;
            item.serving = entry.first.second;
            items.push_back(item);
        }
    }

    if (items.empty()) {
        m_resync.erase(link.key());
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u link up, %u registration(s) to send again toward it", linkName(link), link.peerId, (uint32_t)items.size());
    m_resync[link.key()] = std::make_pair(link, items);
}

/* Sends up to ROAM_RESYNC_PER_TICK queued registrations toward links that came up. */

void P25RoamingService::resyncClock(ActionList& actions, uint64_t nowMs)
{
    // registrations skipped (no longer held, open, or sent again within RetryTime) cost no send, but the number looked
    //  at per clock is bounded as well
    uint32_t sent = 0U;
    uint32_t examined = 0U;
    for (auto it = m_resync.begin(); it != m_resync.end() && sent < ROAM_RESYNC_PER_TICK && examined < ROAM_RESYNC_PER_TICK * 32U;) {
        const P25RoamingLink link = it->second.first;
        std::deque<ResyncItem>& items = it->second.second;
        if (!linkCapableLocked(link)) {
            it = m_resync.erase(it);
            continue;
        }

        while (!items.empty() && sent < ROAM_RESYNC_PER_TICK && examined < ROAM_RESYNC_PER_TICK * 32U) {
            const ResyncItem item = items.front();
            items.pop_front();
            ++examined;
            if (resyncSend(actions, link, item, nowMs)) {
                ++sent;
            }
        }

        it = items.empty() ? m_resync.erase(it) : std::next(it);
    }
}

/* Sends one queued registration again. */

bool P25RoamingService::resyncSend(ActionList& actions, const P25RoamingLink& link, const ResyncItem& item, uint64_t nowMs)
{
    const ResyncKey holdKey((uint8_t)item.kind, item.subject, item.serving);
    auto hold = m_resyncHold.find(holdKey);
    if (hold != m_resyncHold.end() && nowMs < hold->second) {
        return false;
    }

    P25RoamingLink toward;
    switch (item.kind) {
    case ResyncKind::UNIT:
    {
        auto it = m_serving.find(item.subject);
        if (it == m_serving.end() || it->second.link == link || !systemLinkLocked(it->second.suid.netId, it->second.suid.sysId, toward) ||
            toward != link || unitRegistrationOpen(item.subject)) {
            return false;
        }

        // a refresh in the name of the serving RFSS the record names: presence is not confirmed, so nothing is sent on
        //  air and a home that records the SU elsewhere asks for confirmation (BACA 5.5.1(1a)(i), (2b)(i)(2))
        const ServingRecord& rec = it->second;
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = nextTxnId(link);
        reg.suid = rec.suid;
        reg.serving = rec.serving;
        reg.presence = RoamPresence::NOT_CONFIRMED;

        Pending pending;
        pending.egress = link;
        pending.subFunc = reg.subFunc;
        pending.suid = item.subject;
        pending.startedMs = nowMs;
        pending.requestSeq = rec.requestSeq;
        pending.serving = rec.serving;

        LogInfoEx(LOG_MASTER, "P25 ROAMING, Serving Registration sent again to %s %u after link up, suid = $%05X.$%03X.$%06X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X",
            linkName(link), link.peerId, rec.suid.netId, rec.suid.sysId, rec.suid.unitId, rec.serving.netId, rec.serving.sysId, rec.serving.rfssId,
            reg.txnId);
        queueRequest(actions, link, reg, pending, nowMs);
        m_pending[std::make_pair(link.key(), reg.txnId)] = pending;
        break;
    }
    case ResyncKind::GROUP:
    {
        auto it = m_groupServing.find(item.subject);
        if (it == m_groupServing.end() || it->second.state != GroupRegState::REGISTERED || it->second.txnId != 0U ||
            !systemLinkLocked(it->second.sgid.netId, it->second.sgid.sysId, toward) || toward != link) {
            return false;
        }

        groupSendRegistration(actions, it->second, nowMs);
        auto sent = m_pending.find(std::make_pair(link.key(), it->second.txnId));
        if (sent != m_pending.end()) {
            sent->second.resync = true;
        }
        break;
    }
    case ResyncKind::GROUP_TRANSIT:
    {
        auto it = m_groupTransit.find(std::make_pair(item.subject, item.serving));
        if (it == m_groupTransit.end() || it->second.link == link || !systemLinkLocked(it->second.sgid.netId, it->second.sgid.sysId, toward) ||
            toward != link) {
            return false;
        }

        for (const auto& entry : m_pending) {
            if (entry.second.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && entry.second.suid == item.subject &&
                rfssKey(entry.second.serving) == item.serving) {
                return false;
            }
        }

        // the relayed registration is renewed in the name of the serving RFSS behind the other link, which the group
        //  home already accepted from this link
        const GroupTransitRecord& rec = it->second;
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
        reg.txnId = nextTxnId(link);
        reg.sgid = rec.sgid;
        reg.serving = rec.serving;

        Pending pending;
        pending.egress = link;
        pending.subFunc = reg.subFunc;
        pending.suid = item.subject;
        pending.startedMs = nowMs;
        pending.serving = rec.serving;
        pending.resync = true;

        LogInfoEx(LOG_MASTER, "P25 ROAMING, group Serving Registration of a serving RFSS behind %s %u sent again to %s %u after link up, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X",
            linkName(rec.link), rec.link.peerId, linkName(link), link.peerId, rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId, rec.serving.netId,
            rec.serving.sysId, rec.serving.rfssId, reg.txnId);
        queueRequest(actions, link, reg, pending, nowMs);
        m_pending[std::make_pair(link.key(), reg.txnId)] = pending;
        break;
    }
    default:
        return false;
    }

    // one send per registration per RetryTime, however often the link comes up
    m_resyncHold[holdKey] = nowMs + ROAM_RETRY_TIME_MS;
    return true;
}

/* Checks whether a Serving Registration of an SU is open at this FNE. */

bool P25RoamingService::unitRegistrationOpen(uint64_t suid) const
{
    for (const auto& entry : m_pending) {
        if (entry.second.subFunc == NET_SUBFUNC::ROAM_SERVING_REG && entry.second.suid == suid) {
            return true;
        }
    }

    return false;
}

/* Applies the answer to a unit Serving Registration this FNE sent again after a link came up. */

void P25RoamingService::unitResyncOutcome(ActionList& actions, const Pending& pending, const RoamingMessage& rsp, uint64_t nowMs)
{
    const SUID suid = SUID::unpack(pending.suid);
    if (rsp.subFunc != NET_SUBFUNC::ROAM_SERVING_REG_RSP || rsp.result != RoamResult::MME_MUST_CONFIRM_SU_PRESENCE) {
        if (rsp.result != RoamResult::SUCCESS) {
            LogWarning(LOG_MASTER, "P25 ROAMING, Serving Registration sent again after link up refused, suid = $%05X.$%03X.$%06X, result = $%02X; the serving host's own refresh decides",
                suid.netId, suid.sysId, suid.unitId, rsp.result);
        }
        return;
    }

    // only the record the request was sent for, with no newer registration of the SU relayed or open since
    auto served = m_serving.find(pending.suid);
    if (served == m_serving.end() || served->second.requestSeq != pending.requestSeq || unitRegistrationOpen(pending.suid)) {
        return;
    }

    const P25RoamingLink link = served->second.link;
    m_serving.erase(served);
    wuidReleaseLocked(pending.suid, link, "home records the SU at another serving RFSS");
    LogWarning(LOG_MASTER, "P25 ROAMING, home records the SU at another serving RFSS, roamer released behind %s %u, suid = $%05X.$%03X.$%06X",
        linkName(link), link.peerId, suid.netId, suid.sysId, suid.unitId);
    sendHomeDereg(actions, link, suid, RoamQualifier::ROAMED, nowMs);
}

/* Matches and relays (or consumes) a response. */

void P25RoamingService::handleResponse(ActionList& actions, const P25RoamingLink& from, const RoamingMessage& msg, uint64_t nowMs)
{
    // DVM_RETRY_LATER is DVM-local and passes only from an FNE to its own site host; arriving here it is no answer at
    //  all, so it is neither relayed nor allowed to close the transaction, which times out at the originator as before
    if (msg.result == RoamResult::DVM_RETRY_LATER) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, txnId = %08X carries the DVM-local retry later result, dropped",
            linkName(from), from.peerId, msg.subFunc, msg.txnId);
        return;
    }

    auto it = m_pending.find(std::make_pair(from.key(), msg.txnId));
    if (it == m_pending.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u response with unknown or stale txnId = %08X, subFunc = $%02X, suid = $%05X.$%03X.$%06X, dropped",
            linkName(from), from.peerId, msg.txnId, msg.subFunc, msg.suid.netId, msg.suid.sysId, msg.suid.unitId);
        return;
    }

    const Pending pending = it->second;
    const uint64_t subject = P25Roaming::isGroup(msg.subFunc) ? msg.sgid.pack() : msg.suid.pack();
    const bool matches = (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP) ? (msg.rejectedSubFunc == pending.subFunc) :
        (msg.subFunc == (uint8_t)(pending.subFunc + 1U) && subject == pending.suid);
    if (!matches) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, suid = $%05X.$%03X.$%06X does not match txnId = %08X, dropped",
            linkName(from), from.peerId, msg.subFunc, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
        return;
    }

    // The provisional answer to a Home Query (BACA 5.5.3(2)(b)(ii)) says the serving side is still checking: the
    //  transaction stays open for the final answer within its existing time, and a relaying FNE sends the provisional
    //  answer on toward the home without keeping it as the answer to a retransmission (a retransmission is sent on to
    //  the serving side, which answers it again).
    if (msg.subFunc == NET_SUBFUNC::ROAM_QUERY_RSP && msg.result == RoamResult::MME_PROCESSING_HOME_QUERY) {
        if (!pending.ingress.valid()) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u Home Query in progress at the serving side, suid = $%05X.$%03X.$%06X, txnId = %08X, waiting",
                linkName(from), from.peerId, msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId);
            return;
        }

        if (msg.hopCount <= 1U) {
            LogWarning(LOG_MASTER, "P25 ROAMING, %s %u hop count exhausted relaying txnId = %08X, dropped", linkName(from), from.peerId, msg.txnId);
            return;
        }

        RoamingMessage fwd = msg;
        fwd.hopCount = (uint8_t)(msg.hopCount - 1U);
        LogInfoEx(LOG_MASTER, "P25 ROAMING, relay provisional response subFunc = $%02X from %s %u to %s %u, txnId = %08X, result = $%02X", msg.subFunc,
            linkName(from), from.peerId, linkName(pending.ingress), pending.ingress.peerId, msg.txnId, msg.result);
        queueSend(actions, pending.ingress, fwd);
        return;
    }

    m_pending.erase(it);

    // A response to a request originated here completes the transaction. Only the answer to a unit Serving Registration
    //  sent again after a link came up may touch the served-roamer table, and only the record it was sent for (see
    //  unitResyncOutcome), so a late answer from a previous serving link cannot release the roamer's new record.
    if (!pending.ingress.valid()) {
        if (P25Roaming::isGroup(pending.subFunc)) {
            const SGID sgid = SGID::unpack(pending.suid);
            LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, sgid = $%05X.$%03X.$%04X, txnId = %08X, result = $%02X", linkName(from),
                from.peerId, msg.subFunc, sgid.netId, sgid.sysId, sgid.groupId, msg.txnId, msg.result);
            if (pending.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && pending.serving == ownRfss(m_netId, m_sysId)) {
                groupRegistrationOutcome(actions, pending, msg.txnId, &msg, nowMs);
            }
            else if (pending.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP &&
                msg.result == RoamResult::SUCCESS) {
                // a relayed registration sent again for a serving RFSS behind another link was renewed at the group home
                auto transit = m_groupTransit.find(std::make_pair(pending.suid, rfssKey(pending.serving)));
                if (transit != m_groupTransit.end()) {
                    transit->second.homeLink = from;
                    transit->second.expiresAtMs = nowMs + ((uint64_t)msg.expires * 1000U);
                    transit->second.resyncs++;
                }
            }
            return;
        }

        const SUID suid = SUID::unpack(pending.suid);
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u response subFunc = $%02X, suid = $%05X.$%03X.$%06X, txnId = %08X, result = $%02X", linkName(from),
            from.peerId, msg.subFunc, suid.netId, suid.sysId, suid.unitId, msg.txnId, msg.result);
        if (pending.subFunc == NET_SUBFUNC::ROAM_SERVING_REG) {
            unitResyncOutcome(actions, pending, msg, nowMs);
        }
        return;
    }

    // a response that cannot be relayed leaves the served-roamer table untouched; the host times out as FAILED
    if (msg.hopCount <= 1U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u hop count exhausted relaying txnId = %08X, dropped", linkName(from), from.peerId, msg.txnId);
        return;
    }

    bool staleSuccess = false;
    if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && msg.result == RoamResult::SUCCESS) {
        // One serving RFSS at a time (BACA 5.1): the home deregisters a previous serving RFSS only across a different
        // link, so when the roamer's served record moves from one link of this FNE to another, this FNE deregisters
        // the previous serving side itself. A record already on the relay link means the previous RFSS is further
        // downstream, where the next FNE applies the same rule.
        auto served = m_serving.find(pending.suid);
        if (served != m_serving.end() && served->second.link != pending.ingress && served->second.requestSeq > pending.requestSeq) {
            // Two Serving Registrations for the SU were in flight and the answers came back reversed: the record
            // belongs to the later request, which is the one the home kept. The earlier requester still gets its
            // answer, followed by a Roamed Home Deregistration, and the record stays where it is.
            staleSuccess = true;
        }
        else {
            if (served != m_serving.end() && served->second.link != pending.ingress) {
                sendHomeDereg(actions, served->second.link, msg.suid, RoamQualifier::ROAMED, nowMs);
            }

            ServingRecord rec;
            rec.suid = msg.suid;
            rec.link = pending.ingress;
            rec.homeLink = from;
            rec.requestSeq = pending.requestSeq;
            rec.serving = pending.serving;
            rec.hasProfile = msg.hasUnitProfile;
            rec.profile = msg.hasUnitProfile ? msg.unitProfile : UnitProfile();
            m_serving[pending.suid] = rec;

            // the SU is served behind the relay link again: a Home Deregistration still trying toward it must stop
            cancelHomeDereg(msg.suid, pending.ingress);
        }
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG_RSP) {
        // only the record the Home Deregistration was forwarded on is released
        auto served = m_serving.find(pending.suid);
        if (served != m_serving.end() && served->second.link == from) {
            m_serving.erase(served);
        }

        // the serving host released the roamer the home deregistered, so its system WUID is free
        wuidReleaseLocked(pending.suid, from, "home deregistration");
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_QUERY_RSP && msg.result == RoamResult::MME_SU_UNKNOWN) {
        // The serving side that answers a Home Query MME_SU_UNKNOWN behaves as if the SU were deregistered (BACA
        //  5.5.3(2)(b)(iv)(1)): only the record the query was forwarded on is released, and its system WUID is free.
        auto served = m_serving.find(pending.suid);
        if (served != m_serving.end() && served->second.link == from) {
            m_serving.erase(served);
        }

        wuidReleaseLocked(pending.suid, from, "home query answered unknown");
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP) {
        // the group home's answer decides whether its requests for this serving RFSS route back over the relay link
        const GroupRfssKey key = std::make_pair(pending.suid, rfssKey(pending.serving));
        if (msg.result == RoamResult::SUCCESS) {
            GroupTransitRecord rec;
            rec.sgid = msg.sgid;
            rec.serving = pending.serving;
            rec.link = pending.ingress;
            rec.homeLink = from;
            rec.expiresAtMs = nowMs + ((uint64_t)msg.expires * 1000U);
            auto held = m_groupTransit.find(key);
            rec.resyncs = (held != m_groupTransit.end()) ? held->second.resyncs : 0U;
            m_groupTransit[key] = rec;
        }
        else {
            auto transit = m_groupTransit.find(key);
            if (transit != m_groupTransit.end() && transit->second.link == pending.ingress) {
                m_groupTransit.erase(transit);
            }
        }
    }
    else if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP ||
        (msg.subFunc == NET_SUBFUNC::ROAM_GRP_QUERY_RSP && msg.result == RoamResult::MME_SG_UNKNOWN)) {
        // only the record the request was forwarded on is released
        auto transit = m_groupTransit.find(std::make_pair(pending.suid, rfssKey(pending.serving)));
        if (transit != m_groupTransit.end() && transit->second.link == from) {
            m_groupTransit.erase(transit);
        }
    }

    RoamingMessage fwd = msg;
    fwd.hopCount = (uint8_t)(msg.hopCount - 1U);

    // the profile is relayed only toward a link that negotiated unit call control (an older peer decodes 21 bytes)
    if (fwd.hasUnitProfile && !linkUnitCallLocked(pending.ingress)) {
        fwd.hasUnitProfile = false;
    }

    // the group call permission bits are relayed only toward a link that negotiated them (an older peer rejects them);
    //  without them the serving side reads both permissions, as BACA 3.8.2.4 gives an absent u-gcall
    if (fwd.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && !linkGroupCallPermissionLocked(pending.ingress)) {
        fwd.flags &= (uint8_t)~(ROAM_FLAG_GROUP_CALL_DENIED | ROAM_FLAG_EMERGENCY_GROUP_CALL_DENIED);
    }

    // the WUID the SU is to be answered with on air travels with the success toward a host whose WUIDs this FNE
    //  assigns, so the site answers the unit with a WUID no other site of the system holds (TIA-102.AABD-B 6.2)
    fwd.hasWuid = false;
    fwd.wuid = 0U;
    if (pending.subFunc == NET_SUBFUNC::ROAM_SERVING_REG && !linkIsFne(pending.ingress)) {
        if (msg.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && msg.result == RoamResult::SUCCESS) {
            if (linkSystemWuidLocked(pending.ingress)) {
                // an earlier requester answered after a later one keeps the SU's WUID with the record's link
                auto served = m_serving.find(pending.suid);
                const P25RoamingLink holder = (served != m_serving.end()) ? served->second.link : pending.ingress;
                fwd.hasWuid = true;
                fwd.wuid = wuidAssignLocked(pending.suid, pending.wuid, holder);
            }
            else if (!staleSuccess) {
                // the SU is now served by a site that assigns its own WUIDs
                wuidReleaseLocked(pending.suid, P25RoamingLink(), "served behind a site that assigns its own WUIDs");
            }
        }
        else if (msg.subFunc == NET_SUBFUNC::ROAM_GEN_RSP || msg.result == RoamResult::MME_SU_REG_DISALLOWED ||
            msg.result == RoamResult::MME_MUST_CONFIRM_SU_PRESENCE || msg.result == RoamResult::GEN_PROC_UNSUPPORTED ||
            msg.result == RoamResult::MME_SU_UNKNOWN || msg.result == RoamResult::MME_SU_AUTHEN_REQUIRED) {
            // the host releases a roamer its home refused without telling this FNE, so the WUID is freed here
            wuidReleaseLocked(pending.suid, pending.ingress, "home refused the registration");
        }
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING, relay response subFunc = $%02X from %s %u to %s %u, txnId = %08X, result = $%02X", msg.subFunc,
        linkName(from), from.peerId, linkName(pending.ingress), pending.ingress.peerId, msg.txnId, msg.result);
    std::vector<uint8_t> relayed;
    if (encodeFor(pending.ingress, fwd, relayed)) {
        // a retransmission of the request arriving after this answer gets the same answer (see process())
        if (!pending.received.empty()) {
            m_answers.store(pending.ingress.key(), pending.subFunc, pending.received, fwd.subFunc, relayed.data(), (uint32_t)relayed.size(), nowMs);
        }

        queueRoamingSend(actions, m_host, pending.ingress, fwd.subFunc, relayed.data(), (uint32_t)relayed.size());
    }

    if (staleSuccess) {
        LogWarning(LOG_MASTER, "P25 ROAMING, Serving Registration success for an earlier request overtaken by a later one, suid = $%05X.$%03X.$%06X, txnId = %08X, deregistering %s %u",
            msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.txnId, linkName(pending.ingress), pending.ingress.peerId);
        sendHomeDereg(actions, pending.ingress, msg.suid, RoamQualifier::ROAMED, nowMs);
    }
}

/* Removes a known link's routing, transactions and records. */

void P25RoamingService::linkDownLocked(ActionList& actions, const P25RoamingLink& link)
{
    for (auto it = m_systems.begin(); it != m_systems.end();) {
        if (it->second == link) {
            it = m_systems.erase(it);
        }
        else {
            ++it;
        }
    }

    if (m_upstreamDefault == link) {
        selectUpstreamDefault();
    }

    // registrations still queued to be sent again over the link wait for its next login; answers given on it are void
    m_resync.erase(link.key());
    m_answers.eraseLink(link.key());

    // transactions using the link complete as FAILED; FAILED is never sent on the wire
    uint32_t failed = 0U;
    std::vector<std::pair<uint32_t, Pending>> groupRegs;
    const RfssIdentity own = ownRfss(m_netId, m_sysId);
    for (auto it = m_pending.begin(); it != m_pending.end();) {
        if (it->first.first == link.key() || it->second.ingress == link) {
            ++failed;
            if (!it->second.ingress.valid() && it->second.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && it->second.serving == own) {
                groupRegs.push_back(std::make_pair(it->first.second, it->second));
            }

            // a Home Deregistration originated here is attempted again after RetryTime, when the link may be back
            if (!it->second.ingress.valid() && (it->second.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG ||
                it->second.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG)) {
                scheduleDeregRetry(it->second, m_lastNowMs);
            }

            it = m_pending.erase(it);
        }
        else {
            ++it;
        }
    }

    // this FNE's own group Serving Registrations on the link end as a timeout: the group home is unreachable
    for (const auto& reg : groupRegs) {
        groupRegistrationOutcome(actions, reg.second, reg.first, nullptr, m_lastNowMs);
    }

    // the system WUIDs of the roamers behind a host link stay reserved, so its resynchronisation or the unit
    //  registering at another site gets the same WUID back
    wuidReserveLinkLocked(link);

    for (auto it = m_serving.begin(); it != m_serving.end();) {
        if (it->second.link == link) {
            it = m_serving.erase(it);
        }
        else {
            ++it;
        }
    }

    for (auto it = m_groupTransit.begin(); it != m_groupTransit.end();) {
        if (it->second.link == link) {
            it = m_groupTransit.erase(it);
        }
        else {
            ++it;
        }
    }

    // home and group home records stay until expires; a registered group keeps its registration (BACA 5.4 note 28)
    //  and refreshes over whichever link reaches its group home when its refresh falls due
    if (failed > 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u link down, %u pending transaction(s) completed as FAILED", linkName(link), link.peerId, failed);
    }
    else {
        LogDebug(LOG_MASTER, "P25 ROAMING, %s %u link down", linkName(link), link.peerId);
    }
}

/* Gets the link toward another P25 system (caller holds m_mutex). */

bool P25RoamingService::systemLinkLocked(uint32_t netId, uint32_t sysId, P25RoamingLink& link) const
{
    if (m_netId == 0U || m_sysId == 0U || isOwnSystem(netId, sysId) || !SUID::validIdentity(netId, sysId)) {
        return false;
    }

    // a system of a WACN in BEE00 - BEEFF is never reachable (see AGENTS.md)
    if (netId >= ROAM_WACN_PROTECTED_START && netId <= ROAM_WACN_PROTECTED_END) {
        return false;
    }

    // the same choice forwardTowardHome makes for a request toward a home system
    auto sys = m_systems.find(SUID::systemKey(netId, sysId));
    if (sys != m_systems.end()) {
        link = sys->second;
        return true;
    }

    if (m_upstreamDefault.valid()) {
        link = m_upstreamDefault;
        return true;
    }

    return false;
}

/* Checks the configured group authorization of a serving system. */

bool P25RoamingService::groupSystemAllowed(uint32_t netId, uint32_t sysId, uint32_t groupId) const
{
    auto it = m_groupSystems.find(SUID::systemKey(netId, sysId));
    return it != m_groupSystems.end() && it->second.find(groupId) != it->second.end();
}

/* Checks whether a group registration state awaits a new trigger. */

bool P25RoamingService::groupStopped(uint8_t state)
{
    return state == GroupRegState::DISALLOWED || state == GroupRegState::UNSUPPORTED || state == GroupRegState::HOME_DEREGISTERED;
}

/* Group home handling of a group Serving Registration. */

void P25RoamingService::handleGroupHomeReg(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs,
    bool homed, const GroupServiceProfile& profile)
{
    // the group directory does not hold the group (BACA 5.5.1(2b i))
    if (!homed) {
        LogWarning(LOG_MASTER, "P25 ROAMING, group Serving Registration for a group not homed here, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X, answered MME_SG_UNKNOWN",
            msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SG_UNKNOWN);
        return;
    }

    // local policy denies every serving system not configured for the group (BACA 5.5.1(2b ii))
    if (!msg.serving.valid() || isOwnSystem(msg.serving.netId, msg.serving.sysId) ||
        !groupSystemAllowed(msg.serving.netId, msg.serving.sysId, msg.sgid.groupId)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, group Serving Registration not allowed, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X, answered MME_SG_REG_DISALLOWED",
            msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SG_REG_DISALLOWED);
        return;
    }

    // a new registration and a refresh are handled alike; a duplicate refreshes the same record (BACA 5.5.1(2a))
    GroupHomeRecord rec;
    rec.sgid = msg.sgid;
    rec.serving = msg.serving;
    rec.link = ingress;
    rec.expiresAtMs = nowMs + ((uint64_t)m_expires * 1000U);
    rec.lastTxnId = msg.txnId;
    m_groupHome[std::make_pair(msg.sgid.pack(), rfssKey(msg.serving))] = rec;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, group Serving Registration accepted, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X, expires = %us",
        msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.txnId, m_expires);

    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP;
    rsp.txnId = msg.txnId;
    rsp.sgid = msg.sgid;
    rsp.result = RoamResult::SUCCESS;
    rsp.expires = m_expires;
    rsp.profile = profile;
    queueSend(actions, ingress, rsp);
}

/* Group home handling of a group Serving Deregistration. */

void P25RoamingService::handleGroupHomeDereg(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg)
{
    // the serving RFSS identity in the message is only trusted on the link the record was learned from (BACA 5.5.4(2))
    auto it = m_groupHome.find(std::make_pair(msg.sgid.pack(), rfssKey(msg.serving)));
    if (it == m_groupHome.end() || !(it->second.link == ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u group Serving Deregistration from an RFSS not registered for the group, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X",
            linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId,
            msg.serving.rfssId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        return;
    }

    m_groupHome.erase(it);
    LogInfoEx(LOG_MASTER, "P25 ROAMING, group Serving Deregistration, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X",
        msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.txnId);
    queueReply(actions, ingress, msg, RoamResult::SUCCESS);
}

/* Serving handling of a group Home Deregistration addressed to this FNE. */

void P25RoamingService::handleGroupServingHomeDereg(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    // a Home Deregistration is answered success whether or not the group is held here (BACA 5.5.5(2b), (3))
    const uint64_t key = msg.sgid.pack();
    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end()) {
        queueReply(actions, ingress, msg, RoamResult::SUCCESS);
        return;
    }

    // the group stays deregistered until a new trigger (BACA 5.5.5)
    GroupServingRecord& rec = it->second;
    const uint64_t agroup = rec.announcementGroup;
    rec.state = GroupRegState::HOME_DEREGISTERED;
    rec.txnId = 0U;
    rec.profile = GroupServiceProfile();
    rec.announcementGroup = 0U;
    LogWarning(LOG_MASTER, "P25 ROAMING, group home deregistered group $%05X.$%03X.$%04X (%s), txnId = %08X", msg.sgid.netId, msg.sgid.sysId,
        msg.sgid.groupId, (msg.qualifier == RoamQualifier::ROAMED) ? "Roamed" : "Non-Roamed", msg.txnId);
    queueReply(actions, ingress, msg, RoamResult::SUCCESS);

    if (agroup != 0U) {
        groupReleaseAnnouncement(actions, key, agroup, nowMs);
    }
}

/* Serving handling of a group Home Query addressed to this FNE. */

void P25RoamingService::handleGroupServingQuery(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    // a Serving query never applies to a group (BACA 5.5.3)
    if (msg.queryType > RoamQueryType::CONFIRMED) {
        queueReply(actions, ingress, msg, RoamResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // Normal and Confirmed queries are answered from the affiliations held at this FNE's sites
    const uint64_t key = msg.sgid.pack();
    std::set<uint64_t> visited;
    if (!groupHasInterest(key, visited)) {
        queueReply(actions, ingress, msg, RoamResult::MME_SG_UNKNOWN);
        return;
    }

    queueReply(actions, ingress, msg, RoamResult::SUCCESS);

    // a Forced query is a registration trigger; an unreachable group home still waits RetryTime (BACA 5.5.3(3))
    if (msg.queryType == RoamQueryType::FORCED) {
        auto it = m_groupServing.find(key);
        if (it != m_groupServing.end() && it->second.txnId == 0U &&
            (it->second.state != GroupRegState::UNREACHABLE || nowMs >= it->second.retryAtMs)) {
            groupSendRegistration(actions, it->second, nowMs);
        }
    }
}

/* Forwards a group home's request toward the serving RFSS it names. */

void P25RoamingService::forwardGroupTowardServing(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    auto it = m_groupTransit.find(std::make_pair(msg.sgid.pack(), rfssKey(msg.serving)));
    if (it == m_groupTransit.end() || it->second.link == ingress) {
        // a Home Deregistration is answered success whether or not the registration is held (BACA 5.5.5(2b), (3))
        const uint8_t result = (msg.subFunc == NET_SUBFUNC::ROAM_GRP_HOME_DEREG) ? RoamResult::SUCCESS : RoamResult::MME_SG_UNKNOWN;
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X for a serving RFSS $%05X.$%03X RFSS $%02X not registered behind another link, sgid = $%05X.$%03X.$%04X, txnId = %08X, answered $%02X",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.sgid.netId,
            msg.sgid.sysId, msg.sgid.groupId, msg.txnId, result);
        queueReply(actions, ingress, msg, result);
        return;
    }

    // the group home's requests retrace the accepted registration (see forwardTowardServing)
    if (it->second.homeLink.valid() && !(it->second.homeLink == ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u subFunc = $%02X for a serving RFSS $%05X.$%03X RFSS $%02X registered toward the group home over %s %u, sgid = $%05X.$%03X.$%04X, txnId = %08X, answered MME_SG_UNKNOWN",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.serving.netId, msg.serving.sysId, msg.serving.rfssId,
            linkName(it->second.homeLink), it->second.homeLink.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.txnId);
        queueReply(actions, ingress, msg, RoamResult::MME_SG_UNKNOWN);
        return;
    }

    forward(actions, ingress, it->second.link, msg, nowMs);
}

/* Sends a group Home Query or Home Deregistration originated here and opens its transaction. */

void P25RoamingService::sendGroupHomeRequest(ActionList& actions, const GroupHomeRecord& rec, uint8_t subFunc, uint8_t value, uint64_t nowMs,
    uint32_t attempt)
{
    RoamingMessage req;
    req.subFunc = subFunc;
    req.txnId = nextTxnId(rec.link);
    req.sgid = rec.sgid;
    req.serving = rec.serving;
    req.queryType = value;
    req.qualifier = value;

    Pending pending;
    pending.egress = rec.link;
    pending.subFunc = subFunc;
    pending.suid = rec.sgid.pack();
    pending.startedMs = nowMs;
    pending.serving = rec.serving;
    pending.value = value;
    pending.attempt = attempt;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, group %s %u to %s %u, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X, txnId = %08X, attempt %u",
        (subFunc == NET_SUBFUNC::ROAM_GRP_QUERY) ? "Home Query, type" : "Home Deregistration, qualifier", value, linkName(rec.link),
        rec.link.peerId, rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId, rec.serving.netId, rec.serving.sysId, rec.serving.rfssId, req.txnId,
        attempt);
    queueRequest(actions, rec.link, req, pending, nowMs);
    m_pending[std::make_pair(rec.link.key(), req.txnId)] = pending;
}

/* Sends this FNE's group Serving Registration toward the group home and opens its transaction. */

void P25RoamingService::groupSendRegistration(ActionList& actions, GroupServingRecord& rec, uint64_t nowMs)
{
    if (rec.state != GroupRegState::REGISTERED) {
        rec.state = GroupRegState::REGISTERING;
    }

    P25RoamingLink link;
    if (!systemLinkLocked(rec.sgid.netId, rec.sgid.sysId, link)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, no link toward the group home of $%05X.$%03X.$%04X, group home unreachable", rec.sgid.netId,
            rec.sgid.sysId, rec.sgid.groupId);
        groupTimeout(rec, nowMs);
        return;
    }

    RoamingMessage reg;
    reg.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
    reg.txnId = nextTxnId(link);
    reg.sgid = rec.sgid;
    reg.serving = ownRfss(m_netId, m_sysId);

    Pending pending;
    pending.egress = link;
    pending.subFunc = reg.subFunc;
    pending.suid = rec.sgid.pack();
    pending.startedMs = nowMs;
    pending.serving = reg.serving;

    rec.link = link;
    rec.txnId = reg.txnId;
    LogInfoEx(LOG_MASTER, "P25 ROAMING, group Serving Registration to %s %u, sgid = $%05X.$%03X.$%04X, txnId = %08X", linkName(link), link.peerId,
        rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId, reg.txnId);
    queueRequest(actions, link, reg, pending, nowMs);
    m_pending[std::make_pair(link.key(), reg.txnId)] = pending;
}

/* Sends this FNE's group Serving Deregistration and opens its transaction. */

void P25RoamingService::groupSendDeregistration(ActionList& actions, const SGID& sgid, const P25RoamingLink& link, uint64_t nowMs)
{
    RoamingMessage dereg;
    dereg.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_DEREG;
    dereg.txnId = nextTxnId(link);
    dereg.sgid = sgid;
    dereg.serving = ownRfss(m_netId, m_sysId);

    Pending pending;
    pending.egress = link;
    pending.subFunc = dereg.subFunc;
    pending.suid = sgid.pack();
    pending.startedMs = nowMs;
    pending.serving = dereg.serving;

    LogInfoEx(LOG_MASTER, "P25 ROAMING, group Serving Deregistration to %s %u, sgid = $%05X.$%03X.$%04X, txnId = %08X", linkName(link), link.peerId,
        sgid.netId, sgid.sysId, sgid.groupId, dereg.txnId);
    queueRequest(actions, link, dereg, pending, nowMs);
    m_pending[std::make_pair(link.key(), dereg.txnId)] = pending;
}

/* Completes a group Serving Registration that went unanswered. */

void P25RoamingService::groupTimeout(GroupServingRecord& rec, uint64_t nowMs)
{
    // A registration still within its expires stays in force; the refresh is retried after RetryTime. Otherwise the
    // group home is unreachable, and the next attempt waits RetryTime (BACA 5.5.1(4), 5.5 Gen Req 10).
    rec.txnId = 0U;
    if (rec.state == GroupRegState::REGISTERED && nowMs < rec.expiresAtMs) {
        rec.refreshAtMs = nowMs + ROAM_RETRY_TIME_MS;
        return;
    }

    rec.state = GroupRegState::UNREACHABLE;
    rec.retryAtMs = nowMs + ROAM_RETRY_TIME_MS;
}

/* Checks whether this FNE still has interest in a group. */

bool P25RoamingService::groupHasInterest(uint64_t key, std::set<uint64_t>& visited) const
{
    if (!visited.insert(key).second) {
        return false;
    }

    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end()) {
        return false;
    }

    if (!it->second.members.empty()) {
        return true;
    }

    for (uint64_t owner : it->second.announcedBy) {
        if (groupHasInterest(owner, visited)) {
            return true;
        }
    }

    return false;
}

/* Stops a group whose interest has ended. */

void P25RoamingService::groupCheckInterest(ActionList& actions, uint64_t key, uint64_t nowMs)
{
    std::set<uint64_t> visited;
    if (!groupHasInterest(key, visited)) {
        groupStop(actions, key, nowMs);
    }
}

/* Deregisters a group whose interest has ended and removes its record. */

void P25RoamingService::groupStop(ActionList& actions, uint64_t key, uint64_t nowMs)
{
    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end()) {
        return;
    }

    const GroupServingRecord rec = it->second;
    m_groupServing.erase(it);

    // RetryTime still applies to the next affiliation after the last one leaves (BACA 5.5 Gen Req 10)
    if (rec.state == GroupRegState::UNREACHABLE && rec.retryAtMs > nowMs) {
        m_groupRetryHold[key] = rec.retryAtMs;
    }

    // a registration in flight is deregistered when its success arrives (groupRegistrationOutcome)
    if (rec.state == GroupRegState::REGISTERED) {
        P25RoamingLink link;
        if (systemLinkLocked(rec.sgid.netId, rec.sgid.sysId, link)) {
            groupSendDeregistration(actions, rec.sgid, link, nowMs);
        }
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING, last interest in group $%05X.$%03X.$%04X ended", rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId);

    if (rec.announcementGroup != 0U) {
        groupReleaseAnnouncement(actions, key, rec.announcementGroup, nowMs);
    }
}

/* Takes interest in the announcement group a registered group's profile names. */

uint64_t P25RoamingService::groupAddAnnouncement(ActionList& actions, uint64_t ownerKey, const SGID& agroup, uint64_t nowMs)
{
    // an announcement group of this system needs no registration
    const uint64_t key = agroup.pack();
    if (!agroup.valid() || isOwnSystem(agroup.netId, agroup.sysId) || key == ownerKey) {
        return 0U;
    }

    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end()) {
        GroupServingRecord rec;
        rec.sgid = agroup;
        rec.state = GroupRegState::REGISTERING;
        rec.announcedBy.insert(ownerKey);
        GroupServingRecord& stored = m_groupServing[key];
        stored = rec;
        LogInfoEx(LOG_MASTER, "P25 ROAMING, registering announcement group $%05X.$%03X.$%04X", agroup.netId, agroup.sysId, agroup.groupId);
        groupSendRegistration(actions, stored, nowMs);
    }
    else {
        GroupServingRecord& rec = it->second;
        if (rec.announcedBy.insert(ownerKey).second && groupStopped(rec.state) && rec.txnId == 0U) {
            groupSendRegistration(actions, rec, nowMs);
        }
    }

    return key;
}

/* Releases a group's interest in its announcement group. */

void P25RoamingService::groupReleaseAnnouncement(ActionList& actions, uint64_t ownerKey, uint64_t agroupKey, uint64_t nowMs)
{
    auto it = m_groupServing.find(agroupKey);
    if (it == m_groupServing.end()) {
        return;
    }

    it->second.announcedBy.erase(ownerKey);
    groupCheckInterest(actions, agroupKey, nowMs);
}

/* Removes affiliations from the group serving table. */

void P25RoamingService::groupRemoveMembers(ActionList& actions, uint32_t peerId, uint64_t member, uint64_t exceptKey, uint64_t nowMs)
{
    std::vector<uint64_t> touched;
    for (auto& entry : m_groupServing) {
        if (entry.first == exceptKey) {
            continue;
        }

        std::set<uint64_t>& members = entry.second.members;
        size_t removed = 0U;
        if (peerId != 0U) {
            for (auto it = members.begin(); it != members.end();) {
                if ((uint32_t)(*it >> 32) == peerId) {
                    it = members.erase(it);
                    ++removed;
                }
                else {
                    ++it;
                }
            }
        }
        else {
            removed = members.erase(member);
        }

        if (removed > 0U) {
            touched.push_back(entry.first);
        }
    }

    for (uint64_t key : touched) {
        groupCheckInterest(actions, key, nowMs);
    }
}

/* Applies the outcome of this FNE's group Serving Registration. */

void P25RoamingService::groupRegistrationOutcome(ActionList& actions, const Pending& pending, uint32_t txnId, const RoamingMessage* rsp,
    uint64_t nowMs)
{
    const uint64_t key = pending.suid;
    const SGID sgid = SGID::unpack(key);
    const bool success = (rsp != nullptr && rsp->subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP && rsp->result == RoamResult::SUCCESS);

    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end() || it->second.txnId != txnId) {
        // the interest ended while the registration was in flight: the group home holds a registration nobody uses
        if (success && it == m_groupServing.end()) {
            groupSendDeregistration(actions, sgid, pending.egress, nowMs);
        }

        // an unanswered registration still holds off the next attempt for RetryTime (BACA 5.5 Gen Req 10)
        if (rsp == nullptr && it == m_groupServing.end()) {
            m_groupRetryHold[key] = nowMs + ROAM_RETRY_TIME_MS;
        }
        return;
    }

    GroupServingRecord& rec = it->second;
    rec.txnId = 0U;

    if (rsp == nullptr) {
        groupTimeout(rec, nowMs);
        LogWarning(LOG_MASTER, "P25 ROAMING, group home of $%05X.$%03X.$%04X unreachable, state = %u", sgid.netId, sgid.sysId, sgid.groupId,
            (uint32_t)rec.state);
        return;
    }

    uint8_t state = GroupRegState::UNREACHABLE;
    if (rsp->subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        // the group home or a link toward it does not implement group mobility
        if (rsp->result != RoamResult::GEN_PROC_UNSUPPORTED) {
            groupTimeout(rec, nowMs);
            return;
        }

        state = GroupRegState::UNSUPPORTED;
    }
    else if (success) {
        state = GroupRegState::REGISTERED;
    }
    else if (rsp->result == RoamResult::MME_SG_REG_DISALLOWED) {
        state = GroupRegState::DISALLOWED;
    }
    else if (rsp->result == RoamResult::MME_SG_UNKNOWN) {
        state = GroupRegState::UNKNOWN;
    }
    else {
        // any other result is a failure of the procedure, not an answer about the group
        groupTimeout(rec, nowMs);
        return;
    }

    const uint64_t oldAgroup = rec.announcementGroup;
    rec.state = state;
    if (state != GroupRegState::REGISTERED) {
        LogWarning(LOG_MASTER, "P25 ROAMING, group Serving Registration of $%05X.$%03X.$%04X refused, result = $%02X, no retry until a new trigger",
            sgid.netId, sgid.sysId, sgid.groupId, rsp->result);
        rec.profile = GroupServiceProfile();
        rec.announcementGroup = 0U;
        if (oldAgroup != 0U) {
            groupReleaseAnnouncement(actions, key, oldAgroup, nowMs);
        }
        return;
    }

    // the group home's requests for the group retrace the registration it accepted (see handleRequest)
    rec.homeLink = pending.egress;
    if (pending.resync) {
        rec.resyncs++;
    }

    // refresh well inside expires, never sooner than RetryTime
    const uint64_t expiresMs = (uint64_t)rsp->expires * 1000U;
    rec.profile = rsp->profile;
    rec.expiresAtMs = nowMs + expiresMs;
    rec.refreshAtMs = nowMs + std::max<uint64_t>((expiresMs * 4U) / 5U, ROAM_RETRY_TIME_MS);
    LogInfoEx(LOG_MASTER, "P25 ROAMING, group $%05X.$%03X.$%04X registered with its group home, expires = %us", sgid.netId, sgid.sysId,
        sgid.groupId, rsp->expires);

    // the serving RFSS also registers the announcement group the profile names (BACA 5.5.1(3a))
    uint64_t newAgroup = 0U;
    if (rec.profile.has(ROAM_GSP_AGROUP)) {
        const SGID agroup = rec.profile.announcementGroup;
        newAgroup = agroup.pack();
        if (newAgroup != oldAgroup) {
            newAgroup = groupAddAnnouncement(actions, key, agroup, nowMs);
        }
    }

    // groupAddAnnouncement never erases a record, so rec is still valid; releasing may erase it, so it runs last
    rec.announcementGroup = newAgroup;
    if (oldAgroup != 0U && oldAgroup != newAgroup) {
        groupReleaseAnnouncement(actions, key, oldAgroup, nowMs);
    }
}

/* Runs the group serving timers. */

void P25RoamingService::groupClock(ActionList& actions, uint64_t nowMs)
{
    std::vector<uint64_t> keys;
    keys.reserve(m_groupServing.size());
    for (const auto& entry : m_groupServing) {
        keys.push_back(entry.first);
    }

    for (uint64_t key : keys) {
        auto it = m_groupServing.find(key);
        if (it == m_groupServing.end() || it->second.txnId != 0U) {
            continue;
        }

        GroupServingRecord& rec = it->second;
        if (rec.state == GroupRegState::REGISTERED && nowMs >= rec.expiresAtMs) {
            // the registration lapsed without a successful refresh: the profile no longer applies
            LogWarning(LOG_MASTER, "P25 ROAMING, group registration of $%05X.$%03X.$%04X lapsed, group home unreachable", rec.sgid.netId,
                rec.sgid.sysId, rec.sgid.groupId);
            const uint64_t agroup = rec.announcementGroup;
            rec.state = GroupRegState::UNREACHABLE;
            rec.retryAtMs = std::max(nowMs, rec.refreshAtMs);
            rec.profile = GroupServiceProfile();
            rec.announcementGroup = 0U;
            if (agroup != 0U) {
                groupReleaseAnnouncement(actions, key, agroup, nowMs);
            }
        }
        else if ((rec.state == GroupRegState::REGISTERED && nowMs >= rec.refreshAtMs) ||
            (rec.state == GroupRegState::UNREACHABLE && nowMs >= rec.retryAtMs)) {
            groupSendRegistration(actions, rec, nowMs);
        }
    }
}

/* Records an affiliation to a group homed in another system. */

bool P25RoamingService::groupAffiliationLocked(ActionList& actions, const SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs)
{
    if (!sgid.valid() || sgid.groupId == 0U || peerId == 0U) {
        return false;
    }

    if (m_netId == 0U || m_sysId == 0U || isOwnSystem(sgid.netId, sgid.sysId)) {
        return false;
    }

    m_lastNowMs = nowMs;
    const uint64_t key = sgid.pack();
    const uint64_t member = ((uint64_t)peerId << 32) | unitId;

    // a unit is affiliated to one group at a time at its site
    groupRemoveMembers(actions, 0U, member, key, nowMs);

    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end()) {
        GroupServingRecord rec;
        rec.sgid = sgid;
        rec.state = GroupRegState::REGISTERING;
        rec.members.insert(member);

        // a registration sent for an earlier interest and still unanswered is adopted, not sent twice
        for (const auto& entry : m_pending) {
            if (!entry.second.ingress.valid() && entry.second.subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG && entry.second.suid == key &&
                entry.second.serving == ownRfss(m_netId, m_sysId)) {
                rec.link = entry.second.egress;
                rec.txnId = entry.first.second;
                break;
            }
        }

        auto hold = m_groupRetryHold.find(key);
        if (rec.txnId == 0U && hold != m_groupRetryHold.end() && nowMs < hold->second) {
            // the previous interest ended with the group home unreachable inside RetryTime (BACA 5.5 Gen Req 10)
            rec.state = GroupRegState::UNREACHABLE;
            rec.retryAtMs = hold->second;
            m_groupRetryHold.erase(hold);
            m_groupServing[key] = rec;
            LogWarning(LOG_MASTER, "P25 ROAMING, affiliation to group $%05X.$%03X.$%04X at peer %u inside RetryTime, group home unreachable",
                sgid.netId, sgid.sysId, sgid.groupId, peerId);
            return true;
        }

        if (hold != m_groupRetryHold.end()) {
            m_groupRetryHold.erase(hold);
        }

        GroupServingRecord& stored = m_groupServing[key];
        stored = rec;
        if (stored.txnId != 0U) {
            return true;
        }

        // first affiliation: register the group with its group home (BACA 5.5.1(1))
        LogInfoEx(LOG_MASTER, "P25 ROAMING, first affiliation to group $%05X.$%03X.$%04X at peer %u, registering with the group home",
            sgid.netId, sgid.sysId, sgid.groupId, peerId);
        groupSendRegistration(actions, stored, nowMs);
    }
    else {
        GroupServingRecord& rec = it->second;
        const bool added = rec.members.insert(member).second;

        // a new affiliation is a new trigger for a registration stopped by the group home's answer
        if (added && groupStopped(rec.state) && rec.txnId == 0U) {
            groupSendRegistration(actions, rec, nowMs);
        }
    }

    return true;
}

/* Removes an affiliation to a group homed in another system. */

bool P25RoamingService::groupDeaffiliationLocked(ActionList& actions, const SGID& sgid, uint32_t peerId, uint32_t unitId, uint64_t nowMs)
{
    if (!sgid.valid()) {
        return false;
    }

    m_lastNowMs = nowMs;

    const uint64_t key = sgid.pack();
    auto it = m_groupServing.find(key);
    if (it == m_groupServing.end() || it->second.members.erase(((uint64_t)peerId << 32) | unitId) == 0U) {
        return false;
    }

    groupCheckInterest(actions, key, nowMs);
    return true;
}

/* Handles a site host's group affiliation report or its removal. */

void P25RoamingService::handleHostGroupReport(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg, uint64_t nowMs)
{
    const std::pair<uint32_t, uint64_t> reportKey = std::make_pair(ingress.peerId, msg.suid.pack());
    auto it = m_hostGroupReports.find(reportKey);

    if (msg.subFunc == NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL) {
        // a removal naming another group than the one held is stale and changes nothing
        if (it == m_hostGroupReports.end() || !(it->second.sgid == msg.sgid)) {
            LogDebug(LOG_MASTER, "P25 ROAMING, %s %u group affiliation removal not held, sgid = $%05X.$%03X.$%04X, suid = $%05X.$%03X.$%06X",
                linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.suid.netId, msg.suid.sysId,
                msg.suid.unitId);
            return;
        }

        const HostGroupReport report = it->second;
        m_hostGroupReports.erase(it);
        LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u unit $%05X.$%03X.$%06X left group $%05X.$%03X.$%04X", linkName(ingress), ingress.peerId,
            msg.suid.netId, msg.suid.sysId, msg.suid.unitId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId);
        groupDeaffiliationLocked(actions, report.sgid, report.peerId, report.member, nowMs);
        return;
    }

    // a group of this system needs no registration, and an invalid group or unit cannot be registered
    if (msg.sgid.groupId == 0U || !SUID::validIdentity(msg.suid.netId, msg.suid.sysId) || isOwnSystem(msg.sgid.netId, msg.sgid.sysId)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u group affiliation report refused, sgid = $%05X.$%03X.$%04X, suid = $%05X.$%03X.$%06X, txnId = %08X",
            linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.suid.netId, msg.suid.sysId,
            msg.suid.unitId, msg.txnId);
        queueGroupStatus(actions, ingress, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, msg.txnId, msg.sgid, RoamGroupStatus::REJECTED,
            GroupServiceProfile());
        return;
    }

    // a host past its cap is refused before anything changes
    if (it == m_hostGroupReports.end()) {
        auto first = m_hostGroupReports.lower_bound(std::make_pair(ingress.peerId, (uint64_t)0U));
        uint32_t held = 0U;
        for (auto r = first; r != m_hostGroupReports.end() && r->first.first == ingress.peerId; ++r) {
            ++held;
        }

        if (held >= m_linkRecordCap) {
            queueCapWarning(actions, ingress, msg.subFunc, msg.txnId);
            queueGroupStatus(actions, ingress, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, msg.txnId, msg.sgid, RoamGroupStatus::REJECTED,
                GroupServiceProfile());
            return;
        }
    }

    // A report holds one member ID per (host, unit) for its lifetime, so a report naming another group moves the
    //  affiliation. Member IDs start above the 24-bit Unit ID range and are never zero; a wrap needs 2^32 reports.
    if (it == m_hostGroupReports.end()) {
        HostGroupReport report;
        report.peerId = ingress.peerId;
        report.suid = msg.suid;
        report.member = m_nextReportMember;
        m_nextReportMember = (m_nextReportMember == 0xFFFFFFFFU) ? (ROAM_MAX_UNIT_ID + 1U) : (m_nextReportMember + 1U);
        it = m_hostGroupReports.insert(std::make_pair(reportKey, report)).first;
    }

    it->second.sgid = msg.sgid;
    it->second.refreshedMs = nowMs;
    groupAffiliationLocked(actions, msg.sgid, ingress.peerId, it->second.member, nowMs);

    auto rec = m_groupServing.find(msg.sgid.pack());
    if (rec == m_groupServing.end()) {
        queueGroupStatus(actions, ingress, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, msg.txnId, msg.sgid, RoamGroupStatus::REJECTED,
            GroupServiceProfile());
        return;
    }

    // the reporting host now knows the status; a later change is pushed to every host holding affiliations
    const uint8_t status = hostGroupStatus(rec->second.state);
    queueGroupStatus(actions, ingress, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP, msg.txnId, msg.sgid, status, rec->second.profile);
    if (status != RoamGroupStatus::REGISTERING) {
        GroupStatusSent sent;
        sent.status = status;
        sent.profile = rec->second.profile;
        m_groupStatusSent[rec->first] = sent;
    }
}

/* Answers a site host's WUID binding query. */

void P25RoamingService::handleHostWuidQuery(ActionList& actions, const P25RoamingLink& ingress, const RoamingMessage& msg)
{
    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
    rsp.txnId = msg.txnId;
    rsp.wuid = msg.wuid;
    rsp.result = RoamResult::MME_SU_UNKNOWN;

    // a WUID names an SU only within this system's registration area, so only a site host of this system whose WUIDs
    //  this FNE assigns learns whom it names; any other link is told nothing, as for a WUID assigned to no SU
    auto link = m_links.find(ingress.key());
    if (!linkSystemWuidLocked(ingress) || link == m_links.end() || !linkMaySpeakForLocked(ingress, link->second.netId, link->second.sysId)) {
        LogWarning(LOG_MASTER, "P25 ROAMING, %s %u WUID binding query without system WUIDs or from another system, wuid = %u, txnId = %08X, refused",
            linkName(ingress), ingress.peerId, msg.wuid, msg.txnId);
        queueSend(actions, ingress, rsp);
        return;
    }

    // a WUID reserved for an SU whose site went down still names it; the SU may have moved to the asking site
    auto binding = m_wuids.find(msg.wuid);
    if (binding != m_wuids.end()) {
        rsp.result = RoamResult::SUCCESS;
        rsp.suid = SUID::unpack(binding->second.suid);

        // the group homed in another system the SU is affiliated to at the site serving it, which the asking site must
        //  report as well to hold the affiliation the SU keeps across the move (TIA-102.AABD-B 6.5)
        auto report = m_hostGroupReports.find(std::make_pair(binding->second.link.peerId, binding->second.suid));
        if (report != m_hostGroupReports.end()) {
            rsp.sgid = report->second.sgid;
        }
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING, %s %u WUID binding query, wuid = %u, txnId = %08X, %s suid = $%05X.$%03X.$%06X, sgid = $%05X.$%03X.$%04X",
        linkName(ingress), ingress.peerId, msg.wuid, msg.txnId, (rsp.result == RoamResult::SUCCESS) ? "bound to" : "not bound,", rsp.suid.netId,
        rsp.suid.sysId, rsp.suid.unitId, rsp.sgid.netId, rsp.sgid.sysId, rsp.sgid.groupId);
    queueSend(actions, ingress, rsp);
}

/* Drops every group affiliation report of a host peer and its affiliations. */

void P25RoamingService::hostReportsDropPeer(ActionList& actions, uint32_t peerId, uint64_t nowMs)
{
    size_t dropped = 0U;
    for (auto it = m_hostGroupReports.begin(); it != m_hostGroupReports.end();) {
        if (it->first.first == peerId) {
            it = m_hostGroupReports.erase(it);
            ++dropped;
        }
        else {
            ++it;
        }
    }

    if (dropped > 0U) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING, PEER %u dropped %u group affiliation report(s)", peerId, (uint32_t)dropped);
        groupRemoveMembers(actions, peerId, 0U, 0U, nowMs);
    }
}

/* Drops host group affiliation reports that were not repeated. */

void P25RoamingService::hostReportsExpire(ActionList& actions, uint64_t nowMs)
{
    std::vector<HostGroupReport> expired;
    for (auto it = m_hostGroupReports.begin(); it != m_hostGroupReports.end();) {
        if (nowMs >= it->second.refreshedMs && nowMs - it->second.refreshedMs >= ROAM_HOST_GRP_EXPIRY_MS) {
            expired.push_back(it->second);
            it = m_hostGroupReports.erase(it);
        }
        else {
            ++it;
        }
    }

    // a lost removal, or a host that stopped reporting, cannot hold a group registered past the expiry
    for (const HostGroupReport& report : expired) {
        LogWarning(LOG_MASTER, "P25 ROAMING, PEER %u group affiliation report expired, suid = $%05X.$%03X.$%06X, sgid = $%05X.$%03X.$%04X",
            report.peerId, report.suid.netId, report.suid.sysId, report.suid.unitId, report.sgid.netId, report.sgid.sysId, report.sgid.groupId);
        groupDeaffiliationLocked(actions, report.sgid, report.peerId, report.member, nowMs);
    }
}

/* Pushes ROAM_HOST_GRP_STATUS for every group whose status or profile changed. */

void P25RoamingService::groupPushChanges(ActionList& actions)
{
    for (auto it = m_groupStatusSent.begin(); it != m_groupStatusSent.end();) {
        if (m_groupServing.find(it->first) == m_groupServing.end()) {
            it = m_groupStatusSent.erase(it);
        }
        else {
            ++it;
        }
    }

    for (const auto& entry : m_groupServing) {
        const GroupServingRecord& rec = entry.second;
        const uint8_t status = hostGroupStatus(rec.state);
        if (status == RoamGroupStatus::REGISTERING) {
            continue;
        }

        auto sent = m_groupStatusSent.find(entry.first);
        if (sent != m_groupStatusSent.end() && sent->second.status == status && sameGroupProfile(sent->second.profile, rec.profile)) {
            continue;
        }

        GroupStatusSent update;
        update.status = status;
        update.profile = rec.profile;
        m_groupStatusSent[entry.first] = update;

        std::set<uint32_t> peers;
        for (uint64_t member : rec.members) {
            peers.insert((uint32_t)(member >> 32));
        }

        // only host links that negotiated roaming hold reported affiliations
        for (uint32_t peerId : peers) {
            P25RoamingLink link;
            link.peerId = peerId;
            link.upstream = false;
            auto state = m_links.find(link.key());
            if (state == m_links.end() || !state->second.capable || state->second.fne) {
                continue;
            }

            LogInfoEx(LOG_MASTER, "P25 ROAMING, group $%05X.$%03X.$%04X status %u to PEER %u", rec.sgid.netId, rec.sgid.sysId, rec.sgid.groupId,
                (uint32_t)status, peerId);
            queueGroupStatus(actions, link, NET_SUBFUNC::ROAM_HOST_GRP_STATUS, 0U, rec.sgid, status, rec.profile);
        }
    }
}

/* Queues a ROAM_HOST_GRP_AFFIL_RSP or ROAM_HOST_GRP_STATUS to a host link. */

void P25RoamingService::queueGroupStatus(ActionList& actions, const P25RoamingLink& link, uint8_t subFunc, uint32_t txnId, const SGID& sgid,
    uint8_t status, const GroupServiceProfile& profile) const
{
    RoamingMessage msg;
    msg.subFunc = subFunc;
    msg.txnId = txnId;
    msg.sgid = sgid;
    msg.groupStatus = status;
    msg.profile = (status == RoamGroupStatus::REGISTERED) ? profile : GroupServiceProfile();
    queueSend(actions, link, msg);
}

/* Maps a group serving state to the status reported to site hosts. */

uint8_t P25RoamingService::hostGroupStatus(uint8_t state)
{
    switch (state) {
    case GroupRegState::REGISTERING:
        return RoamGroupStatus::REGISTERING;
    case GroupRegState::REGISTERED:
        return RoamGroupStatus::REGISTERED;
    case GroupRegState::UNREACHABLE:
        return RoamGroupStatus::UNREACHABLE;
    case GroupRegState::DISALLOWED:
        return RoamGroupStatus::DISALLOWED;
    case GroupRegState::UNKNOWN:
        return RoamGroupStatus::UNKNOWN;
    case GroupRegState::UNSUPPORTED:
        return RoamGroupStatus::UNSUPPORTED;
    case GroupRegState::HOME_DEREGISTERED:
        return RoamGroupStatus::HOME_DEREGISTERED;
    default:
        // an unexpected state never reads as a registration
        return RoamGroupStatus::UNREACHABLE;
    }
}

/* Compares two group service profiles attribute by attribute. */

bool P25RoamingService::sameGroupProfile(const GroupServiceProfile& a, const GroupServiceProfile& b)
{
    return a.present == b.present && a.access == b.access && a.announcementGroup == b.announcementGroup && a.priority == b.priority &&
        a.emergencyCapable == b.emergencyCapable && a.emergencyPreemption == b.emergencyPreemption && a.rfHangTime == b.rfHangTime &&
        a.ccSetupTime == b.ccSetupTime && a.interruptMode == b.interruptMode && a.security == b.security &&
        a.interconnect == b.interconnect && a.interconnectSecure == b.interconnectSecure;
}
