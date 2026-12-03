// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/RoamingCallService.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

#include <cassert>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Interval between checks that the parties of a call are still where the call found them, in milliseconds. */
const uint64_t LOCATION_WATCH_INTERVAL_MS = 1000U;
/** @brief Lifetime of a per-stream voice drop warning entry, in milliseconds. */
const uint64_t VOICE_WARN_LIFETIME_MS = 5000U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the RoamingCallService class. */

RoamingCallService::RoamingCallService(RoamingService* roaming, RoamingServiceHost* host) :
    m_roaming(roaming),
    m_host(host),
    m_mutex(),
    m_calls(),
    m_byPrev(),
    m_byNext(),
    m_nextRecordId(0U),
    m_nextSegmentId(0U),
    m_voiceWarned(),
    m_lastWatchMs(0U)
{
    assert(roaming != nullptr);
    assert(host != nullptr);
}

/* Processes one call control message. */

void RoamingCallService::process(const RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs)
{
    // call control runs only on links where both ends negotiated it, and only with a system identity
    bool ingressFne = false;
    if (!m_roaming->linkCallControl(ingress, ingressFne)) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u subFunc = $%02X on a link without unit call control, dropped", linkName(ingress),
            ingress.peerId, subFunc);
        return;
    }

    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return;
    }

    ActionList actions;

    // a general response rejecting one of our call control requests
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u malformed general response, dropped", linkName(ingress), ingress.peerId);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            handleRejected(actions, ingress, gen.txnId, gen.rejectedSubFunc);
        }

        runActions(actions);
        return;
    }

    // an unassigned sub-function in the call control range: requests are answered as unsupported
    if (RoamingCall::messageLength(subFunc) == 0U) {
        if (Roaming::isRequest(subFunc) && data != nullptr && length >= ROAM_HEADER_LEN) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unsupported request subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, subFunc);

            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            rsp.txnId = GET_UINT32(data, 2U);
            rsp.rejectedSubFunc = subFunc;
            rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;

            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = Roaming::encode(rsp, buffer, MSG_ROAM_MAX_LEN);
            if (len > 0U) {
                m_host->sendRoaming(ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
            }
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unknown response subFunc = $%02X, dropped", linkName(ingress), ingress.peerId,
                subFunc);
        }
        return;
    }

    CallMessage msg;
    const RoamDecode::E status = RoamingCall::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
            ingress.peerId, subFunc, length, status);
        return;
    }

    // registration and authorization lookups reach into the FNE tables, so they are made before the lock is taken
    PartyView calling, called;
    if (subFunc == NET_SUBFUNC::ROAM_CALL_SETUP) {
        calling = viewParty(msg.calling, netId, sysId);
        called = viewParty(msg.called, netId, sysId);
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        switch (subFunc) {
        case NET_SUBFUNC::ROAM_CALL_SETUP:
            handleSetup(actions, ingress, ingressFne, msg, calling, called, nowMs);
            break;
        case NET_SUBFUNC::ROAM_CALL_PROGRESS:
            handleProgress(actions, ingress, msg, nowMs);
            break;
        case NET_SUBFUNC::ROAM_CALL_RESULT:
            handleResult(actions, ingress, msg, nowMs);
            break;
        case NET_SUBFUNC::ROAM_CALL_CONFIRM:
            handleConfirm(actions, ingress, msg, nowMs);
            break;
        case NET_SUBFUNC::ROAM_CALL_RELEASE:
            handleRelease(actions, ingress, msg);
            break;
        default:
            break;
        }
    }

    runActions(actions);
}

/* Releases every call using a link that went down. */

void RoamingCallService::linkDown(const RoamingLink& link)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<uint64_t> ids;
        for (const auto& entry : m_calls) {
            if (entry.second.prev.link == link || entry.second.next.link == link) {
                ids.push_back(entry.first);
            }
        }

        for (uint64_t id : ids) {
            const Call& call = m_calls[id];
            LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u down, call released, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
                linkName(link), link.peerId, call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId,
                call.called.netId, call.called.sysId, call.called.unitId);

            // lost connectivity to a neighbour tears the call down toward the other one (BACA 6.5.5 - 6.5.8)
            if (call.prev.link.valid() && call.prev.link != link) {
                queueRelease(actions, call, call.prev, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::LINK_DOWN);
            }
            if (call.next.link.valid() && call.next.link != link) {
                queueRelease(actions, call, call.next, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::LINK_DOWN);
            }
            eraseCall(id);
        }
    }

    runActions(actions);
}

/* Runs the call timers and the party location watch. */

void RoamingCallService::clock(uint64_t nowMs)
{
    ActionList actions;

    /**
     * @brief Party of a call whose location is checked.
     */
    struct Watch {
        uint64_t id;
        bool calling;
        SUID suid;
        Location at;
    };
    std::vector<Watch> watches;

    {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<uint64_t> expired;
        for (const auto& entry : m_calls) {
            if (nowMs >= entry.second.deadlineMs) {
                expired.push_back(entry.first);
            }
        }

        for (uint64_t id : expired) {
            const Call& call = m_calls[id];
            const bool hang = call.state == CONNECTED && (call.roles & roleBit(CallRole::CALLED_HOME)) != 0U;
            if (hang) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, Tu2uhangtime expired, call released, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
                    call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId,
                    call.called.unitId);
            }
            else {
                LogWarning(LOG_MASTER, "P25 ROAMING CALL, no answer or activity in state %u, call released, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
                    call.state, call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId,
                    call.called.unitId);
            }

            releaseBoth(actions, id, hang ? CallReleaseReason::HANG_TIME : CallReleaseReason::NO_RESPONSE);
        }

        for (auto it = m_voiceWarned.begin(); it != m_voiceWarned.end();) {
            if (nowMs - it->second >= VOICE_WARN_LIFETIME_MS) {
                it = m_voiceWarned.erase(it);
            }
            else {
                ++it;
            }
        }

        if (nowMs - m_lastWatchMs >= LOCATION_WATCH_INTERVAL_MS) {
            m_lastWatchMs = nowMs;
            for (const auto& entry : m_calls) {
                if (entry.second.watchCalling) {
                    watches.push_back({ entry.first, true, entry.second.calling, entry.second.callingAt });
                }
                if (entry.second.watchCalled) {
                    watches.push_back({ entry.first, false, entry.second.called, entry.second.calledAt });
                }
            }
        }
    }

    runActions(actions);
    if (watches.empty()) {
        return;
    }

    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return;
    }

    // host-side lookups first, then compare under the lock
    std::vector<PartyView> views;
    for (const Watch& watch : watches) {
        views.push_back(viewParty(watch.suid, netId, sysId));
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (size_t i = 0U; i < watches.size(); i++) {
            auto it = m_calls.find(watches[i].id);
            if (it == m_calls.end()) {
                continue;
            }

            if (locate(watches[i].suid, views[i]) == watches[i].at) {
                continue;
            }

            // in-call roaming (BACA 6.5.3 / 6.5.4) is not implemented: the call is released rather than left on a
            //  segment toward a serving RFSS that no longer holds the party
            const Call& call = it->second;
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X moved during the call, in-call roaming not supported, call released, callId = %08X",
                watches[i].calling ? "calling" : "called", watches[i].suid.netId, watches[i].suid.sysId, watches[i].suid.unitId,
                call.callId);
            releaseBoth(actions, watches[i].id, CallReleaseReason::ROAMED);
        }
    }

    runActions(actions);
}

/* Maps a unit-to-unit voice frame to an established call. */

CallVoiceRoute::E RoamingCallService::routeVoice(const RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool srcSuid, bool dstSuid,
    uint32_t netId, uint32_t sysId, uint32_t streamId, uint64_t nowMs, CallVoiceHop& hop)
{
    std::lock_guard<std::mutex> lock(m_mutex);

    // a frame belongs to a call when it arrives from the talker's side of an established record; the header identity
    //  flags only break a tie between records whose parties share Unit IDs
    uint64_t found = 0U;
    bool foundToCalled = false;
    bool foundPreferred = false;
    for (const auto& entry : m_calls) {
        const Call& call = entry.second;
        if (call.state != CONNECTED) {
            continue;
        }

        bool toCalled = false;
        if (call.prev.link == ingress && call.calling.unitId == srcId && call.called.unitId == dstId) {
            toCalled = true;
        }
        else if (!(call.next.link == ingress && call.called.unitId == srcId && call.calling.unitId == dstId)) {
            continue;
        }

        const SUID& talker = toCalled ? call.calling : call.called;
        const SUID& listener = toCalled ? call.called : call.calling;
        const bool preferred = (!srcSuid || (talker.netId == netId && talker.sysId == sysId)) &&
            (!dstSuid || (listener.netId == netId && listener.sysId == sysId));
        if (found == 0U || (preferred && !foundPreferred)) {
            found = entry.first;
            foundToCalled = toCalled;
            foundPreferred = preferred;
        }
    }

    if (found != 0U) {
        Call& call = m_calls[found];

        // voice keeps the call alive; at the called home it restarts Tu2uhangtime (BACA 6.5.2.3(16))
        call.deadlineMs = nowMs + (((call.roles & roleBit(CallRole::CALLED_HOME)) != 0U) ? ROAM_CALL_HANG_TIME_MS : ROAM_CALL_IDLE_TIMEOUT_MS);

        hop.link = foundToCalled ? call.next.link : call.prev.link;
        hop.talker = foundToCalled ? call.calling : call.called;
        hop.listener = foundToCalled ? call.called : call.calling;
        bool fne = false;
        hop.linkIsFne = m_roaming->linkCallControl(hop.link, fne) && fne;
        return CallVoiceRoute::FORWARD;
    }

    // no call: the frame is ours to drop only when a party is away from home, i.e. it came from another system, it
    //  names a party by home identity, or it names one of this system's units that is served elsewhere
    bool away = srcSuid || dstSuid;
    uint32_t linkNetId = 0U, linkSysId = 0U;
    if (!away && m_roaming->foreignSystem(ingress, linkNetId, linkSysId)) {
        away = true;
    }

    uint32_t ownNetId = 0U, ownSysId = 0U;
    if (!away && m_roaming->identity(ownNetId, ownSysId)) {
        SUID src, dst;
        src.netId = dst.netId = ownNetId;
        src.sysId = dst.sysId = ownSysId;
        src.unitId = srcId;
        dst.unitId = dstId;

        RoamingService::HomeRecord rec;
        away = m_roaming->homeRecord(src, rec) || m_roaming->homeRecord(dst, rec);
    }

    if (!away) {
        return CallVoiceRoute::NOT_CALL_CONTROLLED;
    }

    const SegmentKey key(ingress.key(), streamId);
    if (m_voiceWarned.find(key) == m_voiceWarned.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unit-to-unit voice with a party away from home maps to no established call, dropped, srcId = %u, dstId = %u, streamId = %u",
            linkName(ingress), ingress.peerId, srcId, dstId, streamId);
    }
    m_voiceWarned[key] = nowMs;
    return CallVoiceRoute::DROP;
}

/* Gets the number of call records at this FNE. */

size_t RoamingCallService::callCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_calls.size();
}

/* Gets the number of established call records at this FNE. */

size_t RoamingCallService::connectedCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t count = 0U;
    for (const auto& entry : m_calls) {
        if (entry.second.state == CONNECTED) {
            count++;
        }
    }

    return count;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Compares two locations. */

bool RoamingCallService::Location::operator==(const Location& other) const
{
    return kind == other.kind && linkKey == other.linkKey && serving == other.serving;
}

/* Gets a printable link kind. */

const char* RoamingCallService::linkName(const RoamingLink& link)
{
    return link.upstream ? "UPSTREAM" : "PEER";
}

/* Compares two colliding setups. */

bool RoamingCallService::collisionWins(uint8_t flagsA, uint8_t priorityA, const SUID& callingA, uint8_t flagsB, uint8_t priorityB,
    const SUID& callingB)
{
    // the higher priority request wins, an emergency above any priority; at equal priority the greater fully qualified
    //  calling SUID wins (BACA 6.5.2.1(9), 6.5.2.2(10), 6.5.2.3(11), 6.5.2.4(2))
    const bool emergencyA = (flagsA & ROAM_CALL_FLAG_EMERGENCY) != 0U;
    const bool emergencyB = (flagsB & ROAM_CALL_FLAG_EMERGENCY) != 0U;
    if (emergencyA != emergencyB) {
        return emergencyA;
    }

    if (priorityA != priorityB) {
        return priorityA > priorityB;
    }

    return callingA.pack() > callingB.pack();
}

/* Runs deferred actions. */

void RoamingCallService::runActions(ActionList& actions)
{
    for (auto& action : actions) {
        action();
    }

    actions.clear();
}

/* Builds a message naming a call. */

CallMessage RoamingCallService::messageFor(const Call& call, uint8_t subFunc)
{
    CallMessage msg;
    msg.subFunc = subFunc;
    msg.hopCount = ROAM_DEFAULT_HOP_COUNT;
    msg.callId = call.callId;
    msg.origin = call.origin;
    msg.calling = call.calling;
    msg.called = call.called;
    return msg;
}

/* Makes the host-side lookups for a party. */

RoamingCallService::PartyView RoamingCallService::viewParty(const SUID& suid, uint32_t netId, uint32_t sysId) const
{
    PartyView view;
    view.own = suid.netId == netId && suid.sysId == sysId;
    if (view.own) {
        view.authorized = m_host->isHomeUnitAuthorized(suid.unitId);
        view.localPeer = m_host->findLocalUnitPeer(suid.unitId);
        view.profile = m_host->homeUnitProfile(suid.unitId);
    }

    return view;
}

/* Finds where a party is registered. */

RoamingCallService::Location RoamingCallService::locate(const SUID& suid, const PartyView& view) const
{
    Location loc;
    if (view.own) {
        // a unit served elsewhere has a home location record; one at home has a P25 registration at a host
        RoamingService::HomeRecord rec;
        if (m_roaming->homeRecord(suid, rec)) {
            loc.kind = LOC_HOME_RECORD;
            loc.linkKey = rec.link.key();
            loc.serving = rec.serving;
        }
        else if (view.localPeer != 0U) {
            RoamingLink link;
            link.peerId = view.localPeer;
            loc.kind = LOC_LOCAL_PEER;
            loc.linkKey = link.key();
        }
        return loc;
    }

    RoamingService::ServingRecord rec;
    if (m_roaming->servingRecord(suid, rec)) {
        loc.kind = LOC_SERVING_RECORD;
        loc.linkKey = rec.link.key();
        loc.serving = rec.serving;
    }

    return loc;
}

/* Allocates a segment ID not in use as a next hop on a link. */

uint32_t RoamingCallService::allocateSegment(const RoamingLink& link)
{
    while (true) {
        m_nextSegmentId++;
        if (m_nextSegmentId == 0U) {
            continue;
        }

        if (m_byNext.find(SegmentKey(link.key(), m_nextSegmentId)) == m_byNext.end()) {
            return m_nextSegmentId;
        }
    }
}

/* Stores a call record and indexes its hops. */

void RoamingCallService::storeCall(const Call& call)
{
    const uint64_t id = ++m_nextRecordId;
    m_calls[id] = call;
    m_byPrev[SegmentKey(call.prev.link.key(), call.prev.segmentId)] = id;
    m_byNext[SegmentKey(call.next.link.key(), call.next.segmentId)] = id;
}

/* Removes a call record and its segment index entries. */

void RoamingCallService::eraseCall(uint64_t id)
{
    auto it = m_calls.find(id);
    if (it == m_calls.end()) {
        return;
    }

    m_byPrev.erase(SegmentKey(it->second.prev.link.key(), it->second.prev.segmentId));
    m_byNext.erase(SegmentKey(it->second.next.link.key(), it->second.next.segmentId));
    m_calls.erase(it);
}

/* Queues a call control message for sending after the lock is released. */

void RoamingCallService::queueSend(ActionList& actions, const RoamingLink& link, const CallMessage& msg) const
{
    uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
    const uint32_t len = RoamingCall::encode(msg, buffer, MSG_ROAM_CALL_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING CALL, failed to encode subFunc = $%02X, callId = %08X", msg.subFunc, msg.callId);
        return;
    }

    std::vector<uint8_t> bytes(buffer, buffer + len);
    RoamingServiceHost* host = m_host;
    const uint8_t subFunc = msg.subFunc;
    actions.push_back([host, link, subFunc, bytes]() {
        host->sendRoaming(link, subFunc, bytes.data(), (uint32_t)bytes.size());
    });
}

/* Queues a CALL_RESULT failure toward the calling side of a segment. */

void RoamingCallService::queueFailure(ActionList& actions, const RoamingLink& link, uint32_t segmentId, const CallMessage& request,
    uint8_t result) const
{
    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u call failed, result = $%02X, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
        linkName(link), link.peerId, result, request.callId, request.calling.netId, request.calling.sysId, request.calling.unitId,
        request.called.netId, request.called.sysId, request.called.unitId);

    CallMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_CALL_RESULT;
    rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
    rsp.segmentId = segmentId;
    rsp.callId = request.callId;
    rsp.origin = request.origin;
    rsp.calling = request.calling;
    rsp.called = request.called;
    rsp.result = result;
    queueSend(actions, link, rsp);
}

/* Queues a CALL_RELEASE on a hop of a call. */

void RoamingCallService::queueRelease(ActionList& actions, const Call& call, const Hop& hop, uint8_t direction, uint8_t reason) const
{
    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_RELEASE);
    msg.segmentId = hop.segmentId;
    msg.direction = direction;
    msg.reason = reason;
    queueSend(actions, hop.link, msg);
}

/* Releases a call record toward both of its hops and removes it. */

void RoamingCallService::releaseBoth(ActionList& actions, uint64_t id, uint8_t reason)
{
    auto it = m_calls.find(id);
    if (it == m_calls.end()) {
        return;
    }

    if (it->second.prev.link.valid()) {
        queueRelease(actions, it->second, it->second.prev, CallReleaseDir::TOWARD_CALLING, reason);
    }
    if (it->second.next.link.valid()) {
        queueRelease(actions, it->second, it->second.next, CallReleaseDir::TOWARD_CALLED, reason);
    }

    eraseCall(id);
}

/* Fails a call record during setup. */

void RoamingCallService::failCall(ActionList& actions, uint64_t id, uint8_t result)
{
    auto it = m_calls.find(id);
    if (it == m_calls.end()) {
        return;
    }

    const Call& call = it->second;
    queueFailure(actions, call.prev.link, call.prev.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_RESULT), result);
    if (call.next.link.valid()) {
        queueRelease(actions, call, call.next, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::CANCEL);
    }

    eraseCall(id);
}

/* Handles a CALL_SETUP. */

void RoamingCallService::handleSetup(ActionList& actions, const RoamingLink& ingress, bool ingressFne, const CallMessage& msg,
    const PartyView& calling, const PartyView& called, uint64_t nowMs)
{
    // a repeated setup on a segment already open is ignored
    if (m_byPrev.find(SegmentKey(ingress.key(), msg.segmentId)) != m_byPrev.end()) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u repeated setup, segmentId = %08X, callId = %08X, ignored", linkName(ingress),
            ingress.peerId, msg.segmentId, msg.callId);
        return;
    }

    // a host asks only for its calling serving role, and only an FNE asks for the others (an RFSS asked to take a role
    //  it is not configured for fails the request, BACA 3.5.15)
    const bool hostRole = msg.targetRole == CallRole::CALLING_SERVING;
    if (ingressFne == hostRole) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u role %u not taken from this link, callId = %08X", linkName(ingress), ingress.peerId,
            msg.targetRole, msg.callId);
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // in-call roaming segments are not set up here (BACA 6.5.3 / 6.5.4 not implemented)
    if ((msg.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u in-call roaming setup not supported, callId = %08X", linkName(ingress), ingress.peerId,
            msg.callId);
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // a host names an RFSS of this system as the origin, and a unit never calls itself
    uint32_t netId = 0U, sysId = 0U;
    m_roaming->identity(netId, sysId);
    if ((!ingressFne && (msg.origin.netId != netId || msg.origin.sysId != sysId)) || msg.calling == msg.called) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u setup with a foreign origin or to the calling SU itself, callId = %08X", linkName(ingress),
            ingress.peerId, msg.callId);
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    if (!resolveCollision(actions, ingress, msg)) {
        return;
    }

    Call call;
    call.callId = msg.callId;
    call.origin = msg.origin;
    call.calling = msg.calling;
    call.called = msg.called;
    call.prev.link = ingress;
    call.prev.segmentId = msg.segmentId;
    call.flags = msg.flags;
    call.priority = msg.priority;
    call.serviceOptions = msg.serviceOptions;
    call.initialTx = msg.initialTx;

    // the hop count bounds a setup that a misconfigured system table would loop
    const uint8_t hops = ingressFne ? (uint8_t)((msg.hopCount > 0U) ? (msg.hopCount - 1U) : 0U) : ROAM_DEFAULT_HOP_COUNT;

    uint8_t role = msg.targetRole;
    RoamingLink calledHost;
    while (true) {
        switch (role) {
        case CallRole::CALLING_SERVING:
        {
            // the calling serving RFSS must have registered the calling SU with its home first (BACA 6.5.1); a roamer
            //  admitted without a home registration has no served-roamer record and so no unit-to-unit service
            const Location loc = locate(msg.calling, calling);
            const bool registered = calling.own ? (loc.kind == LOC_LOCAL_PEER && loc.linkKey == ingress.key()) :
                (loc.kind == LOC_SERVING_RECORD && loc.linkKey == ingress.key() && loc.serving == msg.origin);
            if (!registered) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                return;
            }

            call.roles |= roleBit(CallRole::CALLING_SERVING);
            call.watchCalling = true;
            call.callingAt = loc;
            if (calling.own) {
                role = CallRole::CALLING_HOME;
                continue;
            }

            RoamingLink egress;
            if (!m_roaming->systemLink(msg.calling.netId, msg.calling.sysId, egress)) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                return;
            }

            forwardSetup(actions, call, egress, CallRole::CALLING_HOME, hops, nowMs);
            return;
        }

        case CallRole::CALLING_HOME:
        {
            // not ours: transit toward the calling SU's home
            if (!calling.own) {
                RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(msg.calling.netId, msg.calling.sysId, egress) || egress == ingress) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                    return;
                }

                forwardSetup(actions, call, egress, CallRole::CALLING_HOME, hops, nowMs);
                return;
            }

            // calling home checks, in BACA 6.5.2.2 order; the radio inhibit and media resource checks have no source
            //  at the FNE and never fail
            const Location loc = locate(msg.calling, calling);
            const bool registered = ((call.roles & roleBit(CallRole::CALLING_SERVING)) != 0U) ||
                (loc.kind == LOC_HOME_RECORD && loc.linkKey == ingress.key() && loc.serving == msg.origin);
            if (!registered) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                return;
            }

            RoamingLink calledHome;
            if (!called.own && (hops == 0U || !m_roaming->systemLink(msg.called.netId, msg.called.sysId, calledHome))) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_HOME_UNKNOWN);
                return;
            }

            if (!calling.authorized) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_UNKNOWN);
                return;
            }

            if ((calling.profile.unitCall & RoamUnitCall::INITIATE) == 0U) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_AUTHOR);
                return;
            }

            call.roles |= roleBit(CallRole::CALLING_HOME);
            call.watchCalling = true;
            call.callingAt = loc;
            if (called.own) {
                role = CallRole::CALLED_HOME;
                continue;
            }

            forwardSetup(actions, call, calledHome, CallRole::CALLED_HOME, hops, nowMs);
            return;
        }

        case CallRole::CALLED_HOME:
        {
            // not ours: transit toward the called SU's home
            if (!called.own) {
                RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(msg.called.netId, msg.called.sysId, egress) || egress == ingress) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_HOME_UNKNOWN);
                    return;
                }

                forwardSetup(actions, call, egress, CallRole::CALLED_HOME, hops, nowMs);
                return;
            }

            // called home checks, in BACA 6.5.2.3 order; the location comes from this home's own records only
            const Location loc = locate(msg.called, called);
            if (loc.kind != LOC_HOME_RECORD && loc.kind != LOC_LOCAL_PEER) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_NOT_REG);
                return;
            }

            if ((called.profile.unitCall & RoamUnitCall::RECEIVE) == 0U) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_NOT_AUTHOR);
                return;
            }

            if (!called.authorized) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_UNKNOWN);
                return;
            }

            // the called home chooses the initial transmitter, keeps the setup preference when the called SU supports
            //  it (otherwise the mode it does support), grants full duplex only when both ask for it, and checks that
            //  the called SU can take protected audio (BACA 6.5.2.3(2) - (5), Tables 32 and 33)
            bool direct = (call.flags & ROAM_CALL_FLAG_DIRECT) != 0U;
            if (called.profile.availCheck == RoamAvailCheck::AVAILABILITY_ONLY) {
                direct = false;
            }
            else if (called.profile.availCheck == RoamAvailCheck::DIRECT_ONLY) {
                direct = true;
            }

            const bool fullDuplex = (call.flags & ROAM_CALL_FLAG_FULL_DUPLEX) != 0U && called.profile.fullDuplex;
            if ((call.flags & ROAM_CALL_FLAG_PROTECTED) != 0U && !called.profile.secure) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CANNOT_PROTECT_AUDIO);
                return;
            }

            call.flags = (uint8_t)((call.flags & ~(ROAM_CALL_FLAG_DIRECT | ROAM_CALL_FLAG_FULL_DUPLEX)) |
                (direct ? ROAM_CALL_FLAG_DIRECT : 0U) | (fullDuplex ? ROAM_CALL_FLAG_FULL_DUPLEX : 0U));
            call.initialTx = CallInitialTx::CALLING;
            call.roles |= roleBit(CallRole::CALLED_HOME);
            call.watchCalled = true;
            call.calledAt = loc;

            // locate the called serving: the link of the home location record, or the home site holding the unit
            if (loc.kind == LOC_HOME_RECORD) {
                RoamingService::HomeRecord rec;
                m_roaming->homeRecord(msg.called, rec);

                bool fne = false;
                if (!m_roaming->linkCallControl(rec.link, fne)) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
                    return;
                }

                if (fne) {
                    if (hops == 0U) {
                        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
                        return;
                    }

                    forwardSetup(actions, call, rec.link, CallRole::CALLED_SERVING, hops, nowMs);
                    return;
                }

                calledHost = rec.link;
            }
            else {
                calledHost.peerId = called.localPeer;
                calledHost.upstream = false;
            }

            role = CallRole::CALLED_SERVING;
            continue;
        }

        case CallRole::CALLED_SERVING:
        {
            if (!calledHost.valid()) {
                // arrived from the called home or a transit FNE: the called SU must be registered behind this FNE
                RoamingService::ServingRecord rec;
                if (called.own || !m_roaming->servingRecord(msg.called, rec)) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
                    return;
                }

                bool fne = false;
                if (!m_roaming->linkCallControl(rec.link, fne)) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
                    return;
                }

                // the served-roamer record of a transit FNE points on toward the serving FNE
                if (fne) {
                    if (hops == 0U || rec.link == ingress) {
                        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
                        return;
                    }

                    forwardSetup(actions, call, rec.link, CallRole::CALLED_SERVING, hops, nowMs);
                    return;
                }

                calledHost = rec.link;
                call.calledAt = locate(msg.called, called);
            }
            else {
                bool fne = false;
                if (!m_roaming->linkCallControl(calledHost, fne) || fne) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
                    return;
                }
            }

            call.roles |= roleBit(CallRole::CALLED_SERVING);
            call.watchCalled = true;
            forwardSetup(actions, call, calledHost, CallRole::CALLED_SERVING, ROAM_DEFAULT_HOP_COUNT, nowMs);
            return;
        }

        default:
            queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
            return;
        }
    }
}

/* Applies the collision rule to an arriving CALL_SETUP. */

bool RoamingCallService::resolveCollision(ActionList& actions, const RoamingLink& ingress, const CallMessage& msg)
{
    std::vector<uint64_t> losers;
    for (const auto& entry : m_calls) {
        const Call& call = entry.second;
        if (call.state != SETUP || !(call.calling == msg.called) || !(call.called == msg.calling)) {
            continue;
        }

        if (collisionWins(call.flags, call.priority, call.calling, msg.flags, msg.priority, msg.calling)) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u colliding call lost, callId = %08X, calling = $%05X.$%03X.$%06X", linkName(ingress),
                ingress.peerId, msg.callId, msg.calling.netId, msg.calling.sysId, msg.calling.unitId);
            queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_COLLIDING_CALL);
            return false;
        }

        losers.push_back(entry.first);
    }

    // the call in setup here lost: it is failed back and cancelled forward, so both ends see the same winner
    for (uint64_t id : losers) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, colliding call lost, callId = %08X, calling = $%05X.$%03X.$%06X", m_calls[id].callId,
            m_calls[id].calling.netId, m_calls[id].calling.sysId, m_calls[id].calling.unitId);
        failCall(actions, id, CallResult::VCE_COLLIDING_CALL);
    }

    return true;
}

/* Sends a call's CALL_SETUP on a link and stores the record. */

void RoamingCallService::forwardSetup(ActionList& actions, Call& call, const RoamingLink& egress, uint8_t targetRole, uint8_t hopCount,
    uint64_t nowMs)
{
    bool fne = false;
    if (!m_roaming->linkCallControl(egress, fne)) {
        // the neighbour cannot take the procedure
        queueFailure(actions, call.prev.link, call.prev.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP),
            CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    call.next.link = egress;
    call.next.segmentId = allocateSegment(egress);
    call.state = SETUP;
    call.deadlineMs = nowMs + ROAM_CALL_SETUP_TIMEOUT_MS;

    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP);
    msg.hopCount = hopCount;
    msg.segmentId = call.next.segmentId;
    msg.targetRole = targetRole;
    msg.flags = call.flags;
    msg.priority = call.priority;
    msg.serviceOptions = call.serviceOptions;
    msg.initialTx = call.initialTx;

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, setup, roles = $%02X, %s %u -> %s %u, target = %u, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
        call.roles, linkName(call.prev.link), call.prev.link.peerId, linkName(egress), egress.peerId, targetRole, call.callId,
        call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId, call.called.unitId);

    storeCall(call);
    queueSend(actions, egress, msg);
}

/* Handles a CALL_PROGRESS. */

void RoamingCallService::handleProgress(ActionList& actions, const RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    uint64_t id = 0U;
    if (!findCall(m_byNext, ingress, msg, id) || m_calls[id].state != SETUP) {
        return;
    }

    // each provisional answer restarts the setup timer
    Call& call = m_calls[id];
    call.deadlineMs = nowMs + ROAM_CALL_SETUP_TIMEOUT_MS;

    CallMessage fwd = msg;
    fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
    fwd.segmentId = call.prev.segmentId;
    queueSend(actions, call.prev.link, fwd);
}

/* Handles a CALL_RESULT. */

void RoamingCallService::handleResult(ActionList& actions, const RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    uint64_t id = 0U;
    if (!findCall(m_byNext, ingress, msg, id) || m_calls[id].state != SETUP) {
        return;
    }

    Call& call = m_calls[id];

    // failures travel back unchanged (BACA 6.5.2.2(13), 6.5.2.3(14))
    if (msg.result != CallResult::SUCCESS) {
        CallMessage fwd = msg;
        fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
        fwd.segmentId = call.prev.segmentId;
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u result = $%02X relayed, callId = %08X", linkName(ingress), ingress.peerId, msg.result,
            msg.callId);
        queueSend(actions, call.prev.link, fwd);
        eraseCall(id);
        return;
    }

    // a success always means RF is ready at the called serving (BACA 6.5.2.4)
    if ((msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u success without RF available, callId = %08X", linkName(ingress), ingress.peerId,
            msg.callId);
        queueFailure(actions, call.prev.link, call.prev.segmentId, msg, CallResult::VCE_NO_RF);
        queueRelease(actions, call, call.next, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::POLICY);
        eraseCall(id);
        return;
    }

    // the called home states the call parameters it chose; every other role copies them (BACA 6.5.2.2, 6.5.2.3(15))
    CallMessage fwd = msg;
    if ((call.roles & roleBit(CallRole::CALLED_HOME)) != 0U) {
        fwd.flags = (uint8_t)(ROAM_CALL_FLAG_RF_AVAILABLE | (call.flags & (ROAM_CALL_FLAG_FULL_DUPLEX | ROAM_CALL_FLAG_PROTECTED)));
        fwd.initialTx = call.initialTx;
    }
    else {
        call.flags = (uint8_t)((call.flags & ~(ROAM_CALL_FLAG_FULL_DUPLEX | ROAM_CALL_FLAG_PROTECTED)) |
            (msg.flags & (ROAM_CALL_FLAG_FULL_DUPLEX | ROAM_CALL_FLAG_PROTECTED)));
        call.initialTx = msg.initialTx;
    }

    call.state = AWAIT_CONFIRM;
    call.deadlineMs = nowMs + ROAM_CALL_CONFIRM_TIMEOUT_MS;

    fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
    fwd.segmentId = call.prev.segmentId;
    queueSend(actions, call.prev.link, fwd);
}

/* Handles a CALL_CONFIRM. */

void RoamingCallService::handleConfirm(ActionList& actions, const RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    uint64_t id = 0U;
    if (!findCall(m_byPrev, ingress, msg, id) || m_calls[id].state != AWAIT_CONFIRM) {
        return;
    }

    // the calling serving confirms only once it holds RF (BACA 6.5.2.1(14))
    if ((msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u confirm without RF available, call released, callId = %08X", linkName(ingress),
            ingress.peerId, msg.callId);
        releaseBoth(actions, id, CallReleaseReason::POLICY);
        return;
    }

    // the called home starts Tu2uhangtime at the confirmation (BACA 6.5.2.3(16))
    Call& call = m_calls[id];
    call.state = CONNECTED;
    call.deadlineMs = nowMs + (((call.roles & roleBit(CallRole::CALLED_HOME)) != 0U) ? ROAM_CALL_HANG_TIME_MS : ROAM_CALL_IDLE_TIMEOUT_MS);

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, call established, roles = $%02X, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
        call.roles, call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId,
        call.called.unitId);

    CallMessage fwd = msg;
    fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
    fwd.segmentId = call.next.segmentId;
    queueSend(actions, call.next.link, fwd);
}

/* Handles a CALL_RELEASE. */

void RoamingCallService::handleRelease(ActionList& actions, const RoamingLink& ingress, const CallMessage& msg)
{
    const bool towardCalled = msg.direction == CallReleaseDir::TOWARD_CALLED;
    uint64_t id = 0U;
    if (!findCall(towardCalled ? m_byPrev : m_byNext, ingress, msg, id)) {
        return;
    }

    // a release (or a cancel during setup) travels hop by hop along the chain (BACA 6.5.5 - 6.5.8)
    const Call& call = m_calls[id];
    const Hop& out = towardCalled ? call.next : call.prev;
    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u release, reason = %u, callId = %08X", linkName(ingress), ingress.peerId, msg.reason,
        msg.callId);
    queueRelease(actions, call, out, msg.direction, msg.reason);
    eraseCall(id);
}

/* Handles a general response rejecting a CALL_SETUP this FNE sent. */

void RoamingCallService::handleRejected(ActionList& actions, const RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc)
{
    auto it = m_byNext.find(SegmentKey(ingress.key(), segmentId));
    if (it == m_byNext.end()) {
        return;
    }

    const uint64_t id = it->second;
    LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u rejected subFunc = $%02X, callId = %08X", linkName(ingress), ingress.peerId,
        rejectedSubFunc, m_calls[id].callId);

    // the neighbour does not take the procedure: the setup fails back; an established call is released
    const Call& call = m_calls[id];
    if (rejectedSubFunc == NET_SUBFUNC::ROAM_CALL_SETUP && call.state == SETUP) {
        queueFailure(actions, call.prev.link, call.prev.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_RESULT),
            CallResult::GEN_PROC_UNSUPPORTED);
        eraseCall(id);
        return;
    }

    queueRelease(actions, call, call.prev, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::POLICY);
    eraseCall(id);
}

/* Finds a record by segment and checks the message names the same call. */

bool RoamingCallService::findCall(const std::map<SegmentKey, uint64_t>& index, const RoamingLink& ingress, const CallMessage& msg,
    uint64_t& id) const
{
    auto it = index.find(SegmentKey(ingress.key(), msg.segmentId));
    if (it == index.end()) {
        return false;
    }

    auto call = m_calls.find(it->second);
    if (call == m_calls.end()) {
        return false;
    }

    if (call->second.callId != msg.callId || !(call->second.origin == msg.origin) || !(call->second.calling == msg.calling) ||
        !(call->second.called == msg.called)) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u subFunc = $%02X does not match the call on segmentId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.subFunc, msg.segmentId);
        return false;
    }

    id = it->second;
    return true;
}
