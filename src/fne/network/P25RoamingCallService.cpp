// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingCallService.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cassert>
#include <vector>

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

/* Initializes a new instance of the P25RoamingCallService class. */

P25RoamingCallService::P25RoamingCallService(P25RoamingService* roaming, P25RoamingServiceHost* host) :
    m_roaming(roaming),
    m_host(host),
    m_mutex(),
    m_calls(),
    m_byIn(),
    m_byOut(),
    m_nextRecordId(0U),
    m_nextSegmentId(0U),
    m_voiceWarned(),
    m_lastWatchMs(0U),
    m_idleTimeoutMs(ROAM_CALL_IDLE_TIMEOUT_MS),
    m_answers(ROAM_FNE_ANSWER_CACHE_MAX),
    m_acks(ROAM_FNE_ANSWER_CACHE_MAX),
    m_request(),
    m_requestLink(),
    m_requestSegment(0U),
    m_nowMs(0U)
{
    assert(roaming != nullptr);
    assert(host != nullptr);
}

/* Processes one call control message. */

void P25RoamingCallService::process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs)
{
    // call control runs only on links where both ends negotiated it, and only with a system identity
    bool ingressFne = false;
    if (!ingressCapable(ingress, subFunc, ingressFne)) {
        return;
    }

    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return;
    }

    ActionList actions;


    // a version this build does not implement: a request is answered GEN_PROC_UNSUPPORTED, a response is dropped
    if (data != nullptr && length > 0U && !P25Roaming::knownVersion(data[0U])) {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t len = P25Roaming::encodeVersionReject(subFunc, data, length, buffer, MSG_ROAM_MAX_LEN);
        if (len > 0U) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc);
            m_host->sendRoaming(ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unsupported version = %u, subFunc = $%02X, len = %u, dropped",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc, length);
        }
        return;
    }

    // a general response rejecting one of our call control requests
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (P25Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u malformed general response, dropped", linkName(ingress), ingress.peerId);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);

            // the link may have gone down since it was checked; nothing is changed for a link already cleared
            if (!ingressCapable(ingress, subFunc, ingressFne)) {
                return;
            }

            handleRejected(actions, ingress, gen.txnId, gen.rejectedSubFunc);
        }

        runActions(actions);
        return;
    }

    // an unassigned sub-function in the call control range: requests are answered as unsupported
    if (P25RoamingCall::messageLength(subFunc) == 0U) {
        if (P25Roaming::isRequest(subFunc) && data != nullptr && length >= ROAM_HEADER_LEN) {
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unsupported request subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, subFunc);

            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            rsp.txnId = GET_UINT32(data, 2U);
            rsp.rejectedSubFunc = subFunc;
            rsp.result = RoamResult::GEN_PROC_UNSUPPORTED;

            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(rsp, buffer, MSG_ROAM_MAX_LEN);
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
    const RoamDecode::E status = P25RoamingCall::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
            ingress.peerId, subFunc, length, status);
        return;
    }

    // registration and authorization lookups reach into the FNE tables, so they are made before the lock is taken (a
    //  release needs them where a home must tell a previous serving RFSS's teardown from the end of the call)
    PartyView calling, called;
    if (subFunc == NET_SUBFUNC::ROAM_CALL_SETUP || subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE) {
        calling = viewParty(msg.calling, netId, sysId);
        called = viewParty(msg.called, netId, sysId);
    }

    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // the link may have gone down since it was checked; nothing is created for a link already cleared
        if (!ingressCapable(ingress, subFunc, ingressFne)) {
            return;
        }

        m_nowMs = nowMs;

        // An acknowledgement stops the retransmission it answers, and only from the link the message was sent on: a
        //  CALL_RELEASE_ACK repeats the release it acknowledges, and a CALL_CONFIRM naming the segment and call of a
        //  failure this FNE retransmits acknowledges that failure (BACA 6.4.4.1.2, and the ACK of a final failure
        //  response under the INVITE rule BACA invokes). Any other CALL_CONFIRM confirms a success.
        uint8_t rspSubFunc = 0U;
        std::vector<uint8_t> rsp;
        if (subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE_ACK) {
            m_acks.acknowledge(ingress.key(), NET_SUBFUNC::ROAM_CALL_RELEASE, data, length, ROAM_ACK_MATCH_FIRST, length);
        }
        else if (subFunc == NET_SUBFUNC::ROAM_CALL_CONFIRM &&
            m_acks.acknowledge(ingress.key(), NET_SUBFUNC::ROAM_CALL_RESULT, data, length, ROAM_ACK_MATCH_FIRST, MSG_ROAM_CALL_IDENTITY_LEN)) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u failure acknowledged, segmentId = %08X, callId = %08X", linkName(ingress),
                ingress.peerId, msg.segmentId, msg.callId);
        }
        // A retransmitted CALL_SETUP whose record is gone gets the answer the first copy got, or nothing when the call
        //  has ended since, and a retransmitted CALL_RELEASE gets its acknowledgement again: neither changes anything a
        //  second time. The key is the arrival link, so a copy from another link is handled, and checked, as a new
        //  message.
        else if ((subFunc == NET_SUBFUNC::ROAM_CALL_SETUP || subFunc == NET_SUBFUNC::ROAM_CALL_RELEASE) &&
            m_answers.find(ingress.key(), subFunc, data, length, nowMs, rspSubFunc, rsp)) {
            if (!rsp.empty()) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u retransmitted %s, segmentId = %08X, callId = %08X, answered again",
                    linkName(ingress), ingress.peerId, (subFunc == NET_SUBFUNC::ROAM_CALL_SETUP) ? "setup" : "release", msg.segmentId,
                    msg.callId);
                queueRoamingSend(actions, m_host, ingress, rspSubFunc, rsp.data(), (uint32_t)rsp.size());
            }
        }
        else {
            switch (subFunc) {
            case NET_SUBFUNC::ROAM_CALL_SETUP:
                m_request.assign(data, data + length);
                m_requestLink = ingress;
                m_requestSegment = msg.segmentId;
                handleSetup(actions, ingress, ingressFne, msg, calling, called, nowMs);
                m_request.clear();
                m_requestLink = P25RoamingLink();
                m_requestSegment = 0U;
                break;
            case NET_SUBFUNC::ROAM_CALL_PROGRESS:
                handleProgress(actions, ingress, msg, nowMs);
                break;
            case NET_SUBFUNC::ROAM_CALL_RESULT:
                handleResult(actions, ingress, msg, nowMs);

                // every copy of a failure is acknowledged with the same CALL_CONFIRM, whether or not it still names a
                //  call here; a success is confirmed by the calling side instead
                if (msg.result != CallResult::SUCCESS) {
                    CallMessage ack = msg;
                    ack.subFunc = NET_SUBFUNC::ROAM_CALL_CONFIRM;
                    ack.hopCount = ROAM_DEFAULT_HOP_COUNT;
                    ack.flags = 0U;
                    queueSend(actions, ingress, ack);
                }
                break;
            case NET_SUBFUNC::ROAM_CALL_CONFIRM:
                handleConfirm(actions, ingress, msg, nowMs);
                break;
            case NET_SUBFUNC::ROAM_CALL_RELEASE:
                // A release is acknowledged with its own octets, and so is one that names no call here (as the 481
                //  answer to a BYE outside any dialog, BACA Annex A): either way the sender stops repeating it. A copy
                //  gets the same acknowledgement from the answer cache.
                queueRoamingSend(actions, m_host, ingress, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, data, length);
                handleRelease(actions, ingress, msg, calling, called, nowMs);
                m_answers.store(ingress.key(), subFunc, std::vector<uint8_t>(data, data + length), NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, data,
                    length, nowMs);
                break;
            default:
                break;
            }
        }
    }

    runActions(actions);
}

/* Sets the idle time of an established call at a role other than the called home. */

void P25RoamingCallService::setIdleTimeout(uint32_t ms)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_idleTimeoutMs = std::max(ms, ROAM_CALL_IDLE_TIMEOUT_MS);
}

/* Releases every call using a link that went down. */

void P25RoamingCallService::linkDown(const P25RoamingLink& link)
{
    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<uint64_t> ids;
        for (const auto& entry : m_calls) {
            if (entry.second.prev.link == link || entry.second.next.link == link || entry.second.roam.link == link) {
                ids.push_back(entry.first);
            }
        }

        for (uint64_t id : ids) {
            Call& call = m_calls[id];
            LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u down, call released, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
                linkName(link), link.peerId, call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId,
                call.called.netId, call.called.sysId, call.called.unitId);

            // lost connectivity to a neighbour tears the call down toward the others (BACA 6.5.5 - 6.5.8); a lost
            //  in-call roaming segment is a failed one, which ends the call (BACA 6.3.1.2.4(2))
            if (call.prev.link == link) {
                detachHop(id, call.prev);
            }
            if (call.next.link == link) {
                detachHop(id, call.next);
            }
            if (call.roam.link == link) {
                detachHop(id, call.roam);
            }
            releaseBoth(actions, id, CallReleaseReason::LINK_DOWN);
        }

        m_answers.eraseLink(link.key());
        m_acks.eraseLink(link.key());
    }

    runActions(actions);
}

/* Runs the call timers and the party location watch. */

void P25RoamingCallService::clock(uint64_t nowMs)
{
    ActionList actions;

    /**
     * @brief Party of a call whose location is checked.
     */
    struct Watch {
        uint64_t id;
        bool calling;
        SUID suid;
    };
    std::vector<Watch> watches;

    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_nowMs = nowMs;

        // an in-call roaming segment the new serving RFSS never answered is a failed one, which ends the call (BACA
        //  6.3.1.2.4(2), timeout)
        std::vector<uint64_t> roamExpired;
        for (const auto& entry : m_calls) {
            if (entry.second.roam.link.valid() && nowMs >= entry.second.roamDeadlineMs) {
                roamExpired.push_back(entry.first);
            }
        }

        for (uint64_t id : roamExpired) {
            const Call& call = m_calls[id];
            LogWarning(LOG_MASTER, "P25 ROAMING CALL, in-call roaming segment not answered, call released, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
                call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId,
                call.called.unitId);
            releaseBoth(actions, id, CallReleaseReason::NO_RESPONSE);
        }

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

        // an in-call roaming setup this FNE originated is retransmitted unchanged until answered or timed out (the
        //  INVITE rule BACA invokes); a release, and a failure that followed a provisional answer, are retransmitted
        //  until acknowledged, within the FNE transaction time
        for (auto& entry : m_calls) {
            Hop& roam = entry.second.roam;
            if (roam.link.valid() && !roam.setup.empty() && roam.resend.due(nowMs)) {
                queueRoamingSend(actions, m_host, roam.link, NET_SUBFUNC::ROAM_CALL_SETUP, roam.setup.data(), (uint32_t)roam.setup.size());
            }
        }

        for (const P25RoamingAckList::Repeat& repeat : m_acks.due(nowMs)) {
            const P25RoamingLink link = linkOfKey(repeat.linkKey);
            bool fne = false;
            if (m_roaming->linkCallControl(link, fne)) {
                queueRoamingSend(actions, m_host, link, repeat.subFunc, repeat.bytes.data(), (uint32_t)repeat.bytes.size());
            }
        }

        m_answers.expire(nowMs);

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
                    watches.push_back({ entry.first, true, entry.second.calling });
                }
                if (entry.second.watchCalled) {
                    watches.push_back({ entry.first, false, entry.second.called });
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

            const Call& call = it->second;
            const bool calling = watches[i].calling;
            const char* side = calling ? "calling" : "called";
            const bool home = (call.roles & roleBit(calling ? CallRole::CALLING_HOME : CallRole::CALLED_HOME)) != 0U;

            // a home that finds its party radio inhibited while awaiting the final response cancels the setup and
            //  fails it (BACA 6.5.2.2(7), 6.5.2.3(8)); later, the call is released
            if (home && views[i].inhibited) {
                LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X radio inhibited during the call, callId = %08X", side,
                    watches[i].suid.netId, watches[i].suid.sysId, watches[i].suid.unitId, call.callId);
                if (call.state == SETUP) {
                    failCall(actions, watches[i].id, calling ? CallResult::VCE_CALLING_SU_INHIBITED : CallResult::VCE_CALLED_SU_INHIBITED);
                }
                else {
                    releaseBoth(actions, watches[i].id, CallReleaseReason::POLICY);
                }
                continue;
            }

            const Location loc = locate(watches[i].suid, views[i]);
            if (loc == (calling ? call.callingAt : call.calledAt)) {
                continue;
            }

            if (home) {
                partyMoved(actions, watches[i].id, calling, loc, nowMs);
                continue;
            }

            // a serving role whose party left tears the call down toward both neighbours (BACA 6.3.1.2.5(7)); the
            //  party's home keeps the call for the new serving RFSS
            LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X left this serving RFSS during the call, segment released, callId = %08X",
                side, watches[i].suid.netId, watches[i].suid.sysId, watches[i].suid.unitId, call.callId);
            releaseBoth(actions, watches[i].id, CallReleaseReason::ROAMED);
        }
    }

    runActions(actions);
}

/* Maps a unit-to-unit voice frame to an established call. */

CallVoiceRoute::E P25RoamingCallService::routeVoice(const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool srcSuid, bool dstSuid,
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
        if (!fromParty(call, ingress, srcId, dstId, toCalled)) {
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
        const bool talkerMoved = sideMoved(call, foundToCalled);
        if (!talkerMoved) {
            call.deadlineMs = nowMs + (((call.roles & roleBit(CallRole::CALLED_HOME)) != 0U) ? ROAM_CALL_HANG_TIME_MS : m_idleTimeoutMs);
        }

        // a party that left the serving RFSS the call used neither talks from it nor hears through it; the home
        //  bridges the new segment only once it is up (BACA 6.5.3.2)
        if (talkerMoved || sideMoved(call, !foundToCalled)) {
            const SegmentKey key(ingress.key(), streamId);
            if (m_voiceWarned.find(key) == m_voiceWarned.end()) {
                LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u unit-to-unit voice while a party moves to a new serving RFSS, dropped, callId = %08X, srcId = %u, dstId = %u, streamId = %u",
                    linkName(ingress), ingress.peerId, call.callId, srcId, dstId, streamId);
            }
            m_voiceWarned[key] = nowMs;
            return CallVoiceRoute::DROP;
        }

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

        P25RoamingService::HomeRecord rec;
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

/* Gets whether an established call carries voice between two Unit IDs that arrives on a link. */

bool P25RoamingCallService::carries(const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& entry : m_calls) {
        bool toCalled = false;
        if (entry.second.state == CONNECTED && fromParty(entry.second, ingress, srcId, dstId, toCalled)) {
            return true;
        }
    }

    return false;
}

/* Gets the number of call records at this FNE. */

size_t P25RoamingCallService::callCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_calls.size();
}

/* Gets the number of established call records at this FNE. */

size_t P25RoamingCallService::connectedCount() const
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

bool P25RoamingCallService::Location::operator==(const Location& other) const
{
    return kind == other.kind && linkKey == other.linkKey && serving == other.serving;
}

/* Compares two colliding setups. */

bool P25RoamingCallService::collisionWins(uint8_t flagsA, uint8_t priorityA, const SUID& callingA, uint8_t flagsB, uint8_t priorityB,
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

/* Builds a message naming a call. */

CallMessage P25RoamingCallService::messageFor(const Call& call, uint8_t subFunc)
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

/* Rebuilds a link from its map key. */

P25RoamingLink P25RoamingCallService::linkOfKey(uint64_t key)
{
    P25RoamingLink link;
    link.peerId = (uint32_t)(key & 0xFFFFFFFFULL);
    link.upstream = (key & 0x100000000ULL) != 0U;
    return link;
}

/* Checks that a message names a call record's call. */

bool P25RoamingCallService::sameCall(const Call& call, const CallMessage& msg)
{
    return call.callId == msg.callId && call.origin == msg.origin && call.calling == msg.calling && call.called == msg.called;
}

/* Checks whether a frame comes from one party of an established call, on the link that party's side uses. */

bool P25RoamingCallService::fromParty(const Call& call, const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool& toCalled)
{
    if (call.prev.link == ingress && call.calling.unitId == srcId && call.called.unitId == dstId) {
        toCalled = true;
        return true;
    }

    if (call.next.link == ingress && call.called.unitId == srcId && call.calling.unitId == dstId) {
        toCalled = false;
        return true;
    }

    return false;
}

/* Checks whether a hop is a link and segment. */

bool P25RoamingCallService::isHop(const Hop& hop, const P25RoamingLink& link, uint32_t segmentId)
{
    return hop.link.valid() && hop.link == link && hop.segmentId == segmentId;
}

/* Gets the hop a record's CALL_SETUP arrived on. */

const P25RoamingCallService::Hop& P25RoamingCallService::inHop(const Call& call)
{
    return call.prev.sent ? call.next : call.prev;
}

/* Gets the hop a record's CALL_SETUP was sent on. */

const P25RoamingCallService::Hop& P25RoamingCallService::outHop(const Call& call)
{
    return call.prev.sent ? call.prev : call.next;
}

/* Checks that a link negotiated unit call control and logs a message dropped on one that did not. */

bool P25RoamingCallService::ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc, bool& ingressFne) const
{
    if (!m_roaming->linkCallControl(ingress, ingressFne)) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u subFunc = $%02X on a link without unit call control, dropped", linkName(ingress),
            ingress.peerId, subFunc);
        return false;
    }

    return true;
}

/* Makes the host-side lookups for a party. */

P25RoamingCallService::PartyView P25RoamingCallService::viewParty(const SUID& suid, uint32_t netId, uint32_t sysId) const
{
    PartyView view;
    view.own = suid.netId == netId && suid.sysId == sysId;
    if (view.own) {
        view.authorized = m_host->isHomeUnitAuthorized(suid.unitId);
        view.known = m_host->isHomeUnitKnown(suid.unitId);
        view.inhibited = m_roaming->isHomeUnitInhibited(suid.unitId);
        view.localPeer = m_host->findLocalUnitPeer(suid.unitId);
        view.profile = m_host->homeUnitProfile(suid.unitId);
    }

    return view;
}

/* Finds where a party is registered. */

P25RoamingCallService::Location P25RoamingCallService::locate(const SUID& suid, const PartyView& view) const
{
    Location loc;
    if (view.own) {
        // a unit served elsewhere has a home location record; one at home has a P25 registration at a host
        P25RoamingService::HomeRecord rec;
        if (m_roaming->homeRecord(suid, rec)) {
            loc.kind = LOC_HOME_RECORD;
            loc.linkKey = rec.link.key();
            loc.serving = rec.serving;
        }
        else if (view.localPeer != 0U) {
            P25RoamingLink link;
            link.peerId = view.localPeer;
            loc.kind = LOC_LOCAL_PEER;
            loc.linkKey = link.key();
        }
        return loc;
    }

    P25RoamingService::ServingRecord rec;
    if (m_roaming->servingRecord(suid, rec)) {
        loc.kind = LOC_SERVING_RECORD;
        loc.linkKey = rec.link.key();
        loc.serving = rec.serving;
    }

    return loc;
}

/* Allocates a segment ID not in use as a next hop on a link. */

uint32_t P25RoamingCallService::allocateSegment(const P25RoamingLink& link)
{
    while (true) {
        m_nextSegmentId++;
        if (m_nextSegmentId == 0U) {
            continue;
        }

        if (m_byOut.find(SegmentKey(link.key(), m_nextSegmentId)) == m_byOut.end()) {
            return m_nextSegmentId;
        }
    }
}

/* Stores a call record and indexes its hops. */

uint64_t P25RoamingCallService::storeCall(const Call& call)
{
    const uint64_t id = ++m_nextRecordId;
    m_calls[id] = call;
    indexHop(id, call.prev);
    indexHop(id, call.next);
    indexHop(id, call.roam);
    return id;
}

/* Removes a call record and its segment index entries. */

void P25RoamingCallService::eraseCall(uint64_t id)
{
    auto it = m_calls.find(id);
    if (it == m_calls.end()) {
        return;
    }

    // a retransmission of the setup that made the record changes nothing once the record is gone: it gets the failure
    //  already sent back (kept by answerFailure()), or nothing when the call ended otherwise
    const Hop& in = inHop(it->second);
    if (in.link.valid() && !in.setup.empty()) {
        uint8_t rspSubFunc = 0U;
        std::vector<uint8_t> rsp;
        if (!m_answers.find(in.link.key(), NET_SUBFUNC::ROAM_CALL_SETUP, in.setup.data(), (uint32_t)in.setup.size(), m_nowMs, rspSubFunc, rsp)) {
            m_answers.store(in.link.key(), NET_SUBFUNC::ROAM_CALL_SETUP, in.setup, 0U, nullptr, 0U, m_nowMs);
        }
    }

    unindexHop(id, it->second.prev);
    unindexHop(id, it->second.next);
    unindexHop(id, it->second.roam);
    m_calls.erase(it);
}

/* Adds a hop to the segment index its sent flag selects. */

void P25RoamingCallService::indexHop(uint64_t id, const Hop& hop)
{
    if (!hop.link.valid()) {
        return;
    }

    (hop.sent ? m_byOut : m_byIn)[SegmentKey(hop.link.key(), hop.segmentId)] = id;
}

/* Removes a hop's segment index entry when it belongs to the record. */

void P25RoamingCallService::unindexHop(uint64_t id, const Hop& hop)
{
    if (!hop.link.valid()) {
        return;
    }

    std::map<SegmentKey, uint64_t>& index = hop.sent ? m_byOut : m_byIn;
    auto it = index.find(SegmentKey(hop.link.key(), hop.segmentId));
    if (it != index.end() && it->second == id) {
        index.erase(it);
    }
}

/* Removes a hop from a record without sending on it. */

void P25RoamingCallService::detachHop(uint64_t id, Hop& hop)
{
    unindexHop(id, hop);
    hop = Hop();
}

/* Checks whether one party of a call has left the serving RFSS the call uses at this FNE. */

bool P25RoamingCallService::sideMoved(const Call& call, bool calling) const
{
    // a pending in-call roaming segment, or a segment the previous serving RFSS already tore down
    if (call.roam.link.valid() && call.roamCalling == calling) {
        return true;
    }

    const Hop& hop = calling ? call.prev : call.next;
    if (!hop.link.valid()) {
        return true;
    }

    // the party's home also sees a new registration before its location check runs
    if ((call.roles & roleBit(calling ? CallRole::CALLING_HOME : CallRole::CALLED_HOME)) == 0U) {
        return false;
    }

    const Location& at = calling ? call.callingAt : call.calledAt;
    P25RoamingService::HomeRecord rec;
    const bool recorded = m_roaming->homeRecord(calling ? call.calling : call.called, rec);
    if (at.kind == LOC_HOME_RECORD) {
        return !recorded || rec.link.key() != at.linkKey || !(rec.serving == at.serving);
    }

    if (at.kind == LOC_LOCAL_PEER) {
        return recorded;
    }

    return false;
}

/* Acts as the party's home on finding it at a new location. */

void P25RoamingCallService::partyMoved(ActionList& actions, uint64_t id, bool calling, const Location& loc, uint64_t nowMs)
{
    Call& call = m_calls[id];
    const SUID& suid = calling ? call.calling : call.called;
    const char* side = calling ? "calling" : "called";

    // a call still being set up is ended (BACA 6.5.3.2(3), 6.5.4)
    if (call.state != CONNECTED) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X moved during call setup, call released, callId = %08X", side,
            suid.netId, suid.sysId, suid.unitId, call.callId);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    // BACA leaves out a party that is no longer registered anywhere, and one that moves again before the first
    //  in-call roaming segment is up; both end the call
    if (loc.kind == LOC_NONE || call.roam.link.valid()) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X %s, call released, callId = %08X", side, suid.netId, suid.sysId,
            suid.unitId, (loc.kind == LOC_NONE) ? "no longer registered" : "moved again during in-call roaming", call.callId);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    // a new serving RFSS that cannot take the segment fails it, and a failed segment ends the call (BACA 6.5.3.2(2),
    //  6.3.1.2.4(2))
    const P25RoamingLink egress = linkOfKey(loc.linkKey);
    bool fne = false;
    if (!m_roaming->linkCallControl(egress, fne)) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X moved behind %s %u without unit call control, call released, callId = %08X",
            side, suid.netId, suid.sysId, suid.unitId, linkName(egress), egress.peerId, call.callId);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    // the home sets up a segment toward the new serving RFSS marked as in-call roaming and carrying its initial
    //  transmitter choice; the previous segment stays until the new one is up (BACA 6.5.3.2(1), 6.5.4)
    call.roam.link = egress;
    call.roam.segmentId = allocateSegment(egress);
    call.roam.sent = true;
    call.roamCalling = calling;
    call.roamDeadlineMs = nowMs + ROAM_CALL_SETUP_TIMEOUT_MS;
    if (calling) {
        call.callingAt = loc;
    }
    else {
        call.calledAt = loc;
    }
    indexHop(id, call.roam);

    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP);
    msg.segmentId = call.roam.segmentId;
    msg.targetRole = calling ? CallRole::CALLING_SERVING : CallRole::CALLED_SERVING;
    msg.flags = (uint8_t)(call.flags | ROAM_CALL_FLAG_IN_CALL_ROAMING);
    msg.priority = call.priority;
    msg.serviceOptions = call.serviceOptions;
    msg.initialTx = call.initialTx;

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s SU $%05X.$%03X.$%06X moved, in-call roaming setup to %s %u, segmentId = %08X, callId = %08X",
        side, suid.netId, suid.sysId, suid.unitId, linkName(egress), egress.peerId, call.roam.segmentId, call.callId);

    // the home originates this setup, so it retransmits it until answered (see clock())
    if (encodeCall(egress, msg, call.roam.setup)) {
        call.roam.resend.start(nowMs, false);
        queueRoamingSend(actions, m_host, egress, msg.subFunc, call.roam.setup.data(), (uint32_t)call.roam.setup.size());
    }
}

/* Handles the new serving RFSS's CALL_RESULT on the home's in-call roaming segment. */

void P25RoamingCallService::handleRoamResult(ActionList& actions, uint64_t id, const CallMessage& msg)
{
    Call& call = m_calls[id];
    call.roam.resend.stop();

    // a failed segment ends the call: the home tears down its other segments (BACA 6.5.3.2(2), 6.3.1.2.4(2)); a
    //  success without RF available is no success (BACA 6.5.3.1(3))
    if (msg.result != CallResult::SUCCESS || (msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, in-call roaming segment failed, result = $%02X, call released, callId = %08X", msg.result,
            call.callId);
        if (msg.result == CallResult::SUCCESS) {
            queueRelease(actions, call, call.roam, call.roamCalling ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED,
                CallReleaseReason::POLICY);
        }
        detachHop(id, call.roam);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    roamComplete(actions, id);
}

/* Completes in-call roaming at the home. */

void P25RoamingCallService::roamComplete(ActionList& actions, uint64_t id)
{
    Call& call = m_calls[id];
    const bool calling = call.roamCalling;
    Hop& side = calling ? call.prev : call.next;

    // the home completes the setup with the new serving RFSS (BACA 6.3.1.3.1(3))
    // kept to answer a retransmission of the new serving RFSS's result
    CallMessage confirm = messageFor(call, NET_SUBFUNC::ROAM_CALL_CONFIRM);
    confirm.segmentId = call.roam.segmentId;
    confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
    if (encodeCall(call.roam.link, confirm, call.roam.answer)) {
        call.roam.answerSubFunc = confirm.subFunc;
        queueRoamingSend(actions, m_host, call.roam.link, confirm.subFunc, call.roam.answer.data(), (uint32_t)call.roam.answer.size());
    }

    // then bridges the new segment in and tears down the one toward the previous serving RFSS (BACA 6.5.3.2)
    if (side.link.valid()) {
        queueRelease(actions, call, side, calling ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED,
            CallReleaseReason::ROAMED);
        unindexHop(id, side);
    }

    side = call.roam;
    call.roam = Hop();

    // the home is also the serving role when the new serving RFSS is one of its own hosts
    bool fne = false;
    m_roaming->linkCallControl(side.link, fne);
    const uint8_t servingRole = roleBit(calling ? CallRole::CALLING_SERVING : CallRole::CALLED_SERVING);
    call.roles = fne ? (uint8_t)(call.roles & ~servingRole) : (uint8_t)(call.roles | servingRole);

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, in-call roaming complete, %s SU now via %s %u, callId = %08X", calling ? "calling" : "called",
        linkName(side.link), side.link.peerId, call.callId);
}

/* Queues a call control message for sending after the lock is released. */

void P25RoamingCallService::queueSend(ActionList& actions, const P25RoamingLink& link, const CallMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (encodeCall(link, msg, bytes)) {
        queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
    }
}

/* Encodes a call control message in the version negotiated on a link. */

bool P25RoamingCallService::encodeCall(const P25RoamingLink& link, const CallMessage& msg, std::vector<uint8_t>& bytes) const
{
    uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
    CallMessage out = msg;
    out.version = m_roaming->linkVersion(link);
    const uint32_t len = P25RoamingCall::encode(out, buffer, MSG_ROAM_CALL_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING CALL, failed to encode subFunc = $%02X, callId = %08X", msg.subFunc, msg.callId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Queues a CALL_RESULT failure toward the calling side of a segment. */

void P25RoamingCallService::queueFailure(ActionList& actions, const P25RoamingLink& link, uint32_t segmentId, const CallMessage& request,
    uint8_t result)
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

    // the hop of a record, or the setup being handled, which has no record
    auto held = m_byIn.find(SegmentKey(link.key(), segmentId));
    auto call = (held != m_byIn.end()) ? m_calls.find(held->second) : m_calls.end();
    if (call != m_calls.end() && isHop(inHop(call->second), link, segmentId)) {
        answerFailure(actions, inHop(call->second), rsp);
        return;
    }

    Hop in;
    in.link = link;
    in.segmentId = segmentId;
    if (link == m_requestLink && segmentId == m_requestSegment) {
        in.setup = m_request;
    }
    answerFailure(actions, in, rsp);
}

/* Sends a failed CALL_RESULT back on the hop a CALL_SETUP arrived on. */

void P25RoamingCallService::answerFailure(ActionList& actions, const Hop& in, const CallMessage& rsp)
{
    std::vector<uint8_t> bytes;
    if (!encodeCall(in.link, rsp, bytes)) {
        return;
    }

    // A retransmission of the setup gets this failure again. After a provisional answer the calling side no longer
    //  retransmits its setup, so the failure itself is retransmitted until a CALL_CONFIRM acknowledges it.
    if (!in.setup.empty()) {
        m_answers.store(in.link.key(), NET_SUBFUNC::ROAM_CALL_SETUP, in.setup, rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs);
    }
    if (in.answerSubFunc == NET_SUBFUNC::ROAM_CALL_PROGRESS) {
        m_acks.add(in.link.key(), rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_FNE_PENDING_TIMEOUT_MS);
    }

    queueRoamingSend(actions, m_host, in.link, rsp.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Sends an answer back on the hop a CALL_SETUP arrived on and keeps it there. */

void P25RoamingCallService::answerHop(ActionList& actions, Hop& in, const CallMessage& msg)
{
    std::vector<uint8_t> bytes;
    if (!encodeCall(in.link, msg, bytes)) {
        return;
    }

    // a provisional answer never replaces the final one
    if (msg.subFunc == NET_SUBFUNC::ROAM_CALL_RESULT || in.answerSubFunc != NET_SUBFUNC::ROAM_CALL_RESULT) {
        in.answerSubFunc = msg.subFunc;
        in.answer = bytes;
    }

    queueRoamingSend(actions, m_host, in.link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues a CALL_RELEASE on a hop of a call. */

void P25RoamingCallService::queueRelease(ActionList& actions, const Call& call, const Hop& hop, uint8_t direction, uint8_t reason)
{
    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_RELEASE);
    msg.segmentId = hop.segmentId;
    msg.direction = direction;
    msg.reason = reason;

    std::vector<uint8_t> bytes;
    if (!encodeCall(hop.link, msg, bytes)) {
        return;
    }

    // a release is retransmitted until its CALL_RELEASE_ACK arrives, within the FNE transaction time (BACA 6.4.4.1.1)
    m_acks.add(hop.link.key(), msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_FNE_PENDING_TIMEOUT_MS);
    queueRoamingSend(actions, m_host, hop.link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Releases a call record toward both of its hops and removes it. */

void P25RoamingCallService::releaseBoth(ActionList& actions, uint64_t id, uint8_t reason)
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

    // a pending in-call roaming segment is still being set up, so it is cancelled
    if (it->second.roam.link.valid()) {
        queueRelease(actions, it->second, it->second.roam, it->second.roamCalling ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED,
            CallReleaseReason::CANCEL);
    }

    eraseCall(id);
}

/* Fails a call record during setup. */

void P25RoamingCallService::failCall(ActionList& actions, uint64_t id, uint8_t result)
{
    auto it = m_calls.find(id);
    if (it == m_calls.end()) {
        return;
    }

    const Call& call = it->second;
    const Hop& in = inHop(call);
    const Hop& out = outHop(call);
    queueFailure(actions, in.link, in.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_RESULT), result);
    if (out.link.valid()) {
        queueRelease(actions, call, out, (&out == &call.next) ? CallReleaseDir::TOWARD_CALLED : CallReleaseDir::TOWARD_CALLING,
            CallReleaseReason::CANCEL);
    }

    eraseCall(id);
}

/* Handles a CALL_SETUP. */

void P25RoamingCallService::handleSetup(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne, const CallMessage& msg,
    const PartyView& calling, const PartyView& called, uint64_t nowMs)
{
    // a setup on a segment already open is a retransmission, answered without changing anything
    auto open = m_byIn.find(SegmentKey(ingress.key(), msg.segmentId));
    if (open != m_byIn.end()) {
        repeatedSetup(actions, ingress, open->second, msg);
        return;
    }

    // a host asks only for its calling serving role, and only an FNE asks for the others; an in-call roaming segment
    //  comes from a home toward a new serving RFSS only (an RFSS asked to take a role it is not configured for fails
    //  the request, BACA 3.5.15; in-call roaming, BACA 6.5.3.1 and 6.5.4)
    const bool inCallRoaming = (msg.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U;
    bool roleAllowed = false;
    if (!ingressFne) {
        roleAllowed = msg.targetRole == CallRole::CALLING_SERVING && !inCallRoaming;
    }
    else if (inCallRoaming) {
        roleAllowed = msg.targetRole == CallRole::CALLING_SERVING || msg.targetRole == CallRole::CALLED_SERVING;
    }
    else {
        roleAllowed = msg.targetRole != CallRole::CALLING_SERVING;
    }

    if (!roleAllowed) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u role %u%s not taken from this link, callId = %08X", linkName(ingress), ingress.peerId,
            msg.targetRole, inCallRoaming ? " (in-call roaming)" : "", msg.callId);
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

    // the origin with the call ID is the call's key, so a host names the RFSS it logged in as, refused as above otherwise
    if (!ingressFne && !m_roaming->admitRfssClaim(actions, ingress, msg.subFunc, msg.origin)) {
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // An FNE sends a setup on behalf of one system: the calling serving RFSS (the origin) toward the calling home, the
    //  calling home toward the called home, a home toward the serving RFSS of its own SU. That system must be the one
    //  the link presented at login or one configured behind it; the setup is refused as a foreign origin from a host is,
    //  before the collision rule or any record changes anything.
    if (ingressFne) {
        uint32_t speakerNetId = msg.origin.netId, speakerSysId = msg.origin.sysId;
        if (msg.targetRole == CallRole::CALLED_HOME || (inCallRoaming && msg.targetRole == CallRole::CALLING_SERVING)) {
            speakerNetId = msg.calling.netId;
            speakerSysId = msg.calling.sysId;
        }
        else if (msg.targetRole == CallRole::CALLED_SERVING) {
            speakerNetId = msg.called.netId;
            speakerSysId = msg.called.sysId;
        }

        if (!m_roaming->admitLinkClaim(actions, ingress, msg.subFunc, speakerNetId, speakerSysId)) {
            queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
            return;
        }
    }

    // an in-call roaming segment moves a call already set up, so it never collides with a new one
    if (!inCallRoaming && !resolveCollision(actions, ingress, msg)) {
        return;
    }

    // the hop count bounds a setup that a misconfigured system table would loop
    const uint8_t hops = ingressFne ? (uint8_t)((msg.hopCount > 0U) ? (msg.hopCount - 1U) : 0U) : ROAM_DEFAULT_HOP_COUNT;

    if (inCallRoaming && msg.targetRole == CallRole::CALLING_SERVING) {
        handleRoamingCallingSetup(actions, ingress, msg, calling, hops, nowMs);
        return;
    }

    Call call;
    call.callId = msg.callId;
    call.origin = msg.origin;
    call.calling = msg.calling;
    call.called = msg.called;
    call.prev.link = ingress;
    call.prev.segmentId = msg.segmentId;
    call.prev.setup = m_request;
    call.flags = msg.flags;
    call.priority = msg.priority;
    call.serviceOptions = msg.serviceOptions;
    call.initialTx = msg.initialTx;

    uint8_t role = msg.targetRole;
    P25RoamingLink calledHost;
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

            P25RoamingLink egress;
            if (!m_roaming->systemLink(msg.calling.netId, msg.calling.sysId, egress)) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                return;
            }

            forwardSetup(actions, call, egress, CallRole::CALLING_HOME, hops, false, nowMs);
            return;
        }

        case CallRole::CALLING_HOME:
        {
            // not ours: transit toward the calling SU's home
            if (!calling.own) {
                P25RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(msg.calling.netId, msg.calling.sysId, egress) || egress == ingress) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                    return;
                }

                forwardSetup(actions, call, egress, CallRole::CALLING_HOME, hops, false, nowMs);
                return;
            }

            // calling home checks, in BACA 6.5.2.2 order; radio inhibited is a unit recorded after an inhibit command, a
            //  RID ACL entry that is disabled is a known unit not authorized to call, and the media resource check has no
            //  source at the FNE and never fails
            const Location loc = locate(msg.calling, calling);
            const bool registered = ((call.roles & roleBit(CallRole::CALLING_SERVING)) != 0U) ||
                (loc.kind == LOC_HOME_RECORD && loc.linkKey == ingress.key() && loc.serving == msg.origin);
            if (!registered) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_NOT_REG);
                return;
            }

            if (calling.inhibited) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_INHIBITED);
                return;
            }

            P25RoamingLink calledHome;
            if (!called.own && (hops == 0U || !m_roaming->systemLink(msg.called.netId, msg.called.sysId, calledHome))) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_HOME_UNKNOWN);
                return;
            }

            if (!calling.known) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLING_SU_UNKNOWN);
                return;
            }

            if (!calling.authorized || (calling.profile.unitCall & RoamUnitCall::INITIATE) == 0U) {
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

            forwardSetup(actions, call, calledHome, CallRole::CALLED_HOME, hops, false, nowMs);
            return;
        }

        case CallRole::CALLED_HOME:
        {
            // not ours: transit toward the called SU's home
            if (!called.own) {
                P25RoamingLink egress;
                if (hops == 0U || !m_roaming->systemLink(msg.called.netId, msg.called.sysId, egress) || egress == ingress) {
                    queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_HOME_UNKNOWN);
                    return;
                }

                forwardSetup(actions, call, egress, CallRole::CALLED_HOME, hops, false, nowMs);
                return;
            }

            // called home checks, in BACA 6.5.2.3 order; the location comes from this home's own records only, radio
            //  inhibited is a unit recorded after an inhibit command, and a RID ACL entry that is disabled is a known
            //  unit not authorized to receive the call
            const Location loc = locate(msg.called, called);
            if (loc.kind != LOC_HOME_RECORD && loc.kind != LOC_LOCAL_PEER) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_NOT_REG);
                return;
            }

            if (called.inhibited) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_INHIBITED);
                return;
            }

            if ((called.known && !called.authorized) || (called.profile.unitCall & RoamUnitCall::RECEIVE) == 0U) {
                queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_CALLED_SU_NOT_AUTHOR);
                return;
            }

            if (!called.known) {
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
                P25RoamingService::HomeRecord rec;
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

                    forwardSetup(actions, call, rec.link, CallRole::CALLED_SERVING, hops, false, nowMs);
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
                P25RoamingService::ServingRecord rec;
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

                    forwardSetup(actions, call, rec.link, CallRole::CALLED_SERVING, hops, false, nowMs);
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
            forwardSetup(actions, call, calledHost, CallRole::CALLED_SERVING, ROAM_DEFAULT_HOP_COUNT, false, nowMs);
            return;
        }

        default:
            queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
            return;
        }
    }
}

/* Applies the collision rule to an arriving CALL_SETUP. */

bool P25RoamingCallService::resolveCollision(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg)
{
    std::vector<uint64_t> losers;
    for (const auto& entry : m_calls) {
        const Call& call = entry.second;
        if (call.state != SETUP || (call.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U || !(call.calling == msg.called) ||
            !(call.called == msg.calling)) {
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

/* Handles an in-call roaming CALL_SETUP asking for the calling serving role. */

void P25RoamingCallService::handleRoamingCallingSetup(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg,
    const PartyView& calling, uint8_t hops, uint64_t nowMs)
{
    // the calling home sets up the segment toward the new calling serving RFSS, which must have registered the calling
    //  SU with it (BACA 6.5.4, applying 6.5.3.1 with calling and called transposed); Table 47 has no transposed code,
    //  so the called serving code answers
    P25RoamingService::ServingRecord rec;
    if (calling.own || !m_roaming->servingRecord(msg.calling, rec)) {
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        return;
    }

    bool fne = false;
    if (!m_roaming->linkCallControl(rec.link, fne)) {
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    // the served-roamer record of a transit FNE points on toward the serving FNE
    if (fne && (hops == 0U || rec.link == ingress)) {
        queueFailure(actions, ingress, msg.segmentId, msg, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        return;
    }

    Call call;
    call.callId = msg.callId;
    call.origin = msg.origin;
    call.calling = msg.calling;
    call.called = msg.called;
    call.next.link = ingress;
    call.next.segmentId = msg.segmentId;
    call.next.setup = m_request;
    call.flags = msg.flags;
    call.priority = msg.priority;
    call.serviceOptions = msg.serviceOptions;
    call.initialTx = msg.initialTx;
    if (!fne) {
        call.roles |= roleBit(CallRole::CALLING_SERVING);
        call.watchCalling = true;
        call.callingAt = locate(msg.calling, calling);
    }

    forwardSetup(actions, call, rec.link, CallRole::CALLING_SERVING, fne ? hops : ROAM_DEFAULT_HOP_COUNT, true, nowMs);
}

/* Sends a call's CALL_SETUP on a link and stores the record. */

void P25RoamingCallService::forwardSetup(ActionList& actions, Call& call, const P25RoamingLink& egress, uint8_t targetRole, uint8_t hopCount,
    bool towardCalling, uint64_t nowMs)
{
    const Hop& in = towardCalling ? call.next : call.prev;
    bool fne = false;
    if (!m_roaming->linkCallControl(egress, fne)) {
        // the neighbour cannot take the procedure
        queueFailure(actions, in.link, in.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP), CallResult::GEN_PROC_UNSUPPORTED);
        return;
    }

    Hop& out = towardCalling ? call.prev : call.next;
    out.link = egress;
    out.segmentId = allocateSegment(egress);
    out.sent = true;
    call.state = SETUP;
    call.deadlineMs = nowMs + ROAM_CALL_SETUP_TIMEOUT_MS;

    CallMessage msg = messageFor(call, NET_SUBFUNC::ROAM_CALL_SETUP);
    msg.hopCount = hopCount;
    msg.segmentId = out.segmentId;
    msg.targetRole = targetRole;
    msg.flags = call.flags;
    msg.priority = call.priority;
    msg.serviceOptions = call.serviceOptions;
    msg.initialTx = call.initialTx;

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, setup, roles = $%02X, %s %u -> %s %u, target = %u, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
        call.roles, linkName(in.link), in.link.peerId, linkName(egress), egress.peerId, targetRole, call.callId,
        call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId, call.called.unitId);

    // kept to forward a retransmission of the setup that arrives before the answer
    const bool encoded = encodeCall(egress, msg, out.setup);
    storeCall(call);
    if (encoded) {
        queueRoamingSend(actions, m_host, egress, msg.subFunc, out.setup.data(), (uint32_t)out.setup.size());
    }
}

/* Answers a retransmitted CALL_SETUP on a segment this FNE holds. */

void P25RoamingCallService::repeatedSetup(ActionList& actions, const P25RoamingLink& ingress, uint64_t id, const CallMessage& msg)
{
    Call& call = m_calls[id];
    const Hop& in = inHop(call);
    const Hop& out = outHop(call);

    // another setup reusing the segment is not a retransmission
    if (!isHop(in, ingress, msg.segmentId) || in.setup != m_request) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u repeated setup, segmentId = %08X, callId = %08X, ignored", linkName(ingress),
            ingress.peerId, msg.segmentId, msg.callId);
        return;
    }

    // the answer last sent back is sent again (the most recent provisional one, or the success); while none has come
    //  the setup goes on along the route it took, unchanged
    if (!in.answer.empty()) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u retransmitted setup, segmentId = %08X, callId = %08X, answered again", linkName(ingress),
            ingress.peerId, msg.segmentId, msg.callId);
        queueRoamingSend(actions, m_host, ingress, in.answerSubFunc, in.answer.data(), (uint32_t)in.answer.size());
    }
    else if (call.state == SETUP && out.link.valid() && !out.setup.empty()) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u retransmitted setup, segmentId = %08X, callId = %08X, sent again to %s %u", linkName(ingress),
            ingress.peerId, msg.segmentId, msg.callId, linkName(out.link), out.link.peerId);
        queueRoamingSend(actions, m_host, out.link, NET_SUBFUNC::ROAM_CALL_SETUP, out.setup.data(), (uint32_t)out.setup.size());
    }
}

/* Handles a CALL_PROGRESS. */

void P25RoamingCallService::handleProgress(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    uint64_t id = 0U;
    if (!findCall(m_byOut, ingress, msg, id)) {
        return;
    }

    // a home ignores progress on an in-call roaming segment (BACA 6.3.1.2.1(2), 6.3.1.2.2(2)), though as an answer it
    //  ends the retransmission of the setup
    Call& call = m_calls[id];
    if (isHop(call.roam, ingress, msg.segmentId)) {
        call.roam.resend.stop();
        return;
    }

    if (call.state != SETUP) {
        return;
    }

    // each provisional answer restarts the setup timer
    call.deadlineMs = nowMs + ROAM_CALL_SETUP_TIMEOUT_MS;

    Hop& in = call.prev.sent ? call.next : call.prev;
    CallMessage fwd = msg;
    fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
    fwd.segmentId = in.segmentId;
    answerHop(actions, in, fwd);
}

/* Handles a CALL_RESULT. */

void P25RoamingCallService::handleResult(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    uint64_t id = 0U;
    if (!findCall(m_byOut, ingress, msg, id)) {
        return;
    }

    Call& call = m_calls[id];
    if (isHop(call.roam, ingress, msg.segmentId)) {
        handleRoamResult(actions, id, msg);
        return;
    }

    if (call.state != SETUP) {
        repeatedResult(actions, ingress, id, msg);
        return;
    }

    // the answer travels back toward the hop the setup came from: the calling side, or the called side for an in-call
    //  roaming segment toward a new calling serving RFSS
    const Hop in = inHop(call);
    const Hop out = outHop(call);

    // failures travel back unchanged (BACA 6.5.2.2(13), 6.5.2.3(14))
    if (msg.result != CallResult::SUCCESS) {
        CallMessage fwd = msg;
        fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
        fwd.segmentId = in.segmentId;
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u result = $%02X relayed, callId = %08X", linkName(ingress), ingress.peerId, msg.result,
            msg.callId);
        answerFailure(actions, in, fwd);
        eraseCall(id);
        return;
    }

    // a success always means RF is ready at the called serving (BACA 6.5.2.4) or the new serving (BACA 6.5.3.1(3))
    if ((msg.flags & ROAM_CALL_FLAG_RF_AVAILABLE) == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u success without RF available, callId = %08X", linkName(ingress), ingress.peerId,
            msg.callId);
        queueFailure(actions, in.link, in.segmentId, msg, CallResult::VCE_NO_RF);
        queueRelease(actions, call, out, call.prev.sent ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED,
            CallReleaseReason::POLICY);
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
    fwd.segmentId = in.segmentId;
    answerHop(actions, call.prev.sent ? call.next : call.prev, fwd);
}

/* Answers a retransmitted successful CALL_RESULT on a segment this FNE sent the setup on. */

void P25RoamingCallService::repeatedResult(ActionList& actions, const P25RoamingLink& ingress, uint64_t id, const CallMessage& msg)
{
    // the called side retransmits a success until it is confirmed: the confirmation already sent there is sent again,
    //  and while none has come the success goes on toward the calling side unchanged
    const Call& call = m_calls[id];
    if (msg.result != CallResult::SUCCESS) {
        return;
    }

    const Hop& hop = (call.prev.sent && isHop(call.prev, ingress, msg.segmentId)) ? call.prev : call.next;
    const Hop& in = inHop(call);
    if (!hop.sent || !isHop(hop, ingress, msg.segmentId)) {
        return;
    }

    if (!hop.answer.empty()) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u retransmitted result, callId = %08X, confirmed again", linkName(ingress), ingress.peerId,
            msg.callId);
        queueRoamingSend(actions, m_host, ingress, hop.answerSubFunc, hop.answer.data(), (uint32_t)hop.answer.size());
    }
    else if (call.state == AWAIT_CONFIRM && &hop == &outHop(call) && in.answerSubFunc == NET_SUBFUNC::ROAM_CALL_RESULT) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u retransmitted result, callId = %08X, relayed again", linkName(ingress), ingress.peerId,
            msg.callId);
        queueRoamingSend(actions, m_host, in.link, in.answerSubFunc, in.answer.data(), (uint32_t)in.answer.size());
    }
}

/* Handles a CALL_CONFIRM. */

void P25RoamingCallService::handleConfirm(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg, uint64_t nowMs)
{
    // the confirmation follows the setup: it arrives on the hop the setup came from
    uint64_t id = 0U;
    if (!findCall(m_byIn, ingress, msg, id) || m_calls[id].state != AWAIT_CONFIRM) {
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
    call.deadlineMs = nowMs + (((call.roles & roleBit(CallRole::CALLED_HOME)) != 0U) ? ROAM_CALL_HANG_TIME_MS : m_idleTimeoutMs);

    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, call established, roles = $%02X, callId = %08X, calling = $%05X.$%03X.$%06X, called = $%05X.$%03X.$%06X",
        call.roles, call.callId, call.calling.netId, call.calling.sysId, call.calling.unitId, call.called.netId, call.called.sysId,
        call.called.unitId);

    // kept to answer a retransmission of the success from the called side
    Hop& out = call.prev.sent ? call.prev : call.next;
    CallMessage fwd = msg;
    fwd.hopCount = ROAM_DEFAULT_HOP_COUNT;
    fwd.segmentId = out.segmentId;
    if (encodeCall(out.link, fwd, out.answer)) {
        out.answerSubFunc = fwd.subFunc;
        queueRoamingSend(actions, m_host, out.link, fwd.subFunc, out.answer.data(), (uint32_t)out.answer.size());
    }
}

/* Handles a CALL_RELEASE. */

void P25RoamingCallService::handleRelease(ActionList& actions, const P25RoamingLink& ingress, const CallMessage& msg, const PartyView& calling,
    const PartyView& called, uint64_t nowMs)
{
    const bool towardCalled = msg.direction == CallReleaseDir::TOWARD_CALLED;
    uint64_t id = 0U;
    uint8_t position = HOP_PREV;
    if (!findReleased(ingress, msg, id, position)) {
        return;
    }

    Call& call = m_calls[id];
    LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, %s %u release, reason = %u, callId = %08X", linkName(ingress), ingress.peerId, msg.reason,
        msg.callId);

    // the new serving RFSS refused or ended the in-call roaming segment: a failed segment ends the call (BACA
    //  6.5.3.2(2), 6.3.1.2.4(2))
    if (position == HOP_ROAM) {
        detachHop(id, call.roam);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    // at the party's home, the segment toward a serving RFSS the party has left is torn down by that serving RFSS
    //  (BACA 6.3.1.2.5(7)); the call stays for the new serving RFSS (BACA 6.5.3.2, 6.5.4)
    const bool fromCalling = towardCalled;
    if ((call.roles & roleBit(fromCalling ? CallRole::CALLING_HOME : CallRole::CALLED_HOME)) != 0U) {
        const bool pending = call.roam.link.valid() && call.roamCalling == fromCalling;
        const Location loc = locate(fromCalling ? call.calling : call.called, fromCalling ? calling : called);
        if (pending || !(loc == (fromCalling ? call.callingAt : call.calledAt))) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING CALL, previous serving segment of the %s SU torn down, callId = %08X",
                fromCalling ? "calling" : "called", call.callId);
            detachHop(id, fromCalling ? call.prev : call.next);
            if (!pending) {
                partyMoved(actions, id, fromCalling, loc, nowMs);
            }
            return;
        }
    }

    // a release (or a cancel during setup) travels hop by hop along the chain (BACA 6.5.5 - 6.5.8)
    const Hop& out = towardCalled ? call.next : call.prev;
    if (out.link.valid()) {
        queueRelease(actions, call, out, msg.direction, msg.reason);
    }
    if (call.roam.link.valid()) {
        queueRelease(actions, call, call.roam, call.roamCalling ? CallReleaseDir::TOWARD_CALLING : CallReleaseDir::TOWARD_CALLED,
            CallReleaseReason::CANCEL);
    }
    eraseCall(id);
}

/* Finds the record and hop a CALL_RELEASE arrived on. */

bool P25RoamingCallService::findReleased(const P25RoamingLink& ingress, const CallMessage& msg, uint64_t& id, uint8_t& position) const
{
    const bool towardCalled = msg.direction == CallReleaseDir::TOWARD_CALLED;
    const SegmentKey key(ingress.key(), msg.segmentId);
    bool keyed = false;

    // the segment key alone may name a segment in each index (one chosen by each end), so the call and the hop's
    //  position decide
    const std::map<SegmentKey, uint64_t>* indexes[2U] = { &m_byIn, &m_byOut };
    for (uint32_t i = 0U; i < 2U; i++) {
        auto it = indexes[i]->find(key);
        if (it == indexes[i]->end()) {
            continue;
        }

        keyed = true;
        auto call = m_calls.find(it->second);
        if (call == m_calls.end() || !sameCall(call->second, msg)) {
            continue;
        }

        const bool sent = (i == 1U);
        const Call& c = call->second;
        if (sent && isHop(c.roam, ingress, msg.segmentId) && towardCalled == c.roamCalling) {
            id = it->second;
            position = HOP_ROAM;
            return true;
        }

        const Hop& hop = towardCalled ? c.prev : c.next;
        if (isHop(hop, ingress, msg.segmentId) && hop.sent == sent) {
            id = it->second;
            position = towardCalled ? HOP_PREV : HOP_NEXT;
            return true;
        }
    }

    if (keyed) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u release does not match the call on segmentId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.segmentId);
    }

    return false;
}

/* Handles a general response rejecting a CALL_SETUP this FNE sent. */

void P25RoamingCallService::handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc)
{
    auto it = m_byOut.find(SegmentKey(ingress.key(), segmentId));
    if (it == m_byOut.end()) {
        return;
    }

    const uint64_t id = it->second;
    Call& call = m_calls[id];
    LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u rejected subFunc = $%02X, callId = %08X", linkName(ingress), ingress.peerId,
        rejectedSubFunc, call.callId);

    // a new serving RFSS that does not take the in-call roaming segment fails it, which ends the call (BACA
    //  6.3.1.2.4(2))
    if (isHop(call.roam, ingress, segmentId)) {
        detachHop(id, call.roam);
        releaseBoth(actions, id, CallReleaseReason::ROAMED);
        return;
    }

    // the neighbour does not take the procedure: the setup fails back; an established call is released
    if (rejectedSubFunc == NET_SUBFUNC::ROAM_CALL_SETUP && call.state == SETUP) {
        const Hop& in = inHop(call);
        queueFailure(actions, in.link, in.segmentId, messageFor(call, NET_SUBFUNC::ROAM_CALL_RESULT), CallResult::GEN_PROC_UNSUPPORTED);
        eraseCall(id);
        return;
    }

    detachHop(id, isHop(call.prev, ingress, segmentId) ? call.prev : call.next);
    releaseBoth(actions, id, CallReleaseReason::POLICY);
}

/* Finds a record by segment and checks the message names the same call. */

bool P25RoamingCallService::findCall(const std::map<SegmentKey, uint64_t>& index, const P25RoamingLink& ingress, const CallMessage& msg,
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

    if (!sameCall(call->second, msg)) {
        LogWarning(LOG_MASTER, "P25 ROAMING CALL, %s %u subFunc = $%02X does not match the call on segmentId = %08X, dropped", linkName(ingress),
            ingress.peerId, msg.subFunc, msg.segmentId);
        return false;
    }

    id = it->second;
    return true;
}
