// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/network/P25RoamingGroupCallService.h"
#include "common/network/RTPFNEHeader.h"
#include "common/Log.h"

using namespace network;
using namespace network::roaming;

#include <algorithm>
#include <cassert>
#include <set>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

/** @brief Lifetime of a per-stream voice drop warning or host denial entry, in milliseconds. */
const uint64_t GRP_VOICE_NOTE_LIFETIME_MS = 5000U;
/** @brief Time a granted or announced talk spurt may wait for its first voice frame, in milliseconds (DVM; a host's
 *  grant request is answered before its radio keys, so TFirstPacketTime does not fit). */
const uint64_t GRP_FIRST_VOICE_TIMEOUT_MS = 5000U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the P25RoamingGroupCallService class. */

P25RoamingGroupCallService::P25RoamingGroupCallService(P25RoamingService* roaming, P25RoamingServiceHost* host, P25RoamingGroupCallHost* callHost) :
    m_roaming(roaming),
    m_host(host),
    m_callHost(callHost),
    m_mutex(),
    m_homeCalls(),
    m_serving(),
    m_transit(),
    m_nextId(0U),
    m_voiceWarned(),
    m_denied(),
    m_answers(ROAM_FNE_ANSWER_CACHE_MAX),
    m_acks(ROAM_FNE_ANSWER_CACHE_MAX),
    m_hostRf(),
    m_received(),
    m_receivedSubFunc(0U),
    m_nowMs(0U),
    m_idleTimeoutMs(ROAM_GRP_CALL_IDLE_TIMEOUT_MS)
{
    assert(roaming != nullptr);
    assert(host != nullptr);
    assert(callHost != nullptr);
}

/* Processes one group call message received on a link. */

void P25RoamingGroupCallService::process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs)
{
    // the site host messages of the confirmed group call procedures run between a host and its own FNE only
    if (P25RoamingGroupCall::isHostSubFunc(subFunc)) {
        processHost(ingress, subFunc, data, length);
        return;
    }

    // group call control runs only between FNEs of different systems that negotiated call control
    if (!ingressCapable(ingress, subFunc)) {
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
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u unsupported version = %u, subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc);
            m_host->sendRoaming(ingress, NET_SUBFUNC::ROAM_GEN_RSP, buffer, len);
        }
        else {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u unsupported version = %u, subFunc = $%02X, len = %u, dropped",
                linkName(ingress), ingress.peerId, (uint32_t)data[0U], subFunc, length);
        }
        return;
    }

    // a general response rejecting one of our group call requests
    if (subFunc == NET_SUBFUNC::ROAM_GEN_RSP) {
        RoamingMessage gen;
        if (P25Roaming::decode(subFunc, data, length, gen) != RoamDecode::OK) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u malformed general response, dropped", linkName(ingress), ingress.peerId);
            return;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);

            // the link may have gone down since it was checked; nothing is changed for a link already cleared
            if (!ingressCapable(ingress, subFunc)) {
                return;
            }

            handleRejected(actions, ingress, gen.txnId, gen.rejectedSubFunc, nowMs);
        }

        runActions(actions);
        return;
    }

    // an unassigned sub-function in the group call range: requests are answered as unsupported
    if (P25RoamingGroupCall::messageLength(subFunc) == 0U) {
        if (P25Roaming::isRequest(subFunc) && data != nullptr && length >= ROAM_HEADER_LEN) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u unsupported request subFunc = $%02X, answered GEN_PROC_UNSUPPORTED",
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
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u unknown response subFunc = $%02X, dropped", linkName(ingress),
                ingress.peerId, subFunc);
        }
        return;
    }

    GroupCallMessage msg;
    const RoamDecode::E status = P25RoamingGroupCall::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
            ingress.peerId, subFunc, length, status);
        return;
    }

    // an acknowledgement stops the retransmission of the release whose octets it repeats, and only from the link the
    //  release was sent on (BACA 6.4.4.1.2)
    if (subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (ingressCapable(ingress, subFunc)) {
            m_acks.acknowledge(ingress.key(), NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, data, length, ROAM_ACK_MATCH_FIRST, length);
        }
        return;
    }

    // a modification is acknowledged the same way
    if (subFunc == NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (ingressCapable(ingress, subFunc)) {
            m_acks.acknowledge(ingress.key(), NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, data, length, ROAM_ACK_MATCH_FIRST, length);
        }
        return;
    }

    const RfssIdentity own = ownRfss(netId, sysId);

    // registration and group lookups reach into the mobility service and the FNE tables, so they are made before
    //  the lock is taken; the link may go down meanwhile, so it is checked again under the lock and nothing is
    //  created for a link already cleared
    if (msg.sgid.netId == netId && msg.sgid.sysId == sysId) {
        GroupServiceProfile profile;
        const bool known = m_host->findHomeGroup(msg.sgid.groupId, profile) && profile.valid();
        const std::vector<P25RoamingService::GroupHomeRecord> registered = m_roaming->groupServingLinks(msg.sgid);
        const std::vector<uint32_t> homeSites = (known && profile.ccSetupTime != 0U) ? m_callHost->groupHomeSites(msg.sgid.groupId) :
            std::vector<uint32_t>();

        std::lock_guard<std::mutex> lock(m_mutex);
        if (!ingressCapable(ingress, subFunc)) {
            return;
        }

        m_nowMs = nowMs;
        m_received.assign(data, data + length);
        m_receivedSubFunc = subFunc;
        if (!answeredBefore(actions, ingress, subFunc)) {
            handleHome(actions, ingress, msg, known, profile, registered, homeSites, nowMs);
            acknowledgeHop(actions, ingress);

            // a confirmed call may start once the message changed its RF resources or held requests
            auto call = m_homeCalls.find(msg.sgid.pack());
            if (known && call != m_homeCalls.end()) {
                homeConfirmCheck(actions, call->second, profile, homeSites, nowMs);
            }
        }
        m_received.clear();
    }
    else if (msg.serving == own) {
        // the group home invites on the link its successful answer to this FNE's registration came back on; an
        //  invitation on any other link is answered as for a group not known here
        P25RoamingService::GroupServingRecord reg;
        const bool interest = m_roaming->groupRegistration(msg.sgid, reg) && reg.homeLink == ingress;

        std::lock_guard<std::mutex> lock(m_mutex);
        if (!ingressCapable(ingress, subFunc)) {
            return;
        }

        m_nowMs = nowMs;
        m_received.assign(data, data + length);
        m_receivedSubFunc = subFunc;
        if (!answeredBefore(actions, ingress, subFunc)) {
            handleServing(actions, ingress, msg, interest, reg, nowMs);
            acknowledgeHop(actions, ingress);
        }
        m_received.clear();
    }
    else {
        P25RoamingLink homeLink, servingLink;
        const bool hasHome = m_roaming->systemLink(msg.sgid.netId, msg.sgid.sysId, homeLink);
        bool hasServing = false;
        for (const P25RoamingService::GroupTransitRecord& rec : m_roaming->groupTransitRecords()) {
            if (rec.sgid == msg.sgid && rec.serving == msg.serving) {
                servingLink = rec.link;
                hasServing = true;
                break;
            }
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        if (!ingressCapable(ingress, subFunc)) {
            return;
        }

        m_nowMs = nowMs;
        m_received.assign(data, data + length);
        m_receivedSubFunc = subFunc;
        if (!answeredBefore(actions, ingress, subFunc)) {
            handleTransit(actions, ingress, msg, homeLink, hasHome, servingLink, hasServing, nowMs);
            acknowledgeHop(actions, ingress);
        }
        m_received.clear();
    }

    runActions(actions);
}

/* Sets the idle time of a serving or transit segment. */

void P25RoamingGroupCallService::setIdleTimeout(uint32_t ms)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_idleTimeoutMs = std::max(ms, ROAM_GRP_CALL_IDLE_TIMEOUT_MS);
}

/* Ends every segment that used a link that went down. */

void P25RoamingGroupCallService::linkDown(const P25RoamingLink& link)
{
    uint32_t netId = 0U, sysId = 0U;
    m_roaming->identity(netId, sysId);
    const RfssIdentity own = ownRfss(netId, sysId);

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& entry : m_homeCalls) {
            HomeCall& call = entry.second;
            std::vector<uint64_t> lost;
            for (const auto& seg : call.segments) {
                if (seg.second.link == link) {
                    lost.push_back(seg.first);
                }
            }

            for (uint64_t key : lost) {
                homeDropSegment(actions, call, key, false, GroupReleaseReason::LINK_DOWN);
            }

            // a site of the home holding the floor, or holding a request of a confirmed call, went away
            if (!link.upstream) {
                if (call.floorBusy && call.floorLocal && call.floorPeerId == link.peerId) {
                    homeEndFloor(actions, call);
                }

                const uint32_t peerId = link.peerId;
                homeDropWaiters(call, [peerId](const ConfirmWaiter& w) { return w.local && w.peerId == peerId; });
            }
        }

        for (auto it = m_serving.begin(); it != m_serving.end();) {
            ServingSegment& seg = it->second;
            if (seg.link == link) {
                LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, link toward the group home lost, segment ended, sgid = $%05X.$%03X.$%04X",
                    seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId);
                servingEndRequest(actions, seg, true, 0U);
                it = m_serving.erase(it);
                continue;
            }

            // the host of the local talker went away; its talk spurt ends at the group home
            if (seg.request.active && !link.upstream && seg.request.peerId == link.peerId) {
                if (seg.request.sent && seg.state == ESTABLISHED) {
                    GroupCallMessage end = buildServing(seg, own, NET_SUBFUNC::ROAM_GRP_PTT_END);
                    end.talker = seg.request.talker;
                    end.streamId = seg.request.streamId;
                    queueSend(actions, seg.link, end);
                }
                seg.request = LocalRequest();
            }
            ++it;
        }

        for (auto it = m_transit.begin(); it != m_transit.end();) {
            TransitSegment& seg = it->second;
            if (seg.towardHome == link || seg.towardServing == link) {
                GroupCallMessage rel;
                rel.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RELEASE;
                rel.segmentId = seg.segmentId;
                rel.callId = seg.callId;
                rel.sgid = seg.sgid;
                rel.serving = seg.serving;
                rel.scope = GroupReleaseScope::SEGMENT;
                rel.reason = GroupReleaseReason::LINK_DOWN;
                queueRelease(actions, (seg.towardHome == link) ? seg.towardServing : seg.towardHome, rel);
                it = m_transit.erase(it);
                continue;
            }
            ++it;
        }

        // a site host that logs in again reports its RF resource state again
        if (!link.upstream) {
            m_hostRf.erase(link.peerId);
        }

        m_answers.eraseLink(link.key());
        m_acks.eraseLink(link.key());
    }

    runActions(actions);
}

/* Runs the timers. */

void P25RoamingGroupCallService::clock(uint64_t nowMs)
{
    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return;
    }

    // collect the groups under the lock, then make the mobility and group lookups without it
    std::vector<SGID> homeGroups, servingGroups;
    std::set<uint64_t> confirmPending;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& entry : m_homeCalls) {
            homeGroups.push_back(entry.second.sgid);
            if (entry.second.confirmWaiting) {
                confirmPending.insert(entry.first);
            }
        }
        for (const auto& entry : m_serving) {
            servingGroups.push_back(entry.second.sgid);
        }
    }

    std::map<uint64_t, std::vector<P25RoamingService::GroupHomeRecord>> registered;
    std::map<uint64_t, GroupServiceProfile> profiles;
    std::map<uint64_t, std::vector<uint32_t>> homeSites;
    for (const SGID& sgid : homeGroups) {
        registered[sgid.pack()] = m_roaming->groupServingLinks(sgid);
        GroupServiceProfile profile;
        if (m_host->findHomeGroup(sgid.groupId, profile) && profile.valid()) {
            profiles[sgid.pack()] = profile;
        }

        // the own sites a held confirmed call waits for
        if (confirmPending.count(sgid.pack()) != 0U) {
            homeSites[sgid.pack()] = m_callHost->groupHomeSites(sgid.groupId);
        }
    }

    std::map<uint64_t, P25RoamingService::GroupServingRecord> servingRegs;
    for (const SGID& sgid : servingGroups) {
        P25RoamingService::GroupServingRecord reg;
        if (m_roaming->groupRegistration(sgid, reg)) {
            servingRegs[sgid.pack()] = reg;
        }
    }

    ActionList actions;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_nowMs = nowMs;

        // group home: hang time, talk spurt loss, invitation timeout, deregistered servings and late entry
        std::vector<uint64_t> hungUp;
        for (auto& entry : m_homeCalls) {
            HomeCall& call = entry.second;
            // a confirmed call waiting to start does not hang up under its held requests; Tgchstartconfirmed decides
            if (nowMs >= call.hangDeadlineMs && !call.confirmWaiting) {
                hungUp.push_back(entry.first);
                continue;
            }

            if (call.floorBusy) {
                const uint64_t limit = call.floor.voiceSeen ? ROAM_GRP_PTT_LOSS_TIMEOUT_MS : GRP_FIRST_VOICE_TIMEOUT_MS;
                if (nowMs - call.floor.lastVoiceMs >= limit) {
                    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, talk spurt lost, floor released, sgid = $%05X.$%03X.$%04X, streamId = %u",
                        call.sgid.netId, call.sgid.sysId, call.sgid.groupId, call.floor.streamId);
                    homeEndFloor(actions, call);
                }
            }

            const std::vector<P25RoamingService::GroupHomeRecord>& regs = registered[entry.first];
            std::vector<uint64_t> drop;
            for (const auto& seg : call.segments) {
                bool stillRegistered = false;
                for (const P25RoamingService::GroupHomeRecord& rec : regs) {
                    if (rec.serving == seg.second.serving && rec.link == seg.second.link) {
                        stillRegistered = true;
                        break;
                    }
                }

                if (!stillRegistered) {
                    drop.push_back(seg.first);
                }
                else if (seg.second.state == SETTING_UP && seg.second.invited && nowMs >= seg.second.deadlineMs) {
                    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, invitation of serving RFSS $%05X.$%03X RFSS $%02X unanswered, sgid = $%05X.$%03X.$%04X",
                        seg.second.serving.netId, seg.second.serving.sysId, seg.second.serving.rfssId, call.sgid.netId, call.sgid.sysId,
                        call.sgid.groupId);
                    call.retryAtMs[seg.first] = nowMs + ROAM_RETRY_TIME_MS;
                    drop.push_back(seg.first);
                }
            }

            for (uint64_t key : drop) {
                homeDropSegment(actions, call, key, true, GroupReleaseReason::DEREGISTERED);
            }

            auto profile = profiles.find(entry.first);
            if (profile != profiles.end()) {
                homeInvite(actions, call, regs, nowMs);

                // Tgchstartconfirmed expiry, or RF resources made sufficient by a segment that went away or a site
                //  host's report; a call that began to wait after the own sites were looked up waits for the next clock
                auto sites = homeSites.find(entry.first);
                if (sites != homeSites.end()) {
                    homeConfirmCheck(actions, call, profile->second, sites->second, nowMs);
                }
            }
        }

        for (uint64_t key : hungUp) {
            homeRelease(actions, key, GroupReleaseReason::HANG_TIME);
        }

        // serving FNE: registration, setup timeout, interest, idle time, request repetition and talk spurt loss
        for (auto it = m_serving.begin(); it != m_serving.end();) {
            ServingSegment& seg = it->second;
            const RfssIdentity own = ownRfss(netId, sysId);
            auto reg = servingRegs.find(it->first);

            const char* endReason = nullptr;
            uint8_t releaseReason = GroupReleaseReason::NORMAL;
            if (reg == servingRegs.end() || reg->second.state != GroupRegState::REGISTERED) {
                endReason = "group no longer registered";
                releaseReason = GroupReleaseReason::DEREGISTERED;
            }
            else if (seg.state == SETTING_UP && nowMs >= seg.deadlineMs) {
                endReason = "group home unreachable";
                releaseReason = GroupReleaseReason::NO_RESPONSE;
            }
            else if (seg.state == ESTABLISHED && reg->second.members.empty()) {
                endReason = "no affiliation remains";
                releaseReason = GroupReleaseReason::NO_MEMBERS;
            }
            else if (seg.state == ESTABLISHED && nowMs - seg.lastActivityMs >= m_idleTimeoutMs) {
                endReason = "segment idle";
                releaseReason = GroupReleaseReason::NO_RESPONSE;
            }

            if (endReason != nullptr) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, segment ended (%s), sgid = $%05X.$%03X.$%04X", endReason, seg.sgid.netId,
                    seg.sgid.sysId, seg.sgid.groupId);
                if (seg.segmentId != 0U) {
                    GroupCallMessage rel = buildServing(seg, own, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
                    rel.scope = GroupReleaseScope::SEGMENT;
                    rel.reason = releaseReason;
                    queueRelease(actions, seg.link, rel);
                }
                servingEndRequest(actions, seg, true, nowMs);
                it = m_serving.erase(it);
                continue;
            }

            // a confirmed segment tells the group home when its RF resource state changes (BACA 6.6.1.2.1(4), 6.6.2(4))
            if (seg.confirmed && seg.state == ESTABLISHED) {
                const bool rf = servingRfAvailable(reg->second);
                if (rf != seg.rfReported) {
                    seg.rfReported = rf;
                    seg.modifySequence++;
                    GroupCallMessage mod = buildServing(seg, own, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY);
                    mod.flags = rf ? ROAM_GRP_CALL_FLAG_RF_AVAILABLE : 0U;
                    mod.sequence = seg.modifySequence;
                    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, RF resources %s, group home told, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
                        rf ? "available" : "not available", seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId, seg.segmentId);
                    queueModify(actions, seg.link, mod);
                }
            }

            LocalRequest& req = seg.request;
            if (req.active && req.sent) {
                if (req.granted) {
                    const uint64_t limit = req.voiceSeen ? ROAM_GRP_PTT_LOSS_TIMEOUT_MS : GRP_FIRST_VOICE_TIMEOUT_MS;
                    if (nowMs - req.lastVoiceMs >= limit) {
                        GroupCallMessage end = buildServing(seg, own, NET_SUBFUNC::ROAM_GRP_PTT_END);
                        end.talker = req.talker;
                        end.streamId = req.streamId;
                        queueSend(actions, seg.link, end);
                        req = LocalRequest();
                    }
                }
                else if (req.waiting) {
                    // WaitTimeout: the floor is requested again (BACA 7.10.2)
                    if (nowMs >= req.waitTimeoutMs) {
                        req.waiting = false;
                        servingSendRequest(actions, seg, own, nowMs);
                    }
                }
                else if (nowMs >= req.timeoutMs) {
                    // RequestTimeout: DVM policy acts as a deny (BACA 7.10.1)
                    LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PTT request unanswered, denied, sgid = $%05X.$%03X.$%04X, srcId = %u",
                        seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId, req.talker.unitId);
                    servingEndRequest(actions, seg, true, nowMs);
                }
                else if (nowMs >= req.nextTxMs) {
                    // Trequest: repeat the request (BACA 7.8.2.1)
                    GroupCallMessage ptt = buildServing(seg, own, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
                    ptt.talker = req.talker;
                    ptt.streamId = req.streamId;
                    ptt.serviceOptions = req.serviceOptions;
                    queueSend(actions, seg.link, ptt);
                    req.nextTxMs = nowMs + ROAM_GRP_PTT_REQUEST_INTERVAL_MS;
                }
            }

            if (seg.remoteActive) {
                const uint64_t limit = seg.remote.voiceSeen ? ROAM_GRP_PTT_LOSS_TIMEOUT_MS : GRP_FIRST_VOICE_TIMEOUT_MS;
                if (nowMs - seg.remote.lastVoiceMs >= limit) {
                    seg.remoteActive = false;
                }
            }

            ++it;
        }

        // transit FNE: idle segments
        for (auto it = m_transit.begin(); it != m_transit.end();) {
            if (nowMs - it->second.lastActivityMs >= m_idleTimeoutMs) {
                it = m_transit.erase(it);
                continue;
            }
            ++it;
        }

        // A setup this FNE originated is retransmitted unchanged until answered or timed out (the INVITE rule BACA
        //  invokes), within the setup timer. A release is repeated within the FNE transaction time, since nothing
        //  answers it.
        for (auto& entry : m_homeCalls) {
            for (auto& seg : entry.second.segments) {
                HomeSegment& hs = seg.second;
                if (hs.invited && hs.state == SETTING_UP && !hs.setup.empty() && hs.resend.due(nowMs)) {
                    queueRoamingSend(actions, m_host, hs.link, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, hs.setup.data(), (uint32_t)hs.setup.size());
                }
            }
        }
        for (auto& entry : m_serving) {
            ServingSegment& seg = entry.second;
            if (seg.state == SETTING_UP && seg.segmentId != 0U && !seg.setup.empty() && seg.resend.due(nowMs)) {
                queueRoamingSend(actions, m_host, seg.link, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, seg.setup.data(), (uint32_t)seg.setup.size());
            }
        }
        for (const P25RoamingAckList::Repeat& repeat : m_acks.due(nowMs)) {
            P25RoamingLink link;
            link.peerId = (uint32_t)(repeat.linkKey & 0xFFFFFFFFULL);
            link.upstream = (repeat.linkKey >> 32) != 0U;
            bool fne = false;
            if (m_roaming->linkCallControl(link, fne) && fne) {
                queueRoamingSend(actions, m_host, link, repeat.subFunc, repeat.bytes.data(), (uint32_t)repeat.bytes.size());
            }
        }

        m_answers.expire(nowMs);

        for (auto it = m_voiceWarned.begin(); it != m_voiceWarned.end();) {
            it = (nowMs - it->second >= GRP_VOICE_NOTE_LIFETIME_MS) ? m_voiceWarned.erase(it) : std::next(it);
        }
        for (auto it = m_denied.begin(); it != m_denied.end();) {
            it = (nowMs - it->second >= GRP_VOICE_NOTE_LIFETIME_MS) ? m_denied.erase(it) : std::next(it);
        }
    }

    runActions(actions);
}

/* Maps one group voice frame to group call control. */

GroupVoiceRoute::E P25RoamingGroupCallService::routeVoice(const GroupVoiceFrame& frame, uint64_t nowMs, GroupVoiceDecision& decision)
{
    decision = GroupVoiceDecision();

    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId) || !frame.sgid.valid() || frame.sgid.groupId == 0U) {
        return GroupVoiceRoute::NOT_CONTROLLED;
    }

    ActionList actions;
    GroupVoiceRoute::E route = GroupVoiceRoute::NOT_CONTROLLED;
    if (frame.sgid.netId == netId && frame.sgid.sysId == sysId) {
        const std::vector<P25RoamingService::GroupHomeRecord> registered = m_roaming->groupServingLinks(frame.sgid);
        bool hasCall = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            hasCall = m_homeCalls.find(frame.sgid.pack()) != m_homeCalls.end();
        }

        // with no foreign registration and no call the group is untouched
        if (registered.empty() && !hasCall) {
            return GroupVoiceRoute::NOT_CONTROLLED;
        }

        GroupServiceProfile profile;
        const bool known = m_host->findHomeGroup(frame.sgid.groupId, profile) && profile.valid();
        if (!known) {
            return GroupVoiceRoute::NOT_CONTROLLED;
        }

        // the own sites a confirmed call waits for are looked up only for a talker at one of them that does not hold
        //  the floor, so a talk spurt in progress costs no lookup per frame
        bool needSites = !frame.ingressFne && !frame.terminator && profile.ccSetupTime != 0U;
        if (needSites) {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_homeCalls.find(frame.sgid.pack());
            needSites = it == m_homeCalls.end() || (it->second.confirmed && !it->second.started);
        }
        const std::vector<uint32_t> homeSites = needSites ? m_callHost->groupHomeSites(frame.sgid.groupId) : std::vector<uint32_t>();

        std::lock_guard<std::mutex> lock(m_mutex);
        route = homeVoice(frame, profile, registered, homeSites, ownRfss(netId, sysId), nowMs, decision, actions);
    }
    else {
        P25RoamingService::GroupServingRecord reg;
        const bool hasReg = m_roaming->groupRegistration(frame.sgid, reg);
        P25RoamingLink homeLink;
        const bool hasHome = !frame.ingressFne && m_roaming->systemLink(frame.sgid.netId, frame.sgid.sysId, homeLink);

        // a host names an own unit by this system's identity, or a unit of the group's system that roams behind it
        bool talkerOk = false;
        if (!frame.ingressFne) {
            if (frame.talker.netId == netId && frame.talker.sysId == sysId) {
                talkerOk = frame.talker.unitId != 0U;
            }
            else {
                P25RoamingService::ServingRecord roamer;
                talkerOk = m_roaming->servingRecord(frame.talker, roamer) && !roamer.link.upstream && roamer.link.peerId == frame.ingress.peerId;
            }
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        route = foreignVoice(frame, hasReg, reg, talkerOk, ownRfss(netId, sysId), hasHome, homeLink, nowMs, decision, actions);
    }

    // the end of a talk spurt is told to a segment only after the terminator that ends it has been written there: a
    //  segment that has been told no longer carries the talk spurt's voice and would drop the terminator
    if (route == GroupVoiceRoute::FORWARD && frame.terminator) {
        decision.afterFrame = std::move(actions);
        return route;
    }

    runActions(actions);
    return route;
}

/* Gets whether group call control applies to a group's voice. */

bool P25RoamingGroupCallService::controls(const SGID& sgid) const
{
    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId)) {
        return false;
    }

    if (sgid.netId != netId || sgid.sysId != sysId) {
        return true;
    }

    if (!m_roaming->groupServingLinks(sgid).empty()) {
        return true;
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    return m_homeCalls.find(sgid.pack()) != m_homeCalls.end();
}

/* Asks for the floor of a group homed elsewhere for a host's grant request. */

bool P25RoamingGroupCallService::grantRequest(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions, uint64_t nowMs)
{
    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId) || (sgid.netId == netId && sgid.sysId == sysId)) {
        return false;
    }

    P25RoamingService::GroupServingRecord reg;
    const bool hasReg = m_roaming->groupRegistration(sgid, reg);
    P25RoamingLink homeLink;
    const bool hasHome = m_roaming->systemLink(sgid.netId, sgid.sysId, homeLink);
    bool talkerOk = false;
    if (talker.netId == netId && talker.sysId == sysId) {
        talkerOk = talker.unitId != 0U;
    }
    else {
        P25RoamingService::ServingRecord roamer;
        talkerOk = m_roaming->servingRecord(talker, roamer) && !roamer.link.upstream && roamer.link.peerId == peerId;
    }

    ActionList actions;
    bool taken = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        LocalRequest req;
        req.peerId = peerId;
        req.talker = talker;
        req.streamId = allocateId();
        req.serviceOptions = serviceOptions;
        req.grantRequest = true;

        const char* refusal = admissionRefusal(hasReg, reg, talkerOk, serviceOptions);
        if (refusal != nullptr) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u grant request denied (%s), sgid = $%05X.$%03X.$%04X, srcId = %u", peerId,
                refusal, sgid.netId, sgid.sysId, sgid.groupId, talker.unitId);
            queueDenied(actions, peerId, sgid, talker);
        }
        else {
            taken = servingStart(actions, sgid, reg, req, ownRfss(netId, sysId), hasHome, homeLink, nowMs);
        }
    }

    runActions(actions);
    return taken;
}

/* Takes a grant request of one of the group home's own sites on a confirmed group homed here. */

bool P25RoamingGroupCallService::homeGrantRequest(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions, uint64_t nowMs)
{
    uint32_t netId = 0U, sysId = 0U;
    if (!m_roaming->identity(netId, sysId) || sgid.netId != netId || sgid.sysId != sysId || sgid.groupId == 0U) {
        return false;
    }

    // only a confirmed group has a start to decide; any other group's request is granted as before
    GroupServiceProfile profile;
    if (!m_host->findHomeGroup(sgid.groupId, profile) || !profile.valid() || profile.ccSetupTime == 0U) {
        return false;
    }

    const std::vector<P25RoamingService::GroupHomeRecord> registered = m_roaming->groupServingLinks(sgid);
    const std::vector<uint32_t> homeSites = m_callHost->groupHomeSites(sgid.groupId);

    ActionList actions;
    bool answered = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_homeCalls.find(sgid.pack());
        if (it == m_homeCalls.end()) {
            // with no serving RFSS elsewhere the group is left to ordinary talkgroup routing
            if (registered.empty()) {
                return false;
            }

            // the home originates the call and invites every registered serving RFSS (BACA 6.6.1.3); for an emergency
            //  talk spurt it elects an unconfirmed call (BACA-B-1 6.6.1.1, 3.8.5.6)
            homeCreate(sgid, allocateId(), ownRfss(netId, sysId), serviceOptions, nowMs);
            it = m_homeCalls.find(sgid.pack());
            it->second.confirmed = (serviceOptions & ROAM_GRP_SVC_EMERGENCY) == 0U;
            homeInvite(actions, it->second, registered, nowMs);
        }

        HomeCall& call = it->second;
        if (call.confirmed && !call.started) {
            ConfirmWaiter waiter;
            waiter.local = true;
            waiter.peerId = peerId;
            waiter.grantRequest = true;
            waiter.request.talker = talker;
            waiter.request.serviceOptions = serviceOptions;
            waiter.request.lastVoiceMs = nowMs;

            // a request already held keeps its stream ID
            ConfirmWaiter* held = findWaiter(call, waiter);
            waiter.request.streamId = (held != nullptr) ? held->request.streamId : allocateId();
            if (homeConfirmHold(actions, call, waiter, true, profile, homeSites, nowMs)) {
                answered = true;
            }
            else {
                // RF resources sufficient at the first request: the floor is granted at once (BACA 6.6.1.3.1(2)) and the
                //  talk spurt's voice is matched by its talker when it arrives; a refusal is answered here
                const uint8_t reason = homeArbitrate(actions, call, waiter.request, true, peerId, 0U, profile, nowMs);
                if (reason != 0U) {
                    LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u grant request denied, reason = %u, sgid = $%05X.$%03X.$%04X, srcId = %u",
                        peerId, reason, sgid.netId, sgid.sysId, sgid.groupId, talker.unitId);
                    queueDenied(actions, peerId, sgid, talker, reason);
                    answered = true;
                }
            }
        }
    }

    runActions(actions);
    return answered;
}

/* Gets the number of calls this FNE holds as group home. */

size_t P25RoamingGroupCallService::homeCallCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_homeCalls.size();
}

/* Gets the number of established segments of a call held here as group home. */

size_t P25RoamingGroupCallService::homeSegmentCount(const SGID& sgid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_homeCalls.find(sgid.pack());
    if (it == m_homeCalls.end()) {
        return 0U;
    }

    size_t count = 0U;
    for (const auto& seg : it->second.segments) {
        if (seg.second.state == ESTABLISHED) {
            count++;
        }
    }
    return count;
}

/* Gets the number of segments this FNE holds as serving FNE. */

size_t P25RoamingGroupCallService::servingSegmentCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_serving.size();
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Gets the number of segments this FNE relays as transit FNE. */

size_t P25RoamingGroupCallService::transitSegmentCount() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_transit.size();
}

/* Compares the precedence of two talk spurts or setups. */

int P25RoamingGroupCallService::precedence(uint8_t a, uint8_t b)
{
    const bool emergencyA = (a & ROAM_GRP_SVC_EMERGENCY) != 0U;
    const bool emergencyB = (b & ROAM_GRP_SVC_EMERGENCY) != 0U;
    if (emergencyA != emergencyB) {
        return emergencyA ? 1 : -1;
    }

    return (int)(a & ROAM_GRP_SVC_PRIORITY_MASK) - (int)(b & ROAM_GRP_SVC_PRIORITY_MASK);
}

/* Checks the protected state of a talk spurt against g-sec. */

bool P25RoamingGroupCallService::protectionAllowed(uint8_t serviceOptions, uint8_t security)
{
    const bool prot = (serviceOptions & ROAM_GRP_SVC_PROTECTED) != 0U;
    return prot ? (security != ROAM_GSP_SEC_CLEAR) : (security != ROAM_GSP_SEC_SECURE);
}

/* Checks a host floor request against the serving record and the group service profile. */

const char* P25RoamingGroupCallService::admissionRefusal(bool hasReg, const P25RoamingService::GroupServingRecord& reg, bool talkerOk,
    uint8_t serviceOptions)
{
    if (!hasReg || reg.state != GroupRegState::REGISTERED) {
        return "group not registered";
    }

    if (!talkerOk) {
        return "talker not known behind this host";
    }

    // g-access, g-ecap and g-sec are applied before the group home is asked (BACA 3.8.6)
    const bool emergency = (serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;
    if (emergency && reg.profile.emergencyCapable == 0U) {
        return "emergency not allowed (g-ecap)";
    }

    if (!emergency && reg.profile.access == 0U) {
        return "calls not allowed (g-access)";
    }

    if (!protectionAllowed(serviceOptions, reg.profile.security)) {
        return "protected state not allowed (g-sec)";
    }

    return nullptr;
}

/* Checks that a link negotiated call control between FNEs and logs a message dropped on one that did not. */

bool P25RoamingGroupCallService::ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc) const
{
    bool ingressFne = false;
    if (!m_roaming->linkCallControl(ingress, ingressFne) || !ingressFne) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X on a link without call control between FNEs, dropped",
            linkName(ingress), ingress.peerId, subFunc);
        return false;
    }

    return true;
}

/* Allocates a nonzero identifier. */

uint32_t P25RoamingGroupCallService::allocateId()
{
    m_nextId++;
    if (m_nextId == 0U) {
        m_nextId++;
    }
    return m_nextId;
}

/* Logs a dropped voice frame once per link and stream. */

void P25RoamingGroupCallService::warnVoice(const GroupVoiceFrame& frame, uint64_t nowMs, const char* reason)
{
    const std::pair<uint64_t, uint32_t> key(frame.ingress.key(), frame.streamId);
    if (m_voiceWarned.find(key) != m_voiceWarned.end()) {
        return;
    }

    m_voiceWarned[key] = nowMs;
    LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u group voice dropped (%s), sgid = $%05X.$%03X.$%04X, streamId = %u",
        linkName(frame.ingress), frame.ingress.peerId, reason, frame.sgid.netId, frame.sgid.sysId, frame.sgid.groupId, frame.streamId);
}

/* Queues an encoded group call message on a link. */

void P25RoamingGroupCallService::queueSend(ActionList& actions, const P25RoamingLink& link, const GroupCallMessage& msg) const
{
    std::vector<uint8_t> bytes;
    if (encodeGroup(link, msg, bytes)) {
        queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
    }
}

/* Encodes a group call message in the version negotiated on a link. */

bool P25RoamingGroupCallService::encodeGroup(const P25RoamingLink& link, const GroupCallMessage& msg, std::vector<uint8_t>& bytes) const
{
    uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
    GroupCallMessage out = msg;
    out.version = m_roaming->linkVersion(link);
    const uint32_t len = P25RoamingGroupCall::encode(out, buffer, MSG_ROAM_GRP_CALL_MAX_LEN);
    if (len == 0U) {
        LogError(LOG_MASTER, "P25 ROAMING GROUP CALL, failed to encode subFunc = $%02X, callId = %08X", msg.subFunc, msg.callId);
        bytes.clear();
        return false;
    }

    bytes.assign(buffer, buffer + len);
    return true;
}

/* Queues a setup this FNE originates and starts its retransmission. */

void P25RoamingGroupCallService::queueSetup(ActionList& actions, const P25RoamingLink& link, const GroupCallMessage& msg, std::vector<uint8_t>& bytes,
    RetransmitTimer& resend)
{
    if (!encodeGroup(link, msg, bytes)) {
        return;
    }

    resend.start(m_nowMs, false);
    queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues a GRP_CALL_RELEASE this FNE sends and retransmits it until acknowledged. */

void P25RoamingGroupCallService::queueRelease(ActionList& actions, const P25RoamingLink& link, const GroupCallMessage& msg)
{
    std::vector<uint8_t> bytes;
    if (!encodeGroup(link, msg, bytes)) {
        return;
    }

    // retransmitted until its GRP_CALL_RELEASE_ACK arrives, within the FNE transaction time (BACA 6.4.4.1.1)
    m_acks.add(link.key(), msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_FNE_PENDING_TIMEOUT_MS);
    queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues a GRP_CALL_MODIFY this FNE sends and retransmits it until acknowledged. */

void P25RoamingGroupCallService::queueModify(ActionList& actions, const P25RoamingLink& link, const GroupCallMessage& msg)
{
    std::vector<uint8_t> bytes;
    if (!encodeGroup(link, msg, bytes)) {
        return;
    }

    // retransmitted until its GRP_CALL_MODIFY_ACK arrives, within the FNE transaction time, as a release is
    m_acks.add(link.key(), msg.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs, ROAM_FNE_PENDING_TIMEOUT_MS);
    queueRoamingSend(actions, m_host, link, msg.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Answers a retransmitted setup, release or modification with the answer the first copy got. */

bool P25RoamingGroupCallService::answeredBefore(ActionList& actions, const P25RoamingLink& ingress, uint8_t subFunc)
{
    if (subFunc != NET_SUBFUNC::ROAM_GRP_CALL_SETUP && subFunc != NET_SUBFUNC::ROAM_GRP_CALL_RELEASE &&
        subFunc != NET_SUBFUNC::ROAM_GRP_CALL_MODIFY) {
        return false;
    }

    uint8_t rspSubFunc = 0U;
    std::vector<uint8_t> rsp;
    if (!m_answers.find(ingress.key(), subFunc, m_received.data(), (uint32_t)m_received.size(), m_nowMs, rspSubFunc, rsp)) {
        return false;
    }

    if (!rsp.empty()) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u retransmitted %s answered again", linkName(ingress), ingress.peerId,
            (subFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) ? "setup" : ((subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) ? "release" : "modification"));
        queueRoamingSend(actions, m_host, ingress, rspSubFunc, rsp.data(), (uint32_t)rsp.size());
    }
    return true;
}

/* Acknowledges a GRP_CALL_RELEASE or GRP_CALL_MODIFY being handled and keeps the acknowledgement for its retransmissions. */

void P25RoamingGroupCallService::acknowledgeHop(ActionList& actions, const P25RoamingLink& ingress)
{
    if (m_received.empty()) {
        return;
    }

    uint8_t ackSubFunc = 0U;
    if (m_receivedSubFunc == NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) {
        ackSubFunc = NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK;
    }
    else if (m_receivedSubFunc == NET_SUBFUNC::ROAM_GRP_CALL_MODIFY) {
        ackSubFunc = NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK;
    }
    else {
        return;
    }

    // A release is acknowledged with its own octets whether or not it ended anything here, as a BYE outside any
    //  dialog still gets its 481 answer (BACA Annex A): the sender stops repeating it either way. A modification
    //  (re-INVITE) is acknowledged the same way.
    m_answers.store(ingress.key(), m_receivedSubFunc, m_received, ackSubFunc, m_received.data(), (uint32_t)m_received.size(), m_nowMs);
    queueRoamingSend(actions, m_host, ingress, ackSubFunc, m_received.data(), (uint32_t)m_received.size());
}

/* Handles a message between a site host and this FNE. */

void P25RoamingGroupCallService::processHost(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    // only a site host that negotiated the procedures reports its RF resource state; an FNE link never carries the
    //  exchange, and only the report travels toward the FNE
    bool fne = false;
    if (ingress.upstream || subFunc != NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS || !m_roaming->linkCallControl(ingress, fne) || fne ||
        !m_roaming->linkConfirmedGroup(ingress)) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u sent host subFunc = $%02X, dropped", linkName(ingress), ingress.peerId, subFunc);
        return;
    }

    GroupCallMessage msg;
    const RoamDecode::E status = P25RoamingGroupCall::decode(subFunc, data, length, msg);
    if (status != RoamDecode::OK) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u malformed subFunc = $%02X, len = %u, status = %u, dropped", linkName(ingress),
            ingress.peerId, subFunc, length, status);
        return;
    }

    const bool available = (msg.flags & ROAM_GRP_HOST_RF_AVAILABLE) != 0U;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_hostRf.find(ingress.peerId);
    if (it == m_hostRf.end() || it->second != available) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u RF resources %s", ingress.peerId, available ? "available" : "not available");
    }

    // the serving segments that hold the group tell their group homes on the next clock
    m_hostRf[ingress.peerId] = available;
}

/* Gets the RF resource state of this FNE for a group homed elsewhere. */

bool P25RoamingGroupCallService::servingRfAvailable(const P25RoamingService::GroupServingRecord& reg) const
{
    for (uint64_t member : reg.members) {
        auto it = m_hostRf.find((uint32_t)(member >> 32));
        if (it != m_hostRf.end() && !it->second) {
            return false;
        }
    }

    return true;
}

/* Gets the result flags a serving segment answers a setup with. */

uint8_t P25RoamingGroupCallService::servingResultFlags(const ServingSegment& seg, uint8_t serviceOptions)
{
    const uint8_t prot = ((serviceOptions & ROAM_GRP_SVC_PROTECTED) != 0U) ? ROAM_GRP_CALL_FLAG_PROTECTED : 0U;

    // a segment without the confirmed procedures always reports its RF resource as available, as before them
    if (!seg.confirmed) {
        return ROAM_GRP_CALL_FLAG_RF_AVAILABLE | prot;
    }

    return ROAM_GRP_CALL_FLAG_CONFIRMED | (seg.rfReported ? ROAM_GRP_CALL_FLAG_RF_AVAILABLE : 0U) | prot;
}

/* Queues a GRP_CALL_RESULT answering a setup. */

void P25RoamingGroupCallService::queueResult(ActionList& actions, const P25RoamingLink& link, const GroupCallMessage& setup, uint8_t result,
    uint8_t flags)
{
    GroupCallMessage rsp = setup;
    rsp.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RESULT;
    rsp.hopCount = ROAM_DEFAULT_HOP_COUNT;
    rsp.result = result;
    rsp.flags = (result == GroupCallResult::SUCCESS) ? flags : 0U;
    if (result != GroupCallResult::SUCCESS) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u setup refused, result = $%02X, sgid = $%05X.$%03X.$%04X, serving = $%05X.$%03X RFSS $%02X",
            linkName(link), link.peerId, result, setup.sgid.netId, setup.sgid.sysId, setup.sgid.groupId, setup.serving.netId,
            setup.serving.sysId, setup.serving.rfssId);
    }

    // a retransmission of the setup gets the same answer without being handled again
    std::vector<uint8_t> bytes;
    if (!encodeGroup(link, rsp, bytes)) {
        return;
    }
    if (m_receivedSubFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP && !m_received.empty()) {
        m_answers.store(link.key(), m_receivedSubFunc, m_received, rsp.subFunc, bytes.data(), (uint32_t)bytes.size(), m_nowMs);
    }
    queueRoamingSend(actions, m_host, link, rsp.subFunc, bytes.data(), (uint32_t)bytes.size());
}

/* Queues a host floor denial. */

void P25RoamingGroupCallService::queueDenied(ActionList& actions, uint32_t peerId, const SGID& sgid, const SUID& talker,
    uint8_t reason) const
{
    P25RoamingGroupCallHost* callHost = m_callHost;
    actions.push_back([callHost, peerId, sgid, talker, reason]() {
        callHost->groupFloorDenied(peerId, sgid, talker, reason);
    });
}

/* Builds a message naming a home segment. */

GroupCallMessage P25RoamingGroupCallService::buildHome(const HomeCall& call, const HomeSegment& seg, uint8_t subFunc)
{
    GroupCallMessage msg;
    msg.subFunc = subFunc;
    msg.segmentId = seg.segmentId;
    msg.callId = seg.callId;
    msg.sgid = call.sgid;
    msg.serving = seg.serving;
    msg.origin = seg.origin;
    return msg;
}

/* Builds a message naming a serving segment. */

GroupCallMessage P25RoamingGroupCallService::buildServing(const ServingSegment& seg, const RfssIdentity& serving, uint8_t subFunc)
{
    GroupCallMessage msg;
    msg.subFunc = subFunc;
    msg.segmentId = seg.segmentId;
    msg.callId = seg.callId;
    msg.sgid = seg.sgid;
    msg.serving = serving;
    msg.origin = seg.origin;
    return msg;
}

/* Handles a message for a group homed here. */

void P25RoamingGroupCallService::handleHome(ActionList& actions, const P25RoamingLink& ingress, const GroupCallMessage& msg, bool known,
    const GroupServiceProfile& profile, const std::vector<P25RoamingService::GroupHomeRecord>& registered, const std::vector<uint32_t>& homeSites,
    uint64_t nowMs)
{
    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
        if (!known) {
            queueResult(actions, ingress, msg, GroupCallResult::VCE_SG_UNKNOWN, 0U);
            return;
        }

        handleHomeSetup(actions, ingress, msg, profile, registered, nowMs);
        return;
    }

    auto it = m_homeCalls.find(msg.sgid.pack());
    const uint64_t servingKey = rfssKey(msg.serving);
    HomeSegment* seg = nullptr;
    if (it != m_homeCalls.end()) {
        auto segIt = it->second.segments.find(servingKey);
        if (segIt != it->second.segments.end() && segIt->second.segmentId == msg.segmentId && segIt->second.link == ingress) {
            seg = &segIt->second;
        }
    }

    if (seg == nullptr) {
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_REQUEST) {
            GroupCallMessage deny = msg;
            deny.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_DENY;
            deny.hopCount = ROAM_DEFAULT_HOP_COUNT;
            deny.reason = GroupPttDeny::NO_SEGMENT;
            queueSend(actions, ingress, deny);
        }

        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X for no segment of a call homed here, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.segmentId);
        return;
    }

    HomeCall& call = it->second;
    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
    {
        if (!seg->invited || seg->state != SETTING_UP) {
            return;
        }

        seg->resend.stop();

        if (msg.result == GroupCallResult::SUCCESS) {
            seg->state = ESTABLISHED;
            seg->rfAvailable = (msg.flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U;
            seg->confirmedCapable = (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U && m_roaming->linkConfirmedGroup(seg->link);
            LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, segment to serving RFSS $%05X.$%03X RFSS $%02X established, sgid = $%05X.$%03X.$%04X",
                seg->serving.netId, seg->serving.sysId, seg->serving.rfssId, call.sgid.netId, call.sgid.sysId, call.sgid.groupId);

            // late entry: a segment that joins during a talk spurt hears it from now on
            if (call.floorBusy) {
                GroupCallMessage start = buildHome(call, *seg, NET_SUBFUNC::ROAM_GRP_PTT_START);
                start.talker = call.floor.talker;
                start.streamId = call.floor.streamId;
                start.serviceOptions = call.floor.serviceOptions;
                queueSend(actions, seg->link, start);
            }
            return;
        }

        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, serving RFSS $%05X.$%03X RFSS $%02X refused the invitation, result = $%02X, sgid = $%05X.$%03X.$%04X",
            seg->serving.netId, seg->serving.sysId, seg->serving.rfssId, msg.result, call.sgid.netId, call.sgid.sysId, call.sgid.groupId);
        const RfssIdentity serving = seg->serving;
        call.segments.erase(servingKey);
        if (msg.result == GroupCallResult::VCE_SG_UNKNOWN) {
            // the serving RFSS does not know the group: it leaves the group's serving list (BACA 6.6.1.3.1)
            P25RoamingService* roaming = m_roaming;
            const SGID sgid = call.sgid;
            actions.push_back([roaming, sgid, serving, nowMs]() {
                roaming->groupHomeDeregistration(sgid, serving, nowMs);
            });
        }
        else if (msg.result != GroupCallResult::VCE_COLLIDING_CALL) {
            call.retryAtMs[servingKey] = nowMs + ROAM_RETRY_TIME_MS;
        }
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_PTT_REQUEST:
    {
        if (seg->state != ESTABLISHED) {
            return;
        }

        Spurt req;
        req.talker = msg.talker;
        req.streamId = msg.streamId;
        req.serviceOptions = msg.serviceOptions;
        req.lastVoiceMs = nowMs;

        // a confirmed call that has not started holds the request while RF resources are insufficient
        ConfirmWaiter waiter;
        waiter.serving = servingKey;
        waiter.request = req;
        if (homeConfirmHold(actions, call, waiter, seg->confirmedCapable, profile, homeSites, nowMs)) {
            return;
        }

        const uint8_t reason = homeArbitrate(actions, call, req, false, 0U, servingKey, profile, nowMs);

        GroupCallMessage rsp = buildHome(call, *seg, (reason == 0U) ? NET_SUBFUNC::ROAM_GRP_PTT_GRANT : NET_SUBFUNC::ROAM_GRP_PTT_DENY);
        rsp.talker = msg.talker;
        rsp.streamId = msg.streamId;
        rsp.reason = reason;
        queueSend(actions, seg->link, rsp);
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
    {
        if (call.floorBusy && !call.floorLocal && call.floorServing == servingKey && call.floor.streamId == msg.streamId) {
            homeEndFloor(actions, call);
        }

        // a held request whose talker let go is no longer held
        const uint32_t streamId = msg.streamId;
        homeDropWaiters(call, [servingKey, streamId](const ConfirmWaiter& w) {
            return !w.local && w.serving == servingKey && w.request.streamId == streamId;
        });
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_CALL_MODIFY:
    {
        // a newer RF resource state of the segment (re-INVITE, BACA 6.6.2(4)); a copy or an older one changes nothing
        if (!seg->modifySeen || (int16_t)(msg.sequence - seg->modifySequence) > 0) {
            seg->modifySeen = true;
            seg->modifySequence = msg.sequence;
            seg->rfAvailable = (msg.flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U;
            LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, serving RFSS $%05X.$%03X RFSS $%02X RF resources %s, sgid = $%05X.$%03X.$%04X",
                seg->serving.netId, seg->serving.sysId, seg->serving.rfssId, seg->rfAvailable ? "available" : "not available", call.sgid.netId,
                call.sgid.sysId, call.sgid.groupId);
        }
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        // a serving RFSS ends only its own segment; the call goes on (BACA 6.6.6)
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, serving RFSS $%05X.$%03X RFSS $%02X ended its segment, reason = %u, sgid = $%05X.$%03X.$%04X",
            seg->serving.netId, seg->serving.sysId, seg->serving.rfssId, msg.reason, call.sgid.netId, call.sgid.sysId, call.sgid.groupId);
        homeDropSegment(actions, call, servingKey, false, msg.reason);
        break;
    default:
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X not sent toward a group home, dropped", linkName(ingress),
            ingress.peerId, msg.subFunc);
        break;
    }
}

/* Handles a serving RFSS's setup at the group home. */

void P25RoamingGroupCallService::handleHomeSetup(ActionList& actions, const P25RoamingLink& ingress, const GroupCallMessage& msg,
    const GroupServiceProfile& profile, const std::vector<P25RoamingService::GroupHomeRecord>& registered, uint64_t nowMs)
{
    // only a serving RFSS registered for the group over this link may set up a segment (BACA 6.6.1.2.2)
    bool reg = false;
    for (const P25RoamingService::GroupHomeRecord& rec : registered) {
        if (rec.serving == msg.serving && rec.link == ingress) {
            reg = true;
            break;
        }
    }

    if (!reg) {
        queueResult(actions, ingress, msg, GroupCallResult::VCE_SG_NOT_REG, 0U);
        return;
    }

    if (!protectionAllowed(msg.serviceOptions, profile.security)) {
        const bool prot = (msg.serviceOptions & ROAM_GRP_SVC_PROTECTED) != 0U;
        queueResult(actions, ingress, msg, prot ? GroupCallResult::VCE_CANNOT_PROTECT_AUDIO : GroupCallResult::VCE_CANNOT_UNPROTECT_AUDIO, 0U);
        return;
    }

    const uint8_t okFlags = ((msg.serviceOptions & ROAM_GRP_SVC_PROTECTED) != 0U) ? ROAM_GRP_CALL_FLAG_PROTECTED : 0U;
    const uint64_t servingKey = rfssKey(msg.serving);
    auto it = m_homeCalls.find(msg.sgid.pack());
    if (it != m_homeCalls.end()) {
        HomeCall& call = it->second;
        auto segIt = call.segments.find(servingKey);
        if (segIt != call.segments.end()) {
            HomeSegment& old = segIt->second;
            if (old.segmentId == msg.segmentId && old.link == ingress) {
                // a repeated setup is answered again
                queueResult(actions, ingress, msg, GroupCallResult::SUCCESS, okFlags);
                return;
            }

            // colliding setups: the group home's invitation wins at equal priority, otherwise the higher priority
            //  wins (BACA 6.6.3)
            if (old.invited && old.state == SETTING_UP && precedence(msg.serviceOptions, old.setupServiceOptions) <= 0) {
                queueResult(actions, ingress, msg, GroupCallResult::VCE_COLLIDING_CALL, 0U);
                return;
            }

            if (call.floorBusy && !call.floorLocal && call.floorServing == servingKey) {
                homeEndFloor(actions, call);
            }
            call.segments.erase(segIt);
        }
    }
    else {
        homeCreate(msg.sgid, msg.callId, msg.origin, msg.serviceOptions, nowMs);
        it = m_homeCalls.find(msg.sgid.pack());

        // A serving RFSS that runs the confirmed procedures and sets an emergency call up without the confirmed flag
        //  elected an unconfirmed call; the group home processes it as one (BACA-B-1 6.6.1.2.2(8), 3.8.5.6). A setup
        //  without the procedures on its link leaves the call confirmed for the servings that run them.
        const bool electedUnconfirmed = m_roaming->linkConfirmedGroup(ingress) && (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) == 0U &&
            (msg.serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;
        it->second.confirmed = profile.ccSetupTime != 0U && !electedUnconfirmed;
    }

    HomeCall& call = it->second;
    HomeSegment seg;
    seg.serving = msg.serving;
    seg.link = ingress;
    seg.segmentId = msg.segmentId;
    seg.callId = msg.callId;
    seg.origin = msg.origin;
    seg.state = ESTABLISHED;
    seg.invited = false;
    seg.setupServiceOptions = msg.serviceOptions;
    seg.rfAvailable = (msg.flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U;
    seg.confirmedCapable = (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U && m_roaming->linkConfirmedGroup(ingress);
    call.segments[servingKey] = seg;
    call.retryAtMs.erase(servingKey);

    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, segment from serving RFSS $%05X.$%03X RFSS $%02X established, sgid = $%05X.$%03X.$%04X, callId = %08X",
        msg.serving.netId, msg.serving.sysId, msg.serving.rfssId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, call.callId);
    queueResult(actions, ingress, msg, GroupCallResult::SUCCESS, okFlags);

    // the other registered serving RFSSs are invited (BACA 6.6.1.2.2), and a talk spurt in progress is announced
    homeInvite(actions, call, registered, nowMs);
    if (call.floorBusy) {
        GroupCallMessage start = buildHome(call, call.segments[servingKey], NET_SUBFUNC::ROAM_GRP_PTT_START);
        start.talker = call.floor.talker;
        start.streamId = call.floor.streamId;
        start.serviceOptions = call.floor.serviceOptions;
        queueSend(actions, ingress, start);
    }
}

/* Creates a call at the group home. */

P25RoamingGroupCallService::HomeCall& P25RoamingGroupCallService::homeCreate(const SGID& sgid, uint32_t callId, const RfssIdentity& origin,
    uint8_t serviceOptions, uint64_t nowMs)
{
    HomeCall& call = m_homeCalls[sgid.pack()];
    call = HomeCall();
    call.sgid = sgid;
    call.callId = callId;
    call.origin = origin;
    call.serviceOptions = serviceOptions;

    // Tgchhangtime runs from the first segment and restarts on voice (BACA 6.6.1.3.1)
    call.hangDeadlineMs = nowMs + ROAM_GRP_CALL_HANG_TIME_MS;
    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, call started, sgid = $%05X.$%03X.$%04X, callId = %08X, origin = $%05X.$%03X RFSS $%02X",
        sgid.netId, sgid.sysId, sgid.groupId, callId, origin.netId, origin.sysId, origin.rfssId);
    return call;
}

/* Invites every registered serving RFSS that has no segment and is not held off. */

void P25RoamingGroupCallService::homeInvite(ActionList& actions, HomeCall& call, const std::vector<P25RoamingService::GroupHomeRecord>& registered,
    uint64_t nowMs)
{
    for (const P25RoamingService::GroupHomeRecord& rec : registered) {
        const uint64_t key = rfssKey(rec.serving);
        if (call.segments.find(key) != call.segments.end()) {
            continue;
        }

        auto hold = call.retryAtMs.find(key);
        if (hold != call.retryAtMs.end()) {
            if (nowMs < hold->second) {
                continue;
            }
            call.retryAtMs.erase(hold);
        }

        HomeSegment seg;
        seg.serving = rec.serving;
        seg.link = rec.link;
        seg.segmentId = allocateId();
        seg.callId = call.callId;
        seg.origin = call.origin;
        seg.state = SETTING_UP;
        seg.invited = true;
        seg.setupServiceOptions = call.serviceOptions;
        seg.deadlineMs = nowMs + ROAM_GRP_CALL_SETUP_TIMEOUT_MS;
        call.segments[key] = seg;

        // c-groupcalltype follows the call: confirmed unless it was set up unconfirmed for an emergency (BACA-B-1 3.8.5.6)
        GroupCallMessage setup = buildHome(call, seg, NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
        setup.flags = call.confirmed ? ROAM_GRP_CALL_FLAG_CONFIRMED : 0U;
        setup.serviceOptions = call.serviceOptions;
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, inviting serving RFSS $%05X.$%03X RFSS $%02X over %s %u, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
            rec.serving.netId, rec.serving.sysId, rec.serving.rfssId, linkName(rec.link), rec.link.peerId, call.sgid.netId, call.sgid.sysId,
            call.sgid.groupId, seg.segmentId);
        HomeSegment& held = call.segments[key];
        queueSetup(actions, rec.link, setup, held.setup, held.resend);
    }
}

/* Arbitrates a floor request at the group home. */

uint8_t P25RoamingGroupCallService::homeArbitrate(ActionList& actions, HomeCall& call, const Spurt& request, bool local, uint32_t peerId,
    uint64_t serving, const GroupServiceProfile& profile, uint64_t nowMs)
{
    const uint8_t refusal = homeAdmission(request, profile);
    if (refusal != 0U) {
        return refusal;
    }

    const bool emergency = (request.serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;

    // a request already granted is granted again (BACA 7.9.1(3))
    if (call.floorBusy && call.floorLocal == local && call.floor.streamId == request.streamId &&
        (local ? call.floorPeerId == peerId : call.floorServing == serving)) {
        return 0U;
    }

    if (call.floorBusy) {
        // emergency above any priority; otherwise g-intmode decides whether a talker may be interrupted, by strictly
        //  higher priority (1) or always (2) (BACA 7.9.1(7-9), 3.8.6)
        const bool holderEmergency = (call.floor.serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;
        bool interrupt = false;
        if (emergency != holderEmergency) {
            interrupt = emergency;
        }
        else if (profile.interruptMode == 1U) {
            interrupt = precedence(request.serviceOptions, call.floor.serviceOptions) > 0;
        }
        else if (profile.interruptMode == 2U) {
            interrupt = true;
        }

        if (!interrupt) {
            return GroupPttDeny::BUSY;
        }

        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, talk spurt preempted, sgid = $%05X.$%03X.$%04X, old srcId = %u, new srcId = %u",
            call.sgid.netId, call.sgid.sysId, call.sgid.groupId, call.floor.talker.unitId, request.talker.unitId);

        // the interrupted talker is told; the other segments hear the old talk spurt end
        if (call.floorLocal) {
            queueDenied(actions, call.floorPeerId, call.sgid, call.floor.talker, GroupPttDeny::PREEMPTED);
            if (call.floor.voiceStreamId != 0U) {
                m_denied[std::make_pair((uint64_t)call.floorPeerId, call.floor.voiceStreamId)] = nowMs;
            }
        }
        else {
            auto holder = call.segments.find(call.floorServing);
            if (holder != call.segments.end()) {
                GroupCallMessage deny = buildHome(call, holder->second, NET_SUBFUNC::ROAM_GRP_PTT_DENY);
                deny.talker = call.floor.talker;
                deny.streamId = call.floor.streamId;
                deny.reason = GroupPttDeny::PREEMPTED;
                queueSend(actions, holder->second.link, deny);
            }
        }

        homeEndFloor(actions, call);
    }

    // Telection is 0: a request finding the floor free is granted at once (BACA 7.9.1(4))
    call.floorBusy = true;
    call.floor = request;
    call.floor.lastVoiceMs = nowMs;
    call.floor.voiceSeen = false;
    call.floorLocal = local;
    call.floorPeerId = local ? peerId : 0U;
    call.floorServing = local ? 0U : serving;
    call.hangDeadlineMs = nowMs + ROAM_GRP_CALL_HANG_TIME_MS;
    call.started = true;

    // PTT Transmit Start to every other segment (BACA 7.9.1(1))
    for (const auto& seg : call.segments) {
        if (seg.second.state != ESTABLISHED || (!local && seg.first == serving)) {
            continue;
        }

        GroupCallMessage start = buildHome(call, seg.second, NET_SUBFUNC::ROAM_GRP_PTT_START);
        start.talker = request.talker;
        start.streamId = request.streamId;
        start.serviceOptions = request.serviceOptions;
        queueSend(actions, seg.second.link, start);
    }

    // the home's own sites take part as a serving RFSS co-located with the home: a talker of another serving RFSS
    //  has no grant request at any of them, so their control channels are given the grant a request at one of
    //  this system's sites would have given them (a local talker's own request already did)
    if (!local) {
        P25RoamingGroupCallHost* callHost = m_callHost;
        const SGID sgid = call.sgid;
        const SUID talker = request.talker;
        const uint8_t svc = request.serviceOptions;
        actions.push_back([callHost, sgid, talker, svc]() {
            callHost->groupHomeFloorGranted(sgid, talker, svc);
        });
    }

    return 0U;
}

/* Checks a floor request against g-sec, g-access and g-ecap at the group home. */

uint8_t P25RoamingGroupCallService::homeAdmission(const Spurt& request, const GroupServiceProfile& profile)
{
    // the group home SHALL deny a protected state the group does not support (BACA 7.9.1(11))
    if (!protectionAllowed(request.serviceOptions, profile.security)) {
        return GroupPttDeny::PROTECTION;
    }

    const bool emergency = (request.serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;
    if ((emergency && profile.emergencyCapable == 0U) || (!emergency && profile.access == 0U)) {
        return GroupPttDeny::NOT_ALLOWED;
    }

    return 0U;
}

/* Gets whether RF resources are sufficient for a confirmed call. */

bool P25RoamingGroupCallService::homeReady(const HomeCall& call, const std::vector<uint32_t>& homeSites) const
{
    // DVM policy for "a sufficient number of RFSSs" (BACA 6.6.1.3.1(1)): every serving RFSS invited or set up; a
    //  segment whose serving RFSS does not run the confirmed procedures never reports a change, so it counts as ready
    //  once established
    for (const auto& seg : call.segments) {
        if (seg.second.state != ESTABLISHED) {
            return false;
        }

        if (seg.second.confirmedCapable && !seg.second.rfAvailable) {
            return false;
        }
    }

    // the group home's own sites take part as a co-located serving RFSS: each site holding a member of the group must
    //  be able to grant a voice channel, by its host's last report; a site with no member holds nothing, and a host
    //  that never reported counts as available, as at a serving FNE
    for (uint32_t peerId : homeSites) {
        // a site whose own control channel granted a held talker carries that talk spurt already: its channel is
        //  taken by this very call, so its report does not count against the call
        const bool carriesHeldTalker = std::any_of(call.waiters.begin(), call.waiters.end(),
            [peerId](const ConfirmWaiter& waiter) { return waiter.local && !waiter.grantRequest && waiter.peerId == peerId; });
        if (carriesHeldTalker) {
            continue;
        }

        auto it = m_hostRf.find(peerId);
        if (it != m_hostRf.end() && !it->second) {
            return false;
        }
    }

    return true;
}

/* Finds the held request a new copy of a request repeats. */

P25RoamingGroupCallService::ConfirmWaiter* P25RoamingGroupCallService::findWaiter(HomeCall& call, const ConfirmWaiter& waiter)
{
    for (ConfirmWaiter& w : call.waiters) {
        if (w.local != waiter.local) {
            continue;
        }

        if (waiter.local ? (w.peerId == waiter.peerId && w.request.talker == waiter.request.talker) :
            (w.serving == waiter.serving && w.request.streamId == waiter.request.streamId)) {
            return &w;
        }
    }

    return nullptr;
}

/* Tells a held requester that the decision is deferred. */

void P25RoamingGroupCallService::homeWaitAnswer(ActionList& actions, const HomeCall& call, const ConfirmWaiter& waiter) const
{
    if (!waiter.local) {
        // a single PTT Transmit Wait defers the decision (BACA 7.9.1(4))
        auto seg = call.segments.find(waiter.serving);
        if (seg != call.segments.end()) {
            GroupCallMessage wait = buildHome(call, seg->second, NET_SUBFUNC::ROAM_GRP_PTT_WAIT);
            wait.talker = waiter.request.talker;
            wait.streamId = waiter.request.streamId;
            queueSend(actions, seg->second.link, wait);
        }
        return;
    }

    // the site's control channel host queues its unit's request on air until the grant or denial (BACA 7.9.5 as the
    //  group home applies it to its own site)
    P25RoamingLink hostLink;
    hostLink.peerId = waiter.peerId;
    hostLink.upstream = false;
    if (waiter.grantRequest && m_roaming->linkConfirmedGroup(hostLink)) {
        GroupCallMessage wait;
        wait.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
        wait.sgid = call.sgid;
        wait.talker = waiter.request.talker;
        queueSend(actions, hostLink, wait);
    }
}

/* Holds a floor request of a confirmed call that has not started while RF resources are insufficient. */

bool P25RoamingGroupCallService::homeConfirmHold(ActionList& actions, HomeCall& call, const ConfirmWaiter& waiter, bool confirmedRequester,
    const GroupServiceProfile& profile, const std::vector<uint32_t>& homeSites, uint64_t nowMs)
{
    // a call with no serving RFSS in it is the group's own sites only, with nothing to confirm
    if (!call.confirmed || call.started || call.segments.empty()) {
        return false;
    }

    // a request already held is answered with the same decision (BACA 7.9.1(3)); a talk spurt an own site's voice
    //  started follows the voice stream its talker now sends
    ConfirmWaiter* held = findWaiter(call, waiter);
    if (held != nullptr) {
        if (waiter.local && !waiter.grantRequest) {
            held->request.voiceStreamId = waiter.request.voiceStreamId;
        }
        homeWaitAnswer(actions, call, *held);
        return true;
    }

    // A request the group would refuse is denied at once. A serving RFSS without the confirmed procedures would take
    //  no PTT_WAIT (it denies its own request on RequestTimeout), so its request is arbitrated as for an unconfirmed
    //  group. An emergency request on a call set up confirmed is held like any other and preferred when the call
    //  starts (BACA-B-1 6.6.1.2.2(8a), 7.9.1); only a call set up unconfirmed lets it proceed at once.
    if (homeAdmission(waiter.request, profile) != 0U || !confirmedRequester) {
        return false;
    }

    // RF resources sufficient at the first request: granted at once (BACA 6.6.1.3.1(2))
    if (!call.confirmWaiting && homeReady(call, homeSites)) {
        return false;
    }

    if (!call.confirmWaiting) {
        call.confirmWaiting = true;
        call.confirmDeadlineMs = (profile.ccSetupTime >= ROAM_GRP_CCSETUPT_INFINITE) ? 0U :
            nowMs + (uint64_t)profile.ccSetupTime * ROAM_GRP_CCSETUPT_UNIT_MS;
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, confirmed call waiting for RF resources, sgid = $%05X.$%03X.$%04X, setup time = %u ms",
            call.sgid.netId, call.sgid.sysId, call.sgid.groupId,
            (profile.ccSetupTime >= ROAM_GRP_CCSETUPT_INFINITE) ? 0U : (uint32_t)profile.ccSetupTime * ROAM_GRP_CCSETUPT_UNIT_MS);
    }

    if (waiter.local) {
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u %s held for RF resources, sgid = $%05X.$%03X.$%04X, srcId = %u", waiter.peerId,
            waiter.grantRequest ? "grant request" : "talk spurt", call.sgid.netId, call.sgid.sysId, call.sgid.groupId, waiter.request.talker.unitId);
    }

    call.waiters.push_back(waiter);
    homeWaitAnswer(actions, call, waiter);
    return true;
}

/* Drops held requests and stops Tgchstartconfirmed once no request is held. */

void P25RoamingGroupCallService::homeDropWaiters(HomeCall& call, const std::function<bool(const ConfirmWaiter&)>& match)
{
    for (auto w = call.waiters.begin(); w != call.waiters.end();) {
        w = match(*w) ? call.waiters.erase(w) : std::next(w);
    }

    if (call.confirmWaiting && call.waiters.empty()) {
        call.confirmWaiting = false;
        call.confirmDeadlineMs = 0U;
    }
}

/* Starts a confirmed call whose held requests may now be decided. */

void P25RoamingGroupCallService::homeConfirmCheck(ActionList& actions, HomeCall& call, const GroupServiceProfile& profile,
    const std::vector<uint32_t>& homeSites, uint64_t nowMs)
{
    if (!call.confirmWaiting) {
        return;
    }

    const bool expired = call.confirmDeadlineMs != 0U && nowMs >= call.confirmDeadlineMs;
    const bool ready = homeReady(call, homeSites);
    if (!ready && !expired && !call.started) {
        return;
    }

    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, confirmed call starting (%s), sgid = $%05X.$%03X.$%04X, held requests = %u",
        call.started ? "talk spurt granted" : (ready ? "RF resources available" : "setup time expired"), call.sgid.netId, call.sgid.sysId,
        call.sgid.groupId, (uint32_t)call.waiters.size());

    std::vector<ConfirmWaiter> waiters;
    waiters.swap(call.waiters);
    call.confirmWaiting = false;
    call.confirmDeadlineMs = 0U;

    // one held request is decided by the 7.9.1 criteria: precedence first, then the earliest; at expiry the group home
    //  grants it as well (BACA 6.6.1.3.1(3b))
    size_t best = waiters.size();
    for (size_t i = 0U; i < waiters.size(); i++) {
        if (!waiters[i].local && call.segments.find(waiters[i].serving) == call.segments.end()) {
            continue;
        }
        if (best == waiters.size() || precedence(waiters[i].request.serviceOptions, waiters[best].request.serviceOptions) > 0) {
            best = i;
        }
    }

    for (size_t i = 0U; i < waiters.size(); i++) {
        const ConfirmWaiter& w = waiters[i];
        if (w.local) {
            const uint8_t reason = (i == best) ? homeArbitrate(actions, call, w.request, true, w.peerId, 0U, profile, nowMs) :
                (uint8_t)GroupPttDeny::BUSY;
            if (reason != 0U) {
                // the site denies its unit; a talk spurt its voice started is dropped from now on
                LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u held request denied, reason = %u, sgid = $%05X.$%03X.$%04X, srcId = %u",
                    w.peerId, reason, call.sgid.netId, call.sgid.sysId, call.sgid.groupId, w.request.talker.unitId);
                queueDenied(actions, w.peerId, call.sgid, w.request.talker, reason);
                if (!w.grantRequest) {
                    m_denied[std::make_pair((uint64_t)w.peerId, w.request.voiceStreamId)] = nowMs;
                }
            }
            else if (w.grantRequest) {
                // the site's grant request is granted now as it would have been at once
                P25RoamingGroupCallHost* callHost = m_callHost;
                const uint32_t peerId = w.peerId;
                const SGID sgid = call.sgid;
                const SUID talker = w.request.talker;
                const uint8_t svc = w.request.serviceOptions;
                actions.push_back([callHost, peerId, sgid, talker, svc]() {
                    callHost->groupHomeRequestGranted(peerId, sgid, talker, svc);
                });
            }
            continue;
        }

        auto seg = call.segments.find(w.serving);
        if (seg == call.segments.end()) {
            continue;
        }

        const uint8_t reason = (i == best) ? homeArbitrate(actions, call, w.request, false, 0U, w.serving, profile, nowMs) :
            (uint8_t)GroupPttDeny::BUSY;
        GroupCallMessage rsp = buildHome(call, seg->second, (reason == 0U) ? NET_SUBFUNC::ROAM_GRP_PTT_GRANT : NET_SUBFUNC::ROAM_GRP_PTT_DENY);
        rsp.talker = w.request.talker;
        rsp.streamId = w.request.streamId;
        rsp.reason = reason;
        queueSend(actions, seg->second.link, rsp);
    }
}

/* Ends the floor at the group home and tells the other segments. */

void P25RoamingGroupCallService::homeEndFloor(ActionList& actions, HomeCall& call)
{
    if (!call.floorBusy) {
        return;
    }

    for (const auto& seg : call.segments) {
        if (seg.second.state != ESTABLISHED || (!call.floorLocal && seg.first == call.floorServing)) {
            continue;
        }

        GroupCallMessage end = buildHome(call, seg.second, NET_SUBFUNC::ROAM_GRP_PTT_END);
        end.talker = call.floor.talker;
        end.streamId = call.floor.streamId;
        queueSend(actions, seg.second.link, end);
    }

    call.floorBusy = false;
    call.floor = Spurt();
    call.floorLocal = false;
    call.floorPeerId = 0U;
    call.floorServing = 0U;
}

/* Removes a segment from a call at the group home. */

void P25RoamingGroupCallService::homeDropSegment(ActionList& actions, HomeCall& call, uint64_t servingKey, bool release, uint8_t reason)
{
    auto it = call.segments.find(servingKey);
    if (it == call.segments.end()) {
        return;
    }

    if (release) {
        GroupCallMessage rel = buildHome(call, it->second, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
        rel.scope = GroupReleaseScope::SEGMENT;
        rel.reason = reason;
        queueRelease(actions, it->second.link, rel);
    }

    if (call.floorBusy && !call.floorLocal && call.floorServing == servingKey) {
        homeEndFloor(actions, call);
    }

    // a request held for the segment goes with it
    homeDropWaiters(call, [servingKey](const ConfirmWaiter& w) { return !w.local && w.serving == servingKey; });

    call.segments.erase(it);
}

/* Releases every segment of a call and removes it. */

void P25RoamingGroupCallService::homeRelease(ActionList& actions, uint64_t key, uint8_t reason)
{
    auto it = m_homeCalls.find(key);
    if (it == m_homeCalls.end()) {
        return;
    }

    HomeCall& call = it->second;
    LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, call released, reason = %u, sgid = $%05X.$%03X.$%04X, callId = %08X, segments = %u", reason,
        call.sgid.netId, call.sgid.sysId, call.sgid.groupId, call.callId, (uint32_t)call.segments.size());
    for (const auto& seg : call.segments) {
        GroupCallMessage rel = buildHome(call, seg.second, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
        rel.scope = GroupReleaseScope::CALL;
        rel.reason = reason;
        queueRelease(actions, seg.second.link, rel);
    }

    m_homeCalls.erase(it);
}

/* Handles a message at the serving FNE. */

void P25RoamingGroupCallService::handleServing(ActionList& actions, const P25RoamingLink& ingress, const GroupCallMessage& msg, bool interest,
    const P25RoamingService::GroupServingRecord& reg, uint64_t nowMs)
{
    const uint64_t key = msg.sgid.pack();
    auto it = m_serving.find(key);

    if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
        // a serving RFSS that does not know the group says so (BACA 6.6.1.3.2)
        if (!interest) {
            queueResult(actions, ingress, msg, GroupCallResult::VCE_SG_UNKNOWN, 0U);
            return;
        }

        if (it != m_serving.end()) {
            ServingSegment& old = it->second;
            if (old.segmentId == msg.segmentId && old.link == ingress) {
                // the group home setting up the segment it already holds again is DVM's form of its re-INVITE, which
                //  the home also sends to keep the session while no voice flows (BACA 6.6.4), so it keeps the segment
                old.lastActivityMs = nowMs;
                queueResult(actions, ingress, msg, GroupCallResult::SUCCESS, servingResultFlags(old, msg.serviceOptions));
                return;
            }

            // colliding setups: the group home wins at equal priority (BACA 6.6.3)
            if (old.state == SETTING_UP && old.segmentId != 0U && precedence(old.setupServiceOptions, msg.serviceOptions) > 0) {
                queueResult(actions, ingress, msg, GroupCallResult::VCE_COLLIDING_CALL, 0U);
                return;
            }
        }

        // the invitation becomes (or replaces) this FNE's segment; a local request waiting for a segment moves to it
        ServingSegment& seg = m_serving[key];
        const LocalRequest pending = (seg.request.active && !seg.request.sent) ? seg.request : LocalRequest();
        if (seg.request.active && seg.request.sent) {
            servingEndRequest(actions, seg, true, nowMs);
        }

        seg = ServingSegment();
        seg.sgid = msg.sgid;
        seg.link = ingress;
        seg.segmentId = msg.segmentId;
        seg.callId = msg.callId;
        seg.origin = msg.origin;
        seg.state = ESTABLISHED;
        seg.lastActivityMs = nowMs;
        seg.request = pending;

        // The group home's c-groupcalltype decides a confirmed call (BACA 3.8.5.6). Over a link that negotiated the
        //  confirmed procedures this FNE answers its real RF resource state from its hosts' reports (BACA 6.6.1.3.2(5));
        //  otherwise it always reports RF available, as it holds no channel state of its hosts.
        seg.confirmed = (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U && m_roaming->linkConfirmedGroup(ingress);
        seg.rfReported = seg.confirmed ? servingRfAvailable(reg) : true;

        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, invited by the group home over %s %u, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
            linkName(ingress), ingress.peerId, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.segmentId);

        queueResult(actions, ingress, msg, GroupCallResult::SUCCESS, servingResultFlags(seg, msg.serviceOptions));
        if (seg.request.active) {
            servingSendRequest(actions, seg, msg.serving, nowMs);
        }
        return;
    }

    if (it == m_serving.end() || it->second.segmentId != msg.segmentId || it->second.link != ingress) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X for no segment held here, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
            linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.segmentId);
        return;
    }

    ServingSegment& seg = it->second;
    LocalRequest& req = seg.request;
    seg.lastActivityMs = nowMs;
    switch (msg.subFunc) {
    case NET_SUBFUNC::ROAM_GRP_CALL_RESULT:
    {
        seg.resend.stop();
        if (seg.state != SETTING_UP) {
            return;
        }

        if (msg.result == GroupCallResult::SUCCESS) {
            seg.state = ESTABLISHED;
            LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, segment to the group home established, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
                seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId, seg.segmentId);
            if (req.active) {
                servingSendRequest(actions, seg, msg.serving, nowMs);
            }
            return;
        }

        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, group home refused the segment, result = $%02X, sgid = $%05X.$%03X.$%04X", msg.result,
            seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId);
        if (msg.result == GroupCallResult::VCE_COLLIDING_CALL) {
            // the group home's own invitation won; the request waits for it until the setup time runs out
            seg.segmentId = 0U;
            return;
        }

        // a group home that says this FNE is not registered, or does not know the group, makes it unregistered here;
        //  it registers again first (BACA 6.6.1.2.1)
        if (msg.result == GroupCallResult::VCE_SG_NOT_REG || msg.result == GroupCallResult::VCE_SG_UNKNOWN) {
            P25RoamingService* roaming = m_roaming;
            const SGID sgid = seg.sgid;
            actions.push_back([roaming, sgid, nowMs]() {
                roaming->groupReregister(sgid, nowMs);
            });
        }

        servingEndRequest(actions, seg, true, nowMs);
        m_serving.erase(it);
    }
    break;
    case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
        if (req.active && req.sent && !req.granted && req.streamId == msg.streamId) {
            req.granted = true;
            req.waiting = false;
            req.voiceSeen = false;
            req.lastVoiceMs = nowMs;
            LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PTT granted, sgid = $%05X.$%03X.$%04X, srcId = %u, streamId = %u", seg.sgid.netId,
                seg.sgid.sysId, seg.sgid.groupId, req.talker.unitId, req.streamId);
            if (req.grantRequest) {
                P25RoamingGroupCallHost* callHost = m_callHost;
                const uint32_t peerId = req.peerId;
                const SGID sgid = seg.sgid;
                const SUID talker = req.talker;
                const uint8_t svc = req.serviceOptions;
                actions.push_back([callHost, peerId, sgid, talker, svc]() {
                    callHost->groupFloorGranted(peerId, sgid, talker, svc);
                });
            }
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_PTT_WAIT:
        // The group home deferred its decision: no more requests and no RequestTimeout, but WaitTimeout (BACA 7.9.5).
        //  A grant request's host is told, so that it holds its unit's request queued. Any segment over a link with the
        //  confirmed procedures takes it, including one this FNE set up unconfirmed for an emergency, which a group
        //  home may still process as confirmed (BACA-B-1 6.6.1.2.2(8a)).
        if (m_roaming->linkConfirmedGroup(ingress) && req.active && req.sent && !req.granted && req.streamId == msg.streamId) {
            if (!req.waiting) {
                LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PTT request held by the group home, sgid = $%05X.$%03X.$%04X, srcId = %u",
                    seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId, req.talker.unitId);
            }

            req.waiting = true;
            req.waitTimeoutMs = nowMs + ROAM_GRP_PTT_WAIT_TIMEOUT_MS;
            if (req.grantRequest) {
                P25RoamingLink hostLink;
                hostLink.peerId = req.peerId;
                hostLink.upstream = false;
                if (m_roaming->linkConfirmedGroup(hostLink)) {
                    GroupCallMessage wait;
                    wait.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT;
                    wait.sgid = seg.sgid;
                    wait.talker = req.talker;
                    queueSend(actions, hostLink, wait);
                }
            }
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
        if (req.active && req.streamId == msg.streamId) {
            LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, PTT denied, reason = %u, sgid = $%05X.$%03X.$%04X, srcId = %u", msg.reason,
                seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId, req.talker.unitId);
            servingEndRequest(actions, seg, true, nowMs, msg.reason);
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_PTT_START:
        seg.remoteActive = true;
        seg.remote.talker = msg.talker;
        seg.remote.streamId = msg.streamId;
        seg.remote.serviceOptions = msg.serviceOptions;
        seg.remote.lastVoiceMs = nowMs;
        seg.remote.voiceSeen = false;
        break;
    case NET_SUBFUNC::ROAM_GRP_PTT_END:
        if (seg.remoteActive && seg.remote.streamId == msg.streamId) {
            seg.remoteActive = false;
        }
        break;
    case NET_SUBFUNC::ROAM_GRP_CALL_RELEASE:
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, group home released the %s, reason = %u, sgid = $%05X.$%03X.$%04X",
            (msg.scope == GroupReleaseScope::CALL) ? "call" : "segment", msg.reason, seg.sgid.netId, seg.sgid.sysId, seg.sgid.groupId);
        servingEndRequest(actions, seg, true, nowMs);
        m_serving.erase(it);
        break;
    default:
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X not sent toward a serving RFSS, dropped", linkName(ingress),
            ingress.peerId, msg.subFunc);
        break;
    }
}

/* Sends the pending local request on an established segment. */

void P25RoamingGroupCallService::servingSendRequest(ActionList& actions, ServingSegment& seg, const RfssIdentity& serving, uint64_t nowMs)
{
    LocalRequest& req = seg.request;
    req.sent = true;
    req.nextTxMs = nowMs + ROAM_GRP_PTT_REQUEST_INTERVAL_MS;
    req.timeoutMs = nowMs + ROAM_GRP_PTT_REQUEST_TIMEOUT_MS;

    GroupCallMessage ptt = buildServing(seg, serving, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
    ptt.talker = req.talker;
    ptt.streamId = req.streamId;
    ptt.serviceOptions = req.serviceOptions;
    queueSend(actions, seg.link, ptt);
}

/* Ends a local request, telling the host when asked. */

void P25RoamingGroupCallService::servingEndRequest(ActionList& actions, ServingSegment& seg, bool deny, uint64_t nowMs, uint8_t reason)
{
    LocalRequest& req = seg.request;
    if (!req.active) {
        return;
    }

    if (deny) {
        queueDenied(actions, req.peerId, seg.sgid, req.talker, reason);
        if (!req.grantRequest) {
            m_denied[std::make_pair((uint64_t)req.peerId, req.voiceStreamId)] = nowMs;
        }
    }

    req = LocalRequest();
}

/* Starts a local floor request at the serving FNE. */

bool P25RoamingGroupCallService::servingStart(ActionList& actions, const SGID& sgid, const P25RoamingService::GroupServingRecord& reg,
    const LocalRequest& request, const RfssIdentity& serving, bool hasHomeLink, const P25RoamingLink& homeLink, uint64_t nowMs)
{
    const uint64_t key = sgid.pack();
    auto it = m_serving.find(key);
    if (it != m_serving.end() && it->second.request.active) {
        const LocalRequest& held = it->second.request;
        if (held.peerId == request.peerId && held.talker == request.talker) {
            return true;
        }

        // one local talk spurt per group at a time; the group home arbitrates between systems
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u floor request denied (another local talker), sgid = $%05X.$%03X.$%04X, srcId = %u",
            request.peerId, sgid.netId, sgid.sysId, sgid.groupId, request.talker.unitId);
        queueDenied(actions, request.peerId, sgid, request.talker);
        return false;
    }

    LocalRequest req = request;
    req.active = true;

    if (it == m_serving.end()) {
        // without a link toward the group home the request is abandoned; there is no local-only fallback
        if (!hasHomeLink) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, no link toward the group home, floor request denied, sgid = $%05X.$%03X.$%04X, srcId = %u",
                sgid.netId, sgid.sysId, sgid.groupId, request.talker.unitId);
            queueDenied(actions, request.peerId, sgid, request.talker);
            return false;
        }

        ServingSegment seg;
        seg.sgid = sgid;
        seg.link = homeLink;
        seg.segmentId = allocateId();
        seg.callId = allocateId();
        seg.origin = serving;
        seg.state = SETTING_UP;
        seg.setupServiceOptions = request.serviceOptions;
        seg.deadlineMs = nowMs + ROAM_GRP_CALL_SETUP_TIMEOUT_MS;
        seg.lastActivityMs = nowMs;
        req.timeoutMs = seg.deadlineMs;
        seg.request = req;

        // g-ccsetupT gives the confirmed flag (BACA 3.8.5.6). Over a link that negotiated the confirmed procedures the
        //  setup carries the real RF resource state of this FNE's hosts (BACA 6.6.1.2.1(4)); otherwise RF is always
        //  reported available. DVM keeps no group emergency state, so an emergency request stands for the group's
        //  active emergency condition: over such a link this FNE then elects an unconfirmed call, so that the
        //  emergency proceeds without waiting (BACA-B-1 6.6.1.1, 6.6.1.2.1(2), 3.8.5.6).
        const bool confirmedGroup = reg.profile.ccSetupTime != 0U;
        const bool negotiated = m_roaming->linkConfirmedGroup(homeLink);
        const bool electUnconfirmed = confirmedGroup && negotiated && (request.serviceOptions & ROAM_GRP_SVC_EMERGENCY) != 0U;
        seg.confirmed = confirmedGroup && negotiated && !electUnconfirmed;
        seg.rfReported = seg.confirmed ? servingRfAvailable(reg) : true;
        GroupCallMessage setup = buildServing(seg, serving, NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
        setup.flags = (seg.rfReported ? ROAM_GRP_CALL_FLAG_RF_AVAILABLE : 0U) | ((confirmedGroup && !electUnconfirmed) ? ROAM_GRP_CALL_FLAG_CONFIRMED : 0U);
        setup.serviceOptions = request.serviceOptions;
        LogInfoEx(LOG_MASTER, "P25 ROAMING GROUP CALL, segment setup to %s %u, sgid = $%05X.$%03X.$%04X, segmentId = %08X, srcId = %u",
            linkName(homeLink), homeLink.peerId, sgid.netId, sgid.sysId, sgid.groupId, seg.segmentId, request.talker.unitId);
        m_nowMs = nowMs;
        queueSetup(actions, homeLink, setup, seg.setup, seg.resend);
        m_serving[key] = seg;
        return true;
    }

    ServingSegment& seg = it->second;
    seg.request = req;
    if (seg.state == ESTABLISHED) {
        servingSendRequest(actions, seg, serving, nowMs);
    }
    else {
        seg.request.timeoutMs = seg.deadlineMs;
    }
    return true;
}

/* Relays a message as transit FNE. */

void P25RoamingGroupCallService::handleTransit(ActionList& actions, const P25RoamingLink& ingress, const GroupCallMessage& msg, const P25RoamingLink& homeLink,
    bool hasHomeLink, const P25RoamingLink& servingLink, bool hasServingLink, uint64_t nowMs)
{
    if (msg.hopCount <= 1U) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X hop count exhausted, dropped", linkName(ingress), ingress.peerId,
            msg.subFunc);
        return;
    }

    const TransitKey tk(msg.sgid.pack(), rfssKey(msg.serving), msg.segmentId);
    auto it = m_transit.find(tk);
    P25RoamingLink egress;
    if (it == m_transit.end()) {
        // a release for a segment already gone (the far end released too, or the segment ended otherwise) has nothing
        //  left to end; it is still acknowledged
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) {
            return;
        }

        if (msg.subFunc != NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X for no relayed segment, sgid = $%05X.$%03X.$%04X, segmentId = %08X",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.segmentId);
            return;
        }

        TransitSegment seg;
        seg.sgid = msg.sgid;
        seg.serving = msg.serving;
        seg.segmentId = msg.segmentId;
        seg.callId = msg.callId;
        seg.origin = msg.origin;
        seg.lastActivityMs = nowMs;
        seg.setup = m_received;
        if (hasHomeLink && ingress == homeLink) {
            // an invitation toward a serving RFSS whose group registration this FNE relayed
            if (!hasServingLink || servingLink == ingress) {
                queueResult(actions, ingress, msg, GroupCallResult::VCE_SG_UNKNOWN, 0U);
                return;
            }
            seg.towardHome = ingress;
            seg.towardServing = servingLink;
            seg.invited = true;
            egress = servingLink;
        }
        else {
            // A serving RFSS's setup toward the group home names that serving RFSS, which must be the system the link
            //  presented at login or one configured behind it; otherwise it is answered as from a serving RFSS not
            //  registered for the group, as the group home itself would answer it, and nothing is recorded.
            if (!m_roaming->admitLinkClaim(actions, ingress, msg.subFunc, msg.serving.netId, msg.serving.sysId)) {
                queueResult(actions, ingress, msg, GroupCallResult::VCE_SG_NOT_REG, 0U);
                return;
            }

            // without a link toward the group home the setup is left unanswered and times out
            if (!hasHomeLink) {
                LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, no link toward the group home of $%05X.$%03X.$%04X, setup dropped",
                    msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId);
                return;
            }
            seg.towardHome = homeLink;
            seg.towardServing = ingress;
            egress = homeLink;
        }
        m_transit[tk] = seg;

        // A serving RFSS behind a link without the confirmed procedures reports no real RF resource state and takes no
        //  PTT_WAIT; toward a group home that runs them its setup goes on without the confirmed flag (and with RF
        //  available), so that the group home treats the segment as such. Every other setup is relayed unchanged.
        if (!seg.invited && (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U && !m_roaming->linkConfirmedGroup(ingress) &&
            m_roaming->linkConfirmedGroup(egress)) {
            GroupCallMessage fwd = msg;
            fwd.hopCount = msg.hopCount - 1U;
            fwd.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
            queueSend(actions, egress, fwd);
            return;
        }
    }
    else {
        TransitSegment& seg = it->second;
        const bool fromHome = ingress == seg.towardHome;
        if (!fromHome && ingress != seg.towardServing) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X from a link the relayed segment does not use, dropped",
                linkName(ingress), ingress.peerId, msg.subFunc);
            return;
        }

        // an answer comes back from the side the request was relayed to: the result of a setup from the far side of
        //  the setup, and a floor grant or denial only from the group home
        const bool answer = msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RESULT || msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_GRANT ||
            msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_DENY || msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_WAIT;
        const bool answerFromHome = (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RESULT) ? !seg.invited : true;
        if (answer && fromHome != answerFromHome) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X from the side of the relayed segment that asked, dropped, segmentId = %08X",
                linkName(ingress), ingress.peerId, msg.subFunc, msg.segmentId);
            return;
        }

        egress = fromHome ? seg.towardServing : seg.towardHome;
        seg.lastActivityMs = nowMs;

        // learn the stream IDs of granted and announced talk spurts so their voice can be relayed
        switch (msg.subFunc) {
        case NET_SUBFUNC::ROAM_GRP_PTT_GRANT:
            if (fromHome) {
                seg.upStream = msg.streamId;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_PTT_START:
            if (fromHome) {
                seg.downStream = msg.streamId;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_PTT_DENY:
            if (fromHome && seg.upStream == msg.streamId) {
                seg.upStream = 0U;
            }
            break;
        case NET_SUBFUNC::ROAM_GRP_PTT_END:
            if (fromHome && seg.downStream == msg.streamId) {
                seg.downStream = 0U;
            }
            else if (!fromHome && seg.upStream == msg.streamId) {
                seg.upStream = 0U;
            }
            break;
        default:
            break;
        }

        // The confirmed call procedures cross only links that negotiated them: a modification goes toward the group home
        //  only, hop by hop as a release does (acknowledged here, retransmitted toward the egress until that hop
        //  acknowledges it), and a PTT_WAIT toward the serving RFSS only. Toward a link without them a modification is
        //  acknowledged and goes no further, and a result goes without the confirmed flag.
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_MODIFY || msg.subFunc == NET_SUBFUNC::ROAM_GRP_PTT_WAIT) {
            const bool towardHome = msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_MODIFY;
            if (fromHome == towardHome || !m_roaming->linkConfirmedGroup(ingress) || !m_roaming->linkConfirmedGroup(egress)) {
                LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u subFunc = $%02X not relayed toward %s %u, segmentId = %08X",
                    linkName(ingress), ingress.peerId, msg.subFunc, linkName(egress), egress.peerId, msg.segmentId);
                return;
            }

            if (towardHome) {
                GroupCallMessage fwd = msg;
                fwd.hopCount = msg.hopCount - 1U;
                queueModify(actions, egress, fwd);
                return;
            }
        }

        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RESULT && msg.result == GroupCallResult::SUCCESS &&
            (msg.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) != 0U && !m_roaming->linkConfirmedGroup(egress)) {
            GroupCallMessage fwd = msg;
            fwd.hopCount = msg.hopCount - 1U;
            fwd.flags = msg.flags & (uint8_t)~ROAM_GRP_CALL_FLAG_CONFIRMED;
            queueSend(actions, egress, fwd);
            return;
        }

        // a release goes on hop by hop: the ingress gets its acknowledgement here, and this FNE retransmits its own copy
        //  toward the egress until that hop acknowledges it
        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) {
            GroupCallMessage fwd = msg;
            fwd.hopCount = msg.hopCount - 1U;
            m_transit.erase(it);
            queueRelease(actions, egress, fwd);
            return;
        }

        if (msg.subFunc == NET_SUBFUNC::ROAM_GRP_CALL_RESULT && msg.result != GroupCallResult::SUCCESS) {
            GroupCallMessage fwd = msg;
            fwd.hopCount = msg.hopCount - 1U;
            std::vector<uint8_t> relayed;
            if (!encodeGroup(egress, fwd, relayed)) {
                m_transit.erase(it);
                return;
            }

            // kept so that a retransmission of the setup that failed is answered again
            if (!seg.setup.empty()) {
                m_answers.store(egress.key(), NET_SUBFUNC::ROAM_GRP_CALL_SETUP, seg.setup, msg.subFunc, relayed.data(), (uint32_t)relayed.size(), nowMs);
            }

            m_transit.erase(it);
            queueRoamingSend(actions, m_host, egress, msg.subFunc, relayed.data(), (uint32_t)relayed.size());
            return;
        }
    }

    GroupCallMessage fwd = msg;
    fwd.hopCount = msg.hopCount - 1U;
    queueSend(actions, egress, fwd);
}

/* Handles a general response rejecting one of this FNE's group call requests. */

void P25RoamingGroupCallService::handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc,
    uint64_t nowMs)
{
    LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, %s %u does not support subFunc = $%02X, segmentId = %08X", linkName(ingress), ingress.peerId,
        rejectedSubFunc, segmentId);

    // a serving segment: the group home cannot be reached for group calls
    for (auto it = m_serving.begin(); it != m_serving.end(); ++it) {
        if (it->second.link == ingress && it->second.segmentId == segmentId) {
            servingEndRequest(actions, it->second, true, nowMs);
            m_serving.erase(it);
            return;
        }
    }

    // a group home invitation: held off for RetryTime
    for (auto& entry : m_homeCalls) {
        for (auto seg = entry.second.segments.begin(); seg != entry.second.segments.end(); ++seg) {
            if (seg->second.link == ingress && seg->second.segmentId == segmentId) {
                entry.second.retryAtMs[seg->first] = nowMs + ROAM_RETRY_TIME_MS;
                homeDropSegment(actions, entry.second, seg->first, false, GroupReleaseReason::NO_RESPONSE);
                return;
            }
        }
    }

    // a relayed setup: the sender hears it as unsupported
    for (auto it = m_transit.begin(); it != m_transit.end(); ++it) {
        TransitSegment& seg = it->second;
        if (seg.segmentId != segmentId || (seg.towardHome != ingress && seg.towardServing != ingress)) {
            continue;
        }

        if (rejectedSubFunc == NET_SUBFUNC::ROAM_GRP_CALL_SETUP) {
            GroupCallMessage setup;
            setup.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
            setup.segmentId = seg.segmentId;
            setup.callId = seg.callId;
            setup.sgid = seg.sgid;
            setup.serving = seg.serving;
            setup.origin = seg.origin;
            queueResult(actions, (seg.towardHome == ingress) ? seg.towardServing : seg.towardHome, setup, GroupCallResult::GEN_PROC_UNSUPPORTED, 0U);
        }
        m_transit.erase(it);
        return;
    }
}

/* Maps a voice frame of a group homed here. */

GroupVoiceRoute::E P25RoamingGroupCallService::homeVoice(const GroupVoiceFrame& frame, const GroupServiceProfile& profile,
    const std::vector<P25RoamingService::GroupHomeRecord>& registered, const std::vector<uint32_t>& homeSites, const RfssIdentity& own,
    uint64_t nowMs, GroupVoiceDecision& decision, ActionList& actions)
{
    const uint64_t key = frame.sgid.pack();
    auto it = m_homeCalls.find(key);
    decision.sgid = frame.sgid;

    if (frame.ingressFne) {
        // voice from a serving RFSS is carried only for the talk spurt granted on its segment
        if (it != m_homeCalls.end()) {
            HomeCall& call = it->second;
            if (call.floorBusy && !call.floorLocal && call.floor.streamId == frame.streamId) {
                auto holder = call.segments.find(call.floorServing);
                if (holder != call.segments.end() && holder->second.link == frame.ingress) {
                    call.floor.lastVoiceMs = nowMs;
                    call.floor.voiceSeen = true;
                    call.hangDeadlineMs = nowMs + ROAM_GRP_CALL_HANG_TIME_MS;
                    decision.deliverLocal = true;
                    decision.talker = call.floor.talker;
                    for (const auto& seg : call.segments) {
                        if (seg.second.state == ESTABLISHED && seg.first != call.floorServing) {
                            GroupVoiceHop hop;
                            hop.link = seg.second.link;
                            hop.linkIsFne = true;
                            hop.streamId = frame.streamId;
                            decision.hops.push_back(hop);
                        }
                    }

                    if (frame.terminator) {
                        homeEndFloor(actions, call);
                    }
                    return GroupVoiceRoute::FORWARD;
                }
            }
        }

        warnVoice(frame, nowMs, "no granted talk spurt on a segment");
        return GroupVoiceRoute::DROP;
    }

    // one of the home's own sites: the co-located serving RFSS of the call
    if (it == m_homeCalls.end()) {
        if (frame.terminator) {
            decision.deliverLocal = true;
            return GroupVoiceRoute::FORWARD;
        }

        // the home originates the call; for an emergency talk spurt it elects an unconfirmed call (BACA-B-1 6.6.1.1)
        homeCreate(frame.sgid, allocateId(), own, frame.serviceOptions, nowMs);
        it = m_homeCalls.find(key);
        it->second.confirmed = profile.ccSetupTime != 0U && (frame.serviceOptions & ROAM_GRP_SVC_EMERGENCY) == 0U;
        homeInvite(actions, it->second, registered, nowMs);
    }

    // The talk spurt a site's grant request started holds the floor under a stream ID allocated here, and its voice is
    //  matched by its talker until the first frame names the host's own stream. A talk spurt the voice started keeps
    //  the voice stream ID as before.
    HomeCall& call = it->second;
    const std::pair<uint64_t, uint32_t> deniedKey((uint64_t)frame.ingress.peerId, frame.streamId);
    const bool holding = call.floorBusy && call.floorLocal && call.floorPeerId == frame.ingress.peerId &&
        ((call.floor.voiceStreamId == 0U) ? call.floor.talker == frame.talker : call.floor.voiceStreamId == frame.streamId);
    if (holding && call.floor.voiceStreamId == 0U) {
        call.floor.voiceStreamId = frame.streamId;
    }

    if (!holding) {
        if (frame.terminator) {
            // a talk spurt held for a confirmed call that ends before the start is no longer held
            const uint32_t peerId = frame.ingress.peerId;
            const uint32_t streamId = frame.streamId;
            homeDropWaiters(call, [peerId, streamId](const ConfirmWaiter& w) {
                return w.local && !w.grantRequest && w.peerId == peerId && w.request.voiceStreamId == streamId;
            });

            // the end of a talk spurt that never held the floor reaches only the home's own sites
            decision.deliverLocal = !call.floorBusy;
            return decision.deliverLocal ? GroupVoiceRoute::FORWARD : GroupVoiceRoute::DROP;
        }

        if (m_denied.find(deniedKey) != m_denied.end()) {
            return GroupVoiceRoute::DROP;
        }

        Spurt req;
        req.talker = frame.talker;
        req.streamId = frame.streamId;
        req.voiceStreamId = frame.streamId;
        req.serviceOptions = frame.serviceOptions;
        req.lastVoiceMs = nowMs;

        // A talker at one of the home's own sites is held as one at a serving RFSS while a confirmed call waits for RF
        //  resources (BACA 6.6.1.1); its voice is dropped until the call starts. A site's own control channel granted
        //  it without the group home, so the site is told only if the talk spurt is denied.
        ConfirmWaiter waiter;
        waiter.local = true;
        waiter.peerId = frame.ingress.peerId;
        waiter.request = req;
        if (homeConfirmHold(actions, call, waiter, true, profile, homeSites, nowMs)) {
            return GroupVoiceRoute::DROP;
        }

        const uint8_t reason = homeArbitrate(actions, call, req, true, frame.ingress.peerId, 0U, profile, nowMs);
        if (reason != 0U) {
            LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u talk spurt denied, reason = %u, sgid = $%05X.$%03X.$%04X, srcId = %u",
                frame.ingress.peerId, reason, frame.sgid.netId, frame.sgid.sysId, frame.sgid.groupId, frame.talker.unitId);
            queueDenied(actions, frame.ingress.peerId, frame.sgid, frame.talker, reason);
            m_denied[deniedKey] = nowMs;
            return GroupVoiceRoute::DROP;
        }
    }

    call.floor.lastVoiceMs = nowMs;
    call.floor.voiceSeen = true;
    call.hangDeadlineMs = nowMs + ROAM_GRP_CALL_HANG_TIME_MS;
    decision.deliverLocal = true;
    decision.talker = call.floor.talker;
    for (const auto& seg : call.segments) {
        if (seg.second.state == ESTABLISHED) {
            GroupVoiceHop hop;
            hop.link = seg.second.link;
            hop.linkIsFne = true;
            hop.streamId = call.floor.streamId;
            decision.hops.push_back(hop);
        }
    }

    if (frame.terminator) {
        homeEndFloor(actions, call);
    }
    return GroupVoiceRoute::FORWARD;
}

/* Maps a voice frame of a group homed elsewhere. */

GroupVoiceRoute::E P25RoamingGroupCallService::foreignVoice(const GroupVoiceFrame& frame, bool hasReg, const P25RoamingService::GroupServingRecord& reg,
    bool talkerOk, const RfssIdentity& serving, bool hasHomeLink, const P25RoamingLink& homeLink, uint64_t nowMs, GroupVoiceDecision& decision,
    ActionList& actions)
{
    const uint64_t key = frame.sgid.pack();
    decision.sgid = frame.sgid;

    if (frame.ingressFne) {
        bool carried = false;

        // transit: relay a granted talk spurt toward the group home, or an announced one toward the serving RFSS
        for (auto& entry : m_transit) {
            TransitSegment& seg = entry.second;
            if (!(seg.sgid == frame.sgid)) {
                continue;
            }

            GroupVoiceHop hop;
            hop.linkIsFne = true;
            hop.streamId = frame.streamId;
            if (frame.ingress == seg.towardServing && seg.upStream == frame.streamId) {
                hop.link = seg.towardHome;
                if (frame.terminator) {
                    seg.upStream = 0U;
                }
            }
            else if (frame.ingress == seg.towardHome && seg.downStream == frame.streamId) {
                hop.link = seg.towardServing;
                if (frame.terminator) {
                    seg.downStream = 0U;
                }
            }
            else {
                continue;
            }

            seg.lastActivityMs = nowMs;
            decision.hops.push_back(hop);
            carried = true;
        }

        // serving: the talk spurt the group home announced reaches this FNE's hosts holding the group
        auto it = m_serving.find(key);
        if (it != m_serving.end()) {
            ServingSegment& seg = it->second;
            if (seg.state == ESTABLISHED && seg.link == frame.ingress && seg.remoteActive && seg.remote.streamId == frame.streamId) {
                seg.remote.lastVoiceMs = nowMs;
                seg.remote.voiceSeen = true;
                seg.lastActivityMs = nowMs;
                decision.talker = seg.remote.talker;
                if (hasReg) {
                    addMemberHops(reg, 0U, frame.streamId, decision);
                }

                if (frame.terminator) {
                    seg.remoteActive = false;
                }
                carried = true;
            }
        }

        if (!carried) {
            warnVoice(frame, nowMs, "no segment announced the stream");
            return GroupVoiceRoute::DROP;
        }
        return GroupVoiceRoute::FORWARD;
    }

    // a talker at one of this FNE's hosts
    auto it = m_serving.find(key);
    if (it != m_serving.end() && it->second.request.active && it->second.request.peerId == frame.ingress.peerId &&
        it->second.request.talker == frame.talker) {
        ServingSegment& seg = it->second;
        LocalRequest& req = seg.request;

        // voice before the grant is not forwarded (losing audio is not kept)
        if (!req.granted) {
            return GroupVoiceRoute::DROP;
        }

        req.lastVoiceMs = nowMs;
        req.voiceSeen = true;
        seg.lastActivityMs = nowMs;
        decision.talker = req.talker;

        GroupVoiceHop hop;
        hop.link = seg.link;
        hop.linkIsFne = true;
        hop.streamId = req.streamId;
        decision.hops.push_back(hop);
        if (hasReg) {
            addMemberHops(reg, frame.ingress.peerId, frame.streamId, decision);
        }

        if (frame.terminator) {
            GroupCallMessage end = buildServing(seg, serving, NET_SUBFUNC::ROAM_GRP_PTT_END);
            end.talker = req.talker;
            end.streamId = req.streamId;
            queueSend(actions, seg.link, end);
            req = LocalRequest();
        }
        return GroupVoiceRoute::FORWARD;
    }

    if (frame.terminator) {
        return GroupVoiceRoute::DROP;
    }

    const std::pair<uint64_t, uint32_t> deniedKey((uint64_t)frame.ingress.peerId, frame.streamId);
    if (m_denied.find(deniedKey) != m_denied.end()) {
        return GroupVoiceRoute::DROP;
    }

    const char* refusal = admissionRefusal(hasReg, reg, talkerOk, frame.serviceOptions);
    if (refusal != nullptr) {
        LogWarning(LOG_MASTER, "P25 ROAMING GROUP CALL, PEER %u group voice denied (%s), sgid = $%05X.$%03X.$%04X, srcId = %u",
            frame.ingress.peerId, refusal, frame.sgid.netId, frame.sgid.sysId, frame.sgid.groupId, frame.talker.unitId);
        queueDenied(actions, frame.ingress.peerId, frame.sgid, frame.talker);
        m_denied[deniedKey] = nowMs;
        return GroupVoiceRoute::DROP;
    }

    LocalRequest req;
    req.peerId = frame.ingress.peerId;
    req.talker = frame.talker;
    req.streamId = frame.streamId;
    req.voiceStreamId = frame.streamId;
    req.serviceOptions = frame.serviceOptions;
    req.grantRequest = false;
    if (!servingStart(actions, frame.sgid, reg, req, serving, hasHomeLink, homeLink, nowMs)) {
        m_denied[deniedKey] = nowMs;
    }
    return GroupVoiceRoute::DROP;
}

/* Adds a hop for every host peer holding the group at this FNE, except one. */

void P25RoamingGroupCallService::addMemberHops(const P25RoamingService::GroupServingRecord& reg, uint32_t exceptPeerId, uint32_t streamId,
    GroupVoiceDecision& decision)
{
    std::set<uint32_t> peers;
    for (uint64_t member : reg.members) {
        peers.insert((uint32_t)(member >> 32));
    }

    for (uint32_t peerId : peers) {
        if (peerId == 0U || peerId == exceptPeerId) {
            continue;
        }

        GroupVoiceHop hop;
        hop.link.peerId = peerId;
        hop.link.upstream = false;
        hop.linkIsFne = false;
        hop.streamId = streamId;
        decision.hops.push_back(hop);
    }
}
