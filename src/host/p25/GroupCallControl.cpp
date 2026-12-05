// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "common/p25/P25Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/Log.h"
#include "p25/GroupCallControl.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/Control.h"

using namespace p25;
using namespace p25::defines;
using namespace p25::packet;
using namespace network;
using namespace network::roaming;

#include <algorithm>

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the GroupCallControl class. */

GroupCallControl::GroupCallControl(Control* p25) :
    m_p25(p25),
    m_requests(),
    m_grants(),
    m_mutex(),
    m_rfSent(false),
    m_rfReported(true),
    m_rfElapsedMs(0U)
{
    /* stub */
}

/* Processes a group voice request from RF on a talkgroup that serves a group homed in another system. */

void GroupCallControl::processRequest(uint32_t srcId, uint32_t wgid, const SGID& sgid, uint8_t serviceOptions)
{
    // the group's home grants the floor through the FNE; without a roaming link the request cannot be served
    network::Network* network = m_p25->m_network;
    if (network == nullptr || !network->isP25RoamingActive() || !network->hasGrantAuthority()) {
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, group $%05X.$%03X.$%04X home unreachable, srcId = %u, dstId = %u",
            sgid.netId, sgid.sysId, sgid.groupId, srcId, wgid);
        deny(srcId, wgid, ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        return;
    }

    // the FNE names the requester by its home identity: a roaming SU of the group's system by its home Unit ID, an own
    //  unit by its Unit ID, and a roaming SU of a third system in full in the talker SUID field, which only a master
    //  that carries the field can be sent
    uint32_t netSrcId = srcId;
    uint8_t roamFlags = ROAM_GRANT_REQ_DST | ROAM_GRANT_REQ_SRC_OWN;
    SUID suid;
    SUID talker;
    if (m_p25->roamingSource(srcId, suid)) {
        if ((suid.netId != sgid.netId || suid.sysId != sgid.sysId) && !network->isP25TalkerSuidActive()) {
            LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, roaming unit $%05X.$%03X.%u is not of group $%05X.$%03X.$%04X's system, srcId = %u, dstId = %u",
                suid.netId, suid.sysId, suid.unitId, sgid.netId, sgid.sysId, sgid.groupId, srcId, wgid);
            deny(srcId, wgid, ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
            return;
        }

        if (suid.netId != sgid.netId || suid.sysId != sgid.sysId) {
            talker = suid;
        }

        netSrcId = suid.unitId;
        roamFlags = ROAM_GRANT_REQ_DST;
    }
    else if (m_p25->isRoamingWuid(srcId)) {
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, WUID without a roaming unit, srcId = %u, dstId = %u", srcId, wgid);
        deny(srcId, wgid, ReasonCode::DENY_REQ_UNIT_NOT_VALID);
        return;
    }

    bool full = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a repeated request waits on the one already sent; the FNE repeats its own floor request
        if (findRequest(srcId, wgid) != m_requests.end()) {
            return;
        }

        full = m_requests.size() >= GROUP_CALL_MAX_PENDING;
        if (!full) {
            Request req;
            req.srcId = srcId;
            req.wgid = wgid;
            req.sgid = sgid;
            req.netSrcId = netSrcId;
            req.roamFlags = roamFlags;
            req.serviceOptions = serviceOptions;
            m_requests.push_back(req);
        }
    }

    if (full) {
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, too many group requests pending, srcId = %u, dstId = %u", srcId, wgid);
        deny(srcId, wgid, ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        return;
    }

    LogInfoEx(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request), group $%05X.$%03X.$%04X, asking the FNE, srcId = %u, dstId = %u",
        sgid.netId, sgid.sysId, sgid.groupId, srcId, wgid);

    // a request lost on the way is covered by the answer timer
    network->writeGrantReq(modem::DVM_STATE::STATE_P25, netSrcId, sgid.groupId, 0U, false, serviceOptions, sgid.netId, sgid.sysId,
        roamFlags, (talker.unitId != 0U) ? &talker : nullptr);
}

/* Processes a group voice grant from the FNE for a group homed in another system. */

bool GroupCallControl::processGranted(uint32_t srcId, uint32_t wgid, uint8_t serviceOptions)
{
    Request req;
    bool known = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = findRequest(srcId, wgid);
        if (it == m_requests.end()) {
            LogWarning(LOG_NET, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Grant), group grant without a pending request, srcId = %u, dstId = %u",
                srcId, wgid);
            return false;
        }

        req = *it;
        m_requests.erase(it);

        // the grant is held for the group before the voice channel is permitted, so the permit names the group
        known = m_grants.find(wgid) != m_grants.end();
        m_grants[wgid] = req.sgid;
    }

    // a talker of the call in progress is granted on the voice channel already serving it; the grant runs without the
    //  mutex, as it looks the group up through foreignGrant() and may release a grant
    const bool granted = m_p25->m_affiliations->isGranted(wgid);
    if (!m_p25->m_control->writeRF_TSDU_Grant(srcId, wgid, serviceOptions, true, true, granted)) {
        if (!known) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_grants.erase(wgid);
        }

        // the floor the FNE holds for the talker ends unused; it is never released as this system's talkgroup
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, group $%05X.$%03X.$%04X granted by the FNE, no voice channel, srcId = %u, dstId = %u",
            req.sgid.netId, req.sgid.sysId, req.sgid.groupId, srcId, wgid);
        deny(srcId, wgid, ReasonCode::DENY_NO_RF_RSRC_AVAIL);
        return false;
    }

    return true;
}

/* Processes a grant denial from the FNE for a group homed in another system. */

void GroupCallControl::processDenied(uint32_t srcId, uint32_t wgid, uint8_t reason)
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = findRequest(srcId, wgid);
        if (it != m_requests.end()) {
            m_requests.erase(it);
        }
    }

    LogWarning(LOG_NET, P25_TDU_STR ", group grant denial from the FNE, reason = %u, srcId = %u, dstId = %u", reason, srcId, wgid);

    // this host's talker on the group stops, as for any traffic the network rejects in call
    m_p25->rejectRFTalker(srcId, wgid);

    // the closest deny code for the group home's reason; a busy floor, a preemption or no reason is a collision
    uint8_t airReason = ReasonCode::DENY_PTT_COLLIDE;
    switch (reason) {
    case GroupPttDeny::PROTECTION:
        airReason = ReasonCode::DENY_PROTECT_OPTION_NOT_VALID;
        break;
    case GroupPttDeny::NOT_ALLOWED:
        airReason = ReasonCode::DENY_TGT_GROUP_NOT_AUTH;
        break;
    case GroupPttDeny::NO_SEGMENT:
        airReason = ReasonCode::DENY_NO_NET_RSRC_AVAIL;
        break;
    default:
        break;
    }

    if (m_p25->m_enableControl) {
        deny(srcId, wgid, airReason);
    }
}

/* Grants a voice channel to a talk spurt of a group homed in another system the FNE delivers. */

bool GroupCallControl::processInboundVoice(uint32_t srcId, uint32_t wgid, const SGID& sgid, uint8_t serviceOptions)
{
    if (m_p25->m_affiliations->isGranted(wgid)) {
        return true;
    }

    bool known = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        known = m_grants.find(wgid) != m_grants.end();
        m_grants[wgid] = sgid;
    }

    if (!m_p25->m_control->writeRF_TSDU_Grant(srcId, wgid, serviceOptions, true, true)) {
        if (!known) {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_grants.erase(wgid);
        }
        return false;
    }

    m_p25->m_netLastSrcId = srcId;
    m_p25->m_netLastDstId = wgid;
    return true;
}

/* Tells group call control a grant is being released. */

bool GroupCallControl::grantReleased(uint32_t wgid)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_grants.erase(wgid) > 0U;
}

/* Finds the group homed in another system a local talkgroup is granted for. */

bool GroupCallControl::foreignGrant(uint32_t wgid, SGID& sgid) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_grants.find(wgid);
    if (it == m_grants.end()) {
        return false;
    }

    sgid = it->second;
    return true;
}

/* Updates the answer timers by the passed number of milliseconds. */

void GroupCallControl::clock(uint32_t ms)
{
    std::vector<Request> expired;
    {
        std::lock_guard<std::mutex> lock(m_mutex);

        // a grant this host no longer holds (expired without a release) is forgotten
        for (auto it = m_grants.begin(); it != m_grants.end();) {
            if (!m_p25->m_affiliations->isGranted(it->first)) {
                it = m_grants.erase(it);
            }
            else {
                ++it;
            }
        }

        for (auto it = m_requests.begin(); it != m_requests.end();) {
            it->elapsedMs += ms;
            if (it->elapsedMs >= GROUP_CALL_ANSWER_TIMEOUT_MS) {
                expired.push_back(*it);
                it = m_requests.erase(it);
            }
            else {
                ++it;
            }
        }
    }

    for (const Request& req : expired) {
        LogWarning(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request) denial, no answer from the FNE for group $%05X.$%03X.$%04X, srcId = %u, dstId = %u",
            req.sgid.netId, req.sgid.sysId, req.sgid.groupId, req.srcId, req.wgid);
        deny(req.srcId, req.wgid, ReasonCode::DENY_CALL_TIMEOUT);
    }

    clockRfStatus(ms);
}

/* Processes a group call message the FNE sends this host. */

void GroupCallControl::processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    // only the floor wait travels toward a host
    GroupCallMessage msg;
    if (subFunc != NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT || P25RoamingGroupCall::decode(subFunc, data, length, msg) != RoamDecode::OK) {
        LogWarning(LOG_NET, "P25 ROAMING GROUP CALL, malformed or unexpected subFunc = $%02X from the FNE, len = %u, dropped", subFunc, length);
        return;
    }

    // the FNE names the talker as the GRANT_REQ did: an own unit by this system's identity, a roaming unit of the
    //  group's system by its home identity
    Request req;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const bool own = msg.talker.netId != msg.sgid.netId || msg.talker.sysId != msg.sgid.sysId;
        for (Request& pending : m_requests) {
            if (pending.sgid == msg.sgid && pending.netSrcId == msg.talker.unitId &&
                ((pending.roamFlags & ROAM_GRANT_REQ_SRC_OWN) != 0U) == own) {
                // the answer timer starts again; the group home decides later with a grant or a denial
                pending.elapsedMs = 0U;
                req = pending;
                found = true;
                break;
            }
        }
    }

    // A group of this system is held by this FNE as the group home for a confirmed call (BACA 6.6.1.1): the request
    //  went out as a plain GRANT_REQ, which keeps no pending request here. The talker is named as that GRANT_REQ named
    //  it: a unit of this system by this system's identity, a roaming unit by its home identity.
    const bool ownGroup = msg.sgid.netId == m_p25->m_siteData.netId() && msg.sgid.sysId == m_p25->m_siteData.sysId();
    if (!found && ownGroup && msg.sgid.groupId != 0U) {
        const bool ownTalker = msg.talker.netId == msg.sgid.netId && msg.talker.sysId == msg.sgid.sysId;
        const uint32_t srcId = ownTalker ? msg.talker.unitId : m_p25->networkSourceToAir(msg.talker);
        if (srcId == 0U) {
            LogWarning(LOG_NET, "P25 ROAMING GROUP CALL, floor wait for talkgroup %u names roaming unit $%05X.$%03X.%u not registered here, dropped",
                msg.sgid.groupId, msg.talker.netId, msg.talker.sysId, msg.talker.unitId);
            return;
        }

        LogInfoEx(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request), confirmed call held by the FNE, queued, srcId = %u, dstId = %u",
            srcId, msg.sgid.groupId);
        if (m_p25->m_enableControl) {
            m_p25->m_control->writeRF_TSDU_Queue(srcId, msg.sgid.groupId, ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL, TSBKO::IOSP_GRP_VCH, true, true, true);
        }
        return;
    }

    if (!found) {
        LogWarning(LOG_NET, "P25 ROAMING GROUP CALL, floor wait for group $%05X.$%03X.$%04X without a pending request, srcId = %u, dropped",
            msg.sgid.netId, msg.sgid.sysId, msg.sgid.groupId, msg.talker.unitId);
        return;
    }

    LogInfoEx(LOG_RF, P25_TSDU_STR ", IOSP_GRP_VCH (Group Voice Channel Request), group $%05X.$%03X.$%04X held by the group home, queued, srcId = %u, dstId = %u",
        req.sgid.netId, req.sgid.sysId, req.sgid.groupId, req.srcId, req.wgid);

    // the unit's request is queued until the grant or denial (AABD 7.1.2); the response names this site's talkgroup,
    //  which must not reach the network as this system's talkgroup
    if (m_p25->m_enableControl) {
        m_p25->m_control->writeRF_TSDU_Queue(req.srcId, req.wgid, ReasonCode::QUE_CHN_RESOURCE_NOT_AVAIL, TSBKO::IOSP_GRP_VCH, true, true, true);
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Finds the pending request of a talker on a talkgroup. */

std::vector<GroupCallControl::Request>::iterator GroupCallControl::findRequest(uint32_t srcId, uint32_t wgid)
{
    return std::find_if(m_requests.begin(), m_requests.end(), [srcId, wgid](const Request& req) {
        return req.srcId == srcId && req.wgid == wgid;
    });
}

/* Reports this control channel host's RF resource state to its FNE. */

void GroupCallControl::clockRfStatus(uint32_t ms)
{
    // only a control channel host behind an FNE that negotiated the confirmed group call procedures reports
    network::Network* network = m_p25->m_network;
    if (!m_p25->m_enableControl || network == nullptr || !network->isP25RoamingActive() || !network->isMasterP25ConfirmedGroup()) {
        m_rfSent = false;
        m_rfElapsedMs = 0U;
        return;
    }

    m_rfElapsedMs += ms;
    const bool available = rfAvailable();
    if (m_rfSent && available == m_rfReported && m_rfElapsedMs < GROUP_CALL_RF_STATUS_REFRESH_MS) {
        return;
    }

    GroupCallMessage msg;
    msg.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS;
    msg.version = network->getMasterP25Version();
    msg.flags = available ? ROAM_GRP_HOST_RF_AVAILABLE : 0U;

    uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
    const uint32_t len = P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
    if (len == 0U) {
        return;
    }

    if (network->writeRoaming(NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS, buffer, len)) {
        m_rfSent = true;
        m_rfReported = available;
        m_rfElapsedMs = 0U;
    }
}

/* Gets whether this host could grant a new group voice channel now. */

bool GroupCallControl::rfAvailable() const
{
    if (!m_p25->m_affiliations->rfCh()->isRFChAvailable()) {
        return false;
    }

    // A control channel host that also carries voice grants only while its one RF channel carries no RF or network
    //  traffic, as ControlSignaling::writeRF_TSDU_Grant() checks it. The talkgroup hang is left out: it refuses only
    //  another group, and this report names no group.
    if (!m_p25->m_dedicatedControl) {
        if (m_p25->m_rfState != RS_RF_LISTENING && m_p25->m_rfState != RS_RF_DATA) {
            return false;
        }

        if (m_p25->m_netState != RS_NET_IDLE) {
            return false;
        }
    }

    return true;
}

/* Denies a group voice request on air. */

void GroupCallControl::deny(uint32_t srcId, uint32_t wgid, uint8_t reason)
{
    // the deny names this site's talkgroup, which must not reach the network as this system's talkgroup
    m_p25->m_control->writeRF_TSDU_Deny(srcId, wgid, reason, TSBKO::IOSP_GRP_VCH, true, true, true);
}
