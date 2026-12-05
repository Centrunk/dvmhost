// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "fne/Defines.h"
#include "common/Log.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/TagP25Data.h"
#include "HostFNE.h"

using namespace network;
using namespace network::callhandler;
using namespace network::roaming;
using namespace p25;
using namespace p25::defines;

#include <chrono>

// ---------------------------------------------------------------------------
//  Global Functions
// ---------------------------------------------------------------------------

namespace {
    /**
     * @brief Names a group and its talker in a P25 network message header as one receiver sees them. A group of this
     *  system toward one of its own sites is a plain talkgroup with the talker flagged only when it is a unit of
     *  another system. A group of another system, and any group toward another system's FNE, carries the destination
     *  flag with the group's WACN ID and System ID; the talker is flagged when it is a unit of that same system,
     *  plain when it is a unit of this system, and otherwise named by Unit ID 0 toward a site (the talker is unknown
     *  in that header; PTT messages name it in full between FNEs).
     * @param ownNetId This system's WACN ID.
     * @param ownSysId This system's System ID.
     * @param sgid Group.
     * @param talker Talker; all zero when unknown.
     * @param toFne Flag indicating the receiver is another system's FNE.
     * @param[out] srcId Source ID to write.
     * @param[out] flags Party flags to write (NET_CTRL_SRC_SUID, NET_CTRL_DST_SUID).
     * @param[out] netId Header WACN ID to write.
     * @param[out] sysId Header System ID to write.
     */
    void groupHeaderView(uint32_t ownNetId, uint32_t ownSysId, const SGID& sgid, const SUID& talker, bool toFne, uint32_t& srcId,
        uint8_t& flags, uint32_t& netId, uint32_t& sysId)
    {
        const bool ownGroup = sgid.netId == ownNetId && sgid.sysId == ownSysId;
        const bool talkerOwn = talker.netId == ownNetId && talker.sysId == ownSysId;
        const bool talkerUnknown = talker.netId == 0U && talker.sysId == 0U;

        srcId = talker.unitId;
        flags = 0U;
        netId = ownNetId;
        sysId = ownSysId;
        if (ownGroup && !toFne) {
            if (!talkerOwn && !talkerUnknown) {
                flags = NET_CTRL_SRC_SUID;
                netId = talker.netId;
                sysId = talker.sysId;
            }
            return;
        }

        flags = NET_CTRL_DST_SUID;
        netId = sgid.netId;
        sysId = sgid.sysId;
        if (talker.netId == sgid.netId && talker.sysId == sgid.sysId) {
            flags |= NET_CTRL_SRC_SUID;
        }
        else if (!toFne && !talkerOwn) {
            srcId = 0U;
        }
    }

    /**
     * @brief Tests whether a talker on a group is a unit of a third system: neither of this system nor of the group's
     *  home. Such a talker has no place in the message header toward a site, which names it Unit ID 0; the talker SUID
     *  field names it in full to a site that carries the field.
     * @param ownNetId This system's WACN ID.
     * @param ownSysId This system's System ID.
     * @param sgid Group.
     * @param talker Talker; all zero when unknown.
     * @returns bool True if the talker is known and of a third system; otherwise, false.
     */
    bool talkerOfThirdSystem(uint32_t ownNetId, uint32_t ownSysId, const SGID& sgid, const SUID& talker)
    {
        const bool ownTalker = talker.netId == ownNetId && talker.sysId == ownSysId;
        const bool groupTalker = talker.netId == sgid.netId && talker.sysId == sgid.sysId;
        return P25Roaming::validParty(talker) && !ownTalker && !groupTalker;
    }

    /**
     * @brief Tests whether a peer carries the talker SUID field: a host (never another FNE, which learns the talker from
     *  the group call control messages) whose login confirmed the field.
     * @param connection Peer connection.
     * @returns bool True if the peer carries the field; otherwise, false.
     */
    bool carriesTalkerSuid(const std::shared_ptr<FNEPeerConnection>& connection)
    {
        return connection != nullptr && connection->p25TalkerSuid() && connection->peerClass() != PEER_CONN_CLASS_NEIGHBOR;
    }

    /**
     * @brief Reads the service options of a talk spurt from a P25 network LDU1: the emergency flag and priority from
     *  the link control, and the protected state from the link control or an HDU's algorithm ID.
     * @param[in] buffer P25 network message.
     * @param len Length of the message in bytes.
     * @returns uint8_t Service options (ROAM_GRP_SVC_*); 0 when the frame is too short to read.
     */
    uint8_t ldu1ServiceOptions(const uint8_t* buffer, uint32_t len)
    {
        if (len < 24U) {
            return 0U;
        }

        const uint32_t frameLength = buffer[23U];
        if (len < 24U + frameLength || len < 182U) {
            return 0U;
        }

        lc::LC control;
        data::LowSpeedData lsd;
        dfsi::LC dfsiLC = dfsi::LC(control, lsd);
        uint8_t netLDU[9U * 25U];
        ::memset(netLDU, 0x00U, sizeof(netLDU));
        BaseNetwork::reconstructLDUVectors(buffer + 24U, frameLength, &dfsiLC, DUID::LDU1, netLDU);

        uint8_t options = dfsiLC.control()->getPriority() & ROAM_GRP_SVC_PRIORITY_MASK;
        if (dfsiLC.control()->getEmergency()) {
            options |= ROAM_GRP_SVC_EMERGENCY;
        }

        const bool hduProtected = buffer[180U] == FrameType::HDU_VALID && buffer[181U] != ALGO_UNENCRYPT;
        if (dfsiLC.control()->getEncrypted() || hduProtected) {
            options |= ROAM_GRP_SVC_PROTECTED;
        }
        return options;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Tells a host that its talker may not transmit on a group under roaming group call control. */

void TagP25Data::writeGroupFloorDenied(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t reason)
{
    uint32_t srcId = 0U, netId = 0U, sysId = 0U;
    uint8_t flags = 0U;
    groupHeaderView(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), sgid, talker, false, srcId, flags, netId, sysId);

    lc::LC control;
    control.setLCO(LCO::GROUP);
    control.setSrcId(srcId);
    control.setDstId(sgid.groupId);
    control.setNetId(netId);
    control.setSysId(sysId);
    data::LowSpeedData lsd;

    // the host answers a grant denial on its group voice with a deny to the radio
    const uint8_t controlByte = NET_CTRL_GRANT_DEMAND | NET_CTRL_GRANT_DENIAL | flags;
    uint32_t messageLength = 0U;
    UInt8Array message = m_network->createP25_TDUMessage(messageLength, control, lsd, controlByte);
    if (message == nullptr) {
        return;
    }

    // the group home's deny reason lets the host air a matching deny code; the base denial of a group of this system
    //  is left as it was
    if ((flags & NET_CTRL_DST_SUID) != 0U) {
        message[13U] = reason;
    }

    // a host that carries the talker SUID field is named a talker of a third system there, so that it finds the
    //  request and the RF talker the denial ends; any other host gets Unit ID 0 as before
    DECLARE_UINT8_ARRAY(namedMessage, messageLength);
    ::memcpy(namedMessage, message.get(), messageLength);
    const bool named = talkerOfThirdSystem(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), sgid, talker) &&
        BaseNetwork::writeP25TalkerSuid(namedMessage, messageLength, talker);

    LogInfoEx(LOG_P25, "P25 ROAMING GROUP CALL, grant denial to PEER %u, srcId = %u, dstId = %u, reason = %u", peerId, srcId, sgid.groupId,
        reason);
    const uint32_t streamId = m_network->createStreamId();
    m_network->writePeer(peerId, m_network->m_peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 },
        (named && carriesTalkerSuid(m_network->findPeer(peerId))) ? namedMessage : message.get(), messageLength, RTP_END_OF_CALL_SEQ, streamId);

    // the talker may be on a voice channel of the site, which stops it on RF; a voice channel that does not carry the
    //  talker on the group ignores the denial. A group of this system is named as a plain talkgroup, which a voice
    //  channel would take as a call end, so only a group homed elsewhere goes to them
    if ((flags & NET_CTRL_DST_SUID) == 0U) {
        return;
    }

    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second != nullptr && peer.first != peerId && peer.second->ccPeerId() == peerId) {
            m_network->writePeer(peer.first, m_network->m_peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 },
                (named && carriesTalkerSuid(peer.second)) ? namedMessage : message.get(), messageLength, RTP_END_OF_CALL_SEQ, streamId);
        }
    }
}

/* Answers a host's grant request on a group homed in another system with a group voice grant. */

void TagP25Data::writeGroupFloorGranted(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions)
{
    uint32_t srcId = 0U, netId = 0U, sysId = 0U;
    uint8_t flags = 0U;
    groupHeaderView(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), sgid, talker, false, srcId, flags, netId, sysId);

    // a talker of a third system is named in the talker SUID field to a host that carries it
    const bool third = talkerOfThirdSystem(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), sgid, talker);
    write_TSDU_Grant(peerId, srcId, sgid.groupId, serviceOptions, true, true, netId, sysId, flags, third ? &talker : nullptr);
}

/* Gives this system's sites holding a group homed here the grant for a talker of another system. */

void TagP25Data::writeGroupHomeFloorGranted(const SGID& sgid, const SUID& talker, uint8_t serviceOptions)
{
    uint32_t srcId = 0U, netId = 0U, sysId = 0U;
    uint8_t flags = 0U;
    groupHeaderView(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), sgid, talker, false, srcId, flags, netId, sysId);

    // the grant a request at one of this system's sites gives every other peer holding the group
    //  (processGrantReq()); a link to another system hears the call on its segment instead
    for (const auto& peer : m_network->peersSnapshot()) {
        uint32_t linkNetId = 0U, linkSysId = 0U;
        if (isForeignSystemLink(peer.first, false, linkNetId, linkSysId)) {
            continue;
        }

        write_TSDU_Grant(peer.first, srcId, sgid.groupId, serviceOptions, true, false, netId, sysId, flags);
    }
}

/* Grants a grant request of one of this system's sites that roaming group call control held for a confirmed call. */

void TagP25Data::writeGroupHomeRequestGranted(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions)
{
    // a unit of this system is named by its Unit ID alone; a roamer by its home identity, as in its grant request
    const bool roamer = talker.netId != m_network->m_roamingConfig.netId() || talker.sysId != m_network->m_roamingConfig.sysId();
    const uint32_t netId = roamer ? talker.netId : 0U;
    const uint32_t sysId = roamer ? talker.sysId : 0U;

    // the group may have been granted otherwise while the request was held; the held request is then not granted
    if (m_network->m_globalAff->isGranted(sgid.groupId) ||
        !m_network->m_globalAff->grantCh(sgid.groupId, talker.unitId, peerId, fne_lookups::GRANT_TIMER_TIMEOUT, true)) {
        LogWarning(LOG_P25, "P25 ROAMING GROUP CALL, PEER %u held grant request not granted, group already granted, srcId = %u, dstId = %u",
            peerId, talker.unitId, sgid.groupId);
        return;
    }

    LogInfoEx(LOG_P25, "P25 ROAMING GROUP CALL, PEER %u held grant request granted, srcId = %u, dstId = %u", peerId, talker.unitId, sgid.groupId);
    const uint8_t partyFlags = roamer ? NET_CTRL_SRC_SUID : 0U;
    for (const auto& peer : m_network->peersSnapshot()) {
        write_TSDU_Grant(peer.first, talker.unitId, sgid.groupId, serviceOptions, true, peer.first == peerId, netId, sysId, partyFlags);
    }
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Helper to hand group voice to roaming group call control. */

bool TagP25Data::routeRoamingGroupVoice(uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
    uint32_t streamId, bool fromUpstream, DUID::E duid, bool& result, bool& localPath)
{
    localPath = false;

    const uint32_t ownNetId = m_network->m_roamingConfig.netId();
    const uint32_t ownSysId = m_network->m_roamingConfig.sysId();
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    const uint8_t controlByte = buffer[14U];
    const uint32_t sysId = GET_UINT16(buffer, 11U);
    const uint32_t netId = GET_UINT24(buffer, 16U);
    if (dstId == 0U || dstId > ROAM_MAX_GROUP_ID) {
        return false;
    }

    // the destination flag on group voice names a group of the system in the header's WACN ID and System ID
    GroupVoiceFrame frame;
    const bool dstSuid = (controlByte & NET_CTRL_DST_SUID) == NET_CTRL_DST_SUID;
    if (dstSuid) {
        if (!SUID::validIdentity(netId, sysId)) {
            return false;
        }
        frame.sgid.netId = netId;
        frame.sgid.sysId = sysId;
    }
    else {
        frame.sgid.netId = ownNetId;
        frame.sgid.sysId = ownSysId;
    }
    frame.sgid.groupId = dstId;

    if (!m_network->m_roamingGroupCall->controls(frame.sgid)) {
        return false;
    }

    // a voice channel carries the talk spurts of its site, which group call control knows by the control channel host
    frame.ingress.peerId = peerId;
    frame.ingress.upstream = fromUpstream;
    if (!fromUpstream) {
        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
        if (connection != nullptr && connection->ccPeerId() > 0U)
            frame.ingress.peerId = connection->ccPeerId();
    }

    uint32_t linkNetId = 0U, linkSysId = 0U;
    frame.ingressFne = isForeignSystemLink(peerId, fromUpstream, linkNetId, linkSysId);
    frame.streamId = streamId;
    if ((controlByte & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID) {
        frame.talker.netId = netId;
        frame.talker.sysId = sysId;
    }
    else {
        frame.talker.netId = ownNetId;
        frame.talker.sysId = ownSysId;
    }
    frame.talker.unitId = srcId;

    // a host of this system that carries the talker SUID field names a talker of a third system there, beside Unit ID 0
    //  unflagged; group call control admits it only as a roamer the host serves, like any talker a host names. Another
    //  FNE's field is never read: the group home names the talker of its talk spurt in its group call control messages
    if (!fromUpstream && !frame.ingressFne && dstSuid && (controlByte & NET_CTRL_SRC_SUID) == 0U && srcId == 0U) {
        SUID named;
        if (carriesTalkerSuid(m_network->findPeer(peerId)) && BaseNetwork::readP25TalkerSuid(buffer, len, named) &&
            talkerOfThirdSystem(ownNetId, ownSysId, frame.sgid, named)) {
            frame.talker = named;
        }
    }

    frame.terminator = duid == DUID::TDU || duid == DUID::TDULC;
    frame.serviceOptions = (duid == DUID::LDU1) ? ldu1ServiceOptions(buffer, len) : 0U;

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    GroupVoiceDecision decision;
    switch (m_network->m_roamingGroupCall->routeVoice(frame, now, decision)) {
    case GroupVoiceRoute::NOT_CONTROLLED:
        return false;
    case GroupVoiceRoute::DROP:
        result = false;
        return true;
    default:
        break;
    }

    for (const GroupVoiceHop& hop : decision.hops) {
        writeRoamingGroupVoice(buffer, len, peerId, ssrc, pktSeq, hop, decision);
    }

    // the messages that end the talk spurt follow the terminator on every hop
    runActions(decision.afterFrame);

    if (!decision.deliverLocal) {
        result = true;
        return true;
    }

    // the group home's own sites hear the talk spurt on the talkgroup path, the talker named as this system sees it
    uint32_t viewSrcId = 0U, viewNetId = 0U, viewSysId = 0U;
    uint8_t flags = 0U;
    groupHeaderView(ownNetId, ownSysId, decision.sgid, decision.talker, false, viewSrcId, flags, viewNetId, viewSysId);
    SET_UINT24(viewSrcId, buffer, 5U);
    SET_UINT24(decision.sgid.groupId, buffer, 8U);
    SET_UINT16(viewSysId, buffer, 11U);
    buffer[14U] = (uint8_t)((controlByte & ~(NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID)) | flags);
    SET_UINT24(viewNetId, buffer, 16U);

    // the home's own sites name any talker in the header; a talker SUID field the frame arrived with is not passed on
    BaseNetwork::writeP25TalkerSuid(buffer, len, SUID());
    localPath = true;
    return false;
}

/* Helper to write a group voice frame on one hop of a roaming group call. */

void TagP25Data::writeRoamingGroupVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
    const GroupVoiceHop& hop, const GroupVoiceDecision& decision)
{
    DECLARE_UINT8_ARRAY(outboundPeerBuffer, len);
    ::memcpy(outboundPeerBuffer, buffer, len);

    uint32_t srcId = 0U, netId = 0U, sysId = 0U;
    uint8_t flags = 0U;
    groupHeaderView(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(), decision.sgid, decision.talker, hop.linkIsFne,
        srcId, flags, netId, sysId);
    SET_UINT24(srcId, outboundPeerBuffer, 5U);
    SET_UINT24(decision.sgid.groupId, outboundPeerBuffer, 8U);
    SET_UINT16(sysId, outboundPeerBuffer, 11U);
    outboundPeerBuffer[14U] = (uint8_t)((outboundPeerBuffer[14U] & ~(NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID | NET_CTRL_U2U)) | flags);
    SET_UINT24(netId, outboundPeerBuffer, 16U);

    // only this FNE names a talker in the talker SUID field, and only toward a host that carries it: the field the frame
    //  arrived with is never passed on, and every other receiver gets a zero packet pad
    BaseNetwork::writeP25TalkerSuid(outboundPeerBuffer, len, SUID());
    DECLARE_UINT8_ARRAY(namedPeerBuffer, len);
    ::memcpy(namedPeerBuffer, outboundPeerBuffer, len);
    const bool named = !hop.linkIsFne && talkerOfThirdSystem(m_network->m_roamingConfig.netId(), m_network->m_roamingConfig.sysId(),
        decision.sgid, decision.talker) && BaseNetwork::writeP25TalkerSuid(namedPeerBuffer, len, decision.talker);

    if (!hop.link.upstream) {
        // a site's control channel and its voice channels, or a downstream FNE; never back to the peer the frame came from
        for (const auto& peer : m_network->peersSnapshot()) {
            if (peer.second == nullptr || peer.first == peerId) {
                continue;
            }

            if (peer.first == hop.link.peerId || (!hop.linkIsFne && peer.second->ccPeerId() == hop.link.peerId)) {
                m_network->writePeer(peer.first, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 },
                    (named && carriesTalkerSuid(peer.second)) ? namedPeerBuffer : outboundPeerBuffer, len, pktSeq, hop.streamId);
            }
        }
        return;
    }

    for (auto peer : m_network->m_host->m_peerNetworks) {
        if (peer.second->getPeerId() != hop.link.peerId) {
            continue;
        }

        if (peer.second->isEnabled()) {
            if (peer.second->isReplica()) {
                peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, hop.streamId,
                    false, 0U, ssrc);
            }
            else {
                peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, hop.streamId);
            }
        }
        break;
    }
}
