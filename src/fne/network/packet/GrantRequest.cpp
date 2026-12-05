// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2023-2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "fne/Defines.h"
#include "common/Log.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/TagDMRData.h"
#include "network/callhandler/TagP25Data.h"
#include "network/callhandler/TagNXDNData.h"
#include "HostFNE.h"

using namespace network;
using namespace network::callhandler;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Handles NET_FUNC::GRANT_REQ packets. */

void TrafficNetwork::PacketHandler::grantRequest(TrafficNetwork* network, 
    NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now)
{
    TrafficNetwork::PeerConnectionPtr connection = network->findPeer(peerId);
    if (peerId > 0 && connection != nullptr) {
        std::string ip = udp::Socket::address(req->address);

        // validate peer (simple validation really)
        if (connection->connected() && connection->address() == ip) {
            // validate packet length before accessing the source ID, destination ID, slot, state, and service options fields
            if (req->length < 22) {
                network->writePeerNAK(peerId, streamId, TAG_REPEATER_GRANT, NET_CONN_NAK_ILLEGAL_PACKET);
                return;
            }

            // bytes 4-8 carry the source radio's home WACN ID and System ID; zero means this system; a request shorter
            //  than a complete GRANT_REQ (an older peer) names no home system and is processed as before
            uint32_t srcNetId = 0U;
            uint32_t srcSysId = 0U;
            if (req->length >= static_cast<int>(roaming::ROAM_GRANT_REQ_LEN) &&
                !roaming::P25Roaming::decodeGrantSource(req->buffer, static_cast<uint32_t>(req->length), srcNetId, srcSysId)) {
                LogWarning(LOG_MASTER, "PEER %u (%s) malformed grant request, length = %d, dropped", peerId,
                    connection->identWithQualifier().c_str(), req->length);
                return;
            }

            const bool ownSystem = (srcNetId == 0U && srcSysId == 0U) ||
                (network->m_roamingConfig.enabled() && srcNetId == network->m_roamingConfig.netId() &&
                 srcSysId == network->m_roamingConfig.sysId());
            // a roaming source is accepted only from a site that negotiated P25 roaming on this link
            if (!ownSystem && (!network->m_roamingConfig.enabled() || !connection->p25RoamingCapable())) {
                uint32_t suppressed = 0U;
                if (network->roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_MASTER, "PEER %u (%s) grant request for a roaming source ($%05X.$%03X) on a link without P25 roaming, dropped, suppressed = %u",
                        peerId, connection->identWithQualifier().c_str(), srcNetId, srcSysId, suppressed);
                }
                return;
            }

            uint32_t srcId = GET_UINT24(req->buffer, 11U);                  // Source Address
            uint32_t dstId = GET_UINT24(req->buffer, 15U);                  // Destination Address

            // byte 19 carries the slot, the unit-to-unit flag and the party flags saying which party bytes 4-8 name
            const uint8_t partyFlags = roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN;
            uint8_t slot = req->buffer[19U] & static_cast<uint8_t>(~partyFlags);
            uint8_t roamFlags = req->buffer[19U] & partyFlags;

            bool unitToUnit = (req->buffer[19U] & 0x80U) == 0x80U;

            DVM_STATE state = (DVM_STATE)req->buffer[20U];                  // DVM Mode State
            uint8_t serviceOptions = req->buffer[21U];                     // Service Options

            // a P25 home identity serves only P25
            if (!ownSystem && state != STATE_P25) {
                LogWarning(LOG_MASTER, "PEER %u (%s) grant request for a roaming source ($%05X.$%03X.$%06X) is not supported for this service, dropped",
                    peerId, connection->identWithQualifier().c_str(), srcNetId, srcSysId, srcId);
                return;
            }

            // the party flags only have a meaning beside a P25 home system in bytes 4-8; the destination flag names a
            //  unit destination (unit-to-unit) or a group of that system (group), and the own-source flag is only
            //  valid with it
            const bool homeSystem = srcNetId != 0U || srcSysId != 0U;
            if (roamFlags != 0U && (!homeSystem || state != STATE_P25 || roamFlags == roaming::ROAM_GRANT_REQ_SRC_OWN)) {
                uint32_t suppressed = 0U;
                if (network->roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_MASTER, "PEER %u (%s) malformed grant request party flags, flags = $%02X, srcId = %u, dstId = %u, dropped, suppressed = %u",
                        peerId, connection->identWithQualifier().c_str(), roamFlags, srcId, dstId, suppressed);
                }
                return;
            }

            // both parties of this system's own identity are plain units of this system
            if (ownSystem) {
                roamFlags = 0U;
            }

            // a host that carries the talker SUID field names a unit of a third system asking for a group of the system
            //  in bytes 4-8 in full in bytes 24-31; the field is read only beside the destination flag alone, and only
            //  from such a host
            roaming::SUID talker;
            bool talkerNamed = false;
            if (roamFlags == roaming::ROAM_GRANT_REQ_DST && !unitToUnit && connection->p25TalkerSuid() &&
                connection->peerClass() != PEER_CONN_CLASS_NEIGHBOR &&
                req->length >= static_cast<int>(roaming::ROAM_GRANT_REQ_TALKER_LEN)) {
                talkerNamed = roaming::P25Roaming::decodeTalkerSuid(req->buffer, static_cast<uint32_t>(req->length), roaming::ROAM_GRANT_REQ_LEN,
                    talker);
            }

            switch (state) {
            case STATE_DMR:
                if (network->m_dmrEnabled) {
                    if (network->m_tagDMR != nullptr) {
                        network->m_tagDMR->processGrantReq(srcId, dstId, slot, unitToUnit, serviceOptions,
                            peerId, req->rtpHeader.getSequence(), streamId);
                    } else {
                        network->writePeerNAK(peerId, streamId, TAG_DMR_DATA, NET_CONN_NAK_MODE_NOT_ENABLED);
                    }
                }
                break;
            case STATE_P25:
                if (network->m_p25Enabled) {
                    if (network->m_tagP25 != nullptr) {
                        network->m_tagP25->processGrantReq(srcId, dstId, unitToUnit, serviceOptions,
                            peerId, req->rtpHeader.getSequence(), streamId, ownSystem ? 0U : srcNetId, ownSystem ? 0U : srcSysId, roamFlags,
                            talkerNamed ? &talker : nullptr);
                    } else {
                        network->writePeerNAK(peerId, streamId, TAG_P25_DATA, NET_CONN_NAK_MODE_NOT_ENABLED);
                    }
                }
                break;
            case STATE_NXDN:
                if (network->m_nxdnEnabled) {
                    if (network->m_tagNXDN != nullptr) {
                        network->m_tagNXDN->processGrantReq(srcId, dstId, unitToUnit, serviceOptions,
                            peerId, req->rtpHeader.getSequence(), streamId);
                    } else {
                        network->writePeerNAK(peerId, streamId, TAG_NXDN_DATA, NET_CONN_NAK_MODE_NOT_ENABLED);
                    }
                }
                break;
            default:
                network->writePeerNAK(peerId, streamId, TAG_REPEATER_GRANT, NET_CONN_NAK_ILLEGAL_PACKET);
                Utils::dump("Unknown state for grant request from the peer", req->buffer, req->length);
                break;
            }
        }
    }
}

/* Handles NET_FUNC::GRANT_REL packets. */

void TrafficNetwork::PacketHandler::grantRelease(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now)
{
    TrafficNetwork::PeerConnectionPtr connection = network->findPeer(peerId);
    if (peerId == 0U || connection == nullptr)
        return;

    // validate packet length before accessing the source ID, destination ID, unit-to-unit, and failed fields
    if (req->length < 22) {
        network->writePeerNAK(peerId, streamId, TAG_REPEATER_GRANT, NET_CONN_NAK_ILLEGAL_PACKET);
        return;
    }

    const std::string ip = udp::Socket::address(req->address);
    if (!connection->connected() || connection->address() != ip)
        return;

    const uint32_t srcId = GET_UINT24(req->buffer, 11U);
    const uint32_t dstId = GET_UINT24(req->buffer, 15U);
    const bool unitToUnit = (req->buffer[19U] & 0x80U) == 0x80U;
    const bool failed = (req->buffer[21U] & NET_GRANT_RELEASE_FAILED) == NET_GRANT_RELEASE_FAILED;

    // bytes 4-8 carry a roaming source's home WACN ID and System ID as in the grant request (zero from own units and
    //  older peers); the grant was stored under the source's home Unit ID
    uint32_t srcNetId = 0U;
    uint32_t srcSysId = 0U;
    const uint32_t length = static_cast<uint32_t>(req->length);
    if (length >= roaming::ROAM_GRANT_REQ_LEN && !roaming::P25Roaming::decodeGrantSource(req->buffer, length, srcNetId, srcSysId)) {
        LogWarning(LOG_MASTER, "PEER %u (%s) malformed grant release, length = %d, dropped", peerId,
            connection->identWithQualifier().c_str(), req->length);
        return;
    }

    const bool ownSystem = (srcNetId == 0U && srcSysId == 0U) ||
        (network->m_roamingConfig.enabled() && srcNetId == network->m_roamingConfig.netId() &&
         srcSysId == network->m_roamingConfig.sysId());
    if (!ownSystem) {
        // only a group grant is ever stored for a roaming source, and only from a link that negotiated P25 roaming
        if (!network->m_roamingConfig.enabled() || !connection->p25RoamingCapable() || unitToUnit) {
            uint32_t suppressed = 0U;
            if (network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_MASTER, "PEER %u (%s) grant release for a roaming source ($%05X.$%03X) not held, dropped, srcId = %u, dstId = %u, u2u = %u, suppressed = %u",
                    peerId, connection->identWithQualifier().c_str(), srcNetId, srcSysId, srcId, dstId, unitToUnit, suppressed);
            }
            return;
        }
    }

    network->processGrantRelease(srcId, dstId, unitToUnit, peerId, failed);
}
