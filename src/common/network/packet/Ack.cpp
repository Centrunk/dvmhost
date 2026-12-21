// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2017-2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "common/Log.h"
#include "network/Network.h"

using namespace network;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Handles NET_FUNC::ACK packets. */

bool Network::PacketHandler::ack(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
    const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length)
{
    (void)peerId;
    (void)streamId;
    (void)now;
    (void)fneHeader;

    switch (network->m_status) {
        case NET_STAT_WAITING_LOGIN:
            LogInfoEx(LOG_NET, "PEER %u RPTL ACK, performing login exchange, remotePeerId = %u", network->m_peerId, rtpHeader.getSSRC());

            ::memcpy(network->m_salt, buffer + 6U, sizeof(uint32_t));
            network->writeAuthorisation();

            network->m_status = NET_STAT_WAITING_AUTHORISATION;
            network->m_timeoutTimer.start();
            network->m_retryTimer.start();
            break;
        case NET_STAT_WAITING_AUTHORISATION:
            LogInfoEx(LOG_NET, "PEER %u RPTK ACK, performing configuration exchange, remotePeerId = %u", network->m_peerId, rtpHeader.getSSRC());

            network->writeConfig();

            network->m_status = NET_STAT_WAITING_CONFIG;
            network->m_timeoutTimer.start();
            network->m_retryTimer.start();
            break;
        case NET_STAT_WAITING_CONFIG:
            LogInfoEx(LOG_NET, "PEER %u RPTC ACK, logged into the master successfully, remotePeerId = %u", network->m_peerId, rtpHeader.getSSRC());
            network->m_loginStreamId = 0U;
            network->m_remotePeerId = rtpHeader.getSSRC();

            network->pktSeq(true);
            network->m_status = NET_STAT_RUNNING;
            network->m_loginCount++;

            // P25 roaming is active only when this peer offered it and the master answered capable;
            //  older masters send a 1-byte payload without the capability bit
            network->m_p25RoamingActive = false;
            network->m_masterP25NetId = 0U;
            network->m_masterP25SysId = 0U;
            network->m_masterP25UnitCall = false;
            network->m_masterP25SystemWuid = false;
            network->m_masterP25ConfirmedGroup = false;
            network->m_masterP25GroupCallPermission = false;
            network->m_masterP25Version = roaming::ROAM_VERSION;
            network->m_masterP25Capable = false;
            network->m_masterP25TalkerSuid = false;
            network->m_masterP25IssiGateway = false;
            if (length > 6) {
                bool capable = false;
                bool unitCall = false;
                bool systemWuid = false;
                bool confirmedGroup = false;
                bool talkerSuid = false;
                bool groupCallPermission = false;
                bool isgw = false;
                uint32_t masterNetId = 0U;
                uint32_t masterSysId = 0U;
                uint8_t masterVersion = roaming::ROAM_VERSION;
                const bool decoded = roaming::P25Roaming::decodeConfigAck(buffer + 6U, static_cast<uint32_t>(length - 6), capable, masterNetId, masterSysId,
                    &unitCall, &masterVersion, &systemWuid, &confirmedGroup, &talkerSuid, &groupCallPermission, &isgw);

                // a master that answers capable understands parties named by home identity and the protocol tag of a
                //  unit registration, whether or not this peer offered roaming; an older master never sets the bit
                network->m_masterP25Capable = decoded && capable;
                // this peer always offers the talker SUID field; the master confirms it with the capability bit
                network->m_masterP25TalkerSuid = decoded && capable && talkerSuid;
                if (network->m_p25RoamingOffered && decoded && capable) {
                    // identity first, so a reader that sees the flag raised also sees the identity; unit call control
                    //  needs both ends to offer it
                    network->m_masterP25NetId = masterNetId;
                    network->m_masterP25SysId = masterSysId;
                    network->m_masterP25UnitCall = unitCall && network->m_p25RoamingUnitCall;
                    network->m_masterP25SystemWuid = systemWuid && network->m_masterP25UnitCall && network->m_p25RoamingSystemWuid;
                    // this build offers the confirmed group call procedures wherever it offers unit call control
                    network->m_masterP25ConfirmedGroup = confirmedGroup && network->m_masterP25UnitCall;
                    // this build offers the group call permission bits wherever it offers roaming
                    network->m_masterP25GroupCallPermission = groupCallPermission;
                    network->m_masterP25Version = masterVersion;
                    // a gateway serves only when the master admitted it; the master never admits a peer that did not offer
                    network->m_masterP25IssiGateway = isgw && !network->m_p25RoamingIsgwSystems.empty();
                    network->m_p25RoamingActive = true;
                    LogInfoEx(LOG_NET, "PEER %u RPTC ACK, P25 roaming negotiated, master netId = $%05X, sysId = $%03X, version = %u, systemWuid = %u",
                        network->m_peerId, masterNetId, masterSysId, (uint32_t)masterVersion, network->m_masterP25SystemWuid ? 1U : 0U);
                    if (!network->m_p25RoamingIsgwSystems.empty() && !network->m_masterP25IssiGateway) {
                        LogWarning(LOG_NET, "PEER %u RPTC ACK, master did not admit this FNE as an ISSI gateway, check its peer list and p25RoamingIssiGatewaySystems",
                            network->m_peerId);
                    }
                }
                else if (network->m_p25RoamingOffered && !decoded) {
                    LogWarning(LOG_NET, "PEER %u RPTC ACK, malformed P25 roaming payload, roaming not negotiated", network->m_peerId);
                }
                else if (network->m_p25RoamingOffered && !network->m_p25RoamingIsgwSystems.empty()) {
                    LogWarning(LOG_NET, "PEER %u RPTC ACK, master refused this FNE as an ISSI gateway, check its peer list, p25RoamingIssiGatewaySystems and system identity",
                        network->m_peerId);
                }
                else if (network->m_p25RoamingOffered) {
                    LogWarning(LOG_NET, "PEER %u RPTC ACK, master is not P25 roaming capable, roamer registrations will fail until the FNE enables P25 roaming",
                        network->m_peerId);
                }
            }

            // fire off peer connected callback if we have one
            if (network->m_peerConnectedCallback != nullptr) {
                network->m_peerConnectedCallback();
            }

            network->m_timeoutTimer.start();
            network->m_retryTimer.setTimeout(DEFAULT_RETRY_TIME);
            network->m_retryTimer.start();

            if (length > 6) {
                bool useAlternatePortForDiagnostics = (buffer[6U] & 0x80U) == 0x80U;
                if (!useAlternatePortForDiagnostics) {
                    // disable diagnostic and activity logging automatically if the master doesn't utilize the secondary port
                    network->m_allowDiagnosticTransfer = false;
                    network->m_allowActivityTransfer = false;
                    LogError(LOG_NET, "PEER %u RPTC ACK, master does not enable secondary port for metadata, diagnostic and activity logging are disabled, remotePeerId = %u", network->m_peerId, rtpHeader.getSSRC());
                    LogError(LOG_NET, "PEER %u RPTC ACK, **please update your FNE**, secondary port for metadata, is required for all services as of R05A04, remotePeerId = %u", network->m_peerId, rtpHeader.getSSRC());
                }
            }
            break;
        default:
            break;
    }

    return false;
}
