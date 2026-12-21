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
#include "HostFNE.h"

using namespace network;

#include <cstring>

// ---------------------------------------------------------------------------
//  Global Functions
// ---------------------------------------------------------------------------

namespace
{
    /* Resolves the connection class a peer's RPTC configuration selects. */

    PEER_CONN_CLASS resolveOfferedPeerClass(const json::object& peerConfig)
    {
        // older peers report their class through the sysView and externalPeer booleans (externalPeer wins),
        //  newer peers send peerClass, which overrides both
        PEER_CONN_CLASS peerClass = PEER_CONN_CLASS_STANDARD;

        const json::object::const_iterator sysView = peerConfig.find("sysView");
        if (sysView != peerConfig.end() && sysView->second.is<bool>() && sysView->second.get<bool>()) {
            peerClass = PEER_CONN_CLASS_SYSVIEW;
        }

        const json::object::const_iterator externalPeer = peerConfig.find("externalPeer");
        if (externalPeer != peerConfig.end() && externalPeer->second.is<bool>() && externalPeer->second.get<bool>()) {
            peerClass = PEER_CONN_CLASS_NEIGHBOR;
        }

        const json::object::const_iterator explicitClass = peerConfig.find("peerClass");
        if (explicitClass != peerConfig.end() && explicitClass->second.is<uint32_t>()) {
            uint32_t value = explicitClass->second.get<uint32_t>();
            if (value >= PEER_CONN_CLASS_INVALID)
                value = PEER_CONN_CLASS_STANDARD;
            peerClass = (PEER_CONN_CLASS)value;
        }

        return peerClass;
    }

    /* Determines if a peer's RPTC configuration identifies a bridge or patch application. */

    bool isBridgeOrPatchSoftware(const json::object& peerConfig)
    {
        // every dvmbridge build reports a software identifier starting BRIDGE_R and every dvmpatch build one starting
        //  PATCH_R (src/bridge/Defines.h, src/patch/Defines.h); a host reports DVM_R, and neither application sends any
        //  other key that tells it apart from a host
        const json::object::const_iterator software = peerConfig.find("software");
        if (software == peerConfig.end() || !software->second.is<std::string>()) {
            return false;
        }

        const std::string value = software->second.get<std::string>();
        return value.rfind("BRIDGE_R", 0U) == 0U || value.rfind("PATCH_R", 0U) == 0U;
    }
} // namespace

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Handles NET_FUNC::RPTC packets. */

void TrafficNetwork::PacketHandler::repeaterConfig(TrafficNetwork* network, 
    NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now)
{
    // validate the incoming packet length for a repeater configuration packet
    if (req == nullptr || req->buffer == nullptr || !TrafficNetwork::validRepeaterConfigLength(req->length)) {
        LogWarning(LOG_MASTER, "PEER %u RPTC, malformed packet length", peerId);
        return;
    }

    if (peerId > 0) {
        std::lock_guard<std::mutex> peerGuard(TrafficNetwork::getPeerStateLock(peerId));

        TrafficNetwork::PeerConnectionPtr connection = network->findPeer(peerId);
        if (connection != nullptr) {
            connection->lastPing(now);

            if (connection->connectionState() == NET_STAT_WAITING_CONFIG) {
                // validate packet length before accessing the configuration payload
                if (req->length < static_cast<int>(REPEATER_PCKT_HDR_LEN)) {
                    network->writePeerNAK(peerId, streamId, TAG_REPEATER_AUTH, NET_CONN_NAK_ILLEGAL_PACKET);
                    return;
                }

                const size_t payloadLength = (size_t)(req->length - REPEATER_PCKT_HDR_LEN);
                std::string payload((const char *)(req->buffer + REPEATER_PCKT_HDR_LEN), payloadLength);

                // parse JSON body
                json::value v;
                std::string err = json::parse(v, payload);
                if (!err.empty()) {
                    LogWarning(LOG_MASTER, "PEER %u RPTC NAK, supplied invalid configuration data", peerId);
                    network->writePeerNAK(peerId, TAG_REPEATER_AUTH, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                    network->disconnectPeer(peerId, connection);
                }
                else  {
                    // ensure parsed JSON is an object
                    if (!v.is<json::object>()) {
                        LogWarning(LOG_MASTER, "PEER %u RPTC NAK, supplied invalid configuration data", peerId);
                        network->writePeerNAK(peerId, TAG_REPEATER_AUTH, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                        network->disconnectPeer(peerId, connection);
                    }
                    else {
                        // validate the P25 identity before any connection state changes
                        json::object offered = v.get<json::object>();
                        // the neighbor decision uses the same precedence as the peer class assigned below
                        const bool neighborOffer = resolveOfferedPeerClass(offered) == PEER_CONN_CLASS_NEIGHBOR;
                        roaming::RoamingPeerConfig peerRoaming;
                        const RoamingLogin::E roamingLogin = network->m_roamingConfig.evaluateLogin(offered, neighborOffer, peerRoaming, peerId);
                        if (roamingLogin == RoamingLogin::REJECT_MISMATCH) {
                            LogError(LOG_MASTER, "PEER %u RPTC NAK, P25 identity mismatch, peer netId = $%05X, sysId = $%03X, system netId = $%05X, sysId = $%03X",
                                peerId, peerRoaming.netId, peerRoaming.sysId, network->m_roamingConfig.netId(), network->m_roamingConfig.sysId());
                            network->writePeerNAK(peerId, TAG_REPEATER_CONFIG, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                            network->disconnectPeer(peerId, connection);
                            return;
                        }

                        if (roamingLogin == RoamingLogin::REJECT_PROTECTED_WACN) {
                            LogError(LOG_MASTER, "PEER %u RPTC NAK, offered P25 netId = $%05X lies in the protected BEE00 - BEEFF range, which must never be used",
                                peerId, peerRoaming.netId);
                            network->writePeerNAK(peerId, TAG_REPEATER_CONFIG, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                            network->disconnectPeer(peerId, connection);
                            return;
                        }

                        if (roamingLogin == RoamingLogin::SAME_SYSTEM_FNE) {
                            std::string offeredIdentity = "* UNK *";
                            const json::object::const_iterator ident = offered.find("identity");
                            if (ident != offered.end() && ident->second.is<std::string>()) {
                                offeredIdentity = ident->second.get<std::string>();
                            }

                            LogWarning(LOG_MASTER, "PEER %u (%s) downstream FNE offers this system's own P25 identity, netId = $%05X, sysId = $%03X, link is not roaming capable",
                                peerId, offeredIdentity.c_str(), peerRoaming.netId, peerRoaming.sysId);
                        }

                        // a pin refuses roaming only; the peer logs in as one without it
                        if (roamingLogin == RoamingLogin::PIN_REFUSED) {
                            uint32_t pinNetId = 0U, pinSysId = 0U;
                            if (network->m_roamingConfig.peerPin(peerId, pinNetId, pinSysId)) {
                                LogWarning(LOG_MASTER, "PEER %u downstream FNE claims P25 netId = $%05X, sysId = $%03X, pinned to netId = $%05X, sysId = $%03X, link is not roaming capable",
                                    peerId, peerRoaming.netId, peerRoaming.sysId, pinNetId, pinSysId);
                            }
                            else {
                                LogWarning(LOG_MASTER, "PEER %u downstream FNE claims P25 netId = $%05X, sysId = $%03X, pinned to other peers, link is not roaming capable",
                                    peerId, peerRoaming.netId, peerRoaming.sysId);
                            }
                        }

                        connection->config(v.get<json::object>());
                        connection->connectionState(NET_STAT_RUNNING);
                        connection->connected(true);
                        connection->pingsReceived(0U);
                        connection->lastPing(now);
                        connection->missedMetadataUpdates(0U);

                        lookups::PeerId peerEntry = network->m_peerListLookup->find(peerId);
                        if (!peerEntry.peerDefault()) {
                            if (peerEntry.hasCallPriority()) {
                                connection->hasCallPriority(peerEntry.hasCallPriority());
                                LogInfoEx(LOG_MASTER, "PEER %u >> Has Call Priority", peerId);
                            }
                        }

                        network->storePeer(peerId, connection);

                        // attach extra notification data to the RPTC ACK to notify the peer of 
                        // the use of the alternate diagnostic port
                        // payload byte 0 bit 7 always marks the alternate diagnostics port; bit 6 and the master P25
                        //  identity are added when this FNE has a P25 identity, and only for a peer that offered a P25
                        //  identity or said it understands home identities; an older peer gets the 1 byte payload it
                        //  always had
                        const json::object::const_iterator homeIdentity = offered.find("p25HomeIdentity");
                        const bool homeIdentityPeer = homeIdentity != offered.end() && homeIdentity->second.is<bool>() &&
                            homeIdentity->second.get<bool>();
                        const bool roamingAware = homeIdentityPeer || offered.find("p25Roaming") != offered.end();

                        // a peer that reads and writes the talker SUID field says so; it is confirmed in the ACK below
                        const json::object::const_iterator talkerSuid = offered.find("p25TalkerSuid");
                        const bool talkerSuidPeer = talkerSuid != offered.end() && talkerSuid->second.is<bool>() &&
                            talkerSuid->second.get<bool>();

                        // the payload is built once the mobility service has recorded the link (below), as a
                        //  claim of a system another link already holds is refused there
                        bool roamingRefused = roamingLogin == RoamingLogin::PIN_REFUSED;

                        // roaming capability is raised once the mobility service has recorded the link
                        connection->p25RoamingCapable(false);
                        connection->p25HomeIdentity(homeIdentityPeer);
                        connection->p25TalkerSuid(false);

                        json::object peerConfig = connection->config();

                        std::string identity = "* UNK *";
                        if (peerConfig["identity"].is<std::string>()) {
                            identity = peerConfig["identity"].getDefault<std::string>("* UNK *");
                            connection->identity(identity);
                            LogInfoEx(LOG_MASTER, "PEER %u >> Identity [%8s]", peerId, identity.c_str());
                        }

                        if (peerConfig["software"].is<std::string>()) {
                            std::string software = peerConfig["software"].get<std::string>();
                            LogInfoEx(LOG_MASTER, "PEER %u >> Software Version [%s]", peerId, software.c_str());
                        }

                        if (peerConfig["modes"].is<json::object>()) {
                            json::object modes = peerConfig["modes"].get<json::object>();
                            if (modes["dmr"].is<bool>())
                                connection->dmr(modes["dmr"].getDefault<bool>(true));
                            if (modes["p25"].is<bool>())
                                connection->p25(modes["p25"].getDefault<bool>(true));
                            if (modes["nxdn"].is<bool>())
                                connection->nxdn(modes["nxdn"].getDefault<bool>(true));
                            if (modes["analog"].is<bool>())
                                connection->analog(modes["analog"].getDefault<bool>(true));

                            if (connection->dmr() && connection->p25() && connection->nxdn() && connection->analog()) {
                                LogInfoEx(LOG_MASTER, "PEER %u >> Reported Modes [ALL]", peerId);
                            } else {
                                std::string modeStr = "";
                                if (connection->dmr())
                                    modeStr += "DMR ";
                                if (connection->p25())
                                    modeStr += "P25 ";
                                if (connection->nxdn())
                                    modeStr += "NXDN ";
                                if (connection->analog())
                                    modeStr += "ANALOG ";
                                modeStr.erase(modeStr.find_last_of(" "));

                                LogInfoEx(LOG_MASTER, "PEER %u >> Reported Modes [%s]", peerId, modeStr.c_str());
                            }
                        } else {
                            LogWarning(LOG_MASTER, "PEER %u >> No Modes Reported, All assumed enabled", peerId);
                        }

                        uint16_t dmrNetId = 1U;
                        uint32_t netId = p25::defines::WACN_STD_DEFAULT;
                        uint32_t sysId = 1U;

                        if (peerConfig["channel"].is<json::object>()) {
                            json::object channel = peerConfig["channel"].get<json::object>();
                            if (channel["dmrNetId"].is<uint16_t>())
                                dmrNetId = channel["dmrNetId"].getDefault<uint16_t>(dmrNetId);
                            if (channel["netId"].is<uint32_t>())
                                netId = channel["netId"].getDefault<uint32_t>(netId);
                            if (channel["sysId"].is<uint32_t>())
                                sysId = channel["sysId"].getDefault<uint32_t>(sysId);
                            LogInfoEx(LOG_MASTER, "PEER %u >> DMR Network ID [$%04X], Network ID [$%05X], System ID [$%03X]", peerId, dmrNetId, netId, sysId);
                        }

                        connection->dmrNetId(dmrNetId);
                        connection->netId(netId);
                        connection->sysId(sysId);

                        /*
                        ** bryanb: this is support for older configuration structs, newer peers should
                        **  send the peerClass value
                        */
                        {
                            // is the peer reporting it is a SysView peer?
                            if (peerConfig["sysView"].is<bool>()) {
                                bool sysView = peerConfig["sysView"].get<bool>();
                                if (sysView)
                                    LogInfoEx(LOG_MASTER, "PEER %u >> SysView Peer", peerId);
                            }
                        }

                        // determine the peer class (downstream FNE neighbor via externalPeer, or peerClass)
                        connection->peerClass(resolveOfferedPeerClass(peerConfig));

                        // a bridge or patch application reads every P25 party as an ID of this system and not the home
                        //  identity control bits; it hears group voice of a roaming talker with the talker named locally
                        const bool localForm = connection->peerClass() == PEER_CONN_CLASS_STANDARD && !homeIdentityPeer &&
                            isBridgeOrPatchSoftware(peerConfig);
                        connection->p25LocalForm(localForm);
                        if (localForm) {
                            LogInfoEx(LOG_MASTER, "PEER %u >> Bridge/Patch Application, P25 roaming talkers named locally", peerId);
                        }

                        // is the peer reporting it is a conventional peer?
                        if (peerConfig["conventionalPeer"].is<bool>()) {
                            if (network->m_allowConvSiteAffOverride) {
                                bool convPeer = peerConfig["conventionalPeer"].get<bool>();
                                connection->isConventional(convPeer);
                            } else {
                                bool conventionalPeer = false;
                                peerConfig["conventionalPeer"].set<bool>(conventionalPeer);
                            }
                        } else {
                            bool conventionalPeer = false;
                            peerConfig["conventionalPeer"].set<bool>(conventionalPeer);
                        }

                        // report peer class in log
                        switch (connection->peerClass()) {
                            case PEER_CONN_CLASS_NEIGHBOR:
                                LogInfoEx(LOG_MASTER, "PEER %u >> Downstream Neighbor FNE Peer", peerId);
                                break;
                            case PEER_CONN_CLASS_SYSVIEW:
                                LogInfoEx(LOG_MASTER, "PEER %u >> SysView Peer", peerId);
                                connection->isReplica(true);
                                break;
                            case PEER_CONN_CLASS_CONSOLE:
                                LogInfoEx(LOG_MASTER, "PEER %u >> Console Peer", peerId);
                                break;
                            case PEER_CONN_CLASS_STANDARD:
                            default:
                                if (connection->isConventional())
                                    LogInfoEx(LOG_MASTER, "PEER %u >> Conventional Peer", peerId);
                                else
                                    LogInfoEx(LOG_MASTER, "PEER %u >> Standard Peer", peerId);

                                if (network->m_verifyPeerSystem) {
                                    if (dmrNetId != network->m_systemDMRNetId) {
                                        LogWarning(LOG_MASTER, "PEER %u DMR Network ID mismatch (expected $%05X, got $%05X), dropping connection", peerId, network->m_systemDMRNetId, dmrNetId);
                                        network->writePeerNAK(peerId, TAG_REPEATER_AUTH, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                                        network->disconnectPeer(peerId, connection);
                                        return;
                                    }

                                    if (netId != network->m_systemNetId) {
                                        LogWarning(LOG_MASTER, "PEER %u Network ID mismatch (expected $%05X, got $%05X), dropping connection", peerId, network->m_systemNetId, netId);
                                        network->writePeerNAK(peerId, TAG_REPEATER_AUTH, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                                        network->disconnectPeer(peerId, connection);
                                        return;
                                    }

                                    if (sysId != network->m_systemSysId) {
                                        LogWarning(LOG_MASTER, "PEER %u System ID mismatch (expected $%03X, got $%03X), dropping connection", peerId, network->m_systemSysId, sysId);
                                        network->writePeerNAK(peerId, TAG_REPEATER_AUTH, NET_CONN_NAK_INVALID_CONFIG_DATA, req->address, req->addrLen);
                                        network->disconnectPeer(peerId, connection);
                                        return;
                                    }
                                }
                                break;
                        }

                        // for the purposes of maintaining backward compat with REST API users,
                        //  we will report the peer class via the old externalPeer and sysView boolean 
                        //  fields as well (consolePeer doesn't have a legacy field, but that's ok since 
                        //  it's only used for console connections which should be new enough to support 
                        //  the new peerClass field)
                        bool externalPeer = connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR;
                        peerConfig["externalPeer"].set<bool>(externalPeer);
                        bool sysViewPeer = connection->peerClass() == PEER_CONN_CLASS_SYSVIEW;
                        peerConfig["sysView"].set<bool>(sysViewPeer);
                        bool consolePeer = connection->peerClass() == PEER_CONN_CLASS_CONSOLE;
                        peerConfig["consolePeer"].set<bool>(consolePeer);
                        connection->config(peerConfig);

                        // is the peer reporting it is an downstream FNE neighbor peer?
                        /*
                        ** bryanb: don't change externalPeer to neighborPeer -- this will break backward
                        **  compat with older FNE versions (we're stuck with this naming :()
                        */
                        if (connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR) {
                            uint32_t masterPeerId = 0U;
                            if (peerConfig["masterPeerId"].is<uint32_t>()) {
                                masterPeerId = peerConfig["masterPeerId"].get<uint32_t>();
                                connection->masterId(masterPeerId);
                                LogInfoEx(LOG_MASTER, "PEER %u >> Master Peer ID [%u]", peerId, masterPeerId);
                            }

                            // master peer ID should never be zero for an neighbor peer -- use the peer ID instead
                            if (masterPeerId == 0U) {
                                LogWarning(LOG_MASTER, "PEER %u reports to be a downstream FNE neighbor peer but has not supplied a valid masterPeerId, using own peerId as masterPeerId (old FNE perhaps?)", peerId);
                                masterPeerId = peerId;
                            }

                            // check if the peer a peer replication participant
                            lookups::PeerId peerEntry = network->m_peerListLookup->find(req->peerId);
                            if (!peerEntry.peerDefault()) {
                                if (peerEntry.peerReplica()) {
                                    connection->isReplica(true);
                                    LogInfoEx(LOG_MASTER, "PEER %u >> Participates in Peer Replication", peerId);
                                }
                            }

                            if (network->m_enableSpanningTree) {
                                network->m_treeLock.lock();

                                // check if this peer is already connected via another peer
                                SpanningTree* tree = SpanningTree::findByMasterID(masterPeerId);
                                if (tree != nullptr) {
                                    // are we allowing a fast reconnect? (this happens when a connecting peer
                                    //  uses the same peer ID and master ID already announced in the tree, but
                                    //  the tree entry wasn't yet erased)
                                    if ((tree->id() == peerId && tree->masterId() == masterPeerId) &&
                                        network->m_spanningTreeFastReconnect) {
                                        LogWarning(LOG_STP, "PEER %u (%s) server already announced in server tree, fast peer reconnect, peerId = %u, masterId = %u, treePeerId = %u, treeMasterId = %u, connectionState = %u", peerId, connection->identWithQualifier().c_str(),
                                            peerId, masterPeerId, tree->id(), tree->masterId(), connection->connectionState());
                                        if (identity != tree->identity()) {
                                            LogWarning(LOG_STP, "PEER %u (%s) why has this server's announced identity changed? *big hmmmm*", peerId, connection->identWithQualifier().c_str());
                                        }
                                        SpanningTree::moveParent(tree, network->m_treeRoot);
                                        network->logSpanningTree(connection.get());
                                    } else {
                                        LogWarning(LOG_STP, "PEER %u (%s) RPTC NAK, server already connected via PEER %u, duplicate connection denied, peerId = %u, masterId = %u, treePeerId = %u, treeMasterId = %u, connectionState = %u", peerId, connection->identWithQualifier().c_str(),
                                            peerId, masterPeerId, tree->id(), tree->masterId(), tree->id(), connection->connectionState());
                                        network->writePeerNAK(peerId, TAG_REPEATER_CONFIG, NET_CONN_NAK_FNE_DUPLICATE_CONN, req->address, req->addrLen);
                                        network->m_treeLock.unlock();
                                        network->disconnectPeer(peerId, connection);
                                        return;
                                    }
                                } else {
                                    SpanningTree* node = new SpanningTree(peerId, masterPeerId, network->m_treeRoot);
                                    node->identity(identity);
                                    network->logSpanningTree(connection.get());
                                }

                                network->m_treeLock.unlock();
                            }
                        }

                        // P25 roaming link state for the mobility service; raised before the ACK is
                        //  written so a ROAMING frame sent right after the ACK finds the link negotiated
                        P25RoamingLink roamingLink;
                        roamingLink.peerId = peerId;
                        roamingLink.upstream = false;

                        // this FNE assigns a site host's roaming WUIDs only when the host offered it and its own pool
                        //  holds the whole system pool; any other host keeps assigning from its own pool
                        bool systemWuid = false;
                        if (!neighborOffer && roamingLogin == RoamingLogin::CAPABLE) {
                            switch (network->m_roamingConfig.evaluateSystemWuid(peerRoaming)) {
                            case RoamingWuidLogin::ASSIGNED:
                                systemWuid = true;
                                break;
                            case RoamingWuidLogin::OUTSIDE_HOST_POOL:
                                LogWarning(LOG_MASTER, "PEER %u roaming WUID pool %u - %u does not hold the system WUID pool %u - %u, the site assigns roaming WUIDs from its own pool and two roamers may share a WUID across sites",
                                    peerId, peerRoaming.wuidStart, peerRoaming.wuidEnd, network->m_roamingConfig.wuidStart(), network->m_roamingConfig.wuidEnd());
                                break;
                            case RoamingWuidLogin::NOT_OFFERED:
                                if (peerRoaming.unitCall && network->m_roamingConfig.wuidStart() != 0U) {
                                    LogWarning(LOG_MASTER, "PEER %u does not take system WUIDs, the site assigns roaming WUIDs from its own pool; give it a pool outside the system WUID pool %u - %u",
                                        peerId, network->m_roamingConfig.wuidStart(), network->m_roamingConfig.wuidEnd());
                                }
                                break;
                            case RoamingWuidLogin::NO_POOL:
                            default:
                                break;
                            }
                        }

                        // An ISSI gateway of this system joins the gateway set only when the peer list marks it as one
                        //  and every remote system it offers is permitted. It never carries roaming of its own: its
                        //  ROAMING messages reach the roaming services only inside ROAM_ISGW_ENVELOPE. Any other login
                        //  of the peer ends a gateway entry it held.
                        bool issiGateway = false;
                        if (roamingLogin == RoamingLogin::ISSI_GATEWAY) {
                            lookups::PeerId gatewayEntry = network->m_peerListLookup->find(peerId);
                            const uint8_t priority = (!gatewayEntry.peerDefault() && gatewayEntry.issiGateway()) ?
                                gatewayEntry.issiGatewayPriority() : 0U;
                            switch (network->m_issiGateways.admit(peerId, priority, peerRoaming.isgwSystems, peerRoaming.version, now)) {
                            case IssiGatewayAdmit::OK:
                                issiGateway = true;
                                LogInfoEx(LOG_MASTER, "PEER %u >> ISSI Gateway [priority %u, systems %u, version %u]", peerId, priority,
                                    (uint32_t)peerRoaming.isgwSystems.size(), (uint32_t)peerRoaming.version);
                                break;
                            case IssiGatewayAdmit::NOT_GATEWAY:
                                LogWarning(LOG_MASTER, "PEER %u downstream FNE offers itself as an ISSI gateway, but the peer list does not mark it as one, link is not roaming capable",
                                    peerId);
                                break;
                            case IssiGatewayAdmit::INVALID_SYSTEMS:
                                LogWarning(LOG_MASTER, "PEER %u ISSI gateway offers %u remote systems, not 1 - %u, link is not roaming capable", peerId,
                                    (uint32_t)peerRoaming.isgwSystems.size(), roaming::ROAM_ISGW_MAX_SYSTEMS);
                                break;
                            case IssiGatewayAdmit::SYSTEM_NOT_PERMITTED:
                                LogWarning(LOG_MASTER, "PEER %u ISSI gateway offers a remote system not listed in p25RoamingIssiGatewaySystems, link is not roaming capable",
                                    peerId);
                                break;
                            case IssiGatewayAdmit::SET_FULL:
                            default:
                                LogWarning(LOG_MASTER, "PEER %u ISSI gateway refused, %u gateways are already admitted, link is not roaming capable", peerId,
                                    ROAM_ISSI_GATEWAY_SET_MAX);
                                break;
                            }

                            roamingRefused = !issiGateway;
                        }
                        else {
                            network->m_issiGateways.remove(peerId, now);
                        }

                        const bool roamingCapable = network->m_roaming->linkUp(roamingLink, roamingLogin == RoamingLogin::CAPABLE,
                            neighborOffer, peerRoaming.netId, peerRoaming.sysId, peerRoaming.unitCall, peerRoaming.version, systemWuid,
                            peerRoaming.confirmedGroup, peerRoaming.rfssId, peerRoaming.groupCallPermission);
                        systemWuid = systemWuid && roamingCapable && network->m_roaming->linkSystemWuid(roamingLink);
                        if (roamingLogin == RoamingLogin::CAPABLE && !roamingCapable && neighborOffer) {
                            roamingRefused = true;
                        }

                        connection->p25RoamingCapable(roamingCapable);
                        if (roamingCapable) {
                            LogInfoEx(LOG_MASTER, "PEER %u >> P25 Roaming [netId $%05X, sysId $%03X, rfssId $%02X, version %u]", peerId,
                                peerRoaming.netId, peerRoaming.sysId, peerRoaming.rfssId, (uint32_t)peerRoaming.version);
                        }

                        // a refused claim gets the 1 byte payload a peer without roaming gets
                        uint8_t buffer[roaming::CONFIG_ACK_ROAMING_LEN];
                        ::memset(buffer, 0x00U, sizeof(buffer));
                        uint32_t ackLength = roamingAware ? network->m_roamingConfig.buildConfigAck(buffer, sizeof(buffer), roamingRefused,
                            peerRoaming.version, systemWuid, peerRoaming.confirmedGroup, talkerSuidPeer, peerRoaming.groupCallPermission,
                            issiGateway) : 0U;
                        if (ackLength == 0U) {
                            buffer[0U] = roaming::CONFIG_ACK_ALT_DIAG_PORT;
                            ackLength = 1U;
                        }

                        // the talker SUID field is carried exactly when the ACK confirmed it
                        connection->p25TalkerSuid((buffer[0U] & (roaming::CONFIG_ACK_ROAMING_CAPABLE | roaming::CONFIG_ACK_TALKER_SUID)) ==
                            (roaming::CONFIG_ACK_ROAMING_CAPABLE | roaming::CONFIG_ACK_TALKER_SUID));

                        network->writePeerACK(peerId, streamId, buffer, ackLength);
                        LogInfoEx(LOG_MASTER, "PEER %u RPTC ACK, completed the configuration exchange", peerId);

                        // the roaming WUID ranges of the system follow the ACK, so that the host has the link negotiated
                        //  when they arrive; any login also ends the pool the link stated before, which the other site
                        //  hosts then hear of
                        network->m_roaming->hostWuidRanges(roamingLink, peerRoaming.wuidRanges, peerRoaming.wuidStart, peerRoaming.wuidEnd);

                        // setup the affiliations list for this peer
                        std::stringstream peerName;
                        peerName << "PEER " << peerId;
                        network->createPeerAffiliations(peerId, peerName.str());

                        // spin up a thread and send metadata over to peer
                        network->peerMetadataUpdate(peerId);
                        if (network->patchStatusEnabled() && connection->peerClass() == PEER_CONN_CLASS_CONSOLE)
                            network->writePatchStatusToPeer(peerId, network->patchStatusRegistry().snapshot());
                    }
                }
            }
            else {
                // perform source address/port validation
                if (connection->address() != udp::Socket::address(req->address) ||
                    connection->port() != udp::Socket::port(req->address)) {
                    LogError(LOG_MASTER, "PEER %u (%s) RPTC NAK, IP address/port mismatch on RPTC attempt while in an incorrect state, old = %s:%u, new = %s:%u, connectionState = %u", peerId, connection->identWithQualifier().c_str(),
                        connection->address().c_str(), connection->port(), udp::Socket::address(req->address).c_str(), udp::Socket::port(req->address), connection->connectionState());

                    network->writePeerNAK(peerId, TAG_REPEATER_LOGIN, NET_CONN_NAK_FNE_UNAUTHORIZED, req->address, req->addrLen);
                    return;
                }

                LogWarning(LOG_MASTER, "PEER %u (%s) RPTC NAK, login exchange while in an incorrect state, connectionState = %u", peerId, connection->identWithQualifier().c_str(),
                    connection->connectionState());
                network->writePeerNAK(peerId, TAG_REPEATER_CONFIG, NET_CONN_NAK_BAD_CONN_STATE, req->address, req->addrLen);
                network->disconnectPeer(peerId, connection);
            }
        }
    }
    else {
        network->writePeerNAK(peerId, TAG_REPEATER_CONFIG, NET_CONN_NAK_BAD_CONN_STATE, req->address, req->addrLen);
        LogWarning(LOG_MASTER, "PEER %u RPTC NAK, having no connection", peerId);
    }
}
