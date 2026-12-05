// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2023-2026 Bryan Biedenkapp, N2PLL
 *  Copyright (C) 2026 Charles Bricker, K3NOP
 *
 */
#include "fne/Defines.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/p25/lc/tdulc/TDULCFactory.h"
#include "common/p25/dfsi/DFSIDefines.h"
#include "common/p25/Sync.h"
#include "common/edac/RS634717.h"
#include "common/network/roaming/P25RoamingNaming.h"
#include "common/Clock.h"
#include "common/Log.h"
#include "common/Thread.h"
#include "common/Utils.h"
#include "lookups/AffiliationLookup.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/TagP25Data.h"
#include "HostFNE.h"
#include "FNEMain.h"

using namespace system_clock;
using namespace network;
using namespace network::callhandler;
using namespace network::callhandler::packetdata;
using namespace p25;
using namespace p25::defines;

#include <cassert>
#include <chrono>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

// Radio ID no SU can hold (wider than 24 bits). A roaming source is tested against a talkgroup's RID
// admission list with this value, so it is admitted only to talkgroups that have no admission list.
const uint32_t ROAMING_SRC_ADMISSION_RID = 0x1000000U;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the TagP25Data class. */

TagP25Data::TagP25Data(TrafficNetwork* network, bool debug) :
    m_network(network),
    m_orderedFrames(network->m_threadPool,
        [this](const uint8_t* data, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq, uint32_t streamId, bool fromUpstream) {
            processFrame(data, len, peerId, ssrc, pktSeq, streamId, fromUpstream);
        }, [network]() { network->m_healthTaskEnqueueFailures.fetch_add(1U, std::memory_order_relaxed); }),
    m_parrotFrames(),
    m_parrotFramesReady(false),
    m_parrotFirstFrame(true),
    m_parrotPlayback(false),
    m_lastParrotPeerId(0U),
    m_lastParrotSrcId(0U),
    m_lastParrotDstId(0U),
    m_status(),
    m_statusPVCall(),
    m_rejectedCallStreams(),
    m_packetData(nullptr),
    m_debug(debug)
{
    assert(network != nullptr);

    m_packetData = new P25PacketData(network, this, debug);
}

/* Finalizes a instance of the TagP25Data class. */

TagP25Data::~TagP25Data()
{
    delete m_packetData;
}

/* Copies and enqueues a P25 Phase 1 frame in arrival order for its stream. */

bool TagP25Data::enqueueFrame(const uint8_t* data, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq, uint32_t streamId, bool fromUpstream)
{
    return m_orderedFrames.enqueue(data, len, peerId, ssrc, pktSeq, streamId, fromUpstream);
}

/* Process a data frame from the network. */

bool TagP25Data::processFrame(const uint8_t* data, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq, uint32_t streamId, bool fromUpstream)
{
    hrc::hrc_t pktTime = hrc::now();

    // P25 network frame should never be less then 24 bytes
    if (len < 24U) {
        LogError(LOG_NET, "malformed P25 packet, len < 24, shouldn't happen");
        return false;
    }

    DECLARE_UINT8_ARRAY(buffer, len);
    ::memcpy(buffer, data, len);

    uint8_t lco = data[4U];

    uint32_t srcId = GET_UINT24(data, 5U);
    uint32_t dstId = GET_UINT24(data, 8U);

    uint8_t controlByte = data[14U];

    uint8_t MFId = data[15U];

    uint32_t sysId = (data[11U] << 8) | (data[12U] << 0);
    uint32_t netId = GET_UINT24(data, 16U);

    uint8_t lsd1 = data[20U];
    uint8_t lsd2 = data[21U];

    DUID::E duid = (DUID::E)data[22U];
    FrameType::E frameType = FrameType::DATA_UNIT;

    if (duid == DUID::PDU) {
        if (m_network->m_disablePacketData)
            return false;
        return m_packetData->processFrame(data, len, peerId, pktSeq, streamId, fromUpstream);
    }

    // voice naming a unit of this system as its talker over another system's FNE link is that system's claim that the unit
    //  roams there: it is believed only when this home has accepted the unit's registration through that link, before
    //  any call control or stream state sees the frame
    if (m_network->m_roamingConfig.enabled() &&
        (duid == DUID::LDU1 || duid == DUID::LDU2 || duid == DUID::TDU || duid == DUID::TDULC) &&
        !isOwnTalkerServedViaLink(data, peerId, fromUpstream)) {
        uint32_t suppressed = 0U;
        if (duid == DUID::LDU1 && m_network->roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_P25, "PEER %u talker %u of this system is not registered as served through this link, dropped, dstId = %u, suppressed = %u",
                peerId, srcId, dstId, suppressed);
        }
        return false;
    }

    // unit-to-unit voice with a party away from home belongs to roaming call control, which maps it by the link it
    //  arrived on before any party naming; voice between this system's units at home keeps the path below
    if (m_network->m_roamingConfig.enabled() &&
        ((controlByte & NET_CTRL_U2U) == NET_CTRL_U2U || isRoamingCallTerminator(buffer, peerId, fromUpstream, duid)) &&
        (duid == DUID::LDU1 || duid == DUID::LDU2 || duid == DUID::TDU || duid == DUID::TDULC)) {
        bool handled = false;
        if (routeRoamingCallVoice(buffer, len, peerId, ssrc, pktSeq, streamId, fromUpstream, handled))
            return handled;
    }

    // group voice under roaming group call control: a group homed in another system travels only on its call
    //  segments, and a group homed here with a serving RFSS elsewhere is arbitrated here as its group home before the
    //  talkgroup path below delivers it to this system's own sites (never across another system's link)
    bool groupCallLocal = false;
    if (m_network->m_roamingConfig.enabled() && (controlByte & NET_CTRL_U2U) != NET_CTRL_U2U &&
        (duid == DUID::LDU1 || duid == DUID::LDU2 || duid == DUID::TDU || duid == DUID::TDULC)) {
        bool handled = false;
        if (routeRoamingGroupVoice(buffer, len, peerId, ssrc, pktSeq, streamId, fromUpstream, duid, handled, groupCallLocal))
            return handled;

        if (groupCallLocal) {
            srcId = GET_UINT24(buffer, 5U);
            dstId = GET_UINT24(buffer, 8U);
            controlByte = buffer[14U];
            sysId = GET_UINT16(buffer, 11U);
            netId = GET_UINT24(buffer, 16U);
        }
    }

    // name both parties as this system sees them: across a link to another system an unflagged party is a unit of
    //  that system, and from any peer a party flagged with this system's identity is one of our own units
    bool unitDst = false;
    if (m_network->m_roamingConfig.enabled() && !groupCallLocal) {
        unitDst = isUnitAddressed(buffer, len, duid);

        uint32_t fromNetId = m_network->m_roamingConfig.netId();
        uint32_t fromSysId = m_network->m_roamingConfig.sysId();
        uint32_t linkNetId = 0U, linkSysId = 0U;
        if (isForeignSystemLink(peerId, fromUpstream, linkNetId, linkSysId)) {
            fromNetId = linkNetId;
            fromSysId = linkSysId;
        }

        if (!namePartiesFromLink(buffer, unitDst, fromNetId, fromSysId)) {
            uint32_t suppressed = 0U;
            if ((duid == DUID::LDU1 || duid == DUID::TSDU) && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_P25, "PEER %u parties of two different foreign systems cannot be named, dropped, srcId = %u, dstId = %u, netId = $%05X, sysId = $%03X, suppressed = %u",
                    peerId, srcId, dstId, netId, sysId, suppressed);
            }
            return false;
        }

        controlByte = buffer[14U];
        sysId = GET_UINT16(buffer, 11U);
        netId = GET_UINT24(buffer, 16U);
    }

    // a party named by its home WACN ID, System ID and Unit ID is accepted only from a site that negotiated P25
    //  roaming (or the voice channel of one) or an FNE link to another system, and never for this system's own units
    const bool roamingSrc = (controlByte & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID;
    const bool roamingDst = (controlByte & NET_CTRL_DST_SUID) == NET_CTRL_DST_SUID;
    if (roamingSrc && !groupCallLocal && !isRoamingSourcePermitted(peerId, netId, sysId, srcId, fromUpstream)) {
        uint32_t suppressed = 0U;
        if ((duid == DUID::LDU1 || duid == DUID::TSDU) && m_network->roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_P25, "PEER %u roaming source $%05X.$%03X.$%06X not accepted from this peer, dropped, dstId = %u, suppressed = %u",
                peerId, netId, sysId, srcId, dstId, suppressed);
        }
        return false;
    }

    // voice from a site (or one of its voice channels) carries a roaming source only while the SU's home has accepted
    //  its registration through this FNE from that site; traffic from another system's FNE link is that system's to
    //  admit
    if (roamingSrc && !groupCallLocal && !fromUpstream &&
        (duid == DUID::LDU1 || duid == DUID::LDU2 || duid == DUID::TDU || duid == DUID::TDULC)) {
        uint32_t linkNetId = 0U, linkSysId = 0U;
        if (!isForeignSystemLink(peerId, false, linkNetId, linkSysId) && !isRoamerRegisteredBehind(peerId, netId, sysId, srcId)) {
            uint32_t suppressed = 0U;
            if (duid == DUID::LDU1 && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_P25, "PEER %u roaming source $%05X.$%03X.$%06X not registered behind this peer, dropped, dstId = %u, suppressed = %u",
                    peerId, netId, sysId, srcId, dstId, suppressed);
            }
            return false;
        }
    }

    if (roamingDst) {
        // a destination named by home identity is a unit; group voice never carries it
        if ((duid == DUID::LDU1 || duid == DUID::LDU2) && (controlByte & NET_CTRL_U2U) != NET_CTRL_U2U) {
            uint32_t suppressed = 0U;
            if (duid == DUID::LDU1 && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_P25, "PEER %u destination flag on group voice, dropped, srcId = %u, dstId = %u, suppressed = %u", peerId, srcId, dstId,
                    suppressed);
            }
            return false;
        }

        if (!isRoamingSourcePermitted(peerId, netId, sysId, dstId, fromUpstream)) {
            uint32_t suppressed = 0U;
            if ((duid == DUID::LDU1 || duid == DUID::TSDU) && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_P25, "PEER %u roaming destination $%05X.$%03X.$%06X not accepted from this peer, dropped, srcId = %u, suppressed = %u",
                    peerId, netId, sysId, dstId, srcId, suppressed);
            }
            return false;
        }
    }

    // a control channel relays the SNDCP data channel grants it issues, so packet data
    // knows the SU is on a data channel; these are never repeated to other peers
    if (duid == DUID::TSDU && lco == TSBKO::OSP_SNDCP_CH_GNT && MFId == MFG_STANDARD) {
        if (!fromUpstream && !m_network->m_disablePacketData)
            m_packetData->processSNDCPChannelGrant(peerId, srcId);
        return true;
    }

    // perform TGID route rewrites if configured; a unit named by its home identity is never a talkgroup
    if (!roamingDst) {
        routeRewrite(buffer, peerId, duid, dstId, false);
        dstId = GET_UINT24(buffer, 8U);
    }

    lc::LC control;
    data::LowSpeedData lsd;

    // is this a LDU1, is this the first of a call?
    if (duid == DUID::LDU1) {
        frameType = (FrameType::E)data[180U];

        if (m_debug) {
            LogDebug(LOG_NET, "P25, frameType = $%02X", frameType);
        }

        if (frameType == FrameType::HDU_VALID) {
            uint8_t algId = data[181U];
            uint32_t kid = (data[182U] << 8) | (data[183U] << 0);

            // copy MI data
            uint8_t mi[MI_LENGTH_BYTES];
            ::memset(mi, 0x00U, MI_LENGTH_BYTES);

            for (uint8_t i = 0; i < MI_LENGTH_BYTES; i++) {
                mi[i] = data[184U + i];
            }

            if (m_debug) {
                LogDebug((fromUpstream) ? LOG_PEER : LOG_MASTER, P25_HDU_STR ", HDU_BSDWNACT, dstId = %u, algo = $%02X, kid = $%04X", dstId, algId, kid);

                if (algId != ALGO_UNENCRYPT) {
                    LogDebug(LOG_NET, P25_HDU_STR ", Enc Sync, MI = %02X %02X %02X %02X %02X %02X %02X %02X %02X", 
                        mi[0U], mi[1U], mi[2U], mi[3U], mi[4U], mi[5U], mi[6U], mi[7U], mi[8U]);
                }
            }

            control.setAlgId(algId);
            control.setKId(kid);
            control.setMI(mi);
        }
    }

    control.setLCO(lco);
    control.setSrcId(srcId);
    control.setDstId(dstId);
    control.setMFId(MFId);

    // set the LC group flag based on the control byte
    control.setGroup((controlByte & NET_CTRL_U2U) != NET_CTRL_U2U);

    lsd.setLSD1(lsd1);
    lsd.setLSD2(lsd2);

    uint8_t frameLength = buffer[23U];

    bool callStarted = false;

    if (!m_network->validateP25FrameLength(frameLength, len, duid))
        return false;

    // process a TSBK out into a class literal if possible
    std::unique_ptr<lc::TSBK> tsbk;
    if (duid == DUID::TSDU) {
        DECLARE_UINT8_ARRAY(data, frameLength);
        ::memcpy(data, buffer + 24U, frameLength);

        tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
    }

    // identify extended function request responses to restrict their routing
    bool extendedFuncResponse = false;
    if (tsbk != nullptr && tsbk->getLCO() == TSBKO::IOSP_EXT_FNCT) {
        lc::tsbk::IOSP_EXT_FNCT* extendedFunction = static_cast<lc::tsbk::IOSP_EXT_FNCT*>(tsbk.get());
        if (extendedFunction != nullptr) {
            const uint32_t function = extendedFunction->getExtendedFunction();
            extendedFuncResponse = function == ExtendedFunctions::CHECK_ACK ||
                function == ExtendedFunctions::INHIBIT_ACK || 
                function == ExtendedFunctions::UNINHIBIT_ACK ||
                function == ExtendedFunctions::DYN_REGRP_CANCEL_ACK ||
                function == ExtendedFunctions::DYN_REGRP_LOCK_ACK ||
                function == ExtendedFunctions::DYN_REGRP_REQ_ACK ||
                function == ExtendedFunctions::DYN_REGRP_UNLOCK_ACK;
        }
    }

    // a command to a radio (inhibit, uninhibit, detach, individual regroup, its cancel, selector lock and unlock, and
    //  unit monitor) carried across a roaming capable link to another system follows the roaming inhibit policy: a
    //  unit of this system only for a configured system, a roamer only from its home; radio check and every
    //  acknowledgement are not commands and stay open
    if (isRadioCommandTSBK(tsbk.get()) &&
        !isRadioCommandFromLinkAccepted(peerId, fromUpstream, roamingSrc, roamingDst, netId, sysId, srcId)) {
        uint32_t suppressed = 0U;
        if (m_network->roamingIngressDropWarn(peerId, suppressed)) {
            const uint32_t function = (tsbk->getLCO() == TSBKO::IOSP_EXT_FNCT) ?
                static_cast<lc::tsbk::IOSP_EXT_FNCT*>(tsbk.get())->getExtendedFunction() : 0U;
            LogWarning(LOG_P25, "PEER %u radio command from another system not accepted, dropped, lco = $%02X, function = $%04X, srcId = %u, dstId = %u, netId = $%05X, sysId = $%03X, %s, suppressed = %u",
                peerId, tsbk->getLCO(), function, srcId, dstId, netId, sysId, roamingDst ? "roaming destination" : "own destination", suppressed);
        }
        return false;
    }

    // decode true LDU LC from the network frame into a DFSI LC class literal
    dfsi::LC dfsiLC = dfsi::LC(control, lsd);
    if (duid == DUID::LDU1 || duid == DUID::LDU2) {
        uint8_t netLDU[9U * 25U];
        ::memset(netLDU, 0x00U, 9U * 25U);

        uint8_t missing = BaseNetwork::reconstructLDUVectors(buffer + 24U, frameLength, &dfsiLC, duid, netLDU);
        if (missing > 0U) {
            LogWarning(LOG_NET, (duid == DUID::LDU1) ? P25_LDU1_STR : P25_LDU2_STR ", missing %u LDU voice frames, srcId = %u, dstId = %u", missing, srcId, dstId);
        }

        if (duid == DUID::LDU1) {
            control.setEmergency(dfsiLC.control()->getEmergency());
        }

        // if its a LDU2 get the crypto state
        if (duid == DUID::LDU2) {
            control.setAlgId(dfsiLC.control()->getAlgId());
            control.setKId(dfsiLC.control()->getKId());

            // copy MI data
            uint8_t mi[MI_LENGTH_BYTES];
            ::memset(mi, 0x00U, MI_LENGTH_BYTES);
            dfsiLC.control()->getMI(mi);
            control.setMI(mi);
        }
    }

    // the home system of the parties named by home identity
    if (roamingSrc || roamingDst) {
        control.setNetId(netId);
        control.setSysId(sysId);
    }

    // call state is keyed apart for a destination named by its home identity
    const uint64_t statusKey = callKey(control, roamingDst);

    // is the stream valid?
    if (validate(peerId, control, duid, tsbk.get(), frameType, streamId, roamingSrc, roamingDst)) {
        // is this peer ignored?
        if (!isPeerPermitted(peerId, control, duid, streamId, fromUpstream)) {
            return false;
        }

        // a roaming source's Unit ID belongs to another system; it never becomes a bare unit route here
        if (!roamingSrc)
            m_network->learnUnitRouteFromTraffic(peerId, srcId, ssrc);

        // special case: if we've received a TSDU and its an LC_CALL_TERM; lets validate the source peer ID,
        //  LC_CALL_TERMs should only be sourced from the peer that initiated the call; other peers should not be
        //  transmitting LC_CALL_TERMs for the call
        if (duid == DUID::TSDU && tsbk != nullptr) {
            if (tsbk->getLCO() == LCO::CALL_TERM) {
                if (dstId == 0U) {
                    LogWarning(LOG_NET, "P25, invalid TSDU, peer = %u, ssrc = %u, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, srcId, dstId, streamId, fromUpstream);
                    return false;
                }

                RxStatus status = m_status[statusKey];

                auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
                    if (x.first == statusKey) {
                        if (x.second.activeCall)
                            return true;
                    }
                    return false;
                });
                if (it != m_status.end()) {
                    if (status.peerId != peerId) {
                        LogWarning((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Illegal Call Termination, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                            peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.srcId, status.dstId, status.streamId, fromUpstream);
                        return false;
                    } else {
                        #define REQ_CALL_END_LOG "P25, Requested Call End, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, streamId, fromUpstream
                        if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                            LogInfoEx(LOG_PEER, REQ_CALL_END_LOG);
                        else if (!fromUpstream)
                            LogInfoEx(LOG_MASTER, REQ_CALL_END_LOG);
                    }
                }
            }
        }

        // specifically only check the following logic for end of call or voice frames
        if (duid != DUID::TSDU && duid != DUID::PDU) {
            // is this the end of the call stream?
            if ((duid == DUID::TDU) || (duid == DUID::TDULC)) {
                bool illegalTerm = false;

                // reject TDU with no source or destination
                if (srcId == 0U && dstId == 0U) {
                    LogWarning(LOG_NET, "P25, invalid TDU, peer = %u, ssrc = %u, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, srcId, dstId, streamId, fromUpstream);
                    illegalTerm = true;
                }

                // reject TDU's with no destination
                if (dstId == 0U) {
                    illegalTerm = true;
                }

                // if the terminator is illegal, we need to clean up the call state for this stream, to do this
                // we match against the peer ID, SSRC and stream ID
                if (illegalTerm) {
                    auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
                        if (x.second.peerId == peerId && x.second.ssrc == ssrc && x.second.streamId == streamId) {
                            if (x.second.activeCall)
                                return true;
                        }
                        return false;
                    });
                    if (it == m_status.end()) {
                        return false;
                    }

                    // determine the destination ID for the call, if it is not set use the key from 
                    // the status map
                    const uint64_t callStatusKey = it->first;
                    uint32_t dstId = it->second.dstId;
                    if (dstId == 0U) {
                        dstId = static_cast<uint32_t>(it->first & 0xFFFFFFU);
                    }

                    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);

                    m_status.lock(false);
                    m_status[callStatusKey].reset();
                    m_status.unlock();

                    // is this a private call?
                    auto pvIt = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
                        if (x.second.peerId == peerId && x.second.ssrc == ssrc && x.second.streamId == streamId) {
                            if (x.second.activeCall)
                                return true;
                        }
                        return false;
                    });
                    if (pvIt != m_statusPVCall.end()) {
                        m_statusPVCall.lock(false);
                        m_statusPVCall[callStatusKey].reset();
                        m_statusPVCall.unlock();
                    }

                    // clear any rejected call streams for this TG
                    m_rejectedCallStreams.lock(false);
                    m_rejectedCallStreams[callStatusKey].clear();
                    m_rejectedCallStreams.unlock();

                    if (!tg.config().parrot()) {
                        TrafficNetwork::MetricsLogging::decrementActiveCalls(m_network);
                    }

                    m_network->eraseStreamPktSeq(peerId, streamId);
                    return false;
                }

                RxStatus status = m_status[statusKey];
                uint64_t duration = hrc::diff(pktTime, status.callStartTime);

                // perform a test for grant demands, and if the TG isn't valid ignore the demand; a unit-to-unit
                //  grant demand names a unit, not a TG
                bool grantDemand = (data[14U] & network::NET_CTRL_GRANT_DEMAND) == network::NET_CTRL_GRANT_DEMAND;
                if (grantDemand && control.getGroup()) {
                    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(control.getDstId());
                    if (!tg.config().active()) {
                        return false;
                    }
                }

                bool switchOver = (data[14U] & network::NET_CTRL_SWITCH_OVER) == network::NET_CTRL_SWITCH_OVER;

                auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
                    if (x.first == statusKey) {
                        if (x.second.activeCall)
                            return true;
                    }
                    return false;
                });
                if (it != m_status.end()) {
                    if (grantDemand && !switchOver) {
                        LogWarning((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Grant Collision, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                            peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.srcId, status.dstId, status.streamId, fromUpstream);
                        return false;
                    }
                    else {
                        m_status.lock(false);
                        m_status[statusKey].reset();
                        m_status.unlock();

                        // is this a parrot talkgroup? if so, reset parrot states
                        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);
                        if (tg.config().parrot() && !m_parrotPlayback) {
                            if (m_parrotFrames.size() > 0) {
                                m_parrotFramesReady = true;
                                m_parrotFirstFrame = true;
                                LogInfoEx(LOG_NET, "P25, Parrot Playback will Start, peer = %u, srcId = %u", peerId, srcId);
                                m_network->m_parrotDelayTimer.start();
                            }
                        }

                        // is this a private call?
                        auto it = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
                            if (x.first == statusKey) {
                                if (x.second.activeCall)
                                    return true;
                            }
                            return false;
                        });
                        if (it != m_statusPVCall.end()) {
                            m_statusPVCall.lock(false);
                            m_statusPVCall[statusKey].reset();
                            m_statusPVCall.unlock();

                            // a call with a party named by its home identity holds no grant in the own-unit grant table
                            if (!roamingSrc && !roamingDst)
                                m_network->m_globalAff->releaseGrant(dstId);

                            #define PRV_CALL_END_LOG "P25, Private Call End, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, duration = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, duration / 1000, streamId, fromUpstream
                            if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                                LogInfoEx(LOG_PEER, PRV_CALL_END_LOG);
                            else if (!fromUpstream)
                                LogInfoEx(LOG_MASTER, PRV_CALL_END_LOG);
                        }
                        else {
                            m_network->m_globalAff->releaseGrant(dstId);

                            #define CALL_END_LOG "P25, Call End, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, duration = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, duration / 1000, streamId, fromUpstream
                            if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                                LogInfoEx(LOG_PEER, CALL_END_LOG);
                            else if (!fromUpstream)
                                LogInfoEx(LOG_MASTER, CALL_END_LOG);
                        }

                        // clear any rejected call streams for this TG
                        m_rejectedCallStreams.lock(false);
                        m_rejectedCallStreams[statusKey].clear();
                        m_rejectedCallStreams.unlock();

                        if (!tg.config().parrot()) {
                            TrafficNetwork::MetricsLogging::decrementActiveCalls(m_network);
                        }

                        TrafficNetwork::MetricsLogging::incrementCallsProcessed(m_network);

                        // report call event to metrics
                        TrafficNetwork::MetricsLogging::logCallEvent(m_network, "P25", peerId, streamId, srcId, dstId, duration);

                        m_network->eraseStreamPktSeq(peerId, streamId);
                    }
                } else {
                    #define NONCALL_TDU_LOG "P25, Non-Call TDU, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, streamId, fromUpstream
                    if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                        LogInfoEx(LOG_PEER, NONCALL_TDU_LOG);
                    else if (!fromUpstream)
                        LogInfoEx(LOG_MASTER, NONCALL_TDU_LOG);

                    m_status.lock(false);
                    m_status[statusKey].callStartTime = pktTime; // because Non-Call TDUs can just happen lets reset the callStartTime to pktTime to prevent insane durations
                    m_status.unlock();
                }
            }

            // is this a new call stream?
            if ((duid != DUID::TDU) && (duid != DUID::TDULC)) {
                if (srcId == 0U && dstId == 0U) {
                    LogWarning(LOG_NET, "P25, invalid call, peer = %u, ssrc = %u, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, srcId, dstId, streamId, fromUpstream);
                    return false;
                }

                bool switchOver = (data[14U] & network::NET_CTRL_SWITCH_OVER) == network::NET_CTRL_SWITCH_OVER;

                auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
                    if (x.first == statusKey) {
                        if (x.second.activeCall)
                            return true;
                    }
                    return false;
                });
                if (it != m_status.end()) {
                    RxStatus status = m_status[statusKey];

                    // is the call being taken over?
                    if (status.callTakeover) {
                        callStarted = true;

                        LogInfoEx((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Source Switched (Takeover), peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSsrc = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                            peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.ssrc, status.srcId, status.dstId, status.streamId, fromUpstream);

                        m_status.lock(false);
                        m_status[statusKey].streamId = streamId;
                        m_status[statusKey].srcId = srcId;
                        m_status[statusKey].ssrc = ssrc;
                        m_status[statusKey].callTakeover = false; // reset takeover flag
                        m_status.unlock();

                        TrafficNetwork::MetricsLogging::incrementCallSwitches(m_network);

                        status = m_status[statusKey];
                    }

                    if (streamId != status.streamId && ((duid != DUID::TDU) && (duid != DUID::TDULC))) {
                        callStarted = true;

                        // perform TG switch over -- this can happen in special conditions where a TG may rapidly switch
                        // from one source to another (primarily from bridge resources)
                        if (switchOver) {
                            m_status.lock(false);
                            m_status[statusKey].streamId = streamId;
                            m_status[statusKey].ssrc = ssrc;
                            if (status.srcId == 0U)
                                m_status[statusKey].srcId = srcId;
                            if (status.srcId != srcId) {
                                LogInfoEx((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Source Switched, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                                    peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.srcId, status.dstId, status.streamId, fromUpstream);
                                m_status[statusKey].srcId = srcId;
                            }
                            m_status.unlock();
                            TrafficNetwork::MetricsLogging::incrementCallSwitches(m_network);
                        } else {
                            if (status.srcId != 0U && status.srcId != srcId) {
                                bool hasCallPriority = false;

                                // determine if the peer trying to transmit has call priority
                                if (m_network->m_callCollisionTimeout > 0U) {
                                    for (const auto& peer : m_network->peersSnapshot()) {
                                        if (peerId == peer.first) {
                                            TrafficNetwork::PeerConnectionPtr conn = peer.second;
                                            if (conn != nullptr) {
                                                hasCallPriority = conn->hasCallPriority();
                                                break;
                                            }
                                        }
                                    }
                                }

                                // perform standard call collision if the call collision timeout is set *and*
                                //  the peer doesn't have call priority
                                if (m_network->m_callCollisionTimeout > 0U && !hasCallPriority) {
                                    uint64_t lastPktDuration = hrc::diff(hrc::now(), status.lastPacket);
                                    if ((lastPktDuration / 1000) > m_network->m_callCollisionTimeout) {
                                        LogWarning((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Collision, lasted more then %us with no further updates, resetting call source", m_network->m_callCollisionTimeout);

                                        m_status.lock(false);
                                        m_status[statusKey].streamId = streamId;
                                        m_status[statusKey].srcId = srcId;
                                        m_status[statusKey].ssrc = ssrc;
                                        m_status.unlock();

                                        // because the call stream source has reset, clear any rejected call streams for 
                                        // this TG to allow the new source to transmit
                                        m_rejectedCallStreams.lock(false);
                                        m_rejectedCallStreams[statusKey].clear();
                                        m_rejectedCallStreams.unlock();
                                    }
                                    else {
                                        LogWarning((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Collision, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                                            peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.srcId, status.dstId, status.streamId, fromUpstream);

                                        m_rejectedCallStreams.lock(false);
                                        m_rejectedCallStreams[statusKey].push_back(streamId);
                                        m_rejectedCallStreams.unlock();

                                        TrafficNetwork::MetricsLogging::incrementCallCollisions(m_network);
                                        TrafficNetwork::MetricsLogging::logCallCollisionEvent(m_network, peerId, streamId, srcId, dstId, 0U, status.peerId, status.streamId, status.srcId, status.dstId, 0U);

                                        return false;
                                    }
                                } else {
                                    if (hasCallPriority && !m_network->m_disallowInCallCtrl) {
                                        LogInfoEx((fromUpstream) ? LOG_PEER : LOG_MASTER, "P25, Call Source Switched (Priority), peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, rxPeer = %u, rxSsrc = %u, rxSrcId = %u, rxDstId = %u, rxStreamId = %u, fromUpstream = %u",
                                            peerId, ssrc, sysId, netId, srcId, dstId, streamId, status.peerId, status.ssrc, status.srcId, status.dstId, status.streamId, fromUpstream);

                                        // since we're gonna switch over the stream and interrupt the current call inprogress lets try to ICC the transmitting peer
                                        if (m_network->isPeerLocal(m_status[statusKey].ssrc))
                                            m_network->writePeerICC(m_status[statusKey].peerId, m_status[statusKey].streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, dstId, 0U, true, false,
                                                m_status[statusKey].ssrc);
                                        else
                                            m_network->writePeerICC(m_status[statusKey].peerId, m_status[statusKey].streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, dstId, 0U, true, true,
                                                m_status[statusKey].ssrc);
                                    }

                                    m_status.lock(false);
                                    m_status[statusKey].streamId = streamId;
                                    m_status[statusKey].srcId = srcId;
                                    m_status[statusKey].ssrc = ssrc;
                                    m_status.unlock();

                                    TrafficNetwork::MetricsLogging::incrementCallSwitches(m_network);
                                }
                            }
                        }
                    }
                }
                else {
                    // is this a parrot talkgroup? if so, clear any remaining frames from the buffer
                    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);
                    if (tg.config().parrot() && !m_parrotPlayback) {
                        m_parrotFramesReady = false;
                        if (m_parrotFrames.size() > 0) {
                            m_parrotFrames.lock(false);
                            for (auto& pkt : m_parrotFrames) {
                                if (pkt.buffer != nullptr) {
                                    delete[] pkt.buffer;
                                }
                            }
                            m_parrotFrames.unlock();
                            m_parrotFrames.clear();
                        }
                    }

                    // this is a new call stream
                    m_status.lock(false);
                    m_status[statusKey].callStartTime = pktTime;
                    m_status[statusKey].srcId = srcId;
                    m_status[statusKey].dstId = dstId;
                    m_status[statusKey].streamId = streamId;
                    m_status[statusKey].peerId = peerId;
                    m_status[statusKey].ssrc = ssrc;
                    m_status[statusKey].activeCall = true;
                    m_status.unlock();

                    // subscriber operations are keyed by this system's Unit IDs; a roaming source is not recorded
                    if (control.getEmergency() && !roamingSrc) {
                        m_network->subscriberOperations().oneShot(SubscriberOperationStore::Protocol::P25,
                            SubscriberOperationStore::Kind::EMERG_CALL, srcId, peerId);
                    }

                    // clear any rejected call streams for this TG
                    m_rejectedCallStreams.lock(false);
                    m_rejectedCallStreams[statusKey].clear();
                    m_rejectedCallStreams.unlock();

                    callStarted = true;

                    if (!tg.config().parrot()) {
                        TrafficNetwork::MetricsLogging::incrementActiveCalls(m_network);
                    }

                    // The network U2U flag is authoritative across all voice
                    // data units, including late entry without a private LC.
                    if (!control.getGroup() && !isTelIntTraffic(control, duid, nullptr)) {
                        m_statusPVCall.lock(false);
                        m_statusPVCall[statusKey].callStartTime = pktTime;
                        m_statusPVCall[statusKey].srcId = srcId;
                        m_statusPVCall[statusKey].dstId = dstId;
                        m_statusPVCall[statusKey].streamId = streamId;
                        m_statusPVCall[statusKey].peerId = peerId;
                        m_statusPVCall[statusKey].ssrc = ssrc;
                        m_statusPVCall[statusKey].activeCall = true;

                        // find the SSRC of the peer that registered this unit
                        uint32_t regSSRC = m_network->findPeerUnitReg(dstId);
                        m_statusPVCall[statusKey].dstPeerId = regSSRC;
                        m_statusPVCall.unlock();

                        if (!m_network->m_globalAff->isGranted(dstId))
                            m_network->m_globalAff->grantCh(dstId, srcId, ssrc, fne_lookups::GRANT_TIMER_TIMEOUT, false);

                        #define PRV_CALL_START_LOG "P25, Private Call Start, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, streamId, fromUpstream
                        if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                            LogInfoEx(LOG_PEER, PRV_CALL_START_LOG);
                        else if (!fromUpstream)
                            LogInfoEx(LOG_MASTER, PRV_CALL_START_LOG);
                    }
                    else if (isTelIntTraffic(control, duid, nullptr)) {
                        if (!m_network->m_globalAff->isGranted(dstId))
                            m_network->m_globalAff->grantCh(dstId, srcId, ssrc, fne_lookups::GRANT_TIMER_TIMEOUT, false);

                        #define TEL_INT_CALL_START_LOG "P25, Telephone Interconnect Call Start, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, streamId, fromUpstream
                        if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                            LogInfoEx(LOG_PEER, TEL_INT_CALL_START_LOG);
                        else if (!fromUpstream)
                            LogInfoEx(LOG_MASTER, TEL_INT_CALL_START_LOG);
                    }
                    else {
                        if (!m_network->m_globalAff->isGranted(dstId))
                            m_network->m_globalAff->grantCh(dstId, srcId, ssrc, fne_lookups::GRANT_TIMER_TIMEOUT, true);

                        #define CALL_START_LOG "P25, Call Start, peer = %u, ssrc = %u, sysId = $%03X, netId = $%05X, srcId = %u, dstId = %u, streamId = %u, fromUpstream = %u", peerId, ssrc, sysId, netId, srcId, dstId, streamId, fromUpstream
                        if (m_network->m_logUpstreamCallStartEnd && fromUpstream)
                            LogInfoEx(LOG_PEER, CALL_START_LOG);
                        else if (!fromUpstream)
                            LogInfoEx(LOG_MASTER, CALL_START_LOG);
                    }
                }
            }
        }

        // is this a parrot talkgroup?
        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);
        if (tg.config().parrot()) {
            uint8_t *copy = new uint8_t[len];
            ::memcpy(copy, buffer, len);

            ParrotFrame parrotFrame = ParrotFrame();
            parrotFrame.buffer = copy;
            parrotFrame.bufferLen = len;

            parrotFrame.pktSeq = pktSeq;
            parrotFrame.streamId = streamId;
            parrotFrame.peerId = peerId;

            parrotFrame.srcId = srcId;
            parrotFrame.dstId = dstId;

            m_parrotFrames.push_back(parrotFrame);

            if (m_network->m_parrotOnlyOriginating) {
                return true; // end here because parrot calls should never repeat anywhere
            }
        }

        // process TSDU from peer
        if (!processTSDUFrom(buffer, peerId, duid)) {
            return false;
        }

        m_status.lock(false);
        m_status[statusKey].lastPacket = hrc::now();
        m_status.unlock();

        // unit-to-unit voice requests and answers with a roaming party are carried by roaming call control, never relayed
        //  as trunking blocks
        const bool unitToUnitTsbk = duid == DUID::TSDU && tsbk != nullptr &&
            (tsbk->getLCO() == TSBKO::IOSP_UU_VCH || tsbk->getLCO() == TSBKO::IOSP_UU_ANS);
        if (unitToUnitTsbk && (roamingSrc || roamingDst)) {
            uint32_t suppressed = 0U;
            if (m_network->roamingIngressDropWarn(peerId, suppressed)) {
                LogWarning(LOG_P25, "PEER %u unit-to-unit voice request or answer with a roaming party needs roaming call control, dropped, srcId = %u, dstId = %u, suppressed = %u",
                    peerId, srcId, dstId, suppressed);
            }
            return false;
        }

        // supplementary data with a roaming party, or an own unit's emergency alarm on a group homed elsewhere (named by
        //  the site's talkgroup), crosses systems only as roaming supplementary data, never as a trunking block; delivery
        //  to this FNE's own sites is unchanged
        const bool sdLocalOnly = duid == DUID::TSDU && tsbk != nullptr && isSuppDataTSBK(tsbk.get()) &&
            (roamingSrc || roamingDst || (isUnitAddressedTSBK(tsbk.get()) && isOwnUnitAway(dstId)) ||
             (!fromUpstream && (tsbk->getLCO() == TSBKO::ISP_EMERG_ALRM_REQ || tsbk->getLCO() == TSBKO::ISP_CAN_SRV_REQ) &&
              isOwnUnitOnForeignGroup(peerId, srcId)));
        bool sdWarned = false;
        if (sdLocalOnly && roamingDst) {
            const uint32_t dstNetId = GET_UINT24(buffer, 16U);
            const uint32_t dstSysId = GET_UINT16(buffer, 11U);
            P25RoamingLink sdLink;
            uint32_t sdNetId = 0U, sdSysId = 0U;
            if (!findForeignUnitLink(dstNetId, dstSysId, dstId, sdLink) || isForeignSystemLink(sdLink.peerId, sdLink.upstream, sdNetId, sdSysId)) {
                LogWarning(LOG_P25, "PEER %u supplementary data block $%02X with a roaming party is carried between systems only by roaming supplementary data, not routed, srcId = %u, dstId = %u",
                    peerId, tsbk->getLCO(), srcId, dstId);
                return false;
            }
        }

        // a unit named by its home identity is reached only through its next hop, never by flooding
        if (roamingDst) {
            return routeToForeignUnit(buffer, len, peerId, ssrc, pktSeq, streamId, duid, fromUpstream, callStarted);
        }

        bool noConnectedPeerRepeat = false;
        bool privateCallInProgress = false;
        bool telInt = isTelIntTraffic(control, duid, tsbk.get());
        bool telIntRoutedToConnectedPeer = false;

        // is this a private call in-progress?
        if (m_network->m_privateCallRoutingEnabled) {
            if ((control.getLCO() != LCO::PRIVATE) && !control.getGroup()) {
                // is this a private call? if so only repeat to the peer that registered the unit
                auto it = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
                    if (x.first == statusKey) {
                        if (x.second.activeCall)
                            return true;
                    }
                    return false;
                });
                if (it != m_statusPVCall.end()) {
                    privateCallInProgress = true;
                }
            } else {
                if (!control.getGroup() && !telInt) {
                    privateCallInProgress = true;
                }
            }

            if (privateCallInProgress) {
                // if we've not determined the destination peer, we have to repeat it everywhere
                if (m_statusPVCall[statusKey].dstPeerId == 0U) {
                    noConnectedPeerRepeat = false;
                    privateCallInProgress = false; // trick the system to repeat everywhere
                } else {
                    // if this is a private call, check if the destination peer is one directly connected to us, if not
                    // flag the call so it only repeats to neighbor FNE peers
                    if (m_network->peerCount() > 0U && !noConnectedPeerRepeat) {
                        noConnectedPeerRepeat = true;
                        for (const auto& peer : m_network->peersSnapshot()) {
                            if (peerId != peer.first) {
                                TrafficNetwork::PeerConnectionPtr conn = peer.second;
                                if (conn != nullptr) {
                                    if (conn->peerClass() == PEER_CONN_CLASS_NEIGHBOR || conn->peerClass() == PEER_CONN_CLASS_SYSVIEW) {
                                        continue;
                                    }
                                }

                                // a voice channel peer is reached through the control channel peer that registered the unit
                                if (m_statusPVCall[statusKey].dstPeerId == peer.first ||
                                    (conn != nullptr && conn->ccPeerId() == m_statusPVCall[statusKey].dstPeerId)) {
                                    noConnectedPeerRepeat = false;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        
        /*
        ** MASTER TRAFFIC
        */

        // repeat traffic to nodes connected to us as peers
        if (m_network->peerCount() > 0U) {
            uint32_t i = 0U;
            udp::BufferQueue queue = udp::BufferQueue();
            UInt8Array outboundPeerBufferStorage(new uint8_t[len]);
            uint8_t* outboundPeerBuffer = outboundPeerBufferStorage.get();

            for (const auto& peer : m_network->peersSnapshot()) {
                if (peer.second == nullptr)
                    continue;
                if (peerId != peer.first) {
                    TrafficNetwork::PeerConnectionPtr conn = peer.second;
                    if (ssrc == peer.first) {
                        // skip the peer if it is the source peer
                        continue;
                    }

                    // test if the peer enables p25 mode
                    if (peer.second->peerClass() == PEER_CONN_CLASS_STANDARD) {
                        if (!peer.second->p25())
                            continue; // skip non-p25 peers
                    }

                    if (extendedFuncResponse && conn->peerClass() != PEER_CONN_CLASS_NEIGHBOR && conn->peerClass() != PEER_CONN_CLASS_CONSOLE) {
                        continue;
                    }

                    // a group under roaming group call control reaches another system only on its call segments
                    uint32_t segNetId = 0U, segSysId = 0U;
                    if (groupCallLocal && isForeignSystemLink(peer.first, false, segNetId, segSysId)) {
                        continue;
                    }

                    if (sdLocalOnly && isForeignSystemLink(peer.first, false, segNetId, segSysId)) {
                        if (!sdWarned) {
                            LogWarning(LOG_P25, "PEER %u supplementary data block $%02X with a roaming party is carried between systems only by roaming supplementary data, not repeated to other systems, srcId = %u, dstId = %u",
                                peerId, tsbk->getLCO(), srcId, dstId);
                            sdWarned = true;
                        }
                        continue;
                    }

                    // telephone interconnect traffic only flows between gateway peers and the peer the unit is registered to
                    if (telInt && !isTelIntPeerPermitted(ssrc, peer.first, conn, dstId)) {
                        continue;
                    }

                    if (!extendedFuncResponse && m_network->m_privateCallRoutingEnabled) {
                        // is this peer an upstream neighbor peer?
                        bool neighbor = false;
                        if (conn != nullptr) {
                            neighbor = conn->peerClass() == PEER_CONN_CLASS_NEIGHBOR || conn->peerClass() == PEER_CONN_CLASS_SYSVIEW;
                        }

                        // is this a private call?
                        if (!control.getGroup() && !telInt && !neighbor) {
                            // is this a private call? if so only repeat to the peer that registered the unit
                            auto it = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
                                if (x.first == statusKey) {
                                    if (x.second.activeCall)
                                        return true;
                                }
                                return false;
                            });
                            if (it != m_statusPVCall.end()) {
                                // a voice channel peer is reached through the control channel peer that registered the unit
                                if (m_statusPVCall[statusKey].dstPeerId != 0U && peer.first != m_statusPVCall[statusKey].dstPeerId &&
                                    conn->ccPeerId() != m_statusPVCall[statusKey].dstPeerId) {
                                    continue;
                                }
                            }
                        }
                    }

                    // is this peer ignored?
                    if (!extendedFuncResponse && !isPeerPermitted(peer.first, control, duid, streamId)) {
                        continue;
                    }

                    // process TSDU to peer
                    if (!processTSDUTo(buffer, peer.first, duid)) {
                        continue;
                    }

                    // every MAX_QUEUED_PEER_MSGS peers flush the queue
                    if (i % MAX_QUEUED_PEER_MSGS == 0U) {
                        m_network->m_frameQueue->flushQueue(&queue);
                    }

                    ::memcpy(outboundPeerBuffer, buffer, len);

                    // perform TGID route rewrites if configured
                    routeRewrite(outboundPeerBuffer, peer.first, duid, dstId);

                    // name the parties by home identity when the traffic leaves for another system
                    if (!namePartiesForLink(outboundPeerBuffer, peer.first, false, unitDst)) {
                        // keyed by the peer the frame came from, so the loop over destination peers logs once per interval
                        uint32_t suppressed = 0U;
                        if ((duid == DUID::LDU1 || duid == DUID::TSDU) && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                            LogWarning(LOG_P25, "PEER %u parties would need two different systems at the far end, not repeated, srcId = %u, dstId = %u, suppressed = %u",
                                peer.first, srcId, dstId, suppressed);
                        }
                        continue;
                    }

                    // a bridge or patch application knows no home identity: it hears a roaming talker on this system's
                    //  talkgroup as the FNE address, under the same talkgroup rules as any other call
                    if (conn->p25LocalForm()) {
                        nameTalkerForLocalPeer(outboundPeerBuffer, len, duid);
                    }

                    // check if this traffic is routed through the telephone interconnect gateway
                    if (telInt && isTelIntGateway(ssrc)) {
                        uint32_t sitePeerId = conn->ccPeerId() > 0U ? conn->ccPeerId() : peer.first;
                        if (sitePeerId == m_network->findPeerUnitReg(dstId))
                            telIntRoutedToConnectedPeer = true;
                    }

                    m_network->writePeerQueue(&queue, peer.first, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);

                    // log the call as forwarded if it has started and the peer is not sysview
                    if (callStarted && peer.second->peerClass() != PEER_CONN_CLASS_SYSVIEW) {
                        TrafficNetwork::MetricsLogging::logCallForwarded(m_network, streamId, peer.first);
                    }

                    if (m_debug) {
                        LogDebugEx(LOG_P25, "TagP25Data::processFrame()", "Master, ssrc = %u, srcPeer = %u, dstPeer = %u, duid = $%02X, lco = $%02X, MFId = $%02X, srcId = %u, dstId = %u, len = %u, pktSeq = %u, streamId = %u, fromUpstream = %u, pci = %u, ncpr = %u", 
                            ssrc, peerId, peer.first, duid, lco, MFId, srcId, dstId, len, pktSeq, streamId, fromUpstream, privateCallInProgress, noConnectedPeerRepeat);
                    }

                    i++;
                }
            }
            m_network->m_frameQueue->flushQueue(&queue);
        }

        // if this is a private call, and we have already repeated to the connected peer that registered
        // the unit, don't repeat to any neighbor FNE peers
        if (!extendedFuncResponse && privateCallInProgress && !noConnectedPeerRepeat) {
            return true;
        }

        // like a private call, stop after delivering gateway traffic to the
        // directly connected site selected by the unit-route registry
        if (telIntRoutedToConnectedPeer) {
            return true;
        }

        /*
        ** PEER TRAFFIC (e.g. upstream networks this FNE is peered to)
        */

        // repeat traffic to master nodes we have connected to as a peer
        if (m_network->m_host->m_peerNetworks.size() > 0U && !tg.config().parrot()) {
            UInt8Array outboundPeerBufferStorage(new uint8_t[len]);
            uint8_t* outboundPeerBuffer = outboundPeerBufferStorage.get();

            for (auto peer : m_network->m_host->m_peerNetworks) {
                uint32_t dstPeerId = peer.second->getPeerId();

                // don't try to repeat traffic to the source peer...if this traffic
                // is coming from a neighbor FNE peer
                if (dstPeerId != peerId) {
                    if (ssrc == dstPeerId) {
                        // skip the peer if it is the source peer
                        continue;
                    }

                    // skip peer if it isn't enabled
                    if (!peer.second->isEnabled()) {
                        continue;
                    }

                    // a group under roaming group call control reaches another system only on its call segments
                    uint32_t segNetId = 0U, segSysId = 0U;
                    if (groupCallLocal && isForeignSystemLink(dstPeerId, true, segNetId, segSysId)) {
                        continue;
                    }

                    if (sdLocalOnly && isForeignSystemLink(dstPeerId, true, segNetId, segSysId)) {
                        if (!sdWarned) {
                            LogWarning(LOG_P25, "PEER %u supplementary data block $%02X with a roaming party is carried between systems only by roaming supplementary data, not repeated to other systems, srcId = %u, dstId = %u",
                                peerId, tsbk->getLCO(), srcId, dstId);
                            sdWarned = true;
                        }
                        continue;
                    }

                    // Apply the same gateway and unit-route policy to upstream
                    // peers that is used for peers connected to this master.
                    if (telInt && !isTelIntPeerPermitted(ssrc, dstPeerId, nullptr, dstId)) {
                        continue;
                    }

                    // is this peer ignored?
                    if (!extendedFuncResponse && !isPeerPermitted(dstPeerId, control, duid, streamId, true)) {
                        continue;
                    }

                    ::memcpy(outboundPeerBuffer, buffer, len);

                    // perform TGID route rewrites if configured
                    routeRewrite(outboundPeerBuffer, dstPeerId, duid, dstId);

                    // name the parties by home identity when the traffic leaves for another system
                    if (!namePartiesForLink(outboundPeerBuffer, dstPeerId, true, unitDst)) {
                        if (duid == DUID::LDU1 || duid == DUID::TSDU) {
                            LogWarning(LOG_P25, "UPSTREAM %u parties would need two different systems at the far end, not repeated, srcId = %u, dstId = %u",
                                dstPeerId, srcId, dstId);
                        }
                        continue;
                    }

                    // process TSDUs going to neighbor FNE peers
                    if (processTSDUToNeighbor(outboundPeerBuffer, peerId, dstPeerId, duid)) {
                        // are we a replica peer?
                        if (peer.second->isReplica())
                            peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId, false, 0U, ssrc);
                        else
                            peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);
                        if (m_debug) {
                            LogDebugEx(LOG_P25, "TagP25Data::processFrame()", "Peers, ssrc = %u, srcPeer = %u, dstPeer = %u, duid = $%02X, lco = $%02X, MFId = $%02X, srcId = %u, dstId = %u, len = %u, pktSeq = %u, streamId = %u, fromUpstream = %u", 
                                ssrc, peerId, dstPeerId, duid, lco, MFId, srcId, dstId, len, pktSeq, streamId, fromUpstream);
                        }
                    }
                }
            }
        }

        return true;
    }

    return false;
}

/* Process a grant request frame from the network. */

bool TagP25Data::processGrantReq(uint32_t srcId, uint32_t dstId, bool unitToUnit, uint8_t serviceOptions,
    uint32_t peerId, uint16_t pktSeq, uint32_t streamId, uint32_t netId, uint32_t sysId, uint8_t roamFlags, const roaming::SUID* talker)
{
    // the system fields name the home system of the source; with the destination flag they name the destination's,
    //  and the source is a unit of that same system unless it is flagged as one of our own; a party named by its
    //  home identity is authorized by its home system
    const bool homeSystem = netId != 0U || sysId != 0U;

    // a group request with the destination flag names a group of the system in the system fields; its call is set up
    //  through the group home by roaming group call control, which answers the host with a grant or a grant denial
    if (homeSystem && !unitToUnit && (roamFlags & roaming::ROAM_GRANT_REQ_DST) != 0U) {
        roaming::SGID sgid;
        sgid.netId = netId;
        sgid.sysId = sysId;
        sgid.groupId = dstId;

        roaming::SUID requester;
        requester.netId = ((roamFlags & roaming::ROAM_GRANT_REQ_SRC_OWN) != 0U) ? m_network->m_roamingConfig.netId() : netId;
        requester.sysId = ((roamFlags & roaming::ROAM_GRANT_REQ_SRC_OWN) != 0U) ? m_network->m_roamingConfig.sysId() : sysId;
        requester.unitId = srcId;

        // a source named in full is a unit of a third system: its Unit ID repeats in bytes 11-13, and it is neither of
        //  this system nor of the group's
        if (talker != nullptr) {
            const bool ownTalker = talker->netId == m_network->m_roamingConfig.netId() && talker->sysId == m_network->m_roamingConfig.sysId();
            const bool groupTalker = talker->netId == netId && talker->sysId == sysId;
            if ((roamFlags & roaming::ROAM_GRANT_REQ_SRC_OWN) != 0U || talker->unitId != srcId || ownTalker || groupTalker) {
                LogWarning(LOG_P25, "PEER %u group grant request for $%05X.$%03X.%u names source $%05X.$%03X.%u in full that is not of a third system, srcId = %u, dropped",
                    peerId, netId, sysId, dstId, talker->netId, talker->sysId, talker->unitId, srcId);
                return false;
            }

            requester = *talker;
        }

        if (dstId == 0U || dstId > roaming::ROAM_MAX_GROUP_ID || !requester.valid() || requester.unitId == 0U) {
            LogWarning(LOG_P25, "PEER %u group grant request for $%05X.$%03X.%u, srcId = %u, out of range, dropped", peerId, netId, sysId,
                dstId, srcId);
            return false;
        }

        // group call control knows a site by its control channel host
        uint32_t ccPeerId = peerId;
        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
        if (connection != nullptr && connection->ccPeerId() > 0U)
            ccPeerId = connection->ccPeerId();

        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        // the P25 service options octet keeps emergency, protected and priority where group call control expects them
        const uint8_t groupOptions = serviceOptions & (roaming::ROAM_GRP_SVC_EMERGENCY | roaming::ROAM_GRP_SVC_PROTECTED |
            roaming::ROAM_GRP_SVC_PRIORITY_MASK);
        return m_network->m_roamingGroupCall->grantRequest(ccPeerId, sgid, requester, groupOptions, now);
    }

    const bool roamingSrc = homeSystem;

    if (unitToUnit) {
        if (!m_network->isUnitToUnitPeerAllowed(peerId)) {
            return false;
        }

        // a unit-to-unit call with a party named by its home identity is set up by roaming call control (CALL_SETUP
        //  through both homes), never granted from a grant request
        if (roamingSrc) {
            LogWarning(LOG_P25, "PEER %u unit-to-unit grant request with a roaming party needs roaming call control, denied, srcId = %u, dstId = %u, netId = $%05X, sysId = $%03X",
                peerId, srcId, dstId, netId, sysId);
            return false;
        }

        if (!m_network->isUnitToUnitRouteAvailable(dstId)) {
            return false;
        }
    }

    // if we have an Rx status for the destination deny the grant
    auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
        if (x.first == dstId) {
            if (x.second.activeCall)
                return true;
        }
        return false;
    });
    if (it != m_status.end()) {
        return false;
    }

    // is the source ID a blacklisted ID?
    if (!roamingSrc) {
        lookups::RadioId rid = m_network->m_ridLookup->find(srcId);
        if (!rid.radioDefault()) {
            if (!rid.radioEnabled()) {
                return false;
            }
        }
    }
    // a roaming source is authorized by its home, so the requesting site's word is not enough: its home must have
    //  accepted the registration through this FNE from the site (or link) asking
    else if (!isRoamerRegisteredBehind(peerId, netId, sysId, srcId)) {
        LogWarning(LOG_P25, "PEER %u grant request for a roaming source not registered behind this peer, denied, srcId = %u, dstId = %u, netId = $%05X, sysId = $%03X",
            peerId, srcId, dstId, netId, sysId);
        return false;
    }

    if (!unitToUnit) {
        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);

        // check TGID validity
        if (tg.isInvalid()) {
            return false;
        }

        if (!tg.config().active()) {
            return false;
        }

        // check if the source RID is permitted for this talkgroup
        if (!m_network->m_tidLookup->isRIDPermitted(dstId, 0U, roamingSrc ? ROAMING_SRC_ADMISSION_RID : srcId)) {
            return false;
        }
    }
    else {
        lookups::RadioId target = m_network->m_ridLookup->find(dstId);
        if ((!target.radioDefault() && !target.radioEnabled()) ||
            (target.radioDefault() && m_network->m_rejectUnknownRID)) {
            return false;
        }
    }

    // A confirmed group homed here holds the first grant request of a call until RF resources are sufficient
    //  (BACA 6.6.1.1); group call control then grants it (writeGroupHomeRequestGranted()) or denies it. A request that
    //  finds the group granted, or no confirmed call to start, is granted here as before.
    if (!unitToUnit && m_network->m_roamingConfig.enabled() && m_network->m_roamingGroupCall != nullptr &&
        !m_network->m_globalAff->isGranted(dstId)) {
        roaming::SGID sgid;
        sgid.netId = m_network->m_roamingConfig.netId();
        sgid.sysId = m_network->m_roamingConfig.sysId();
        sgid.groupId = dstId;

        roaming::SUID requester;
        requester.netId = roamingSrc ? netId : sgid.netId;
        requester.sysId = roamingSrc ? sysId : sgid.sysId;
        requester.unitId = srcId;

        uint32_t ccPeerId = peerId;
        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
        if (connection != nullptr && connection->ccPeerId() > 0U)
            ccPeerId = connection->ccPeerId();

        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        const uint8_t groupOptions = serviceOptions & (roaming::ROAM_GRP_SVC_EMERGENCY | roaming::ROAM_GRP_SVC_PROTECTED |
            roaming::ROAM_GRP_SVC_PRIORITY_MASK);
        if (m_network->m_roamingGroupCall->homeGrantRequest(ccPeerId, sgid, requester, groupOptions, now)) {
            return true;
        }
    }

    // a private call remains one grant when either participant retries or
    // becomes the next talker; group calls retain destination-only ownership
    uint32_t grantOwner = dstId;
    bool existingU2U = unitToUnit && m_network->m_globalAff->isGranted(dstId) && !m_network->m_globalAff->isGroup(dstId) && m_network->m_globalAff->getGrantedSrcId(dstId) == srcId;
    if (unitToUnit && !existingU2U) {
        grantOwner = m_network->m_globalAff->getGrantedBySrcId(dstId);
        existingU2U = grantOwner == srcId && m_network->m_globalAff->isGranted(grantOwner) && !m_network->m_globalAff->isGroup(grantOwner);
    }

    if (existingU2U) {
        m_network->m_globalAff->touchGrant(grantOwner);
    }
    else if (m_network->m_globalAff->isGranted(dstId) || !m_network->m_globalAff->grantCh(dstId, srcId, peerId, fne_lookups::GRANT_TIMER_TIMEOUT, !unitToUnit)) {
        return false;
    }

    // the grant header names the source by its home identity when it is a unit of the home system; the block carries
    //  its home Unit ID
    const uint8_t partyFlags = roamingSrc ? NET_CTRL_SRC_SUID : 0U;

    // repeat traffic to the connected peers
    if (m_network->peerCount() > 0U) {
        const uint32_t registeredPeerId = unitToUnit ? m_network->findPeerUnitReg(dstId) : 0U;
        for (const auto& peer : m_network->peersSnapshot()) {
            if (registeredPeerId != 0U && peer.first != registeredPeerId && peer.first != peerId)
                continue;
            if (unitToUnit && !m_network->isUnitToUnitPeerAllowed(peer.first))
                continue;

            write_TSDU_Grant(peer.first, srcId, dstId, serviceOptions, !unitToUnit,
                peer.first == peerId, netId, sysId, partyFlags);
        }
    }

    return true;
}

/* Helper to trigger a call takeover from a In-Call control event. */

void TagP25Data::triggerCallTakeover(uint32_t dstId)
{
    auto it = std::find_if(m_status.begin(), m_status.end(), [&](StatusMapPair& x) {
        if (x.second.dstId == dstId) {
            if (x.second.activeCall)
                return true;
        }
        return false;
    });
    if (it != m_status.end()) {
        m_status.lock(false);
        m_status[dstId].callTakeover = true;
        m_status.unlock();
    }
}

/* Helper to playback a parrot frame to the network. */

void TagP25Data::playbackParrot()
{
    if (m_parrotFrames.size() == 0) {
        m_parrotFramesReady = false;
        m_parrotFirstFrame = true;
        m_parrotPlayback = false;
        return;
    }

    m_parrotPlayback = true;

    auto& pkt = m_parrotFrames[0];
    m_parrotFrames.lock();
    if (pkt.buffer != nullptr) {
        // has the override source ID been set?
        if (m_network->m_parrotOverrideSrcId > 0U) {
            pkt.srcId = m_network->m_parrotOverrideSrcId;

            // override source ID
            SET_UINT24(m_network->m_parrotOverrideSrcId, pkt.buffer, 5U);
        }

        // is this the first parrot frame?
        if (m_parrotFirstFrame) {
            if (m_network->m_parrotGrantDemand) {
                uint32_t srcId = pkt.srcId;
                uint32_t dstId = pkt.dstId;

                // create control data
                lc::LC control = lc::LC();
                control.setSrcId(srcId);
                control.setDstId(dstId);

                // create empty LSD
                data::LowSpeedData lsd = data::LowSpeedData();

                uint8_t controlByte = network::NET_CTRL_GRANT_DEMAND;

                // send grant demand
                uint32_t messageLength = 0U;
                UInt8Array message = m_network->createP25_TDUMessage(messageLength, control, lsd, controlByte);
                if (message != nullptr) {
                    if (m_network->m_parrotOnlyOriginating) {
                        uint32_t targetPeerId = pkt.peerId;

                        // check if this peer is a VC peer (ccPeerId non-zero), and if so
                        // redirect the grant demand to its CC peer
                        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(pkt.peerId);
                        if (connection != nullptr && connection->ccPeerId() > 0U)
                            targetPeerId = connection->ccPeerId();

                        LogInfoEx(LOG_P25, "Parrot Grant Demand, peer = %u, srcId = %u, dstId = %u", pkt.peerId, srcId, dstId);
                        m_network->writePeer(targetPeerId, pkt.peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, message.get(), messageLength,
                            RTP_END_OF_CALL_SEQ, m_network->createStreamId());
                    } else {
                        // repeat traffic to the connected peers
                        for (const auto& peer : m_network->peersSnapshot()) {
                            LogInfoEx(LOG_P25, "Parrot Grant Demand, peer = %u, srcId = %u, dstId = %u", peer.first, srcId, dstId);
                            m_network->writePeer(peer.first, pkt.peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, message.get(), messageLength, 
                                RTP_END_OF_CALL_SEQ, m_network->createStreamId());
                        }
                    }
                }
            }

            m_parrotFirstFrame = false;
        }

        m_lastParrotPeerId = pkt.peerId;
        m_lastParrotSrcId = pkt.srcId;
        m_lastParrotDstId = pkt.dstId;

        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(pkt.dstId);
        if (tg.isInvalid()) {
            LogWarning(LOG_P25, "TagP25Data::playbackParrot(), invalid talkgroup, dstId = %u", pkt.dstId);
            delete[] pkt.buffer;
            m_parrotFrames.unlock();
            m_parrotFrames.pop_front();
            return;
        }

        if (m_network->m_parrotOnlyOriginating) {
            uint32_t ccPeerId = 0U;

            // check if this peer is a VC peer (ccPeerId non-zero), and if so
            // determine its CC peer ID
            TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(pkt.peerId);
            if (connection != nullptr && connection->ccPeerId() > 0U)
                ccPeerId = connection->ccPeerId();

            // if we have a CC peer ID repeat the parrot traffic to all its connected VC peers
            if (ccPeerId > 0U && m_network->m_ccPeerMap.find(ccPeerId) != m_network->m_ccPeerMap.end()) {
                m_network->m_ccPeerMap.shared_lock();

                // repeat traffic to the connected VC peers
                uint32_t i = 0U;
                udp::BufferQueue queue = udp::BufferQueue();

                for (auto peer : m_network->m_ccPeerMap[ccPeerId]) {
                    // every MAX_QUEUED_PEER_MSGS peers flush the queue
                    if (i % MAX_QUEUED_PEER_MSGS == 0U) {
                        m_network->m_frameQueue->flushQueue(&queue);
                    }

                    m_network->writePeerQueue(&queue, peer, pkt.peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, pkt.buffer, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                    if (m_debug) {
                        LogDebug(LOG_P25, "TagP25Data::playbackParrot()", "Parrot, dstPeer = %u, len = %u, pktSeq = %u, streamId = %u", 
                            peer, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                    }

                    i++;
                }
                m_network->m_frameQueue->flushQueue(&queue);
                m_network->m_ccPeerMap.shared_unlock();
            } else {
                m_network->writePeer(pkt.peerId, pkt.peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, pkt.buffer, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                if (m_debug) {
                    LogDebugEx(LOG_P25, "TagP25Data::playbackParrot()", "Parrot, dstPeer = %u, len = %u, pktSeq = %u, streamId = %u", 
                        pkt.peerId, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                }
            }
        } else {
            // repeat traffic to the connected peers
            uint32_t i = 0U;
            udp::BufferQueue queue = udp::BufferQueue();

            for (const auto& peer : m_network->peersSnapshot()) {
                // every MAX_QUEUED_PEER_MSGS peers flush the queue
                if (i % MAX_QUEUED_PEER_MSGS == 0U) {
                    m_network->m_frameQueue->flushQueue(&queue);
                }

                std::vector<uint32_t> inclusion = tg.config().inclusion();
                if (!inclusion.empty() &&
                    std::find(inclusion.begin(), inclusion.end(), peer.first) == inclusion.end()) {
                    continue;
                }

                std::vector<uint32_t> exclusion = tg.config().exclusion();
                if (std::find(exclusion.begin(), exclusion.end(), peer.first) != exclusion.end()) {
                    continue;
                }

                // skip peers that are not affiliated with the target group if parrot TG affiliation is enabled
                if (tg.config().affiliated()) {
                    bool skipChecks = false;
                    // peer always send list takes priority over any other rules
                    std::vector<uint32_t> alwaysSend = tg.config().alwaysSend();
                    if (alwaysSend.size() > 0) {
                        auto it = std::find(alwaysSend.begin(), alwaysSend.end(), peer.first);
                        if (it != alwaysSend.end()) {
                            skipChecks = true; // skip any following checks and always send traffic
                        }
                    }

                    TrafficNetwork::PeerConnectionPtr connection = peer.first > 0U ? m_network->findPeer(peer.first) : nullptr;
                    if (connection != nullptr) {
                        if (connection->peerClass() == PEER_CONN_CLASS_CONSOLE) {
                            skipChecks = true; // skip any following checks for console peers
                        }
                    }

                    if (!skipChecks) {
                        uint32_t lookupPeerId = peer.first;
                        if (connection != nullptr) {
                            if (connection->ccPeerId() > 0U)
                                lookupPeerId = connection->ccPeerId();
                        }

                        std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(lookupPeerId);
                        if (aff == nullptr) {
                            continue;
                        }
                        else {
                            if (!aff->hasGroupAff(pkt.dstId)) {
                                continue;
                            }
                        }
                    }
                }

                DECLARE_UINT8_ARRAY(outboundPeerBuffer, pkt.bufferLen);
                ::memcpy(outboundPeerBuffer, pkt.buffer, pkt.bufferLen);

                // name the talker by home identity when the playback leaves for another system; parrot is group voice
                if (pkt.bufferLen >= MSG_HDR_SIZE && !namePartiesForLink(outboundPeerBuffer, peer.first, false, false)) {
                    continue;
                }

                m_network->writePeerQueue(&queue, peer.first, pkt.peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                if (m_debug) {
                    LogDebug(LOG_P25, "TagP25Data::playbackParrot()", "Parrot, dstPeer = %u, len = %u, pktSeq = %u, streamId = %u", 
                        peer.first, pkt.bufferLen, pkt.pktSeq, pkt.streamId);
                }

                i++;
            }
            m_network->m_frameQueue->flushQueue(&queue);
        }

        delete[] pkt.buffer;
    }
    Thread::sleep(180);
    m_parrotFrames.unlock();
    m_parrotFrames.pop_front();
}

/* Helper to write a call alert packet. */

void TagP25Data::write_TSDU_Call_Alrt(uint32_t peerId, uint32_t srcId, uint32_t dstId)
{
    std::unique_ptr<lc::tsbk::IOSP_CALL_ALRT> iosp = std::make_unique<lc::tsbk::IOSP_CALL_ALRT>();
    iosp->setSrcId(srcId);
    iosp->setDstId(dstId);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, srcId = %u, dstId = %u, txMult = %u", iosp->toString().c_str(), srcId, dstId);

    write_TSDU(peerId, iosp.get());
}

/* Helper to write a radio monitor packet. */

void TagP25Data::write_TSDU_Radio_Mon(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t txMult)
{
    std::unique_ptr<lc::tsbk::IOSP_RAD_MON> iosp = std::make_unique<lc::tsbk::IOSP_RAD_MON>();
    iosp->setSrcId(srcId);
    iosp->setDstId(dstId);
    iosp->setTxMult(txMult);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, srcId = %u, dstId = %u, txMult = %u", iosp->toString().c_str(), srcId, dstId, txMult);

    write_TSDU(peerId, iosp.get());
}

/* Helper to write a extended function packet. */

void TagP25Data::write_TSDU_Ext_Func(uint32_t peerId, uint32_t func, uint32_t arg, uint32_t dstId)
{
    std::unique_ptr<lc::tsbk::IOSP_EXT_FNCT> iosp = std::make_unique<lc::tsbk::IOSP_EXT_FNCT>();
    iosp->setExtendedFunction(func);
    iosp->setSrcId(arg);
    iosp->setDstId(dstId);

    // class $02 is Motorola -- set the MFID properly
    if ((func >> 8) == 0x02U) {
        iosp->setMFId(MFG_MOT);
    }

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, mfId = $%02X, op = $%02X, arg = %u, tgt = %u",
        iosp->toString().c_str(), iosp->getMFId(), iosp->getExtendedFunction(), iosp->getSrcId(), iosp->getDstId());

    // the P25 roaming home reports the unit radio inhibited from the command on, and an uninhibit as pending until the
    //  unit acknowledges it (no-op without roaming)
    if (func == ExtendedFunctions::INHIBIT) {
        m_network->m_roaming->recordRadioInhibit(dstId);
    }
    else if (func == ExtendedFunctions::UNINHIBIT) {
        m_network->m_roaming->recordRadioUninhibitPending(dstId);
    }

    write_TSDU(peerId, iosp.get());
}

/* Helper to write a status query. */

void TagP25Data::write_TSDU_Status_Query(uint32_t peerId, uint32_t dstId)
{
    std::unique_ptr<lc::tsbk::OSP_STS_Q> query = std::make_unique<lc::tsbk::OSP_STS_Q>();
    query->setSrcId(WUID_FNE);
    query->setDstId(dstId);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, dstId = %u", query->toString().c_str(), dstId);
    write_TSDU(peerId, query.get());
}

/* Helper to close a received status query response. */

void TagP25Data::write_TSDU_Status_Update(uint32_t peerId, uint32_t srcId, uint16_t status)
{
    std::unique_ptr<lc::tsbk::IOSP_STS_UPDT> update = std::make_unique<lc::tsbk::IOSP_STS_UPDT>();
    update->setSrcId(srcId);
    update->setDstId(WUID_FNE);
    update->setStatus(status);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", status query closure, status = $%04X, srcId = %u",
        status, srcId);
    write_TSDU(peerId, update.get());
}

/* Helper to write a coded message update. */

void TagP25Data::write_TSDU_Message_Update(uint32_t peerId, uint32_t dstId, uint16_t message)
{
    std::unique_ptr<lc::tsbk::IOSP_MSG_UPDT> update = std::make_unique<lc::tsbk::IOSP_MSG_UPDT>();
    update->setSrcId(WUID_FNE);
    update->setDstId(dstId);
    update->setMessage(message);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, message = $%04X, dstId = %u",
        update->toString().c_str(), message, dstId);
    write_TSDU(peerId, update.get());
}

/* Helper to write a group affiliation query packet. */

void TagP25Data::write_TSDU_Grp_Aff_Q(uint32_t peerId, uint32_t dstId)
{
    std::unique_ptr<lc::tsbk::OSP_GRP_AFF_Q> osp = std::make_unique<lc::tsbk::OSP_GRP_AFF_Q>();
    osp->setSrcId(WUID_FNE);
    osp->setDstId(dstId);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, dstId = %u", osp->toString().c_str(), dstId);

    write_TSDU(peerId, osp.get());
}

/* Helper to write a unit registration command packet. */

void TagP25Data::write_TSDU_U_Reg_Cmd(uint32_t peerId, uint32_t dstId)
{
    std::unique_ptr<lc::tsbk::OSP_U_REG_CMD> osp = std::make_unique<lc::tsbk::OSP_U_REG_CMD>();
    osp->setSrcId(WUID_FNE);
    osp->setDstId(dstId);

    LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, dstId = %u", osp->toString().c_str(), dstId);

    write_TSDU(peerId, osp.get());
}

/* Helper to show an emergency alarm or its cancellation from another system to this FNE's own peers. */

void TagP25Data::writeGroupEmergency(const roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers)
{
    const uint32_t ownNetId = m_network->m_roamingConfig.netId();
    const uint32_t ownSysId = m_network->m_roamingConfig.sysId();
    const bool ownGroup = msg.destGroup.netId == ownNetId && msg.destGroup.sysId == ownSysId;
    const bool ownSource = msg.source.netId == ownNetId && msg.source.sysId == ownSysId;

    // named as group voice is toward a site: a group of this system is a plain talkgroup with a source of another
    //  system flagged; a group of another system is flagged with its home, its source flagged when a unit of that same
    //  system, plain when an own unit, and otherwise Unit ID 0 (the header has one system field)
    uint32_t srcId = msg.source.unitId;
    uint32_t netId = msg.source.netId;
    uint32_t sysId = msg.source.sysId;
    uint8_t flags = ownSource ? 0U : NET_CTRL_SRC_SUID;
    if (!ownGroup) {
        netId = msg.destGroup.netId;
        sysId = msg.destGroup.sysId;
        flags = NET_CTRL_DST_SUID;
        if (msg.source.netId == msg.destGroup.netId && msg.source.sysId == msg.destGroup.sysId) {
            flags |= NET_CTRL_SRC_SUID;
        }
        else if (!ownSource) {
            srcId = 0U;
        }
    }

    std::unique_ptr<lc::TSBK> tsbk;
    if (msg.function == roaming::SuppDataFunction::EMERG_ALARM) {
        std::unique_ptr<lc::tsbk::ISP_EMERG_ALRM_REQ> isp = std::make_unique<lc::tsbk::ISP_EMERG_ALRM_REQ>();
        if (msg.paramLen == 2U) {
            isp->setSpecialInfo1(msg.params[0U]);
            isp->setSpecialInfo2(msg.params[1U]);
        }
        isp->setDstId(msg.destGroup.groupId);
        tsbk = std::move(isp);
    }
    else {
        // the service whose emergency is cancelled: the alarm, or group voice for a group emergency cancellation
        std::unique_ptr<lc::tsbk::ISP_CAN_SRV_REQ> isp = std::make_unique<lc::tsbk::ISP_CAN_SRV_REQ>();
        isp->setAIV(true);
        isp->setService((msg.function == roaming::SuppDataFunction::GROUP_EMERG_CANCEL) ? TSBKO::IOSP_GRP_VCH : TSBKO::ISP_EMERG_ALRM_REQ);
        isp->setResponse(0U);
        isp->setDstId(0x800000U | msg.destGroup.groupId);
        tsbk = std::move(isp);
    }
    tsbk->setSrcId(srcId);

    // the host peers holding the group, then every console and SysView peer, each once; a site has nothing to do with
    //  a group emergency cancellation (it keeps no group emergency state), so only the consoles and SysView see it
    std::vector<uint32_t> peers;
    if (msg.function != roaming::SuppDataFunction::GROUP_EMERG_CANCEL) {
        peers = hostPeers;
    }
    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second != nullptr && (peer.second->peerClass() == PEER_CONN_CLASS_CONSOLE ||
            peer.second->peerClass() == PEER_CONN_CLASS_SYSVIEW) && std::find(peers.begin(), peers.end(), peer.first) == peers.end()) {
            peers.push_back(peer.first);
        }
    }

    LogInfoEx(LOG_P25, "P25 ROAMING SD, %s from $%05X.$%03X.$%06X for group $%05X.$%03X.$%04X shown to %u peer(s)",
        roaming::P25RoamingSuppData::functionName(msg.function), msg.source.netId, msg.source.sysId, msg.source.unitId,
        msg.destGroup.netId, msg.destGroup.sysId, msg.destGroup.groupId, (uint32_t)peers.size());
    for (uint32_t peerId : peers) {
        write_TSDU(peerId, tsbk.get(), netId, sysId, flags, true);
    }
}

/* Sets the debug flag. */

void TagP25Data::setDebug(bool debug)
{
    m_debug = debug;
    m_packetData->setDebug(debug);
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Helper to route rewrite the network data buffer. */

void TagP25Data::routeRewrite(uint8_t* buffer, uint32_t peerId, uint8_t duid, uint32_t dstId, bool outbound)
{
    uint32_t srcId = GET_UINT24(buffer, 5U);
    uint32_t frameLength = buffer[23U];

    uint32_t rewriteDstId = dstId;

    // does the data require route writing?
    if (peerRewrite(peerId, rewriteDstId, outbound)) {
        // rewrite destination TGID in the frame
        SET_UINT24(rewriteDstId, buffer, 8U);

        // are we receiving a TSDU?
        if (duid == DUID::TSDU) {
            DECLARE_UINT8_ARRAY(data, frameLength);
            ::memcpy(data, buffer + 24U, frameLength);

            std::unique_ptr<lc::TSBK> tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
            if (tsbk != nullptr) {
                // handle standard P25 reference opcodes
                switch (tsbk->getLCO()) {
                    case TSBKO::IOSP_GRP_VCH:
                    {
                        LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, emerg = %u, encrypt = %u, prio = %u, chNo = %u-%u, srcId = %u, dstId = %u",
                            tsbk->toString(true).c_str(), tsbk->getEmergency(), tsbk->getEncrypted(), tsbk->getPriority(), tsbk->getGrpVchId(), tsbk->getGrpVchNo(), srcId, rewriteDstId);

                        tsbk->setDstId(rewriteDstId);
                    }
                    break;
                }

                // regenerate TSDU
                uint8_t data[P25_TSDU_FRAME_LENGTH_BYTES + 2U];
                ::memset(data + 2U, 0x00U, P25_TSDU_FRAME_LENGTH_BYTES);

                // Generate Sync
                Sync::addP25Sync(data + 2U);

                // Generate TSBK block
                tsbk->setLastBlock(true); // always set last block -- this a Single Block TSDU
                tsbk->encode(data + 2U);

                if (m_debug) {
                    LogDebug(LOG_RF, P25_TSDU_STR ", lco = $%02X, mfId = $%02X, lastBlock = %u, AIV = %u, EX = %u, srcId = %u, dstId = %u, sysId = $%03X, netId = $%05X",
                        tsbk->getLCO(), tsbk->getMFId(), tsbk->getLastBlock(), tsbk->getAIV(), tsbk->getEX(), tsbk->getSrcId(), tsbk->getDstId(),
                        tsbk->getSysId(), tsbk->getNetId());

                    Utils::dump(1U, "!!! *TSDU (SBF) TSBK Block Data", data + P25_PREAMBLE_LENGTH_BYTES + 2U, P25_TSBK_FEC_LENGTH_BYTES);
                }

                ::memcpy(buffer + 24U, data + 2U, P25_TSDU_FRAME_LENGTH_BYTES);
            }
        }
    }
}

/* Helper to route rewrite destination ID. */

bool TagP25Data::peerRewrite(uint32_t peerId, uint32_t& dstId, bool outbound)
{
    lookups::TalkgroupRuleGroupVoice tg;
    if (outbound) {
        tg = m_network->m_tidLookup->find(dstId);
    }
    else {
        tg = m_network->m_tidLookup->findByRewrite(peerId, dstId);
    }

    if (tg.config().rewriteSize() > 0) {
        std::vector<lookups::TalkgroupRuleRewrite> rewrites = tg.config().rewrite();
        for (auto entry : rewrites) {
            if (entry.peerId() == peerId) {
                if (outbound) {
                    dstId = entry.tgId();
                }
                else {
                    dstId = tg.source().tgId();
                }
                return true;
            }
        }
    }

    return false;
}

/* Helper to process TSDUs being passed from a peer. */

bool TagP25Data::processTSDUFrom(uint8_t* buffer, uint32_t peerId, uint8_t duid)
{
    // are we receiving a TSDU?
    if (duid == DUID::TSDU) {
        uint32_t frameLength = P25_TSDU_FRAME_LENGTH_BYTES;//buffer[23U];

        DECLARE_UINT8_ARRAY(data, frameLength);
        ::memcpy(data, buffer + 24U, frameLength);

        // the subscriber operation store is keyed by this system's Unit IDs; a block naming a party by its home
        //  identity is repeated but never recorded there
        const bool homeIdentityParty = (buffer[14U] & (NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID)) != 0U;

        // a unit destination the party naming left unflagged is a unit of this system, whatever the source is: its home
        //  records its radio inhibit state even when the command comes from a unit of another system
        const bool homeIdentityDst = (buffer[14U] & NET_CTRL_DST_SUID) != 0U;

        std::unique_ptr<lc::TSBK> tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
        if (tsbk != nullptr) {
            // report tsbk event to metrics
            if (m_network->m_enableMetrics && m_network->m_metricsLogRawData) {
                const uint8_t* raw = tsbk->getDecodedRaw();
                if (raw != nullptr) {
                    std::stringstream ss;
                    ss << std::hex <<
                        (int)raw[0] << (int)raw[1]  << (int)raw[2] << (int)raw[4] <<
                        (int)raw[5] << (int)raw[6]  << (int)raw[7] << (int)raw[8] <<
                        (int)raw[9] << (int)raw[10] << (int)raw[11];

                    TrafficNetwork::MetricsLogging::logTSBKEvent(m_network, peerId, std::string(__INT_HEX_STR(tsbk->getLCO())), tsbk->toString(), ss.str());
                }
            }

            // handle standard P25 reference opcodes
            switch (tsbk->getLCO()) {
            case TSBKO::ISP_STS_Q_RSP:
                {
                    if (homeIdentityParty)
                        break;

                    lc::tsbk::ISP_STS_Q_RSP* isp = static_cast<lc::tsbk::ISP_STS_Q_RSP*>(tsbk.get());
                    const bool solicited = m_network->subscriberOperations().addP25Status(isp->getSrcId(), peerId, isp->getStatus());
                    if (solicited) {
                        write_TSDU_Status_Update(peerId, isp->getSrcId(), isp->getStatus());
                    }
                }
                break;
            case TSBKO::IOSP_STS_UPDT:
                {
                    if (homeIdentityParty)
                        break;

                    lc::tsbk::IOSP_STS_UPDT* iosp = static_cast<lc::tsbk::IOSP_STS_UPDT*>(tsbk.get());
                    m_network->subscriberOperations().addP25Status(iosp->getSrcId(), peerId, iosp->getStatus());
                }
                break;
            case TSBKO::IOSP_ACK_RSP:
                {
                    if (homeIdentityParty)
                        break;

                    lc::tsbk::IOSP_ACK_RSP* iosp = static_cast<lc::tsbk::IOSP_ACK_RSP*>(tsbk.get());

                    // complete the pending message update when the FNE acknowledges it
                    if (iosp->getService() == TSBKO::IOSP_MSG_UPDT && iosp->getDstId() == WUID_FNE) {
                        m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25,
                            SubscriberOperationStore::Kind::MESSAGE_UPDATE, iosp->getSrcId(), peerId);
                    }

                    // record a one-shot call alert acknowledgement for the source and destination IDs
                    if (iosp->getService() == TSBKO::IOSP_CALL_ALRT) {
                        m_network->subscriberOperations().oneShot(SubscriberOperationStore::Protocol::P25,
                            SubscriberOperationStore::Kind::CALL_ALERT_ACK, iosp->getSrcId(), peerId, 0U, iosp->getDstId());
                    }
                }
                break;
            case TSBKO::IOSP_EXT_FNCT:
                {
                    // a unit of another system as the destination belongs to its own home
                    if (homeIdentityDst)
                        break;

                    lc::tsbk::IOSP_EXT_FNCT* iosp = static_cast<lc::tsbk::IOSP_EXT_FNCT*>(tsbk.get());
                    switch (iosp->getExtendedFunction()) {
                    // Standard
                    case ExtendedFunctions::CHECK:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::RADIO_CHECK, iosp->getDstId(), peerId);
                        }
                        break;
                    case ExtendedFunctions::INHIBIT:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::INHIBIT, iosp->getDstId(), peerId);
                        }

                        // the P25 roaming home reports the unit radio inhibited from the command on (no-op without roaming)
                        m_network->m_roaming->recordRadioInhibit(iosp->getDstId());
                        break;
                    case ExtendedFunctions::UNINHIBIT:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().start(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::UNINHIBIT, iosp->getDstId(), peerId);
                        }

                        // the FNE does not see the end of the unit's retries, so the P25 roaming home holds the uninhibit
                        //  pending until the unit acknowledges it (no-op without roaming)
                        m_network->m_roaming->recordRadioUninhibitPending(iosp->getDstId());
                        break;
                    case ExtendedFunctions::CHECK_ACK:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::RADIO_CHECK, iosp->getDstId(), peerId);
                        }
                        break;
                    case ExtendedFunctions::INHIBIT_ACK:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::INHIBIT, iosp->getDstId(), peerId);
                        }
                        break;
                    case ExtendedFunctions::UNINHIBIT_ACK:
                        if (!homeIdentityParty) {
                            m_network->subscriberOperations().complete(SubscriberOperationStore::Protocol::P25,
                                SubscriberOperationStore::Kind::UNINHIBIT, iosp->getDstId(), peerId);
                        }

                        // only an acknowledged uninhibit makes the unit a normal unit again (no-op without roaming)
                        m_network->m_roaming->recordRadioUninhibit(iosp->getDstId());
                        break;
                    }
                }
                break;
            case TSBKO::ISP_EMERG_ALRM_REQ:
                {
                    lc::tsbk::ISP_EMERG_ALRM_REQ* isp = static_cast<lc::tsbk::ISP_EMERG_ALRM_REQ*>(tsbk.get());

                    // subscriber operations are keyed by this system's Unit IDs; a roaming source is reported by SUID
                    if ((buffer[14U] & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID) {
                        const uint32_t srcSysId = GET_UINT16(buffer, 11U);
                        const uint32_t srcNetId = GET_UINT24(buffer, 16U);
                        LogWarning(LOG_P25, "PEER %u emergency alarm from roaming SU $%05X.$%03X.$%06X, dstId = %u", peerId, srcNetId, srcSysId,
                            isp->getSrcId(), isp->getDstId());
                    }
                    else {
                        m_network->subscriberOperations().oneShot(SubscriberOperationStore::Protocol::P25,
                            SubscriberOperationStore::Kind::EMERG_ALRM, isp->getSrcId(), peerId);
                    }
                }
                break;
            case TSBKO::IOSP_UU_VCH:
            case TSBKO::IOSP_UU_ANS:
                {
                    if (!m_network->isUnitToUnitPeerAllowed(peerId))
                        return false;
                }
                break;
            case TSBKO::OSP_ADJ_STS_BCAST:
                {
                    if (m_network->m_disallowAdjStsBcast) {
                        // LogWarning(LOG_P25, "PEER %u, passing ADJ_STS_BCAST to internal peers is prohibited, dropping", peerId);
                        return false;
                    } else {
                        lc::tsbk::OSP_ADJ_STS_BCAST* osp = static_cast<lc::tsbk::OSP_ADJ_STS_BCAST*>(tsbk.get());

                        if (m_network->m_verbose) {
                            LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, sysId = $%03X, rfss = $%02X, site = $%02X, chNo = %u-%u, svcClass = $%02X, peerId = %u", tsbk->toString().c_str(),
                                osp->getAdjSiteSysId(), osp->getAdjSiteRFSSId(), osp->getAdjSiteId(), osp->getAdjSiteChnId(), osp->getAdjSiteChnNo(), osp->getAdjSiteSvcClass(), peerId);
                        }

                        // check if the sending peer is mapped
                        lookups::AdjPeerMapEntry adjPeerMap = m_network->m_adjSiteMapLookup->find(peerId);
                        if (!adjPeerMap.isEmpty()) {
                            if (!adjPeerMap.active()) {
                                // LogWarning(LOG_P25, "PEER %u, passing ADJ_STS_BCAST to other peers is disabled, dropping", peerId);
                                return false;
                            } else {
                                // if the peer is mapped, we can repeat the ADJ_STS_BCAST to other peers
                                if (m_network->peerCount() > 0U) {
                                    for (const auto& peer : m_network->peersSnapshot()) {
                                        if (peerId != peer.first) {
                                            write_TSDU(peer.first, osp);
                                        }
                                    }

                                    // this seems strange -- but we want to prevent the main processing loop from repeating the ADJ_STS_BCAST
                                    return false;
                                }
                            }
                        }
                    }
                }
                break;
            case TSBKO::IOSP_RAD_MON:
            case TSBKO::IOSP_RAD_MON_ENH:
                {
                    if (m_network->m_disallowRadioMonitor)
                        return false;
                    if (homeIdentityParty)
                        break;

                    lc::tsbk::IOSP_RAD_MON* isp = static_cast<lc::tsbk::IOSP_RAD_MON*>(tsbk.get());
                    m_network->subscriberOperations().oneShot(SubscriberOperationStore::Protocol::P25,
                        SubscriberOperationStore::Kind::RADIO_MONITOR, isp->getSrcId(), peerId);
                }
                break;
            default:
                break;
            }
        } else {
            std::string peerIdentity = m_network->resolvePeerIdentity(peerId);
            LogWarning(LOG_P25, "PEER %u (%s), passing TSBK that failed to decode? tsbk == nullptr", peerId, peerIdentity.c_str());
        }
    }

    // are we receiving a TDULC?
    if (duid == DUID::TDULC) {
        uint32_t frameLength = buffer[23U];

        DECLARE_UINT8_ARRAY(data, frameLength);
        ::memcpy(data, buffer + 24U, frameLength);

        std::unique_ptr<lc::TDULC> tdulc = lc::tdulc::TDULCFactory::createTDULC(data);
        if (tdulc != nullptr) {
            // handle standard P25 reference opcodes
            switch (tdulc->getLCO()) {
            case LCO::CALL_TERM:
                if (m_network->m_disallowCallTerm)
                    return false;
            default:
                break;
            }
        } else {
            // bryanb: should these be logged?
            //std::string peerIdentity = m_network->resolvePeerIdentity(peerId);
            //LogWarning(LOG_P25, "PEER %u (%s), passing TDULC that failed to decode? tdulc == nullptr", peerId, peerIdentity.c_str());
        }
    }

    return true;
}

/* Helper to process TSDUs being passed to a peer. */

bool TagP25Data::processTSDUTo(uint8_t* buffer, uint32_t peerId, uint8_t duid)
{
    // are we receiving a TSDU?
    if (duid == DUID::TSDU) {
        uint32_t frameLength = P25_TSDU_FRAME_LENGTH_BYTES;//buffer[23U];

        DECLARE_UINT8_ARRAY(data, frameLength);
        ::memcpy(data, buffer + 24U, frameLength);

        std::unique_ptr<lc::TSBK> tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
        if (tsbk != nullptr) {
            //uint32_t srcId = tsbk->getSrcId();
            uint32_t dstId = tsbk->getDstId();

            TrafficNetwork::PeerConnectionPtr connection = peerId > 0U ? m_network->findPeer(peerId) : nullptr;

            // handle standard P25 reference opcodes
            switch (tsbk->getLCO()) {
            case TSBKO::IOSP_GRP_VCH:
                {
                    if (m_network->m_restrictGrantToAffOnly) {
                        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(dstId);
                        if (tg.config().affiliated()) {
                            uint32_t lookupPeerId = peerId;
                            if (connection != nullptr) {
                                if (connection->ccPeerId() > 0U)
                                    lookupPeerId = connection->ccPeerId();
                            }

                            // check the affiliations for this peer to see if we can repeat the TSDU
                            std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(lookupPeerId);
                            if (aff == nullptr) {
                                std::string peerIdentity = m_network->resolvePeerIdentity(lookupPeerId);
                                //LogError(LOG_P25, "PEER %u (%s) has an invalid affiliations lookup? This shouldn't happen BUGBUG.", lookupPeerId, peerIdentity.c_str());
                                return false; // this will cause no TSDU to pass for this peer now...I'm not sure this is good behavior
                            }
                            else {
                                if (!aff->hasGroupAff(dstId)) {
                                    if (m_debug) {
                                        std::string peerIdentity = m_network->resolvePeerIdentity(lookupPeerId);
                                        LogDebug(LOG_P25, "PEER %u (%s) can fuck off there's no affiliations.", lookupPeerId, peerIdentity.c_str()); // just so Faulty can see more "salty" log messages
                                    }
                                    return false;
                                }
                            }
                        }
                    }
                }
                break;
            case TSBKO::IOSP_RAD_MON:
            case TSBKO::IOSP_RAD_MON_ENH:
                if (m_network->m_disallowRadioMonitor)
                    return false;
                break;
            default:
                break;
            }
        } else {
            std::string peerIdentity = m_network->resolvePeerIdentity(peerId);
            LogWarning(LOG_P25, "PEER %u (%s), passing TSBK that failed to decode? tsbk == nullptr", peerId, peerIdentity.c_str());
        }
    }

    return true;
}

/* Helper to process TSDUs being passed to a neighbor FNE peer. */

bool TagP25Data::processTSDUToNeighbor(uint8_t* buffer, uint32_t srcPeerId, uint32_t dstPeerId, uint8_t duid)
{
    // are we receiving a TSDU?
    if (duid == DUID::TSDU) {
        uint32_t frameLength = buffer[23U];

        DECLARE_UINT8_ARRAY(data, frameLength);
        ::memcpy(data, buffer + 24U, frameLength);

        std::unique_ptr<lc::TSBK> tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
        if (tsbk != nullptr) {
            // handle standard P25 reference opcodes
            switch (tsbk->getLCO()) {
            case TSBKO::OSP_ADJ_STS_BCAST:
                {
                    if (m_network->m_disallowExtAdjStsBcast) {
                        // LogWarning(LOG_NET, "PEER %u, passing ADJ_STS_BCAST to neighbor peers is prohibited, dropping", dstPeerId);
                        return false;
                    } else {
                        lc::tsbk::OSP_ADJ_STS_BCAST* osp = static_cast<lc::tsbk::OSP_ADJ_STS_BCAST*>(tsbk.get());

                        if (m_network->m_verbose) {
                            LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, sysId = $%03X, rfss = $%02X, site = $%02X, chNo = %u-%u, svcClass = $%02X, peerId = %u", tsbk->toString().c_str(),
                                osp->getAdjSiteSysId(), osp->getAdjSiteRFSSId(), osp->getAdjSiteId(), osp->getAdjSiteChnId(), osp->getAdjSiteChnNo(), osp->getAdjSiteSvcClass(), srcPeerId);
                        }
                    }
                }
                break;
            default:
                break;
            }
        } else {
            std::string peerIdentity = m_network->resolvePeerIdentity(srcPeerId);
            LogWarning(LOG_P25, "PEER %u (%s), passing TSBK that failed to decode? tsbk == nullptr", srcPeerId, peerIdentity.c_str());
        }
    }

    return true;
}

/* Helper to determine if the P25 traffic is telephone interconnect traffic. */

bool TagP25Data::isTelIntTraffic(lc::LC& control, DUID::E duid, const lc::TSBK* tsbk)
{
    if (duid == DUID::TSDU) {
        if (tsbk == nullptr)
            return false;

        // Motorola SUs may send interconnect TSBKs with their MFId (see TSBKFactory)
        if (tsbk->getMFId() != MFG_STANDARD && tsbk->getMFId() != MFG_MOT)
            return false;

        switch (tsbk->getLCO()) {
            case TSBKO::IOSP_TELE_INT_DIAL:
            case TSBKO::ISP_TELE_INT_PSTN_REQ:
            case TSBKO::IOSP_TELE_INT_ANS:
                return true;
            case TSBKO::ISP_CAN_SRV_REQ:
                return tsbk->getService() == TSBKO::IOSP_TELE_INT_DIAL || tsbk->getService() == TSBKO::ISP_TELE_INT_PSTN_REQ ||
                    tsbk->getService() == TSBKO::IOSP_TELE_INT_ANS;
            default:
                return false;
        }
    }

    // a TSDU network header carries the TSBK opcode, the LCO is only meaningful for voice and terminators
    if (duid == DUID::PDU)
        return false;

    return control.getLCO() == LCO::TEL_INT_VCH_USER && control.isStandardMFId();
}

/* Helper to determine if the peer is a telephone interconnect gateway. */

bool TagP25Data::isTelIntGateway(uint32_t peerId)
{
    lookups::PeerId pid = m_network->m_peerListLookup->find(peerId);
    return !pid.peerDefault() && pid.telephoneInterconnect();
}

/* Helper to determine if telephone interconnect traffic may be repeated to a peer. */

bool TagP25Data::isTelIntPeerPermitted(uint32_t srcPeerId, uint32_t dstPeerId, const TrafficNetwork::PeerConnectionPtr& dstConn, uint32_t dstId)
{
    // replica, SysView and neighbor FNE peers apply their own routing
    if (dstConn != nullptr) {
        if (dstConn->isReplica() || dstConn->peerClass() == PEER_CONN_CLASS_SYSVIEW || dstConn->peerClass() == PEER_CONN_CLASS_NEIGHBOR)
            return true;
    }

    bool dstIsGateway = isTelIntGateway(dstPeerId);

    // traffic from a site is only repeated to gateway peers
    if (!isTelIntGateway(srcPeerId))
        return dstIsGateway;

    // traffic from a gateway is only repeated to the site the unit is registered to
    if (dstIsGateway)
        return false;

    uint32_t regPeerId = m_network->findPeerUnitReg(dstId);
    if (regPeerId == 0U)
        return m_network->shouldFloodUnknownUnit(dstId);

    // voice channel peers belong to the site of their control channel
    uint32_t sitePeerId = dstPeerId;
    if (dstConn != nullptr && dstConn->ccPeerId() > 0U)
        sitePeerId = dstConn->ccPeerId();

    return sitePeerId == regPeerId;
}

/* Helper to determine if a peer may present traffic from a roaming SU named by its home identity. */

bool TagP25Data::isRoamingSourcePermitted(uint32_t peerId, uint32_t netId, uint32_t sysId, uint32_t unitId, bool fromUpstream) const
{
    const P25RoamingConfig& config = m_network->m_roamingConfig;
    if (!config.enabled()) {
        return false;
    }

    // a home identity is an assigned WACN ID and System ID; its packed SUID then never equals a bare Unit ID
    roaming::SUID suid;
    suid.netId = netId;
    suid.sysId = sysId;
    suid.unitId = unitId;
    if (!suid.valid() || !roaming::SUID::validIdentity(netId, sysId)) {
        return false;
    }

    // a unit of this system is never a roaming source
    if (netId == config.netId() && sysId == config.sysId()) {
        return false;
    }

    // an upstream master is accepted when it is another system that negotiated P25 roaming
    if (fromUpstream) {
        uint32_t linkNetId = 0U, linkSysId = 0U;
        return isForeignSystemLink(peerId, true, linkNetId, linkSysId);
    }

    TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
    if (connection == nullptr) {
        return false;
    }

    if (connection->p25RoamingCapable()) {
        return true;
    }

    // a voice channel is covered by the control channel that announced it
    if (connection->ccPeerId() > 0U) {
        TrafficNetwork::PeerConnectionPtr ccConnection = m_network->findPeer(connection->ccPeerId());
        return ccConnection != nullptr && ccConnection->p25RoamingCapable();
    }

    return false;
}

/* Helper to determine if a roaming SU is registered through this FNE behind the downstream link a message arrived on. */

bool TagP25Data::isRoamerRegisteredBehind(uint32_t peerId, uint32_t netId, uint32_t sysId, uint32_t unitId) const
{
    // the serving record names the link the home-accepted Serving Registration arrived on, which is the control
    //  channel host of the site (or a downstream FNE); a voice channel belongs to the site of its control channel
    uint32_t sitePeerId = peerId;
    TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
    if (connection != nullptr && connection->ccPeerId() > 0U)
        sitePeerId = connection->ccPeerId();

    roaming::SUID suid;
    suid.netId = netId;
    suid.sysId = sysId;
    suid.unitId = unitId;

    P25RoamingService::ServingRecord record;
    return m_network->m_roaming->servingRecord(suid, record) && !record.link.upstream && record.link.peerId == sitePeerId;
}

/* Helper to determine if a talker of this system named by its home identity is served through the link a message arrived on. */

bool TagP25Data::isOwnTalkerServedViaLink(const uint8_t* buffer, uint32_t peerId, bool fromUpstream) const
{
    uint32_t linkNetId = 0U, linkSysId = 0U;
    if (!isForeignSystemLink(peerId, fromUpstream, linkNetId, linkSysId)) {
        return true;
    }

    // only a talker flagged with this system's identity is a claim about one of our units; an unflagged talker is a unit
    //  of the link's system and a talker flagged with another system's identity is checked where it is admitted
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    if ((buffer[14U] & NET_CTRL_SRC_SUID) != NET_CTRL_SRC_SUID || srcId == 0U) {
        return true;
    }

    roaming::SUID talker;
    talker.netId = GET_UINT24(buffer, 16U);
    talker.sysId = GET_UINT16(buffer, 11U);
    talker.unitId = srcId;
    if (talker.netId != m_network->m_roamingConfig.netId() || talker.sysId != m_network->m_roamingConfig.sysId()) {
        return true;
    }

    P25RoamingLink link;
    link.peerId = peerId;
    link.upstream = fromUpstream;
    return m_network->m_roaming->homeUnitServedVia(talker, link);
}

/* Helper to determine if a link reaches another P25 system over an FNE link that negotiated P25 roaming. */

bool TagP25Data::isForeignSystemLink(uint32_t peerId, bool upstream, uint32_t& netId, uint32_t& sysId) const
{
    if (!m_network->m_roamingConfig.enabled()) {
        return false;
    }

    P25RoamingLink link;
    link.peerId = peerId;
    link.upstream = upstream;
    return m_network->m_roaming->foreignSystem(link, netId, sysId);
}

/* Helper to determine if a trunking block commands a radio under the roaming inhibit policy. */

bool TagP25Data::isRadioCommandTSBK(const lc::TSBK* tsbk)
{
    if (tsbk == nullptr) {
        return false;
    }

    switch (tsbk->getLCO()) {
    case TSBKO::IOSP_RAD_MON:
    case TSBKO::IOSP_RAD_MON_ENH:
        return true;
    case TSBKO::IOSP_EXT_FNCT:
        switch (static_cast<const lc::tsbk::IOSP_EXT_FNCT*>(tsbk)->getExtendedFunction()) {
        case ExtendedFunctions::INHIBIT:
        case ExtendedFunctions::UNINHIBIT:
        case ExtendedFunctions::HARRIS_INHIBIT:
        case ExtendedFunctions::HARRIS_UNINHIBIT:
        case ExtendedFunctions::DETACH:
        case ExtendedFunctions::DYN_REGRP_REQ:
        case ExtendedFunctions::DYN_REGRP_CANCEL:
        case ExtendedFunctions::DYN_REGRP_LOCK:
        case ExtendedFunctions::DYN_REGRP_UNLOCK:
            return true;
        default:
            return false;
        }
    default:
        return false;
    }
}

/* Helper to determine if a trunking block commanding a radio is accepted from a link. */

bool TagP25Data::isRadioCommandFromLinkAccepted(uint32_t peerId, bool fromUpstream, bool roamingSrc, bool roamingDst, uint32_t netId,
    uint32_t sysId, uint32_t srcId) const
{
    // this system's sites, its own downstream FNEs and links without P25 roaming keep the existing handling
    uint32_t linkNetId = 0U, linkSysId = 0U;
    if (!isForeignSystemLink(peerId, fromUpstream, linkNetId, linkSysId)) {
        return true;
    }

    P25RoamingLink link;
    link.peerId = peerId;
    link.upstream = fromUpstream;
    P25RoamingLink toward;

    // a roamer of another system is inhibited only by its home, over the link toward that home
    if (roamingDst) {
        return m_network->m_roaming->systemLink(netId, sysId, toward) && toward == link;
    }

    // a unit of this system: the requesting system is the source's home; a source that is a system address belongs to
    //  the sending system, and a unit address that names one of our units cannot come from another system
    uint32_t reqNetId = linkNetId;
    uint32_t reqSysId = linkSysId;
    if (roamingSrc) {
        reqNetId = netId;
        reqSysId = sysId;
    }
    else if (srcId != 0U && srcId < WUID_FNE) {
        return false;
    }

    return m_network->m_roamingConfig.inhibitSystemAllowed(reqNetId, reqSysId) &&
        m_network->m_roaming->systemLink(reqNetId, reqSysId, toward) && toward == link;
}

/* Helper to name the parties of a message arriving from a link as this system sees them. */

bool TagP25Data::namePartiesFromLink(uint8_t* buffer, bool unitDst, uint32_t fromNetId, uint32_t fromSysId) const
{
    const uint32_t ownNetId = m_network->m_roamingConfig.netId();
    const uint32_t ownSysId = m_network->m_roamingConfig.sysId();

    const uint8_t controlByte = buffer[14U];
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    const uint32_t hdrSysId = GET_UINT16(buffer, 11U);
    const uint32_t hdrNetId = GET_UINT24(buffer, 16U);

    const bool srcFlagged = (controlByte & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID;
    const bool dstFlagged = (controlByte & NET_CTRL_DST_SUID) == NET_CTRL_DST_SUID;

    // a flagged party is a unit of the header's system and an unflagged unit party a unit of the sending system;
    //  system addresses (zero, the FNE and special addresses) and talkgroups have no home identity
    const bool srcUnit = srcFlagged || (srcId != 0U && srcId < WUID_FNE);
    const bool dstUnit = dstFlagged || (unitDst && dstId != 0U && dstId < WUID_FNE);

    const uint32_t srcNetId = srcFlagged ? hdrNetId : fromNetId;
    const uint32_t srcSysId = srcFlagged ? hdrSysId : fromSysId;
    const uint32_t dstNetId = dstFlagged ? hdrNetId : fromNetId;
    const uint32_t dstSysId = dstFlagged ? hdrSysId : fromSysId;

    const bool srcForeign = srcUnit && !(srcNetId == ownNetId && srcSysId == ownSysId);
    const bool dstForeign = dstUnit && !(dstNetId == ownNetId && dstSysId == ownSysId);

    // the header names one home system for both parties
    if (srcForeign && dstForeign && (srcNetId != dstNetId || srcSysId != dstSysId)) {
        return false;
    }

    uint8_t partyControl = controlByte & static_cast<uint8_t>(~(NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID));
    if (srcForeign)
        partyControl |= NET_CTRL_SRC_SUID;
    if (dstForeign)
        partyControl |= NET_CTRL_DST_SUID;
    buffer[14U] = partyControl;

    if (srcForeign || dstForeign) {
        const uint32_t netId = srcForeign ? srcNetId : dstNetId;
        const uint32_t sysId = srcForeign ? srcSysId : dstSysId;

        SET_UINT16(sysId, buffer, 11U);
        SET_UINT24(netId, buffer, 16U);
    }

    return true;
}

/* Helper to name the parties of traffic leaving for another system by their home identity. */

bool TagP25Data::namePartiesForLink(uint8_t* buffer, uint32_t peerId, bool upstream, bool unitDst) const
{
    uint32_t linkNetId = 0U, linkSysId = 0U;
    if (!isForeignSystemLink(peerId, upstream, linkNetId, linkSysId)) {
        return true;
    }

    const uint8_t controlByte = buffer[14U];
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    const uint32_t hdrSysId = GET_UINT16(buffer, 11U);
    const uint32_t hdrNetId = GET_UINT24(buffer, 16U);

    const bool srcFlagged = (controlByte & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID;
    const bool dstFlagged = (controlByte & NET_CTRL_DST_SUID) == NET_CTRL_DST_SUID;

    // units of this system; system addresses (zero, the FNE and special addresses) and talkgroups have no home identity
    const bool srcOwn = !srcFlagged && srcId != 0U && srcId < WUID_FNE;
    const bool dstOwn = !dstFlagged && unitDst && dstId != 0U && dstId < WUID_FNE;

    // with no party named by home identity, our own units are named by this system's identity
    if (!srcFlagged && !dstFlagged) {
        if (!srcOwn && !dstOwn) {
            return true;
        }

        const uint32_t netId = m_network->m_roamingConfig.netId();
        const uint32_t sysId = m_network->m_roamingConfig.sysId();

        SET_UINT16(sysId, buffer, 11U);
        buffer[14U] = controlByte | (srcOwn ? NET_CTRL_SRC_SUID : 0U) | (dstOwn ? NET_CTRL_DST_SUID : 0U);
        SET_UINT24(netId, buffer, 16U);
        return true;
    }

    // beside a party named by home identity our own units stay unflagged, as units of the sending system; the far
    //  end can name that pair only when the flagged party is a unit of its own system
    if ((srcOwn || dstOwn) && !(hdrNetId == linkNetId && hdrSysId == linkSysId)) {
        return false;
    }

    return true;
}

/* Helper to name the talker of group voice for a bridge or patch application peer. */

bool TagP25Data::nameTalkerForLocalPeer(uint8_t* buffer, uint32_t len, DUID::E duid) const
{
    using namespace p25::dfsi::defines;

    if (len < 24U) {
        return false;
    }

    // group voice and its terminators with a talker named by home identity only; a unit named by home identity,
    //  unit-to-unit voice and trunking blocks are left as they are (and are not sent to such a peer)
    const uint8_t controlByte = buffer[14U];
    if ((controlByte & NET_CTRL_SRC_SUID) != NET_CTRL_SRC_SUID || (controlByte & (NET_CTRL_DST_SUID | NET_CTRL_U2U)) != 0U) {
        return false;
    }

    if (duid != DUID::LDU1 && duid != DUID::LDU2 && duid != DUID::TDU && duid != DUID::TDULC) {
        return false;
    }

    // the peer drops a source of 0 and would show the home Unit ID as whichever unit of this system has that number;
    //  the FNE address is what a host and a bridge already use for a talker with no address of its own
    const uint32_t talker = WUID_FNE;
    const uint32_t ownNetId = m_network->m_roamingConfig.netId();
    const uint32_t ownSysId = m_network->m_roamingConfig.sysId();

    SET_UINT24(talker, buffer, 5U);
    SET_UINT16(ownSysId, buffer, 11U);
    buffer[14U] = (uint8_t)(controlByte & ~NET_CTRL_SRC_SUID);
    SET_UINT24(ownNetId, buffer, 16U);

    // an LDU1 carries the source address again in its link control (voice frame 5), covered by the RS (24,12,13)
    //  parity in voice frames 6 - 8; only a standard link control has a source address there
    if (duid == DUID::LDU1) {
        const uint32_t vc3 = 24U + DFSI_LDU1_VOICE1_FRAME_LENGTH_BYTES + DFSI_LDU1_VOICE2_FRAME_LENGTH_BYTES;
        const uint32_t vc4 = vc3 + DFSI_LDU1_VOICE3_FRAME_LENGTH_BYTES;
        const uint32_t vc5 = vc4 + DFSI_LDU1_VOICE4_FRAME_LENGTH_BYTES;
        const uint32_t vc6 = vc5 + DFSI_LDU1_VOICE5_FRAME_LENGTH_BYTES;
        const uint32_t vc7 = vc6 + DFSI_LDU1_VOICE6_FRAME_LENGTH_BYTES;
        const uint32_t vc8 = vc7 + DFSI_LDU1_VOICE7_FRAME_LENGTH_BYTES;

        const bool framesPresent = len >= vc8 + 4U && 24U + (uint32_t)buffer[23U] >= vc8 + 4U &&
            buffer[vc3] == DFSIFrameType::LDU1_VOICE3 && buffer[vc4] == DFSIFrameType::LDU1_VOICE4 &&
            buffer[vc5] == DFSIFrameType::LDU1_VOICE5 && buffer[vc6] == DFSIFrameType::LDU1_VOICE6 &&
            buffer[vc7] == DFSIFrameType::LDU1_VOICE7 && buffer[vc8] == DFSIFrameType::LDU1_VOICE8;
        const uint8_t lcMFId = framesPresent ? buffer[vc3 + 2U] : 0xFFU;
        if (framesPresent && (lcMFId == MFG_STANDARD || lcMFId == MFG_STANDARD_ALT)) {
            // LCO, MFId and service options (frame 3), target address (frame 4) and source address (frame 5)
            uint8_t rs[P25_LDU_LC_FEC_LENGTH_BYTES];
            ::memset(rs, 0x00U, P25_LDU_LC_FEC_LENGTH_BYTES);
            ::memcpy(rs + 0U, buffer + vc3 + 1U, 3U);
            ::memcpy(rs + 3U, buffer + vc4 + 1U, 3U);
            SET_UINT24(talker, rs, 6U);

            edac::RS634717 fec;
            fec.encode241213(rs);

            ::memcpy(buffer + vc5 + 1U, rs + 6U, 3U);
            ::memcpy(buffer + vc6 + 1U, rs + 9U, 3U);
            ::memcpy(buffer + vc7 + 1U, rs + 12U, 3U);
            ::memcpy(buffer + vc8 + 1U, rs + 15U, 3U);
        }
    }

    return true;
}

/* Helper to determine if the destination of a P25 network message is a unit. */

bool TagP25Data::isUnitAddressed(const uint8_t* buffer, uint32_t len, DUID::E duid) const
{
    if (duid == DUID::PDU) {
        return false;
    }

    // a TSDU network header carries no unit-to-unit flag; the block opcode says what its destination is
    if (duid == DUID::TSDU) {
        if (len < 24U + P25_TSDU_FRAME_LENGTH_BYTES) {
            return false;
        }

        uint8_t data[P25_TSDU_FRAME_LENGTH_BYTES];
        ::memcpy(data, buffer + 24U, P25_TSDU_FRAME_LENGTH_BYTES);

        std::unique_ptr<lc::TSBK> tsbk = lc::tsbk::TSBKFactory::createTSBK(data);
        return isUnitAddressedTSBK(tsbk.get());
    }

    return (buffer[14U] & NET_CTRL_U2U) == NET_CTRL_U2U;
}

/* Helper to determine if a trunking block addresses a unit as its destination. */

bool TagP25Data::isUnitAddressedTSBK(const lc::TSBK* tsbk)
{
    // one list of unit-addressed blocks, shared with the SysView display of a destination named by home identity
    return roaming::P25RoamingNaming::isUnitAddressedTSBK(tsbk);
}

/* Helper to determine if a trunking block carries a supplementary data service. */

bool TagP25Data::isSuppDataTSBK(const lc::TSBK* tsbk)
{
    if (tsbk == nullptr || tsbk->getMFId() != MFG_STANDARD) {
        return false;
    }

    switch (tsbk->getLCO()) {
    case TSBKO::IOSP_STS_UPDT:
    case TSBKO::IOSP_STS_Q:
    case TSBKO::ISP_STS_Q_RSP:
    case TSBKO::IOSP_MSG_UPDT:
    case TSBKO::IOSP_RAD_MON:
    case TSBKO::IOSP_RAD_MON_ENH:
    case TSBKO::IOSP_CALL_ALRT:
    case TSBKO::IOSP_ACK_RSP:
    case TSBKO::IOSP_EXT_FNCT:
    case TSBKO::ISP_EMERG_ALRM_REQ:
        return true;
    case TSBKO::ISP_CAN_SRV_REQ:
        return tsbk->getService() == TSBKO::ISP_EMERG_ALRM_REQ;
    default:
        return false;
    }
}

/* Helper to determine if a host reported a unit of this system there as affiliated to a group homed in another system. */

bool TagP25Data::isOwnUnitOnForeignGroup(uint32_t peerId, uint32_t unitId) const
{
    if (!m_network->m_roamingConfig.enabled()) {
        return false;
    }

    roaming::SUID suid;
    suid.netId = m_network->m_roamingConfig.netId();
    suid.sysId = m_network->m_roamingConfig.sysId();
    suid.unitId = unitId;
    P25RoamingService::HostGroupReport report;
    return m_network->m_roaming->hostGroupReport(peerId, suid, report);
}

/* Helper to determine if a destination Unit ID names a unit of this system registered in another system. */

bool TagP25Data::isOwnUnitAway(uint32_t dstId) const
{
    if (!m_network->m_roamingConfig.enabled()) {
        return false;
    }

    roaming::SUID suid;
    suid.netId = m_network->m_roamingConfig.netId();
    suid.sysId = m_network->m_roamingConfig.sysId();
    suid.unitId = dstId;

    P25RoamingService::HomeRecord rec;
    return m_network->m_roaming->homeRecord(suid, rec);
}

/* Helper to find the next hop toward a unit named by its home identity. */

bool TagP25Data::findForeignUnitLink(uint32_t netId, uint32_t sysId, uint32_t unitId, P25RoamingLink& link) const
{
    if (!m_network->m_roamingConfig.enabled()) {
        return false;
    }

    roaming::SUID suid;
    suid.netId = netId;
    suid.sysId = sysId;
    suid.unitId = unitId;

    // the peer serving the unit (a host where it registered, or the link it roamed to), otherwise its home system
    const UnitRoute route = m_network->m_unitRouteRegistry.resolveSuid(suid);
    if (route.valid && route.peerId != 0U) {
        link.peerId = route.peerId;
        link.upstream = false;
        return true;
    }

    return m_network->m_roaming->systemLink(netId, sysId, link);
}

/* Helper to compute the call state key of a destination. */

uint64_t TagP25Data::callKey(const lc::LC& control, bool roamingDst) const
{
    if (!roamingDst) {
        return control.getDstId();
    }

    roaming::SUID suid;
    suid.netId = control.getNetId();
    suid.sysId = control.getSysId();
    suid.unitId = control.getDstId();
    return suid.pack();
}

/* Helper to deliver traffic for a unit named by its home identity to its next hop only. */

bool TagP25Data::routeToForeignUnit(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
    uint32_t streamId, DUID::E duid, bool fromUpstream, bool callStarted)
{
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    const uint32_t sysId = GET_UINT16(buffer, 11U);
    const uint32_t netId = GET_UINT24(buffer, 16U);
    const bool logged = (duid == DUID::LDU1 || duid == DUID::TSDU);

    P25RoamingLink link;
    if (!findForeignUnitLink(netId, sysId, dstId, link)) {
        uint32_t suppressed = 0U;
        if (logged && m_network->roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_P25, "PEER %u no route toward foreign destination $%05X.$%03X.$%06X, dropped, srcId = %u, suppressed = %u",
                peerId, netId, sysId, dstId, srcId, suppressed);
        }
        return false;
    }

    // never repeated back toward where it came from
    if ((link.upstream == fromUpstream && link.peerId == peerId) || (!link.upstream && link.peerId == ssrc)) {
        return true;
    }

    DECLARE_UINT8_ARRAY(outboundPeerBuffer, len);
    ::memcpy(outboundPeerBuffer, buffer, len);

    // name the parties by home identity when the traffic leaves for another system
    if (!namePartiesForLink(outboundPeerBuffer, link.peerId, link.upstream, true)) {
        uint32_t suppressed = 0U;
        if (logged && m_network->roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_P25, "%s %u parties would need two different systems at the far end, not repeated, srcId = %u, dstId = %u, suppressed = %u",
                link.upstream ? "UPSTREAM" : "PEER", link.peerId, srcId, dstId, suppressed);
        }
        return false;
    }

    if (!link.upstream) {
        if (!processTSDUTo(outboundPeerBuffer, link.peerId, duid)) {
            return false;
        }

        m_network->writePeer(link.peerId, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);
        if (callStarted) {
            TrafficNetwork::MetricsLogging::logCallForwarded(m_network, streamId, link.peerId);
        }
    }
    else {
        for (auto peer : m_network->m_host->m_peerNetworks) {
            if (peer.second->getPeerId() != link.peerId) {
                continue;
            }

            if (peer.second->isEnabled() && processTSDUToNeighbor(outboundPeerBuffer, peerId, link.peerId, duid)) {
                // are we a replica peer?
                if (peer.second->isReplica())
                    peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId, false, 0U, ssrc);
                else
                    peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);
            }
            break;
        }
    }

    // SysView peers observe traffic without routing it
    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second == nullptr || peer.first == peerId || peer.first == ssrc || (!link.upstream && peer.first == link.peerId)) {
            continue;
        }

        if (peer.second->peerClass() == PEER_CONN_CLASS_SYSVIEW) {
            m_network->writePeer(peer.first, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, buffer, len, pktSeq, streamId);
        }
    }

    if (m_debug) {
        LogDebugEx(LOG_P25, "TagP25Data::routeToForeignUnit()", "ssrc = %u, srcPeer = %u, dstPeer = %u, upstream = %u, duid = $%02X, srcId = %u, dstId = %u, netId = $%05X, sysId = $%03X, len = %u, pktSeq = %u, streamId = %u",
            ssrc, peerId, link.peerId, link.upstream, duid, srcId, dstId, netId, sysId, len, pktSeq, streamId);
    }

    return true;
}

/* Helper to get the link roaming call control knows a message's ingress by. */

P25RoamingLink TagP25Data::roamingCallIngress(uint32_t peerId, bool fromUpstream) const
{
    // a voice channel carries the calls of its site, which call control knows by the control channel host
    P25RoamingLink ingress;
    ingress.peerId = peerId;
    ingress.upstream = fromUpstream;
    if (!fromUpstream) {
        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
        if (connection != nullptr && connection->ccPeerId() > 0U)
            ingress.peerId = connection->ccPeerId();
    }

    return ingress;
}

/* Helper to get whether a terminator without the unit-to-unit flag ends an established roaming call. */

bool TagP25Data::isRoamingCallTerminator(const uint8_t* buffer, uint32_t peerId, bool fromUpstream, DUID::E duid) const
{
    if (duid != DUID::TDU && duid != DUID::TDULC) {
        return false;
    }

    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    return m_network->m_roamingCall->carries(roamingCallIngress(peerId, fromUpstream), srcId, dstId);
}

/* Helper to hand unit-to-unit voice to roaming call control. */

bool TagP25Data::routeRoamingCallVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
    uint32_t streamId, bool fromUpstream, bool& result)
{
    const uint32_t srcId = GET_UINT24(buffer, 5U);
    const uint32_t dstId = GET_UINT24(buffer, 8U);
    const uint8_t controlByte = buffer[14U];
    const uint32_t sysId = GET_UINT16(buffer, 11U);
    const uint32_t netId = GET_UINT24(buffer, 16U);

    const P25RoamingLink ingress = roamingCallIngress(peerId, fromUpstream);

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    CallVoiceHop hop;
    switch (m_network->m_roamingCall->routeVoice(ingress, srcId, dstId, (controlByte & NET_CTRL_SRC_SUID) == NET_CTRL_SRC_SUID,
        (controlByte & NET_CTRL_DST_SUID) == NET_CTRL_DST_SUID, netId, sysId, streamId, now, hop)) {
    case CallVoiceRoute::FORWARD:
        result = writeRoamingCallVoice(buffer, len, peerId, ssrc, pktSeq, streamId, hop);
        return true;
    case CallVoiceRoute::DROP:
        result = false;
        return true;
    default:
        return false;
    }
}

/* Helper to write a voice frame of an established roaming call to its next hop. */

bool TagP25Data::writeRoamingCallVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
    uint32_t streamId, const CallVoiceHop& hop)
{
    DECLARE_UINT8_ARRAY(outboundPeerBuffer, len);
    ::memcpy(outboundPeerBuffer, buffer, len);

    // name the parties as the far end of the hop sees them: a talker of another system is flagged as the source,
    //  otherwise a listener of another system as the destination; the call record, not the header, maps the frame
    uint32_t viewNetId = m_network->m_roamingConfig.netId();
    uint32_t viewSysId = m_network->m_roamingConfig.sysId();
    if (hop.linkIsFne) {
        uint32_t linkNetId = 0U, linkSysId = 0U;
        if (m_network->m_roaming->foreignSystem(hop.link, linkNetId, linkSysId)) {
            viewNetId = linkNetId;
            viewSysId = linkSysId;
        }
    }

    uint8_t controlByte = (uint8_t)((outboundPeerBuffer[14U] & ~(NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID)) | NET_CTRL_U2U);
    uint32_t netId = viewNetId;
    uint32_t sysId = viewSysId;
    if (hop.talker.netId != viewNetId || hop.talker.sysId != viewSysId) {
        controlByte |= NET_CTRL_SRC_SUID;
        netId = hop.talker.netId;
        sysId = hop.talker.sysId;
    }
    else if (hop.listener.netId != viewNetId || hop.listener.sysId != viewSysId) {
        controlByte |= NET_CTRL_DST_SUID;
        netId = hop.listener.netId;
        sysId = hop.listener.sysId;
    }

    SET_UINT24(hop.talker.unitId, outboundPeerBuffer, 5U);
    SET_UINT24(hop.listener.unitId, outboundPeerBuffer, 8U);
    SET_UINT16(sysId, outboundPeerBuffer, 11U);
    outboundPeerBuffer[14U] = controlByte;
    SET_UINT24(netId, outboundPeerBuffer, 16U);

    if (!hop.link.upstream) {
        if (!m_network->isUnitToUnitPeerAllowed(hop.link.peerId)) {
            return false;
        }

        // the site's control channel and its voice channels; never back to the peer the frame came from
        for (const auto& peer : m_network->peersSnapshot()) {
            if (peer.second == nullptr || peer.first == peerId) {
                continue;
            }

            if (peer.first == hop.link.peerId || peer.second->ccPeerId() == hop.link.peerId) {
                m_network->writePeer(peer.first, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len,
                    pktSeq, streamId);
            }
        }
    }
    else {
        for (auto peer : m_network->m_host->m_peerNetworks) {
            if (peer.second->getPeerId() != hop.link.peerId) {
                continue;
            }

            if (peer.second->isEnabled()) {
                // are we a replica peer?
                if (peer.second->isReplica())
                    peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId, false, 0U, ssrc);
                else
                    peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);
            }
            break;
        }
    }

    // SysView peers observe traffic without routing it
    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second == nullptr || peer.first == peerId || peer.first == ssrc || (!hop.link.upstream && peer.first == hop.link.peerId)) {
            continue;
        }

        if (peer.second->peerClass() == PEER_CONN_CLASS_SYSVIEW) {
            m_network->writePeer(peer.first, ssrc, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, len, pktSeq, streamId);
        }
    }

    return true;
}

/* Helper to determine if the peer is permitted for traffic. */

bool TagP25Data::isPeerPermitted(uint32_t peerId, lc::LC& control, DUID::E duid, uint32_t streamId, bool fromUpstream)
{
    // promiscuous hub mode performs no ACL checking and will pass all traffic
    if (g_promiscuousHub)
        return true;

    // telephone interconnect calls are individual calls routed by their
    // gateway policy rather than the U2U subscriber policy
    if (duid != DUID::TSDU && isTelIntTraffic(control, duid, nullptr)) {
        return true;
    }

    // use the explicit network individual-call flag; private voice LC is not
    // guaranteed in every LDU, particularly during late entry
    if (!control.getGroup()) {
        if (m_network->isUnitToUnitPeerAllowed(peerId))
            return true;

        // is this a U2U call?
        lookups::RadioId rid = m_network->m_ridLookup->find(control.getDstId());
        if (!rid.radioDefault() && rid.radioEnabled()) {
            return true;
        }

        return false;
    }

    TrafficNetwork::PeerConnectionPtr connection = peerId > 0U ? m_network->findPeer(peerId) : nullptr;

    if (connection != nullptr) {
        // is this peer a replica peer?
        if (connection->isReplica()) {
            return true; // replica peers are *always* allowed to receive traffic and no other rules may filter
                         // these peers
        }

        // is this peer a SysView peer?
        if (connection->peerClass() == PEER_CONN_CLASS_SYSVIEW) {
            return true; // SysView peers are *always* allowed to receive traffic and no other rules may filter
                         // these peers
        }
    }

    // always permit a TSDU or PDU
    if (duid == DUID::TSDU || duid == DUID::PDU)
        return true;

    if (duid == DUID::TDULC) {
        // always permit a terminator
        return true;
    }

    if (duid == DUID::TDU) {
        if (m_network->m_filterTerminators) {
            if (/*control.getSrcId() != 0U &&*/control.getDstId() != 0U) {
                // is this a group call?
                lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(control.getDstId());
                if (!tg.isInvalid()) {
                    std::vector<uint32_t> inclusion = tg.config().inclusion();
                    if (!inclusion.empty()) {
                        return std::find(inclusion.begin(), inclusion.end(), peerId) != inclusion.end();
                    }

                    std::vector<uint32_t> exclusion = tg.config().exclusion();
                    if (std::find(exclusion.begin(), exclusion.end(), peerId) != exclusion.end()) {
                        return false;
                    }

                    return true;
                }

                tg = m_network->m_tidLookup->findByRewrite(peerId, control.getDstId());
                if (!tg.isInvalid()) {
                    return true;
                }

                // is this a U2U call?
                lookups::RadioId rid = m_network->m_ridLookup->find(control.getDstId());
                if (!rid.radioDefault() && rid.radioEnabled()) {
                    return true;
                }

                return false;
            }
        }

        // always permit a terminator
        return true;
    }

    // is this a group call?
    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(control.getDstId());

    std::vector<uint32_t> inclusion = tg.config().inclusion();
    std::vector<uint32_t> exclusion = tg.config().exclusion();

    // peer inclusion lists take priority over exclusion lists
    if (inclusion.size() > 0) {
        auto it = std::find(inclusion.begin(), inclusion.end(), peerId);
        if (it == inclusion.end()) {
            return false;
        }
    }
    else {
        if (exclusion.size() > 0) {
            auto it = std::find(exclusion.begin(), exclusion.end(), peerId);
            if (it != exclusion.end()) {
                return false;
            }
        }
    }

    // peer always send list takes priority over any other rules
    std::vector<uint32_t> alwaysSend = tg.config().alwaysSend();
    if (alwaysSend.size() > 0) {
        auto it = std::find(alwaysSend.begin(), alwaysSend.end(), peerId);
        if (it != alwaysSend.end()) {
            return true; // skip any following checks and always send traffic
        }
    }

    // is this peer a conventional peer?
    if (m_network->m_allowConvSiteAffOverride) {
        if (connection != nullptr) {
            if (connection->peerClass() == PEER_CONN_CLASS_STANDARD && connection->isConventional()) {
                fromUpstream = true; // we'll just set the fromUpstream flag to disable the affiliation check
                                     // for conventional peers
            }
        }
    }

    // is this peer a console peer?
    if (connection != nullptr) {
        if (connection->peerClass() == PEER_CONN_CLASS_CONSOLE) {
            fromUpstream = true; // we'll just set the fromUpstream flag to disable the affiliation check
                                 // for console peers
        }
    }

    // is this a TG that requires affiliations to repeat?
    // NOTE: neighbor FNE peers *always* repeat traffic regardless of affiliation
    if (tg.config().affiliated() && !fromUpstream) {
        uint32_t lookupPeerId = peerId;
        if (connection != nullptr) {
            if (connection->ccPeerId() > 0U)
                lookupPeerId = connection->ccPeerId();
        }

        // check the affiliations for this peer to see if we can repeat traffic
        std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(lookupPeerId);
        if (aff == nullptr) {
            std::string peerIdentity = m_network->resolvePeerIdentity(lookupPeerId);
            //LogError(LOG_NET, "PEER %u (%s) has an invalid affiliations lookup? This shouldn't happen BUGBUG.", lookupPeerId, peerIdentity.c_str());
            return false; // this will cause no traffic to pass for this peer now...I'm not sure this is good behavior
        }
        else {
            if (!aff->hasGroupAff(control.getDstId())) {
                return false;
            }
        }
    }

    return true;
}

/* Helper to validate the P25 call stream. */

bool TagP25Data::validate(uint32_t peerId, lc::LC& control, DUID::E duid, const p25::lc::TSBK* tsbk, uint8_t frameType, uint32_t streamId,
    bool roamingSrc, bool roamingDst)
{
    // promiscuous hub mode performs no ACL checking and will pass all traffic
    if (g_promiscuousHub)
        return true;

    // call state is keyed apart for a destination named by its home identity
    const uint64_t key = callKey(control, roamingDst);

    bool skipRidCheck = false;
    if ((control.getMFId() == MFG_MOT && control.getSrcId() == 0U) || control.getSrcId() > WUID_FNE) {
        skipRidCheck = true;
    }

    // a roaming SU is authorized by its home system; its Unit ID means nothing in this system's RID ACL
    if (roamingSrc) {
        skipRidCheck = true;
    }

    //LogDebugEx(LOG_P25, "TagP25Data::validate()", "duid = $%02X, mfId = $%02X, lco = $%02X, srcId = %u, dstId = %u", duid, control.getMFId(), control.getLCO(), control.getSrcId(), control.getDstId());

    // is the source ID a blacklisted ID?
    bool rejectUnknownBadCall = false;
    if (!skipRidCheck) {
        lookups::RadioId rid = m_network->m_ridLookup->find(control.getSrcId());
        if (!rid.radioDefault()) {
            if (!rid.radioEnabled()) {
                // report error event to metrics
                TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_DISABLED_SRC_RID));

                if (m_network->m_logDenials)
                    LogError(LOG_P25, DB_ERRSTR_DISABLED_SRC_RID ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

                // report In-Call Control to the peer sending traffic
                m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
                return false;
            }
        }
        else {
            // if this is a default radio -- and we are rejecting undefined radios
            // report call error
            if (m_network->m_rejectUnknownRID) {
                rejectUnknownBadCall = true;
            }
        }
    }

    // always validate a PDU if the source is valid
    if (duid == DUID::PDU)
        return true;

    // always validate a terminator if the source is valid
    if (m_network->m_filterTerminators) {
        if ((duid == DUID::TDU || duid == DUID::TDULC) && control.getDstId() != 0U) {
            // is this a telephone interconnect call?
            if (isTelIntTraffic(control, duid, nullptr)) {
                return true;
            }

            // is this a private call?
            auto it = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
                if (x.first == key) {
                    if (x.second.activeCall)
                        return true;
                }
                return false;
            });
            if (it != m_statusPVCall.end()) {
                return true;
            }

            // a unit named by its home identity is never a talkgroup
            if (roamingDst) {
                return false;
            }

            // a unit-to-unit terminator outside a private call (a grant demand) names a unit, not a talkgroup; it is
            //  admitted as a unit-to-unit grant request is
            if (!control.getGroup()) {
                return m_network->isUnitToUnitPeerAllowed(peerId) && m_network->isUnitToUnitRouteAvailable(control.getDstId());
            }

            // is this a group call?
            lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(control.getDstId());
            if (!tg.isInvalid()) {
                return true;
            }

            tg = m_network->m_tidLookup->findByRewrite(peerId, control.getDstId());
            if (!tg.isInvalid()) {
                return true;
            }

            //LogDebugEx(LOG_P25, "TagP25Data::validate()", "TDU for invalid destination, dropped, dstId = %u", control.getDstId());
            return false;
        }

        if (duid == DUID::TDU || duid == DUID::TDULC)
            return true;
    } else {
        if (duid == DUID::TDU || duid == DUID::TDULC)
            return true;
    }

    // is the call stream rejected?
    m_rejectedCallStreams.lock(false);
    std::vector<uint32_t> rejectedStreams = m_rejectedCallStreams[key];
    if (std::find(rejectedStreams.begin(), rejectedStreams.end(), streamId) != rejectedStreams.end()) {
        // report error event to metrics
        TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_CALL_NOT_PERMITTED));

        if (m_network->m_logDenials)
            LogError(LOG_P25, DB_ERRSTR_CALL_NOT_PERMITTED ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

        m_rejectedCallStreams.unlock();

        // report In-Call Control to the peer sending traffic
        m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
        return false;
    }
    m_rejectedCallStreams.unlock();

    const bool telIntCall = (duid != DUID::TSDU) && isTelIntTraffic(control, duid, nullptr);

    // validate private call in-progress
    bool privateCallInProgress = false;
    if ((control.getLCO() != LCO::PRIVATE) && !control.getGroup()) {
        // is this a private call? if so only repeat to the peer that registered the unit
        auto it = std::find_if(m_statusPVCall.begin(), m_statusPVCall.end(), [&](StatusMapPair& x) {
            if (x.first == key) {
                if (x.second.activeCall)
                    return true;
            }
            return false;
        });
        if (it != m_statusPVCall.end()) {
            privateCallInProgress = true;
        }
    }

    // is this a private or telephone interconnect call?
    if ((!control.getGroup() && !telIntCall) || telIntCall || privateCallInProgress) {
        if (!telIntCall) {
            // a unit named by its home identity is reached through its SUID route or its home system link, never
            //  by a bare Unit ID route or flooding
            bool routeAvailable = false;
            if (roamingDst) {
                P25RoamingLink link;
                routeAvailable = findForeignUnitLink(control.getNetId(), control.getSysId(), control.getDstId(), link) &&
                    (link.upstream || m_network->isUnitToUnitPeerAllowed(link.peerId));
                uint32_t suppressed = 0U;
                if (!routeAvailable && duid == DUID::LDU1 && m_network->roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_P25, "PEER %u no route toward foreign destination $%05X.$%03X.$%06X, dropped, srcId = %u, suppressed = %u",
                        peerId, control.getNetId(), control.getSysId(), control.getDstId(), control.getSrcId(), suppressed);
                }
            }
            else {
                routeAvailable = m_network->isUnitToUnitRouteAvailable(control.getDstId());
            }

            if (!m_network->isUnitToUnitPeerAllowed(peerId) || !routeAvailable) {
                m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
                return false;
            }
        }

        // a unit named by its home identity is authorized by its home system; this system's RID ACL does not apply
        if (roamingDst) {
            return true;
        }

        // is the destination ID a blacklisted ID?
        lookups::RadioId rid = m_network->m_ridLookup->find(control.getDstId());
        if (!rid.radioDefault()) {
            if (!rid.radioEnabled()) {
                // report error event to metrics
                TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_DISABLED_DST_RID));

                if (m_network->m_logDenials)
                    LogError(LOG_P25, DB_ERRSTR_DISABLED_DST_RID ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

                // report In-Call Control to the peer sending traffic
                m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
                return false;
            }
        }
        else {
            // if this is a default radio -- and we are rejecting undefined radios
            // report call error
            if (m_network->m_rejectUnknownRID) {
                // report error event to metrics
                TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_ILLEGAL_RID_ACCESS));

                if (m_network->m_logDenials)
                    LogWarning(LOG_P25, DB_ERRSTR_ILLEGAL_RID_ACCESS ", srcId = %u, dstId = %u", control.getSrcId(), control.getDstId());

                // report In-Call Control to the peer sending traffic
                m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
                return false;
            }
        }

        return true;
    }

    // always validate a TSDU or PDU if the source is valid
    if (duid == DUID::TSDU) {
        if (rejectUnknownBadCall)
            return false;

        if (tsbk != nullptr) {
            // handle standard P25 reference opcodes
            switch (tsbk->getLCO()) {
                case TSBKO::IOSP_GRP_VCH:
                {
                    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(tsbk->getDstId());

                    // check TGID validity
                    if (tg.isInvalid()) {
                        return false;
                    }

                    if (!tg.config().active()) {
                        return false;
                    }
                }
                break;
                case TSBKO::IOSP_EXT_FNCT:
                {
                    const lc::tsbk::IOSP_EXT_FNCT* iosp = static_cast<const lc::tsbk::IOSP_EXT_FNCT*>(tsbk);
                    if (iosp != nullptr) {
                        lookups::PeerId pid = m_network->m_peerListLookup->find(peerId);
                        uint32_t func = iosp->getExtendedFunction();
                        switch (func) {
                            case ExtendedFunctions::INHIBIT:
                            case ExtendedFunctions::UNINHIBIT:
                                {
                                    if (!pid.peerDefault() && !pid.canIssueInhibit()) {
                                        LogWarning(LOG_P25, "PEER %u attempted inhibit/unhibit, not authorized", peerId);
                                        return false;
                                    }
                                }
                                break;
                        }
                    }
                }
                break;
            }

            // handle validating DVM call termination packets
            if (tsbk->getMFId() == MFG_DVM_OCS) {
                switch (tsbk->getLCO()) {
                    case LCO::CALL_TERM:
                    {
                        lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(tsbk->getDstId());

                        // check TGID validity
                        if (tg.isInvalid()) {
                            return false;
                        }

                        if (!tg.config().active()) {
                            return false;
                        }
                    }
                    break;
                }
            }
        }

        return true;
    }

    // check TGID validity
    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(control.getDstId());
    if (tg.isInvalid()) {
        //LogDebugEx(LOG_NET, "TagP25Data::validate()", "dstId = %u, invalid dropped", control.getDstId());
        // report error event to metrics
        TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_INV_TALKGROUP));

        if (m_network->m_logDenials)
            LogError(LOG_P25, DB_ERRSTR_INV_TALKGROUP ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

        // report In-Call Control to the peer sending traffic
        m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
        return false;
    }
    else {
        // "selectable" strapping doesn't care about encryption state -- anything else does
        if ((tg.config().strapping() != lookups::TG_STRAPPING_SELECTABLE) && (frameType == FrameType::HDU_VALID || duid == DUID::LDU2)) {
            // is the TG strapped but the LC is reporting unencrypted?
            if (tg.config().strapping() == lookups::TG_STRAPPING_STRAPPED) {
                //LogDebugEx(LOG_P25, "TagP25Data::validate()", "tgId = %u, duid = $%02X, strapping = %u, algId = $%02X", control.getDstId(), (uint8_t)duid, tg.config().strapping(), control.getAlgId());
                if (control.getAlgId() == P25DEF::ALGO_UNENCRYPT) {
                    // report error event to metrics
                    TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_ENC_TALKGROUP_CLR));

                    if (m_network->m_logDenials)
                        LogError(LOG_P25, DB_ERRSTR_ENC_TALKGROUP_CLR ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

                    // report In-Call Control to the peer sending traffic
                    m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId(), 0U, true);
                    return false;
                }
            }

            // is the TG unstrapped but the LC is reporting encrypted?
            if (tg.config().strapping() == lookups::TG_STRAPPING_CLEAR) {
                if (control.getAlgId() != P25DEF::ALGO_UNENCRYPT) {
                    // report error event to metrics
                    TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_CLR_TALKGROUP_ENC));

                    if (m_network->m_logDenials)
                        LogError(LOG_P25, DB_ERRSTR_CLR_TALKGROUP_ENC ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

                    // report In-Call Control to the peer sending traffic
                    m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId(), 0U, true);
                    return false;
                }
            }
        }
    }

    // peer always send list takes priority over any following affiliation rules
    bool isAlwaysPeer = false;
    std::vector<uint32_t> alwaysSend = tg.config().alwaysSend();
    if (alwaysSend.size() > 0) {
        auto it = std::find(alwaysSend.begin(), alwaysSend.end(), peerId);
        if (it != alwaysSend.end()) {
            isAlwaysPeer = true; // skip any following checks and always send traffic
            rejectUnknownBadCall = false;
        }
    }

    // fail call if the reject flag is set
    if (rejectUnknownBadCall) {
        // report error event to metrics
        TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_ILLEGAL_RID_ACCESS));

        if (m_network->m_logDenials)
            LogWarning(LOG_P25, DB_ERRSTR_ILLEGAL_RID_ACCESS ", srcId = %u, dstId = %u", control.getSrcId(), control.getDstId());

        // report In-Call Control to the peer sending traffic
        m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
        return false;
    }

    // is the TGID active?
    if (!tg.config().active()) {
        // report error event to metrics
        TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_DISABLED_TALKGROUP));

        if (m_network->m_logDenials)
            LogError(LOG_P25, DB_ERRSTR_DISABLED_TALKGROUP ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

        // report In-Call Control to the peer sending traffic
        m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
        return false;
    }

    // always peers can violate the rules...hurray
    if (!isAlwaysPeer) {
        if (!m_network->m_tidLookup->isRIDPermitted(control.getDstId(), 0U, roamingSrc ? ROAMING_SRC_ADMISSION_RID : control.getSrcId())) {
                // report error event to metrics
                TrafficNetwork::MetricsLogging::logCallErrorEvent(m_network, peerId, streamId, control.getSrcId(), control.getDstId(), std::string(DB_ERRSTR_RID_NOT_PERMITTED));

                if (m_network->m_logDenials)
                    LogError(LOG_P25, DB_ERRSTR_RID_NOT_PERMITTED ", peer = %u, srcId = %u, dstId = %u", peerId, control.getSrcId(), control.getDstId());

                // report In-Call Control to the peer sending traffic
                m_network->writePeerICC(peerId, streamId, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, NET_ICC::REJECT_TRAFFIC, control.getDstId());
                return false;
        }
    }

    return true;
}

/* Helper to write a grant packet. */

bool TagP25Data::write_TSDU_Grant(uint32_t peerId, uint32_t srcId, uint32_t dstId,
    uint8_t serviceOptions, bool grp, bool requestingPeer, uint32_t netId, uint32_t sysId, uint8_t partyFlags, const roaming::SUID* talker)
{
    bool emergency = ((serviceOptions & 0xFFU) & 0x80U) == 0x80U;           // Emergency Flag
    bool encryption = ((serviceOptions & 0xFFU) & 0x40U) == 0x40U;          // Encryption Flag
    uint8_t priority = ((serviceOptions & 0xFFU) & 0x07U);                  // Priority

    if (dstId == TGID_ALL) {
        return true; // do not generate grant packets for $FFFF (All Call) TGID
    }

    if (grp && !requestingPeer) {
        // check the affiliations for this peer to see if we can grant traffic
        std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(peerId);
        if (aff == nullptr) {
            std::string peerIdentity = m_network->resolvePeerIdentity(peerId);
            LogError(LOG_MASTER, "PEER %u (%s) has an invalid affiliations lookup? This shouldn't happen BUGBUG.", peerId, peerIdentity.c_str());
            return false; // this will cause no traffic to pass for this peer now...I'm not sure this is good behavior
        }
        else {
            if (!aff->hasGroupAff(dstId)) {
                return false;
            }
        }
    }

    if (grp) {
        std::unique_ptr<lc::tsbk::IOSP_GRP_VCH> iosp = std::make_unique<lc::tsbk::IOSP_GRP_VCH>();
        iosp->setSrcId(srcId);
        iosp->setDstId(dstId);
        iosp->setGrpVchId(0U);
        iosp->setGrpVchNo(0U);
        iosp->setEmergency(emergency);
        iosp->setEncrypted(encryption);
        iosp->setPriority(priority);

        if (m_network->m_verbose) {
            LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, emerg = %u, encrypt = %u, prio = %u, chNo = %u-%u, srcId = %u, dstId = %u, peerId = %u",
                iosp->toString().c_str(), iosp->getEmergency(), iosp->getEncrypted(), iosp->getPriority(), iosp->getGrpVchId(), iosp->getGrpVchNo(), iosp->getSrcId(), iosp->getDstId(), peerId);
        }

        write_TSDU(peerId, iosp.get(), netId, sysId, partyFlags, false, talker);
    }
    else {
        std::unique_ptr<lc::tsbk::IOSP_UU_VCH> iosp = std::make_unique<lc::tsbk::IOSP_UU_VCH>();
        iosp->setSrcId(srcId);
        iosp->setDstId(dstId);
        iosp->setGrpVchId(0U);
        iosp->setGrpVchNo(0U);
        iosp->setEmergency(emergency);
        iosp->setEncrypted(encryption);
        iosp->setPriority(priority);

        if (m_network->m_verbose) {
            LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, emerg = %u, encrypt = %u, prio = %u, chNo = %u-%u, srcId = %u, dstId = %u, peerId = %u",
                iosp->toString().c_str(), iosp->getEmergency(), iosp->getEncrypted(), iosp->getPriority(), iosp->getGrpVchId(), iosp->getGrpVchNo(), iosp->getSrcId(), iosp->getDstId(), peerId);
        }

        write_TSDU(peerId, iosp.get(), netId, sysId, partyFlags);
    }

    return true;
}

/* Helper to write a deny packet. */

void TagP25Data::write_TSDU_Deny(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool grp, bool aiv)
{
    std::unique_ptr<lc::tsbk::OSP_DENY_RSP> osp = std::make_unique<lc::tsbk::OSP_DENY_RSP>();
    osp->setAIV(aiv);
    osp->setSrcId(srcId);
    osp->setDstId(dstId);
    osp->setService(service);
    osp->setResponse(reason);
    osp->setGroup(grp);

    if (m_network->m_verbose) {
        LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, AIV = %u, reason = $%02X (%s), srcId = %u, dstId = %u",
            osp->toString().c_str(), osp->getAIV(), reason, P25Utils::denyRsnToString(reason).c_str(),
            osp->getSrcId(), osp->getDstId());
    }

    write_TSDU(peerId, osp.get());
}

/* Helper to write a queue packet. */

void TagP25Data::write_TSDU_Queue(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool grp, bool aiv)
{
    std::unique_ptr<lc::tsbk::OSP_QUE_RSP> osp = std::make_unique<lc::tsbk::OSP_QUE_RSP>();
    osp->setAIV(aiv);
    osp->setSrcId(srcId);
    osp->setDstId(dstId);
    osp->setService(service);
    osp->setResponse(reason);
    osp->setGroup(grp);

    if (m_network->m_verbose) {
        LogInfoEx(LOG_P25, P25_TSDU_STR ", %s, AIV = %u, reason = $%02X (%s), srcId = %u, dstId = %u",
            osp->toString().c_str(), osp->getAIV(), reason, P25Utils::queueRsnToString(reason).c_str(),
            osp->getSrcId(), osp->getDstId());
    }

    write_TSDU(peerId, osp.get());
}

/* Helper to write a network TSDU. */

void TagP25Data::write_TSDU(uint32_t peerId, lc::TSBK* tsbk, uint32_t netId, uint32_t sysId, uint8_t partyFlags, bool inbound,
    const roaming::SUID* talker)
{
    uint8_t data[P25_TSDU_FRAME_LENGTH_BYTES];
    ::memset(data, 0x00U, P25_TSDU_FRAME_LENGTH_BYTES);

    // generate Sync
    Sync::addP25Sync(data);

    // network bursts have no NID

    // generate TSBK block
    tsbk->setLastBlock(true); // always set last block -- this a Single Block TSDU
    tsbk->encode(data);

    // add status bits
    P25Utils::addStatusBits(data, P25_TSDU_FRAME_LENGTH_BYTES, false, true);
    P25Utils::setStatusBitsStartIdle(data);

    if (m_debug) {
        LogDebug(LOG_P25, P25_TSDU_STR ", lco = $%02X, mfId = $%02X, lastBlock = %u, AIV = %u, EX = %u, srcId = %u, dstId = %u, sysId = $%03X, netId = $%05X",
            tsbk->getLCO(), tsbk->getMFId(), tsbk->getLastBlock(), tsbk->getAIV(), tsbk->getEX(), tsbk->getSrcId(), tsbk->getDstId(),
            tsbk->getSysId(), tsbk->getNetId());

        Utils::dump(1U, "!!! *TSDU (SBF) TSBK Block Data", data + P25_PREAMBLE_LENGTH_BYTES, P25_TSBK_FEC_LENGTH_BYTES);
    }

    lc::LC lc = lc::LC();
    lc.setLCO(tsbk->getLCO());
    lc.setMFId(tsbk->getMFId());
    lc.setSrcId(tsbk->getSrcId());
    lc.setDstId(tsbk->getDstId());

    // a party that is a unit of another system is named by its home identity in the message header
    uint8_t controlByte = partyFlags & (NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID);
    if (controlByte != 0U) {
        lc.setNetId(netId);
        lc.setSysId(sysId);
    }

    if (inbound) {
        controlByte |= NET_CTRL_ISP;
    }

    uint32_t messageLength = 0U;
    UInt8Array message = m_network->createP25_TSDUMessage(messageLength, lc, data, controlByte);
    if (message == nullptr) {
        return;
    }

    uint32_t streamId = m_network->createStreamId();
    if (peerId > 0U) {
        // name the parties by home identity when the block leaves for another system
        if (!namePartiesForLink(message.get(), peerId, false, isUnitAddressedTSBK(tsbk))) {
            LogWarning(LOG_P25, "PEER %u parties would need two different systems at the far end, TSDU not sent, lco = $%02X, srcId = %u, dstId = %u",
                peerId, tsbk->getLCO(), tsbk->getSrcId(), tsbk->getDstId());
            return;
        }

        // a host that carries the talker SUID field is named a talker of a third system there
        TrafficNetwork::PeerConnectionPtr connection = m_network->findPeer(peerId);
        if (talker != nullptr && connection != nullptr && connection->p25TalkerSuid() && connection->peerClass() != PEER_CONN_CLASS_NEIGHBOR) {
            BaseNetwork::writeP25TalkerSuid(message.get(), messageLength, *talker);
        }

        m_network->writePeer(peerId, m_network->m_peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, message.get(), messageLength,
            RTP_END_OF_CALL_SEQ, streamId);
    } else {
        // repeat traffic to the connected peers
        if (m_network->peerCount() > 0U) {
            uint32_t i = 0U;
            udp::BufferQueue queue = udp::BufferQueue();

            for (const auto& peer : m_network->peersSnapshot()) {
                // every MAX_QUEUED_PEER_MSGS peers flush the queue
                if (i % MAX_QUEUED_PEER_MSGS == 0U) {
                    m_network->m_frameQueue->flushQueue(&queue);
                }

                DECLARE_UINT8_ARRAY(outboundPeerBuffer, messageLength);
                ::memcpy(outboundPeerBuffer, message.get(), messageLength);

                // name the parties by home identity when the block leaves for another system
                if (!namePartiesForLink(outboundPeerBuffer, peer.first, false, isUnitAddressedTSBK(tsbk))) {
                    LogWarning(LOG_P25, "PEER %u parties would need two different systems at the far end, TSDU not sent, lco = $%02X, srcId = %u, dstId = %u",
                        peer.first, tsbk->getLCO(), tsbk->getSrcId(), tsbk->getDstId());
                    continue;
                }

                m_network->writePeerQueue(&queue, peer.first, m_network->m_peerId, { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, messageLength,
                    RTP_END_OF_CALL_SEQ, streamId);
                if (m_debug) {
                    LogDebugEx(LOG_P25, "TagP25Data::write_TSDU()", "P25, peer = %u, len = %u, streamId = %u", 
                        peer.first, messageLength, streamId);
                }

                i++;
            }
            m_network->m_frameQueue->flushQueue(&queue);
        }

        // repeat traffic to neighbor FNE peers
        if (m_network->m_host->m_peerNetworks.size() > 0U) {
            for (auto peer : m_network->m_host->m_peerNetworks) {
                uint32_t dstPeerId = peer.second->getPeerId();

                DECLARE_UINT8_ARRAY(outboundPeerBuffer, messageLength);
                ::memcpy(outboundPeerBuffer, message.get(), messageLength);

                // name the parties by home identity when the block leaves for another system
                if (!namePartiesForLink(outboundPeerBuffer, dstPeerId, true, isUnitAddressedTSBK(tsbk))) {
                    LogWarning(LOG_P25, "UPSTREAM %u parties would need two different systems at the far end, TSDU not sent, lco = $%02X, srcId = %u, dstId = %u",
                        dstPeerId, tsbk->getLCO(), tsbk->getSrcId(), tsbk->getDstId());
                    continue;
                }

                peer.second->writeMaster({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 }, outboundPeerBuffer, messageLength, RTP_END_OF_CALL_SEQ, streamId);
                if (m_debug) {
                    LogDebugEx(LOG_P25, "TagP25Data::write_TSDU()", "peer = %u, len = %u, streamId = %u", 
                        dstPeerId, messageLength, streamId);
                }
            }
        }
    }
}
