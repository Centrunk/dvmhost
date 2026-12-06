// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2016,2017,2018 Jonathan Naylor, G4KLX
 *  Copyright (C) 2017-2026 Bryan Biedenkapp, N2PLL
 *  Copyright (C) 2026 Charles Bricker, K3NOP
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "Defines.h"
#include "common/p25/P25Defines.h"
#include "common/p25/acl/AccessControl.h"
#include "common/p25/P25Utils.h"
#include "common/p25/Sync.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/AESCrypto.h"
#include "common/Log.h"
#include "common/Utils.h"
#include "p25/Control.h"
#include "p25/UnitCallControl.h"
#include "p25/GroupCallControl.h"
#include "p25/SuppDataControl.h"
#include "p25/RoamingUnitControl.h"
#include "p25/RoamingGroupControl.h"
#include "modem/ModemV24.h"
#include "HostMain.h"
#include "Host.h"

using namespace p25::packet;
using namespace p25::defines;
using namespace p25;

#include <cassert>
#include <cctype>
#include <cstring>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

const uint8_t MAX_SYNC_BYTES_ERRS = 4U;
const uint32_t TSBK_PCH_CCH_CNT = 6U;
const uint32_t MAX_PREAMBLE_TDU_CNT = 64U;

const uint32_t VOICE_CALL_TERM_TIMEOUT = 1000U;  // ms

// failsafe for a lost control channel unpermit; twice the CC grant timer so a
// grant refreshed by a repeated SNDCP channel request is never cut short
const uint32_t DATA_CH_PERMIT_HOLD_TIMEOUT = 30U; // s

// ---------------------------------------------------------------------------
//  Static Class Members
// ---------------------------------------------------------------------------

std::mutex Control::s_queueLock;
std::mutex Control::s_activeTGLock;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the Control class. */

Control::Control(bool authoritative, uint32_t nac, uint32_t callHang, uint32_t queueSize, modem::Modem* modem, network::Network* network,
    uint32_t timeout, uint32_t tgHang, bool duplex, ::lookups::ChannelLookup* chLookup, ::lookups::RadioIdLookup* ridLookup,
    ::lookups::RadioAliasLookup* ridAliasLookup,
    ::lookups::TalkgroupRulesLookup* tidLookup, ::lookups::IdenTableLookup* idenTable, ::lookups::RSSIInterpolator* rssiMapper,
    bool dumpPDUData, bool repeatPDU, bool dumpTSBKData, bool debug, bool verbose) :
    m_voice(nullptr),
    m_data(nullptr),
    m_control(nullptr),
    m_authoritative(authoritative),
    m_nac(nac),
    m_txNAC(nac),
    m_timeout(timeout),
    m_modem(modem),
    m_isModemDFSI(false),
    m_network(network),
    m_ignorePDUCRC(false),
    m_inhibitUnauth(false),
    m_legacyGroupGrnt(true),
    m_legacyGroupReg(false),
    m_duplex(duplex),
    m_enableControl(false),
    m_dedicatedControl(false),
    m_voiceOnControl(false),
    m_controlOnly(false),
    m_ackTSBKRequests(true),
    m_allowRoaming(false),
    m_roamingSysIds(),
    m_roamingAllowUnverified(false),
    m_roamingGroupMap(),
    m_roamingStrictGroups(false),
    m_allowRFGrantTGSteering(false),
    m_disableNetworkHDU(false),
    m_hideRemoteGrantLog(false),
    m_allowExplicitSourceId(false),
    m_convNetGrantDemand(false),
    m_sndcpSupport(false),
    m_ignoreAffiliationCheck(false),
    m_demandUnitRegForRefusedAff(true),
    m_dfsiFDX(false),
    m_forceAllowTG0(false),
    m_immediateCallTerm(true),
    m_explicitTDUGrantRelease(true),
    m_disableDenyResponse(false),
    m_defaultNetIdleTalkgroup(0U),
    m_idenTable(idenTable),
    m_ridLookup(ridLookup),
    m_ridAliasLookup(ridAliasLookup),
    m_tidLookup(tidLookup),
    m_affiliations(nullptr),
    m_wuidLookup(nullptr),
    m_roamingClient(nullptr),
    m_roamingGroupClient(nullptr),
    m_unitCall(nullptr),
    m_groupCall(nullptr),
    m_suppData(nullptr),
    m_roamingUnit(nullptr),
    m_roamingGroup(nullptr),
    m_controlChData(),
    m_idenEntry(),
    m_activeTG(),
    m_txImmQueue(queueSize, "P25 Imm Frame"),
    m_txQueue(queueSize, "P25 Frame"),
    m_rfState(RS_RF_LISTENING),
    m_rfLastDstId(0U),
    m_rfLastSrcId(0U),
    m_netState(RS_NET_IDLE),
    m_netLastDstId(0U),
    m_netLastSrcId(0U),
    m_netRejectedU2UStream(false),
    m_permittedDstId(0U),
    m_permittedSrcId(0U),
    m_permittedU2U(false),
    m_permittedTelInt(false),
    m_permittedRoamWuid(0U),
    m_permittedRoamSuid(),
    m_permittedSrcParty(),
    m_permittedDstParty(),
    m_permittedGroup(),
    m_roamPoolHintStart(0U),
    m_roamPoolHintEnd(0U),
    m_netSourceRoaming(false),
    m_netSourceSuid(),
    m_netDstRoaming(false),
    m_netDstSuid(),
    m_netDstGroup(false),
    m_netDstGroupSgid(),
    m_tailOnIdle(false),
    m_ccRunning(false),
    m_ccPrevRunning(false),
    m_ccHalted(false),
    m_rfTimeoutTimer(1000U, timeout),
    m_rfTGHang(1000U, tgHang),
    m_rfLossWatchdog(1000U, 0U, 1500U),
    m_netTimeoutTimer(1000U, timeout),
    m_netTGHang(1000U, 2U),
    m_networkWatchdog(1000U, 0U, 1500U),
    m_adjSiteUpdate(1000U, 75U),
    m_activeTGUpdate(1000U, 5U),
    m_ccPacketInterval(1000U, 0U, 15U),
    m_dataChKeepAlive(1000U, 0U, 15U),
    m_dataChPermitHold(1000U, DATA_CH_PERMIT_HOLD_TIMEOUT),
    m_rfCallTermSrcSuid(),
    m_rfCallTermSrcRoaming(false),
    m_rfCallTermSrcUnnamed(false),
    m_rfCallTermForeignGroup(false),
    m_rfCallTermGroupNaming(),
    m_rfVoiceCallTermTimeout(1000U, VOICE_CALL_TERM_TIMEOUT),
    m_interval(),
    m_hangCount(3U * 8U),
    m_tduPreambleCount(8U),
    m_frameLossCnt(0U),
    m_frameLossThreshold(DEFAULT_FRAME_LOSS_THRESHOLD),
    m_ccFrameCnt(0U),
    m_ccSeq(0U),
    m_random(),
    m_llaRID(),
    m_nid(nac),
    m_siteData(),
    m_rssiMapper(rssiMapper),
    m_rssi(0U),
    m_maxRSSI(0U),
    m_minRSSI(0U),
    m_aveRSSI(0U),
    m_rssiCount(0U),
    m_rfTimeout(false),
    m_netTimeout(false),
    m_ccNotifyActiveTG(false),
    m_disableAdjSiteBroadcast(false),
    m_notifyCC(true),
    m_ignorePktAdmission(false),
    m_ccDebug(debug),
    m_verbose(verbose),
    m_debug(debug)
{
    assert(chLookup != nullptr);
    assert(ridLookup != nullptr);
    assert(tidLookup != nullptr);
    assert(idenTable != nullptr);
    assert(rssiMapper != nullptr);

    m_affiliations = new lookups::P25AffiliationLookup(this, chLookup, verbose);
    m_wuidLookup = new lookups::P25WuidLookup();

    // bryanb: this is a hacky check to see if the modem is a ModemV24 or not...
    modem::ModemV24* modemV24 = dynamic_cast<modem::ModemV24*>(modem);
    if (modemV24 != nullptr)
        m_isModemDFSI = true;

    m_interval.start();

    acl::AccessControl::init(m_ridLookup, m_tidLookup);
    if (m_network != nullptr) {
        m_network->setP25RxPacketPreprocessor([this](const uint8_t* data, uint32_t length, uint32_t streamId, uint32_t rxStreamId) {
            if (m_ignorePktAdmission)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;

            if (data == nullptr || length <= 22U)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;

            // allow packets on a dedicated control channel to bypass destination filtering
            if (m_dedicatedControl)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;

            // allow packets matching the currently locked receive stream to bypass destination filtering
            if (rxStreamId != 0U && streamId == rxStreamId)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;

            const DUID::E duid = (DUID::E)data[22U];
            if (duid == DUID::TDU || duid == DUID::TDULC)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;

            // PDU messages pack SAP and PDU length into the header space used by the
            // srcId/dstId/LCO fields below (see BaseNetwork::createP25_PDUMessage()), so
            // they cannot be admitted on those fields; pass them to the data handler
            if (duid == DUID::PDU)
                return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;

            const uint32_t srcId = GET_UINT24(data, 5U);
            const uint32_t dstId = GET_UINT24(data, 8U);

            //LogDebug(LOG_NET, "P25 packet, srcId = %u, dstId = %u, streamId = %u, rxStreamId = %u", srcId, dstId, streamId, rxStreamId);

            // reject packets when no destination is permitted for non-authoritative hosts
            if (!m_authoritative && m_permittedDstId == 0U) {
                if (m_debug)
                    LogDebug(LOG_NET, "[NON-AUTHORITATIVE] P25 packet denial, no permitted destination");
                return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
            }

            // a unit destination may be named by its home identity rather than by an address of this system; the flags
            //  count only when the master answered P25 roaming capable
            const uint8_t controlByte = networkControlByte(data[14U]);
            const bool dstSuid = (controlByte & network::NET_CTRL_DST_SUID) == network::NET_CTRL_DST_SUID;
            const bool hdrSrcSuid = (controlByte & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID;
            const uint32_t hdrNetId = GET_UINT24(data, 16U);
            const uint32_t hdrSysId = GET_UINT16(data, 11U);

            // a group homed in another system is named by its Group ID with its home system; it is admitted as the
            //  talkgroup this site serves it on, and dropped when this site does not serve it
            uint32_t tgId = dstId;
            const bool dstGroup = dstSuid && data[4U] == LCO::GROUP && (controlByte & network::NET_CTRL_U2U) == 0U;
            if (dstGroup) {
                network::roaming::SGID sgid;
                sgid.netId = hdrNetId;
                sgid.sysId = hdrSysId;
                sgid.groupId = dstId;
                if (!roamingGroupHeld(sgid, tgId)) {
                    if (m_debug)
                        LogDebug(LOG_NET, "P25 packet denial, group $%05X.$%03X.$%04X not served here", hdrNetId, hdrSysId, dstId);
                    return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
                }
            }

            // enforce the permitted destination for non-authoritative hosts
            if (!m_authoritative && m_permittedDstId != 0U && (dstGroup ? tgId != m_permittedDstId :
                !isPermittedNetworkTarget(dstId, dstSuid, hdrSrcSuid, hdrNetId, hdrSysId))) {
                if (m_debug)
                    LogDebug(LOG_NET, "[NON-AUTHORITATIVE] P25 packet denial, destination rejection, dstId = %u, permittedDstId = %u",
                        dstId, m_permittedDstId);
                return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
            }

            // a roaming source is authorized by its home system, not by this site's RID ACL
            const bool srcSuid = (controlByte & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID;

            // enforce source ID access control
            if (!srcSuid && !acl::AccessControl::validateSrcId(srcId)) {
                if (m_debug)
                    LogDebug(LOG_NET, "P25 packet denial, RID rejection, srcId = %u", srcId);
                return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
            }

            // enforce talkgroup or source ID access control
            if (data[4U] == LCO::GROUP) {
                if (!acl::AccessControl::validateTGId(tgId) || (!srcSuid && !acl::AccessControl::validateTGAccess(srcId, tgId))) {
                    if (m_debug)
                        LogDebug(LOG_NET, "P25 packet denial, TGID/RID admission rejection, srcId = %u, dstId = %u",
                            srcId, dstId);
                    return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
                }
            }
            else if (!dstSuid && !acl::AccessControl::validateSrcId(dstId)) {
                if (m_debug)
                    LogDebug(LOG_NET, "P25 packet denial, RID rejection, dstId = %u", dstId);
                return network::Network::RX_PACKET_PREPROCESS_RESULT::DROP;
            }

            return network::Network::RX_PACKET_PREPROCESS_RESULT::ACCEPT;
        });
    }

    m_hangCount = callHang * 4U;

    m_voice = new Voice(this, debug, verbose);
    m_control = new ControlSignaling(this, dumpTSBKData, debug, verbose);
    m_unitCall = new UnitCallControl(this);
    m_groupCall = new GroupCallControl(this);
    m_suppData = new SuppDataControl(this);
    m_roamingUnit = new RoamingUnitControl(this);
    m_roamingGroup = new RoamingGroupControl(this);
    m_data = new Data(this, dumpPDUData, repeatPDU, debug, verbose);

    // serving-side P25 roaming; the outcome callback answers the SU on air
    m_roamingClient = new RoamingClient(network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
    m_roamingClient->setContextProvider([this](network::roaming::RfssIdentity& serving) { return roamingContext(serving); });
    m_roamingClient->setSender([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
        return m_network != nullptr && m_network->writeRoaming((network::NET_SUBFUNC::ENUM)subFunc, data, length);
    });
    m_roamingClient->setVersionProvider([this]() { return roamingVersion(); });
    m_roamingClient->setWuidProvider([this](const network::roaming::SUID& suid, uint32_t& wuid) { return roamingWuidOffer(suid, wuid); });
    m_roamingClient->setOutcomeCallback([this](const network::roaming::SUID& suid, RoamingClient::Outcome outcome,
        const RoamingClient::Profile& profile, bool onAir) {
        return m_roamingUnit->processOutcome(suid, outcome, profile, onAir);
    });
    m_roamingClient->setHomeDeregCallback([this](const network::roaming::SUID& suid, uint8_t qualifier) {
        return processRoamingHomeDereg(suid, qualifier);
    });
    m_roamingClient->setRegCmdCallback([this](const network::roaming::SUID& suid) { return processRoamingRegCmd(suid); });
    m_roamingClient->setForcedExpiryCallback([this](const network::roaming::SUID& suid) { processRoamingRelease(suid); });
    m_roamingClient->setPresenceCheckCallback([this](const network::roaming::SUID& suid) { return processRoamingPresenceCheck(suid); });
    m_roamingClient->setWuidBindingCallback([this](uint32_t wuid, bool bound, const network::roaming::SUID& suid,
        const network::roaming::SGID& sgid) {
        m_roamingUnit->processWuidBinding(wuid, bound, suid, sgid);
    });

    // affiliations to groups homed in another system are registered by the FNE; the outcome answers the SU on air
    m_roamingGroupClient = new RoamingGroupClient(network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
    m_roamingGroupClient->setContextProvider([this](network::roaming::RfssIdentity& serving) { return roamingContext(serving); });
    m_roamingGroupClient->setSender([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
        return m_network != nullptr && m_network->writeRoaming((network::NET_SUBFUNC::ENUM)subFunc, data, length);
    });
    m_roamingGroupClient->setVersionProvider([this]() { return roamingVersion(); });
    m_roamingGroupClient->setOutcomeCallback([this](uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status,
        const network::roaming::GroupServiceProfile& profile) {
        return m_roamingGroup->processOutcome(wuid, wgid, sgid, status, profile);
    });
    m_roamingGroupClient->setLostCallback([this](uint32_t wuid, uint32_t wgid, const network::roaming::SGID& sgid, uint8_t status) {
        m_roamingGroup->processLost(wuid, wgid, sgid, status);
    });
    m_roamingGroupClient->setHoldsCallback([this](uint32_t wuid, uint32_t wgid, const network::roaming::SUID& suid) {
        network::roaming::SUID current;
        return m_affiliations->isGroupAff(wuid, wgid) && roamingGroupIdentity(wuid, current) && current == suid;
    });

    std::random_device rd;
    std::mt19937 mt(rd());
    m_random = mt;

    // register RPC handlers
    g_RPC->registerHandler(RPC_PERMIT_P25_TG, RPC_FUNC_BIND(Control::RPC_permittedTG, this));
    g_RPC->registerHandler(RPC_ACTIVE_P25_TG, RPC_FUNC_BIND(Control::RPC_activeTG, this));
    g_RPC->registerHandler(RPC_CLEAR_ACTIVE_P25_TG, RPC_FUNC_BIND(Control::RPC_clearActiveTG, this));
    g_RPC->registerHandler(RPC_RELEASE_P25_TG, RPC_FUNC_BIND(Control::RPC_releaseGrantTG, this));
    g_RPC->registerHandler(RPC_TOUCH_P25_TG, RPC_FUNC_BIND(Control::RPC_touchGrantTG, this));
}

/* Finalizes a instance of the Control class. */

Control::~Control()
{
    if (m_network != nullptr)
        m_network->setP25RxPacketPreprocessor({});

    if (m_affiliations != nullptr) {
        delete m_affiliations;
    }

    if (m_wuidLookup != nullptr) {
        delete m_wuidLookup;
    }

    // m_network is only dereferenced while it is still attached; Host calls detachNetwork() before
    //  deleting the network, so a detached (nullptr) reference is never touched here
    detachNetwork();

    if (m_roamingClient != nullptr) {
        delete m_roamingClient;
    }

    if (m_roamingGroupClient != nullptr) {
        delete m_roamingGroupClient;
    }

    if (m_voice != nullptr) {
        delete m_voice;
    }

    if (m_unitCall != nullptr) {
        delete m_unitCall;
    }

    if (m_groupCall != nullptr) {
        delete m_groupCall;
    }

    if (m_suppData != nullptr) {
        delete m_suppData;
    }

    if (m_roamingUnit != nullptr) {
        delete m_roamingUnit;
    }

    if (m_roamingGroup != nullptr) {
        delete m_roamingGroup;
    }

    if (m_control != nullptr) {
        delete m_control;
    }

    if (m_data != nullptr) {
        delete m_data;
    }
}

/* Clears the P25 roaming callback this controller installed and drops its network pointer. */

void Control::detachNetwork()
{
    if (m_network == nullptr) {
        return;
    }

    m_network->setP25RoamingCallback(nullptr);
    m_network = nullptr;
}

/* Resets the data states for the RF interface. */

void Control::reset()
{
    m_rfState = RS_RF_LISTENING;
    m_ccHalted = false;

    if (m_voice != nullptr) {
        m_voice->resetRF();
    }

    if (m_data != nullptr) {
        m_data->resetRF();
    }

    if (m_control != nullptr) {
        m_unitCall->resetU2UAvailabilityTransactions();
        m_control->resetGroupAffQueryTransactions();
    }

    m_txImmQueue.clear();
    m_txQueue.clear();
}

/* Helper to set P25 configuration options. */

void Control::setOptions(yaml::Node& conf, const std::string cwCallsign, const ::lookups::VoiceChData controlChData,
    uint32_t netId, uint32_t sysId, uint8_t rfssId, uint8_t siteId, uint8_t channelId, uint32_t channelNo, bool printOptions)
{
    yaml::Node systemConf = conf["system"];
    yaml::Node p25Protocol = conf["protocols"]["p25"];

    if (m_isModemDFSI) {
        yaml::Node modemConf = systemConf["modem"];
        yaml::Node dfsiConf = modemConf["dfsi"];
        m_dfsiFDX = dfsiConf["fullDuplex"].as<bool>(false);
    }

    m_tduPreambleCount = p25Protocol["tduPreambleCount"].as<uint32_t>(8U);

    yaml::Node rfssConfig = systemConf["config"];
    m_control->m_patchSuperGroup = (uint32_t)::strtoul(rfssConfig["pSuperGroup"].as<std::string>("FFFE").c_str(), NULL, 16);
    m_control->m_announcementGroup = (uint32_t)::strtoul(rfssConfig["announcementGroup"].as<std::string>("FFFE").c_str(), NULL, 16);
    m_defaultNetIdleTalkgroup = (uint32_t)rfssConfig["defaultNetIdleTalkgroup"].as<uint32_t>(0U);

    m_ignorePDUCRC = p25Protocol["ignoreDataCRC"].as<bool>(false);

    m_inhibitUnauth = p25Protocol["inhibitUnauthorized"].as<bool>(false);
    m_legacyGroupGrnt = p25Protocol["legacyGroupGrnt"].as<bool>(true);
    m_legacyGroupReg = p25Protocol["legacyGroupReg"].as<bool>(false);

    m_control->m_verifyAff = p25Protocol["verifyAff"].as<bool>(false);
    m_control->m_verifyReg = p25Protocol["verifyReg"].as<bool>(false);

    m_control->m_requireLLAForReg = p25Protocol["requireLLAForReg"].as<bool>(false);

    if (m_control->m_requireLLAForReg) {
        if (m_network != nullptr) {
            m_network->setKEKKeyResponseCallback([=](uint32_t srcId, p25::kmm::KeyItem ki, uint8_t algId, uint8_t keyLength) {
                (void)algId;
                processLLAResponse(srcId, &ki, keyLength);
            });
        }

        if (m_network == nullptr) {
            m_control->m_requireLLAForReg = false;
        }
    }

    m_control->m_noStatusAck = p25Protocol["noStatusAck"].as<bool>(false);
    m_control->m_noMessageAck = p25Protocol["noMessageAck"].as<bool>(true);
    m_control->m_unitToUnitAvailCheck = p25Protocol["unitToUnitAvailCheck"].as<bool>(true);
    m_control->m_telephoneInterconnect = p25Protocol["telephoneInterconnect"].as<bool>(false);

    m_sndcpSupport = p25Protocol["sndcpSupport"].as<bool>(false);

    m_ignoreAffiliationCheck = p25Protocol["ignoreAffiliationCheck"].as<bool>(false);
    m_demandUnitRegForRefusedAff = p25Protocol["demandUnitRegForRefusedAff"].as<bool>(true);

    yaml::Node control = p25Protocol["control"];
    m_enableControl = control["enable"].as<bool>(false);
    if (m_enableControl) {
        m_dedicatedControl = control["dedicated"].as<bool>(false);
        m_convNetGrantDemand = false;
    }
    else {
        m_dedicatedControl = false;
    }

    m_voiceOnControl = control["voiceOnControl"].as<bool>(false);

    if (m_voiceOnControl) {
        LogWarning(LOG_P25, "HERE BE DRAGONS! Voice on Control is an unsupported/undocumented configuration; are you sure you should be doing this?");
    }

    // if control channel is off for voice on control off
    if (!m_enableControl) {
        m_voiceOnControl = false;
    }

    m_controlOnly = p25Protocol["controlOnly"].as<bool>(false);

    // if we're a dedicated control channel don't set the control only flag
    if (m_dedicatedControl) {
        m_controlOnly = false;
    }

    m_ackTSBKRequests = control["ackRequests"].as<bool>(true);
    m_allowRFGrantTGSteering = control["allowRFGrantTGSteering"].as<bool>(false);
    if (m_allowRFGrantTGSteering && (!m_enableControl || m_dedicatedControl)) {
        LogWarning(LOG_P25, "RF grant talkgroup steering requires non-dedicated control; disabling it.");
        m_allowRFGrantTGSteering = false;
    }
    m_control->m_ctrlTSDUMBF = !control["disableTSDUMBF"].as<bool>(false);
    if (m_isModemDFSI)
        m_control->m_ctrlTSDUMBF = false; // force single block TSDUs for DFSI mode
    m_control->m_ctrlTimeDateAnn = control["enableTimeDateAnn"].as<bool>(false);
    m_control->m_redundantImmediate = control["redundantImmediate"].as<bool>(true);
    m_control->m_redundantGrant = control["redundantGrantTransmit"].as<bool>(false);
    m_ccDebug = control["debug"].as<bool>(false);

    m_ccNotifyActiveTG = control["notifyActiveTG"].as<bool>(true);

    m_allowExplicitSourceId = p25Protocol["allowExplicitSourceId"].as<bool>(false);
    m_convNetGrantDemand = p25Protocol["convNetGrantDemand"].as<bool>(false);

    uint32_t ccBcstInterval = p25Protocol["control"]["interval"].as<uint32_t>(300U);
    m_control->m_adjSiteUpdateInterval += ccBcstInterval;

    m_control->m_disableGrantSrcIdCheck = p25Protocol["control"]["disableGrantSourceIdCheck"].as<bool>(false);
    m_disableAdjSiteBroadcast = p25Protocol["disableAdjSiteBroadcast"].as<bool>(false);

    yaml::Node controlCh = rfssConfig["controlCh"];
    m_notifyCC = controlCh["notifyEnable"].as<bool>(false);

    // voice on control forcibly disables CC notification; and force enable redundant grant
    if (m_voiceOnControl) {
        m_control->m_redundantGrant = true;
        m_notifyCC = false;
    }

    m_forceAllowTG0 = p25Protocol["forceAllowTG0"].as<bool>(false);
    if (m_forceAllowTG0) {
        LogWarning(LOG_P25, "TGID 0 (P25 blackhole talkgroup) will be allowed. This is not recommended, and can cause undesired behavior, it is typically only needed by poorly behaved systems.");
    }

    m_immediateCallTerm = p25Protocol["immediateCallTerm"].as<bool>(true);
    m_explicitTDUGrantRelease = p25Protocol["explicitTDUGrantRelease"].as<bool>(true);
    m_disableDenyResponse = p25Protocol["disableDenyResponse"].as<bool>(false);

    yaml::Node radioAlias = p25Protocol["radioAlias"];
    m_voice->m_radioAliasEnabled = radioAlias["enable"].as<bool>(false);
    m_voice->m_motRadioAlias = radioAlias["motorola"].as<bool>(false);

    /*
    ** Voice Silence and Frame Loss Thresholds
    */
    m_voice->m_silenceThreshold = p25Protocol["silenceThreshold"].as<uint32_t>(DEFAULT_SILENCE_THRESHOLD);
    if (m_voice->m_silenceThreshold > MAX_P25_VOICE_ERRORS) {
        LogWarning(LOG_P25, "Silence threshold > %u, defaulting to %u", MAX_P25_VOICE_ERRORS, DEFAULT_SILENCE_THRESHOLD);
        m_voice->m_silenceThreshold = DEFAULT_SILENCE_THRESHOLD;
    }

    // either MAX_P25_VOICE_ERRORS or 0 will disable the threshold logic
    if (m_voice->m_silenceThreshold == 0) {
        LogWarning(LOG_P25, "Silence threshold set to zero, defaulting to %u", MAX_P25_VOICE_ERRORS);
        m_voice->m_silenceThreshold = MAX_P25_VOICE_ERRORS;
    }
    m_frameLossThreshold = (uint8_t)p25Protocol["frameLossThreshold"].as<uint32_t>(DEFAULT_FRAME_LOSS_THRESHOLD);
    if (m_frameLossThreshold == 0U) {
        m_frameLossThreshold = 1U;
    }

    if (m_frameLossThreshold > DEFAULT_FRAME_LOSS_THRESHOLD * 2U) {
        LogWarning(LOG_P25, "Frame loss threshold may be excessive, default is %u, configured is %u", DEFAULT_FRAME_LOSS_THRESHOLD, m_frameLossThreshold);
    }

    m_disableNetworkHDU = p25Protocol["disableNetworkHDU"].as<bool>(false);
    m_hideRemoteGrantLog = p25Protocol["hideRemoteGrantLog"].as<bool>(false);

    /*
    ** CC Service Class
    */
    uint8_t serviceClass = ServiceClass::VOICE | ServiceClass::DATA;
    if (m_enableControl) {
        if (!m_sndcpSupport)
            serviceClass = ServiceClass::VOICE;
        serviceClass |= ServiceClass::REG;
    }

    /*
    ** Site Data
    */
    int8_t lto = (int8_t)systemConf["localTimeOffset"].as<int32_t>(0);
    m_siteData = SiteData(netId, sysId, rfssId, siteId, 0U, channelId, channelNo, serviceClass, lto);
    m_siteData.setCallsign(cwCallsign);

    bool disableUnitRegTimeout = p25Protocol["disableUnitRegTimeout"].as<bool>(false);
    uint32_t wuidValidity = p25Protocol["wuidValidity"].as<uint32_t>(0U);
    if (wuidValidity > 0xFFU) {
        LogWarning(LOG_P25, "WUID validity value exceeds 8 bits, defaulting to 0 (4 hours).");
        wuidValidity = 0U;
    }
    disableUnitRegTimeout = disableUnitRegTimeout || wuidValidity == 0xFFU;
    if (disableUnitRegTimeout)
        wuidValidity = 0xFFU;

    m_siteData.setWuidValidity((uint8_t)wuidValidity);
    if (!disableUnitRegTimeout) {
        const uint32_t wuidValiditySeconds = (4U * 60U * 60U) + (wuidValidity * 30U * 60U);
        m_affiliations->setUnitRegTimeout(wuidValiditySeconds);
    }
    m_affiliations->setDisableUnitRegTimeout(disableUnitRegTimeout);

    bool allowRoaming = p25Protocol["allowRoaming"].as<bool>(false);
    std::vector<uint32_t> roamingSysIds;
    if (!parseRoamingSysIds(p25Protocol["roamingSysIds"], roamingSysIds)) {
        // the list only matters when roaming is allowed
        if (allowRoaming) {
            LogError(LOG_P25, "Roaming disabled, roamingSysIds must be a list of hexadecimal System IDs");
        }

        allowRoaming = false;
        roamingSysIds.clear();
    }
    uint32_t roamingWuidStart = p25Protocol["roamingWuidStart"].as<uint32_t>(0U);
    uint32_t roamingWuidEnd = p25Protocol["roamingWuidEnd"].as<uint32_t>(0U);
    configureRoaming(allowRoaming, roamingSysIds, roamingWuidStart, roamingWuidEnd);

    // FAILED Serving Registration policy and the wait for the home's answer
    m_roamingAllowUnverified = p25Protocol["roamingAllowUnverified"].as<bool>(false);

    // groups homed in other systems
    if (!parseRoamingGroupMap(p25Protocol["roamingGroupMap"], m_roamingGroupMap)) {
        LogError(LOG_P25, "roamingGroupMap ignored, entries must be unique WACN.SYSID.GROUPID=TGID values");
        m_roamingGroupMap.clear();
    }
    if (!m_allowRoaming && !m_roamingGroupMap.empty()) {
        LogWarning(LOG_P25, "roamingGroupMap ignored, roaming is not enabled (allowRoaming with a valid roaming WUID pool is required)");
    }
    m_roamingStrictGroups = p25Protocol["roamingStrictGroups"].as<bool>(false);
    uint32_t roamingHomeTimeout = p25Protocol["roamingHomeTimeout"].as<uint32_t>(network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
    if (roamingHomeTimeout == 0U) {
        LogWarning(LOG_P25, "roamingHomeTimeout must be greater than 0, using %u ms", network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
        roamingHomeTimeout = network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS;
    }
    m_roamingClient->setHomeTimeout(roamingHomeTimeout);
    m_roamingGroupClient->setTimeout(roamingHomeTimeout);

    lc::LC::setSiteData(m_siteData);
    lc::TDULC::setSiteData(m_siteData);

    lc::TSBK::setCallsign(cwCallsign);
    lc::TSBK::setSiteData(m_siteData);

    std::vector<::lookups::IdenTable> entries = m_idenTable->list();
    for (auto entry : entries) {
        if (entry.channelId() == channelId) {
            m_idenEntry = entry;
            break;
        }
    }

    m_siteData.setChCnt((uint8_t)m_affiliations->rfCh()->rfChSize());

    m_controlChData = controlChData;

    // a host with no control channel holds its mapped groups for inbound voice without affiliated units
    updateRoamingGroupInterest();

    bool disableGrpAffTimeout = p25Protocol["disableGrpAffTimeout"].as<bool>(false);
    m_affiliations->setDisableGrpAffTimeout(disableGrpAffTimeout);
    // set the grant release callback
    m_affiliations->setReleaseGrantCallback([=](uint32_t chNo, uint32_t srcId, uint32_t dstId, uint8_t slot) {
        const bool networkGrant = m_affiliations->isNetGranted(dstId);
        const bool unitToUnit = !m_affiliations->isGroup(dstId);

        // a grant for a group homed in another system is never released as this system's same-numbered talkgroup;
        //  the FNE ends the group's talk spurt from the voice itself
        const bool foreignGroup = !unitToUnit && m_groupCall->grantReleased(dstId);
        if (!m_authoritative && networkGrant && m_network != nullptr && !foreignGroup) {
            writeNetworkGrantRelease(srcId, dstId, slot, unitToUnit);
        }

        m_control->m_telIntGrants.erase(dstId);

        // a call set up by unit call control ends with its voice channel
        if (unitToUnit) {
            m_unitCall->grantReleased(dstId);
        }

        // clear the TG permit on the selected remote voice channel
        ::lookups::VoiceChData voiceChData = m_affiliations->rfCh()->getRFChData(chNo);
        if (voiceChData.isValidCh() && !voiceChData.address().empty() && voiceChData.port() > 0 &&
            chNo != m_siteData.channelNo()) {
            json::object req = json::object();
            dstId = 0U; // clear TG value
            req["dstId"].set<uint32_t>(dstId);

            g_RPC->req(RPC_PERMIT_P25_TG, req, nullptr, voiceChData.address(), voiceChData.port());
        }
        else if (chNo != m_siteData.channelNo()) {
            ::LogError(LOG_P25, P25_TSDU_STR ", TSBKO, IOSP_GRP_VCH (Group Voice Channel Grant), failed to clear TG permit, chNo = %u", chNo);
        }
    });

    // set the unit deregistration callback
    m_affiliations->setUnitDeregCallback([=](uint32_t srcId, bool automatic) { processUnitDereg(srcId, automatic); });

    // set the In-Call Control function callback
    if (m_network != nullptr) {
        m_network->setP25ICCCallback([=](network::NET_ICC::ENUM command, uint32_t dstId,
            uint32_t peerId, uint32_t ssrc, uint32_t streamId) { processInCallCtrl(command, dstId); });
    }

    // throw a warning if we are notifying a CC of our presence (this indicates we're a VC) *AND* we have the control
    // enable flag set
    if (m_enableControl && m_notifyCC) {
        LogWarning(LOG_P25, "We are configured as a dedicated trunked voice channel but, have control data enabled. Don't do this, control data for a dedicated trunked voice channel should be disabled. This can cause unintended behavior.");
    }

    m_ignorePktAdmission = p25Protocol["ignorePktAdmission"].as<bool>(false);
    if (m_ignorePktAdmission)
        LogWarning(LOG_P25, "Ignoring network packet admission checks. You really shouldn't do this, it may cause odd behavior with network traffic, proceed with caution.");

    if (printOptions) {
        LogInfo("    Silence Threshold: %u (%.1f%%)", m_voice->m_silenceThreshold, float(m_voice->m_silenceThreshold) / 12.33F);
        LogInfo("    Frame Loss Threshold: %u", m_frameLossThreshold);

        if (m_enableControl) {
            LogInfo("    Ack Requests: %s", m_ackTSBKRequests ? "yes" : "no");
            if (m_control->m_disableGrantSrcIdCheck) {
                LogInfo("    Disable Grant Source ID Check: yes");
            }
            LogInfoEx(LOG_P25, "Host is configured to operate as a P25 control channel.");
        }

        if (m_controlOnly) {
            LogInfo("    Control Data Only: yes");
        }

        if (m_isModemDFSI && m_dfsiFDX) {
            LogInfo("    DFSI Full Duplex: yes");
        }

        if (m_forceAllowTG0) {
            LogInfo("    Force Allow TGID 0: yes");
        }

        LogInfo("    Patch Super Group: $%04X", m_control->m_patchSuperGroup);
        LogInfo("    Announcement Group: $%04X", m_control->m_announcementGroup);
        if (m_defaultNetIdleTalkgroup != 0U) {
            LogInfo("    Default Network Idle Talkgroup: %u", m_defaultNetIdleTalkgroup);
        }

        LogInfo("    Notify Control: %s", m_notifyCC ? "yes" : "no");
        if (m_disableNetworkHDU) {
            LogInfo("    Disable Network HDUs: yes");
        }
        if (m_hideRemoteGrantLog) {
            LogInfo("    Hide Remote Grant Demand Logging: yes");
        }
        if (!m_control->m_ctrlTSDUMBF) {
            LogInfo("    Disable Multi-Block TSDUs: yes");
        }
        if (m_allowRFGrantTGSteering) {
            LogInfo("    RF Grant Talkgroup Steering: yes");
        }
        LogInfo("    Time/Date Announcement TSBK: %s", m_control->m_ctrlTimeDateAnn ? "yes" : "no");

        LogInfo("    Inhibit Unauthorized: %s", m_inhibitUnauth ? "yes" : "no");
        LogInfo("    Legacy Group Grant: %s", m_legacyGroupGrnt ? "yes" : "no");
        LogInfo("    Legacy Group Registration: %s", m_legacyGroupReg ? "yes" : "no");
        LogInfo("    Verify Affiliation: %s", m_control->m_verifyAff ? "yes" : "no");
        LogInfo("    Verify Registration: %s", m_control->m_verifyReg ? "yes" : "no");
        LogInfo("    Require LLA for Registration: %s", m_control->m_requireLLAForReg ? "yes" : "no");
        LogInfo("    Allow Roaming: %s", m_allowRoaming ? "yes" : "no");
        if (m_allowRoaming) {
            LogInfo("    Roaming WUID Pool: %u - %u", m_wuidLookup->poolStart(), m_wuidLookup->poolEnd());
            LogInfo("    Roaming Allow Unverified: %s", m_roamingAllowUnverified ? "yes" : "no");
            LogInfo("    Roaming Home Timeout: %ums", m_roamingClient->homeTimeout());
            LogInfo("    Roaming Strict Groups: %s", m_roamingStrictGroups ? "yes" : "no");
            if (m_roamingSysIds.empty()) {
                LogInfo("    Roaming System IDs: any other system (WACN BEE00 - BEEFF never)");
            }
            else {
                for (uint32_t entry : m_roamingSysIds) {
                    const uint32_t netId = (entry >> 12) & 0xFFFFFU;
                    LogInfo("    Roaming System ID: $%05X.$%03X", (netId == 0U) ? m_siteData.netId() : netId, entry & 0xFFFU);
                }
            }
        }

        LogInfo("    SNDCP Support: %s", m_sndcpSupport ? "yes" : "no");

        LogInfo("    Ignore Data PDU CRC Error: %s", m_ignorePDUCRC ? "yes" : "no");
        LogInfo("    Ignore Affiliation Check: %s", m_ignoreAffiliationCheck ? "yes" : "no");
        LogInfo("    No Status ACK: %s", m_control->m_noStatusAck ? "yes" : "no");
        LogInfo("    No Message ACK: %s", m_control->m_noMessageAck ? "yes" : "no");
        LogInfo("    Unit-to-Unit Availability Check: %s", m_control->m_unitToUnitAvailCheck ? "yes" : "no");
        LogInfo("    Telephone Interconnect: %s", m_control->m_telephoneInterconnect ? "yes" : "no");
        LogInfo("    Explicit Source ID Support: %s", m_allowExplicitSourceId ? "yes" : "no");
        LogInfo("    Conventional Network Grant Demand: %s", m_convNetGrantDemand ? "yes" : "no");
        LogInfo("    Demand Unit Registration for Refused Affiliation: %s", m_demandUnitRegForRefusedAff ? "yes" : "no");

        LogInfo("    Immediate Call Termination: %s", m_immediateCallTerm ? "yes" : "no");
        LogInfo("    Explicit TDU Grant Release: %s", m_explicitTDUGrantRelease ? "yes" : "no");

        LogInfo("    Radio Alias Enabled: %s", m_voice->m_radioAliasEnabled ? "yes" : "no");
        if (m_voice->m_radioAliasEnabled) {
            LogInfo("    Motorola Radio Alias: %s", m_voice->m_motRadioAlias ? "yes" : "no");
        }

        LogInfo("    Notify VCs of Active TGs: %s", m_ccNotifyActiveTG ? "yes" : "no");

        if (disableGrpAffTimeout) {
            LogInfo("    Disable Group Affiliation Timeout: yes");
        }

        if (disableUnitRegTimeout) {
            LogInfo("    Disable Unit Registration Timeout: yes");
        }

        if (m_disableAdjSiteBroadcast) {
            LogInfo("    Disable Adjacent Site Broadcast: yes");
        }

        LogInfo("    Redundant Immediate: %s", m_control->m_redundantImmediate ? "yes" : "no");
        if (m_control->m_redundantGrant) {
            LogInfo("    Redundant Grant Transmit: yes");
        }

        if (m_ccDebug) {
            LogInfo("    Control Message Debug: yes");
        }

        if (m_ignorePktAdmission) {
            LogInfo("    Ignore Network Packet Admission: yes");
        }
    }

    // are we overriding the NAC for split NAC operations?
    uint32_t txNAC = (uint32_t)::strtoul(systemConf["config"]["txNAC"].as<std::string>("F7E").c_str(), NULL, 16);
    if (txNAC != NAC_DIGITAL_SQ && txNAC != m_nac) {
        LogInfoEx(LOG_P25, "Split NAC operations, setting Tx NAC to $%03X", txNAC);
        m_txNAC = txNAC;
        m_nid.setTxNAC(m_txNAC);
    }

    if (m_voice != nullptr) {
        m_voice->resetRF();
        m_voice->resetNet();
    }

    if (m_data != nullptr) {
        m_data->resetRF();
    }
}

/* Process a data frame from the RF interface. */

bool Control::processFrame(uint8_t* data, uint32_t len)
{
    assert(data != nullptr);

    if (len == 0U)
        return false;

    if (data[0U] == modem::TAG_LOST) {
        if (m_frameLossCnt > m_frameLossThreshold) {
            m_frameLossCnt = 0U;

            processFrameLoss(RF_LOSS_TYPE_EXCEEDED_FRAME_THRESHOLD);

            return false;
        }
        else {
            // increment the frame loss count by one for audio or data; otherwise drop
            // packets
            if (m_rfState == RS_RF_AUDIO || m_rfState == RS_RF_DATA) {
                m_rfLossWatchdog.start();
                ++m_frameLossCnt;

                // a loss breaks the observed LDU sequence without ending the call
                if (m_rfState == RS_RF_AUDIO)
                    m_voice->m_lastDUID = DUID::TDU;
            }
            else {
                m_frameLossCnt = 0U;
                m_rfState = RS_RF_LISTENING;

                m_voice->resetRF();
                m_data->resetRF();

                return false;
            }
        }

        // loss notifications contain only a tag, not a sync flag or RF payload
        return false;
    }

    // the TDU is the shortest RF frame, including over-the-air status bits
    if (len < P25_TDU_FRAME_LENGTH_BYTES + 2U)
        return false;

    bool sync = data[1U] == 0x01U;

    if (m_rfState == RS_RF_AUDIO || m_rfState == RS_RF_DATA) {
        // if RF TG hang is disabled, keep the loss watchdog alive from inbound
        // RF frames so abrupt stream loss can still recover state.
        if (m_rfTGHang.getTimeout() == 0U || m_rfLossWatchdog.isRunning()) {
            m_rfLossWatchdog.start();
        }
    }

    if (!sync && m_rfState == RS_RF_LISTENING) {
        uint8_t syncBytes[P25_SYNC_LENGTH_BYTES];
        ::memcpy(syncBytes, data + 2U, P25_SYNC_LENGTH_BYTES);

        uint8_t errs = 0U;
        for (uint8_t i = 0U; i < P25_SYNC_LENGTH_BYTES; i++)
            errs += Utils::countBits8(syncBytes[i] ^ P25_SYNC_BYTES[i]);

        if (errs >= MAX_SYNC_BYTES_ERRS) {
/*
            LogWarning(LOG_RF, "P25, possible sync word rejected, errs = %u, sync word = %02X %02X %02X %02X %02X %02X", errs,
                syncBytes[0U], syncBytes[1U], syncBytes[2U], syncBytes[3U], syncBytes[4U], syncBytes[5U]);
*/
            return false;
        }
        else {
            LogWarning(LOG_RF, "P25, possible sync word, errs = %u, sync word = %02X %02X %02X %02X %02X %02X", errs,
                syncBytes[0U], syncBytes[1U], syncBytes[2U], syncBytes[3U], syncBytes[4U], syncBytes[5U]);

            sync = true; // we found a completly valid sync with no errors...
        }
    }

    if (sync && m_debug) {
        Utils::symbols("!!! *Rx P25", data + 2U, len - 2U);
    }

    // Decode the NID
    bool valid = m_nid.decode(data + 2U);

    if (!valid && m_rfState == RS_RF_LISTENING)
        return false;

    // if the controller is currently in an reject state; block any RF traffic
    if (valid && m_rfState == RS_RF_REJECTED)
        return false;

    DUID::E duid = m_nid.getDUID();

    // have we got RSSI bytes (or error count for DFSI) on the end of a P25 LDU?
    if ((duid == DUID::LDU1 || duid == DUID::LDU2) && len == (P25_LDU_FRAME_LENGTH_BYTES + 4U)) {
        if (m_isModemDFSI) {
            uint16_t raw = 0U;
            raw |= (data[218U] << 8) & 0xFF00U;
            raw |= (data[219U] << 0) & 0x00FFU;

            m_voice->m_dfsiReportedErrs = raw;
        } else {
            uint16_t raw = 0U;
            raw |= (data[218U] << 8) & 0xFF00U;
            raw |= (data[219U] << 0) & 0x00FFU;

            // Convert the raw RSSI to dBm
            int rssi = m_rssiMapper->interpolate(raw);
            if (m_verbose) {
                LogInfoEx(LOG_RF, "P25, raw RSSI = %u, reported RSSI = %d dBm", raw, rssi);
            }

            // RSSI is always reported as positive
            m_rssi = (rssi >= 0) ? rssi : -rssi;

            if (m_rssi > m_minRSSI)
                m_minRSSI = m_rssi;
            if (m_rssi < m_maxRSSI)
                m_maxRSSI = m_rssi;

            m_aveRSSI += m_rssi;
            m_rssiCount++;
        }
    }

    if (m_debug) {
        LogDebug(LOG_RF, "P25, rfState = %u, netState = %u, DUID = %u, lastDUID = %u", m_rfState, m_netState, duid, m_voice->m_lastDUID);
    }

    // are we interrupting a running CC?
    if (m_ccRunning) {
        if (duid != DUID::TSDU) {
            m_ccHalted = true;
        }
    }

    bool ret = false;

    // handle individual DUIDs
    switch (duid) {
        case DUID::HDU:
        case DUID::LDU1:
        case DUID::VSELP1:
        case DUID::VSELP2:
        case DUID::LDU2:
            if (m_controlOnly) {
                if (m_debug) {
                    LogDebug(LOG_RF, "CC only mode, ignoring HDU/LDU from RF");
                }
                break;
            }

            if (!m_dedicatedControl || m_control->m_convFallback)
                ret = m_voice->process(data, len);
            else {
                if (m_voiceOnControl && m_affiliations->isChBusy(m_siteData.channelNo()))
                    ret = m_voice->process(data, len);
            }
            break;

        case DUID::TDU:
        case DUID::TDULC:
            m_frameLossCnt = 0U;
            ret = m_voice->process(data, len);
            break;

        case DUID::PDU:
            ret = m_data->process(data, len);
            break;

        case DUID::TSDU:
            ret = m_control->process(data, len);
            break;

        default:
            LogError(LOG_RF, "P25 unhandled DUID, duid = $%02X", duid);
            return false;
    }

    return ret;
}

/* Get the frame data length for the next frame in the data ring buffer. */

uint32_t Control::peekFrameLength()
{
    std::lock_guard<std::mutex> lock(s_queueLock);

    if (m_txQueue.isEmpty() && m_txImmQueue.isEmpty())
        return 0U;

    uint8_t length[2U];
    ::memset(length, 0x00U, 2U);

    uint16_t len = 0U;

    // tx immediate queue takes priority
    if (!m_txImmQueue.isEmpty()) {
        m_txImmQueue.peek(length, 2U);
        len = (length[0U] << 8) + length[1U];
    }
    else {
        m_txQueue.peek(length, 2U);
        len = (length[0U] << 8) + length[1U];
    }

    return len;
}

/* Helper to determine whether or not the internal frame queue is full. */

bool Control::isQueueFull()
{
    if (m_txQueue.isEmpty() && m_txImmQueue.isEmpty())
        return false;

    // tx immediate queue takes priority
    if (!m_txImmQueue.isEmpty()) {
        uint32_t space = m_txImmQueue.freeSpace();
        if (space < (P25_LDU_FRAME_LENGTH_BYTES + 1U))
            return true;
    }
    else {
        uint32_t space = m_txQueue.freeSpace();
        if (space < (P25_LDU_FRAME_LENGTH_BYTES + 1U))
            return true;
    }

    return false;
}

/* Get frame data from data ring buffer. */

uint32_t Control::getFrame(uint8_t* data, bool *imm)
{
    assert(data != nullptr);

    std::lock_guard<std::mutex> lock(s_queueLock);

    if (m_txQueue.isEmpty() && m_txImmQueue.isEmpty())
        return 0U;

    uint8_t length[2U];
    ::memset(length, 0x00U, 2U);

    uint16_t len = 0U;

    // tx immediate queue takes priority
    if (!m_txImmQueue.isEmpty()) {
        if (imm != nullptr)
            *imm = true;

        m_txImmQueue.get(length, 2U);
        len = (length[0U] << 8) + length[1U];

        m_txImmQueue.get(data, len);
    }
    else {
        if (imm != nullptr)
            *imm = false;

        m_txQueue.get(length, 2U);
        len = (length[0U] << 8) + length[1U];

        m_txQueue.get(data, len);
    }

    return len;
}

/* Helper to write end of voice call frame data. */

bool Control::writeRF_VoiceEnd()
{
    if (m_netState == RS_NET_IDLE && m_rfState == RS_RF_LISTENING) {
        if (m_tailOnIdle) {
            bool ret = false;
            if (m_netState == RS_NET_IDLE && m_rfState == RS_RF_LISTENING) {
                m_voice->writeRF_EndOfVoice();

                // this should have been cleared by writeRF_EndOfVoice; but if it hasn't clear it
                // to prevent badness
                if (m_voice->m_hadVoice) {
                    m_voice->m_hadVoice = false;
                }

                m_tailOnIdle = false;
                if (m_network != nullptr)
                    m_network->resetP25();

                ret = true;
            }

            if (!m_enableControl && m_duplex) {
                writeRF_Nulls();
            }

            return ret;
        }
    }

    return false;
}

/* Updates the processor. */

void Control::clock()
{
    uint32_t ms = m_interval.elapsed();
    m_interval.start();

    if (m_network != nullptr) {
        processNetwork();

        if (m_network->getStatus() == network::NET_STAT_RUNNING) {
            m_siteData.setNetActive(true);
        }
        else {
            m_siteData.setNetActive(false);
        }

        lc::TDULC::setSiteData(m_siteData);
        lc::TSBK::setSiteData(m_siteData);
    }

    // if we have control enabled; do clocking to generate a CC data stream
    if (m_enableControl) {
        if (m_ccRunning && !m_ccPacketInterval.isRunning()) {
            m_ccPacketInterval.start();
        }

        if (m_ccHalted) {
            if (!m_ccRunning) {
                m_ccHalted = false;
                m_ccPrevRunning = m_ccRunning;
            }
        }
        else {
            m_ccPacketInterval.clock(ms);
            if (!m_ccPacketInterval.isRunning()) {
                m_ccPacketInterval.start();
            }

            if (m_ccPacketInterval.isRunning() && m_ccPacketInterval.hasExpired()) {
                if (m_ccRunning) {
                    writeRF_ControlData();
                }

                m_ccPacketInterval.start();
            }
        }

        if (m_ccPrevRunning && !m_ccRunning) {
            writeRF_ControlEnd();
            m_ccPrevRunning = m_ccRunning;
        }
    }

    // handle timeouts and hang timers
    clockRoaming(ms);
    m_unitCall->clockU2UAvailabilityTransactions(ms);
    m_control->clock(ms);
    m_rfTimeoutTimer.clock(ms);
    m_netTimeoutTimer.clock(ms);
    m_rfVoiceCallTermTimeout.clock(ms);

    if (m_rfTimeoutTimer.isRunning() && m_rfTimeoutTimer.hasExpired()) {
        if (!m_rfTimeout) {
            LogInfoEx(LOG_RF, "traffic timeout timer has expired, traffic will not transmit");
            m_rfTimeout = true;
        }
    }

    if (m_rfTGHang.isRunning()) {
        m_rfTGHang.clock(ms);

        if (m_rfTGHang.hasExpired()) {
            m_rfTGHang.stop();
            if (m_verbose) {
                LogInfoEx(LOG_RF, "talkgroup hang has expired, lastDstId = %u", m_rfLastDstId);
            }
            m_rfLastDstId = 0U;
            m_rfLastSrcId = 0U;

            // message-trunked U2U and telephone interconnect permits are held
            // for the whole call and only cleared by the control channel
            if (!m_authoritative && m_permittedDstId != 0U && !m_permittedTelInt && !m_permittedU2U) {
                std::lock_guard<std::mutex> lock(m_permitLock);
                m_permittedDstId = 0U;
            }

            // has the talkgroup hang timer expired while the modem is in a non-listening state?
            if (m_rfState != RS_RF_LISTENING) {
                processFrameLoss(RF_LOSS_TYPE_TG_HANG_NOT_LISTENING);
            }
        }
    }

    if (m_rfState == RS_RF_AUDIO || m_rfState == RS_RF_DATA) {
        if (m_rfLossWatchdog.isRunning()) {
            m_rfLossWatchdog.clock(ms);

            if (m_rfLossWatchdog.hasExpired()) {
                m_rfLossWatchdog.stop();

                processFrameLoss(RF_LOSS_TYPE_LOSS_WATCHDOG);
            }
        }
    }

    if (m_netTimeoutTimer.isRunning() && m_netTimeoutTimer.hasExpired()) {
        if (!m_netTimeout) {
            LogInfoEx(LOG_NET, "timeout timer has expired, traffic will not transmit");
            m_netTimeout = true;
        }
    }

    if (m_authoritative) {
        if (m_netTGHang.isRunning()) {
            m_netTGHang.clock(ms);

            if (m_netTGHang.hasExpired()) {
                m_netTGHang.stop();
                if (m_verbose) {
                    LogInfoEx(LOG_NET, "talkgroup hang has expired, lastDstId = %u", m_netLastDstId);
                }

                // if the group is still granted at this point -- forcibly release it
                if (m_affiliations->isGranted(m_netLastDstId)) {
                    if (!m_dedicatedControl) {
                        releaseTerminatedGrant(m_netLastDstId);
                        if (m_network != nullptr)
                            m_network->resetP25();
                    }
                }

                if (m_network != nullptr)
                    m_network->resetP25();

                m_netState = RS_NET_IDLE;
                m_tailOnIdle = true;

                m_voice->resetNet();
                m_data->resetReceivedBlocks();

                m_netTimeoutTimer.stop();
                m_netTimeout = false;
                m_networkWatchdog.stop();

                m_netLastDstId = 0U;
                m_netLastSrcId = 0U;
            }
        }
    }
    else {
        m_netTGHang.stop();
    }

    if (m_rfVoiceCallTermTimeout.isRunning() && m_rfVoiceCallTermTimeout.hasExpired()) {
        m_rfVoiceCallTermTimeout.stop();


        p25::lc::LC lc = p25::lc::LC();
        lc.setLCO(P25DEF::LCO::GROUP);
        lc.setDstId(m_rfCallTermDstId);
        lc.setSrcId(m_rfCallTermSrcId);

        p25::data::LowSpeedData lsd = p25::data::LowSpeedData();

        uint8_t controlByte = 0x00U;

        // the network knows a roaming SU by its home identity, as captured when the call ended; a pool WUID never
        //  leaves the site
        bool sendTerminator = true;
        if (m_rfCallTermForeignGroup) {
            // a group homed in another system is named by its home identity, as the call's voice was
            lc.setSrcId(m_rfCallTermGroupNaming.srcId);
            lc.setDstId(m_rfCallTermGroupNaming.dstId);
            lc.setNetId(m_rfCallTermGroupNaming.netId);
            lc.setSysId(m_rfCallTermGroupNaming.sysId);
            controlByte |= m_rfCallTermGroupNaming.controlFlags;
        }
        else if (m_rfCallTermSrcRoaming) {
            lc.setSrcId(m_rfCallTermSrcSuid.unitId);
            lc.setNetId(m_rfCallTermSrcSuid.netId);
            lc.setSysId(m_rfCallTermSrcSuid.sysId);
            controlByte |= network::NET_CTRL_SRC_SUID;
        }
        else if (m_rfCallTermSrcUnnamed) {
            sendTerminator = false;
        }

        if (sendTerminator)
            m_network->writeP25TDU(lc, lsd, controlByte);

        m_rfCallTermDstId = 0U;
        m_rfCallTermSrcId = 0U;
        m_rfCallTermSrcSuid = network::roaming::SUID();
        m_rfCallTermSrcRoaming = false;
        m_rfCallTermSrcUnnamed = false;
        m_rfCallTermForeignGroup = false;
        m_rfCallTermGroupNaming = UnitNaming();
    }

    if (m_networkWatchdog.isRunning()) {
        m_networkWatchdog.clock(ms);

        if (m_networkWatchdog.hasExpired() && !(m_netState == RS_NET_IDLE && m_rfState != RS_RF_LISTENING)) {
            if (m_netState == RS_NET_AUDIO) {
                if (m_voice->m_netFrames > 0.0F) {
                    ::LogWarning(LOG_NET, "network watchdog has expired, %.1f seconds, %u%% packet loss",
                        float(m_voice->m_netFrames) / 50.0F, (m_voice->m_netLost * 100U) / m_voice->m_netFrames);
                    ::ActivityLogEx(LOG_P25, false, "network watchdog has expired, %.1f seconds, %u%% packet loss",
                        float(m_voice->m_netFrames) / 50.0F, (m_voice->m_netLost * 100U) / m_voice->m_netFrames);
                }
            }
            else {
                ::LogWarning(LOG_NET, "network watchdog has expired");
                ::ActivityLogEx(LOG_P25, false, "network watchdog has expired");
            }

            m_networkWatchdog.stop();
            m_affiliations->releaseGrant(m_voice->m_netLC.getDstId(), false);

            if (m_network != nullptr)
                m_network->resetP25();

            m_netState = RS_NET_IDLE;
            m_tailOnIdle = true;

            m_voice->resetNet();
            m_data->resetReceivedBlocks();

            m_netTimeoutTimer.stop();
            m_netTimeout = false;
        }
    }

    handleDataChannelKeepAlive(ms);

    // reset states if we're in a rejected state and we're a control channel
    if (m_rfState == RS_RF_REJECTED && m_enableControl && m_dedicatedControl) {
        clearRFReject();
    }

    if (m_frameLossCnt > 0U && m_rfState == RS_RF_LISTENING)
        m_frameLossCnt = 0U;
    if (m_frameLossCnt >= m_frameLossThreshold && (m_rfState == RS_RF_AUDIO || m_rfState == RS_RF_DATA)) {
        processFrameLoss(RF_LOSS_TYPE_EXCEEDED_FRAME_THRESHOLD);
    }

    // clock data and trunking
    if (m_data != nullptr) {
        m_data->clock(ms);
    }
}

/* Updates the adj. site tables and affiliations. */

void Control::clockSiteData(uint32_t ms)
{
    if (m_enableControl) {
        // clock all the grant timers
        m_affiliations->clock(ms);
    }

    if (m_control != nullptr) {
        // do we need to network announce ourselves?
        if (!m_adjSiteUpdate.isRunning()) {
            m_control->writeAdjSSNetwork();
            m_adjSiteUpdate.start();
        }

        m_adjSiteUpdate.clock(ms);
        if (m_adjSiteUpdate.isRunning() && m_adjSiteUpdate.hasExpired()) {
            if (m_rfState == RS_RF_LISTENING && m_netState == RS_NET_IDLE) {
                m_control->writeAdjSSNetwork();
                if (m_network != nullptr) {
                    // roaming SU WUIDs never reach the network as bare IDs; home-registered roamers are announced by SUID below

                    // network announce our unit registration table if we have one
                    if (m_affiliations->unitRegSize() > 0) {
                        auto regs = m_affiliations->unitRegTable();
                        regs.erase(std::remove_if(regs.begin(), regs.end(),
                            [this](uint32_t srcId) { return m_wuidLookup->isPoolWuid(srcId); }), regs.end());
                        if (!regs.empty()) {
                            m_network->announceUnitRegUpdate(regs);
                        }
                    }

                    // network announce our affiliation table if we have one
                    if (m_affiliations->grpAffSize() > 0) {
                        auto affs = m_affiliations->grpAffTable();
                        for (auto it = affs.begin(); it != affs.end();) {
                            if (m_wuidLookup->isPoolWuid(it->first)) {
                                it = affs.erase(it);
                            }
                            else {
                                ++it;
                            }
                        }

                        if (!affs.empty()) {
                            m_network->announceAffiliationUpdate(affs);
                        }
                    }

                    // home-registered roamers are announced by SUID on a roaming link
                    if (m_network->isP25RoamingActive()) {
                        std::vector<network::roaming::SUID> suidRegs;
                        std::vector<network::roaming::SuidAnnouncement> suidAffs;
                        auto affTable = m_affiliations->grpAffTable();
                        for (uint32_t wuid : m_affiliations->unitRegTable()) {
                            lookups::P25WuidLookup::SUID suid;
                            if (!m_wuidLookup->isPoolWuid(wuid) || !m_wuidLookup->findByWuid(wuid, suid)) {
                                continue;
                            }

                            const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };
                            if (!m_roamingClient->isRoamer(roamSuid)) {
                                continue;
                            }

                            suidRegs.push_back(roamSuid);
                            auto aff = affTable.find(wuid);
                            if (aff != affTable.end()) {
                                network::roaming::SuidAnnouncement entry;
                                entry.suid = roamSuid;
                                entry.talkgroup = aff->second;
                                suidAffs.push_back(entry);
                            }
                        }

                        if (!suidRegs.empty()) {
                            m_network->announceUnitRegUpdateSUID(suidRegs);
                        }

                        if (!suidAffs.empty()) {
                            m_network->announceAffiliationUpdateSUID(suidAffs);
                        }
                    }
                }
                m_adjSiteUpdate.start();
            }
        }

        if (m_enableControl) {
            // clock adjacent site and SCCB update timers
            m_control->m_adjSiteUpdateTimer.clock(ms);
            if (m_control->m_adjSiteUpdateTimer.isRunning() && m_control->m_adjSiteUpdateTimer.hasExpired()) {
                if (m_control->m_adjSiteUpdateCnt.size() > 0) {
                    // update adjacent site data
                    for (auto &entry : m_control->m_adjSiteUpdateCnt) {
                        uint8_t siteId = entry.first;
                        uint8_t updateCnt = entry.second;
                        if (updateCnt > 0U) {
                            updateCnt--;
                        }

                        if (updateCnt == 0U) {
                            SiteData siteData = m_control->m_adjSiteTable[siteId];
                            LogWarning(LOG_NET, "P25, Adjacent Site Status Expired, no data [FAILED], sysId = $%03X, rfss = $%02X, site = $%02X, chNo = %u-%u, svcClass = $%02X",
                                siteData.sysId(), siteData.rfssId(), siteData.siteId(), siteData.channelId(), siteData.channelNo(), siteData.serviceClass());
                        }

                        entry.second = updateCnt;
                    }
                }

                if (m_control->m_sccbUpdateCnt.size() > 0) {
                    // update SCCB data
                    for (auto& entry : m_control->m_sccbUpdateCnt) {
                        uint16_t channel = entry.first;
                        uint8_t updateCnt = entry.second;
                        if (updateCnt > 0U) {
                            updateCnt--;
                        }

                        if (updateCnt == 0U) {
                            SiteData siteData = m_control->m_sccbTable[channel];
                            LogWarning(LOG_NET, "P25, Secondary Control Channel Expired, no data [FAILED], sysId = $%03X, rfss = $%02X, site = $%02X, chNo = %u-%u, svcClass = $%02X",
                                siteData.sysId(), siteData.rfssId(), siteData.siteId(), siteData.channelId(), siteData.channelNo(), siteData.serviceClass());
                        }

                        entry.second = updateCnt;
                    }
                }

                m_control->m_adjSiteUpdateTimer.setTimeout(m_control->m_adjSiteUpdateInterval);
                m_control->m_adjSiteUpdateTimer.start();
            }

            if (m_ccNotifyActiveTG) {
                if (!m_activeTGUpdate.isRunning()) {
                    m_activeTGUpdate.start();
                }

                m_activeTGUpdate.clock(ms);
                if (m_activeTGUpdate.isRunning() && m_activeTGUpdate.hasExpired()) {
                    m_activeTGUpdate.start();

                    // do we have any granted channels?
                    if (m_affiliations->getGrantedRFChCnt() > 0U) {
                        uint8_t activeCnt = m_affiliations->getGrantedRFChCnt();
                        std::unordered_map<uint32_t, uint32_t> grantTable = m_affiliations->grantTable();

                        // iterate dynamic channel grant table entries
                        json::array active = json::array();
                        for (auto entry : grantTable) {
                            uint32_t dstId = entry.first;
                            active.push_back(json::value((double)dstId));
                        }

                        std::unordered_map<uint32_t, ::lookups::VoiceChData> voiceChs = m_affiliations->rfCh()->rfChDataTable();
                        for (auto entry : voiceChs) {
                            ::lookups::VoiceChData voiceChData = entry.second;

                            // callback RPC to transmit active TG list to the voice channels
                            if (voiceChData.isValidCh() && !voiceChData.address().empty() && voiceChData.port() > 0) {
                                if (voiceChData.address() != "0.0.0.0") {
                                    json::object req = json::object();
                                    req["active"].set<json::array>(active);

                                    g_RPC->req(RPC_ACTIVE_P25_TG, req, [=](json::object& req, json::object& reply) {
                                        if (!req["status"].is<int>()) {
                                            ::LogError(LOG_P25, "failed to send active TG list to VC %s:%u, invalid RPC response", voiceChData.address().c_str(), voiceChData.port());
                                            return;
                                        }

                                        int status = req["status"].get<int>();
                                        if (status != network::NetRPC::OK) {
                                            ::LogError(LOG_P25, "failed to send active TG list to VC %s:%u", voiceChData.address().c_str(), voiceChData.port());
                                            if (req["message"].is<std::string>()) {
                                                std::string retMsg = req["message"].get<std::string>();
                                                ::LogError(LOG_P25, "RPC failed, %s", retMsg.c_str());
                                            }
                                        } 
                                        else
                                            ::LogInfoEx(LOG_P25, "VC %s:%u, active TG update, activeCnt = %u", voiceChData.address().c_str(), voiceChData.port(), activeCnt);
                                    }, voiceChData.address(), voiceChData.port());
                                }
                            }
                        }
                    } else {
                        std::unordered_map<uint32_t, ::lookups::VoiceChData> voiceChs = m_affiliations->rfCh()->rfChDataTable();
                        for (auto entry : voiceChs) {
                            ::lookups::VoiceChData voiceChData = entry.second;

                            // callback RPC to transmit active TG list to the voice channels
                            if (voiceChData.isValidCh() && !voiceChData.address().empty() && voiceChData.port() > 0) {
                                if (voiceChData.address() != "0.0.0.0") {
                                    json::object req = json::object();

                                    g_RPC->req(RPC_CLEAR_ACTIVE_P25_TG, req, [=](json::object& req, json::object& reply) {
                                        if (!req["status"].is<int>()) {
                                            ::LogError(LOG_P25, "failed to send clear active TG list to VC %s:%u, invalid RPC response", voiceChData.address().c_str(), voiceChData.port());
                                            return;
                                        }

                                        int status = req["status"].get<int>();
                                        if (status != network::NetRPC::OK) {
                                            ::LogError(LOG_P25, "failed to send clear active TG list to VC %s:%u", voiceChData.address().c_str(), voiceChData.port());
                                            if (req["message"].is<std::string>()) {
                                                std::string retMsg = req["message"].get<std::string>();
                                                ::LogError(LOG_P25, "RPC failed, %s", retMsg.c_str());
                                            }
                                        } 
                                        else
                                            ::LogInfoEx(LOG_P25, "VC %s:%u, clear active TG update", voiceChData.address().c_str(), voiceChData.port());
                                    }, voiceChData.address(), voiceChData.port());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/* Permits a TGID on a non-authoritative host. */

void Control::permittedTG(uint32_t dstId, bool dataPermit, bool telInt, uint32_t srcId, bool unitToUnit)
{
    if (m_authoritative) {
        return;
    }

    applyPermit(dstId, dataPermit, telInt, srcId, unitToUnit, nullptr);
}

/* Records the roaming SU that is the source of the permitted call on a non-authoritative host. */

void Control::permittedRoamingSource(uint32_t wuid, const network::roaming::SUID& suid, uint32_t poolStart, uint32_t poolEnd)
{
    PermitRecord permit = permitRecord();
    permittedRoamingSource(permit, wuid, suid, poolStart, poolEnd);
    storePermitRecord(permit);
}

/* Finds the home identity of a roaming SU transmitting at this site. */

bool Control::roamingSource(uint32_t wuid, network::roaming::SUID& suid) const
{
    lookups::P25WuidLookup::SUID wsuid;
    if (m_wuidLookup->findByWuid(wuid, wsuid)) {
        suid.netId = wsuid.netId;
        suid.sysId = wsuid.sysId;
        suid.unitId = wsuid.unitId;
        return true;
    }

    const PermitRecord permit = permitRecord();
    if (permit.roamWuid != 0U && wuid == permit.roamWuid) {
        suid = permit.roamSuid;
        return true;
    }

    // either party of a permitted unit-to-unit call may be a roaming SU registered at this site
    if (permit.unitToUnit && wuid != 0U) {
        for (const UnitParty* party : { &permit.srcParty, &permit.dstParty }) {
            if (party->wuid && party->address == wuid) {
                suid = party->suid;
                return true;
            }
        }
    }

    return false;
}

/* Tests whether an on-air address lies in the site's roaming WUID pool. */

bool Control::isRoamingWuid(uint32_t wuid) const
{
    return isRoamingWuid(wuid, permitRecord());
}

/* Tests whether an on-air address lies in a roaming WUID range of the system the FNE reported at the current login. */

bool Control::isFneRoamingRangeWuid(uint32_t wuid) const
{
    // ranges belong to the login they were reported on: an FNE logged into again reports its own, or none
    const uint32_t login = (m_network != nullptr) ? m_network->getLoginCount() : 0U;
    return m_wuidLookup->isSystemRangeWuid(wuid, login);
}

/* Converts the home identity of a network source to the source address this site shows on air. */

uint32_t Control::networkSourceToAir(const network::roaming::SUID& suid) const
{
    const lookups::P25WuidLookup::SUID wsuid = { suid.netId, suid.sysId, suid.unitId };
    uint32_t wuid = 0U;
    if (m_wuidLookup->findBySuid(wsuid, wuid)) {
        return wuid;
    }

    const PermitRecord permit = permitRecord();
    if (permit.roamWuid != 0U && suid == permit.roamSuid) {
        return permit.roamWuid;
    }

    if (permit.unitToUnit) {
        for (const UnitParty* party : { &permit.srcParty, &permit.dstParty }) {
            if (party->wuid && party->suid == suid) {
                return party->address;
            }
        }
    }

    // a foreign Unit ID is never placed in an on-air address field
    return 0U;
}

/* Tests traffic identities against the current voice-channel permit. */

bool Control::isPermitted(uint32_t srcId, uint32_t dstId, bool group) const
{
    if (m_authoritative) {
        return true;
    }

    const PermitRecord permit = permitRecord();
    if (permit.unitToUnit) {
        if (group) {
            return false;
        }

        // either party may talk; a party with no address here is named by 0 or by its home Unit ID
        const auto names = [](const UnitParty& party, uint32_t id) {
            return id == party.address || (party.address == 0U && id == party.suid.unitId);
        };

        return (names(permit.srcParty, srcId) && names(permit.dstParty, dstId)) ||
            (names(permit.dstParty, srcId) && names(permit.srcParty, dstId));
    }

    return dstId == permit.dstId;
}

/* Determines whether this control channel currently owns grant decisions. */

bool Control::isGrantAuthoritative() const
{
    // A disconnected delegated controller resumes the existing local path.
    return m_authoritative || m_network == nullptr || !m_network->hasGrantAuthority();
}

/* Grants a TGID on a non-authoritative host. */

void Control::grantTG(uint32_t srcId, uint32_t dstId, bool grp)
{
    if (!m_enableControl) {
        return;
    }

    if (m_verbose) {
        LogInfoEx(LOG_P25, "network TG grant demand, srcId = %u, dstId = %u", srcId, dstId);
    }

    m_control->writeRF_TSDU_Grant(srcId, dstId, 4U, grp);
}

/* Writes a call alert from this system's FNE to a unit at this site, as an operator command. */

void Control::writeRF_OperatorCallAlert(uint32_t dstId)
{
    // the abbreviated format serves only a target at its home that shares the source's home; a roaming SU is away
    //  from its home, so the extended format names it by its home identity (TIA-102.AABC-E 6.2.4)
    UnitParty target;
    if (airUnitParty(dstId, target) && !target.isPlain()) {
        m_control->writeRF_TSDU_Call_Alrt_Extended(WUID_FNE, dstId, target.suid.netId, target.suid.sysId, target.suid.unitId);
        return;
    }

    m_control->writeRF_TSDU_Call_Alrt(WUID_FNE, dstId);
}

/* Writes an extended function command from this system's FNE to a unit at this site, as an operator command. */

bool Control::writeRF_OperatorExtFunc(uint32_t func, uint32_t arg, uint32_t dstId)
{
    UnitParty target;
    if (!airUnitParty(dstId, target) || target.isPlain()) {
        m_control->writeRF_TSDU_Ext_Func(func, arg, dstId);

        // an own unit's inhibit or uninhibit is kept until the unit acknowledges it (TIA-102.AABD-B 13.3.1, 13.4.1)
        if (func == ExtendedFunctions::INHIBIT || func == ExtendedFunctions::UNINHIBIT) {
            m_suppData->ownInhibitAired(func == ExtendedFunctions::UNINHIBIT, dstId);
        }

        return true;
    }

    // only the standard radio check, inhibit and uninhibit have an extended format that names the source's system
    //  (TIA-102.AABC-E 6.2.6.2); the abbreviated format serves only a target at its home (6.2.6.1)
    if (func != ExtendedFunctions::CHECK && func != ExtendedFunctions::INHIBIT && func != ExtendedFunctions::UNINHIBIT) {
        LogWarning(LOG_P25, "P25, extended function $%04X not sent to a roaming unit, dstId = %u, suid = $%05X.$%03X.%u", func, dstId,
            target.suid.netId, target.suid.sysId, target.suid.unitId);
        return false;
    }

    // An operator's radio inhibit or uninhibit of a roamer goes to the roamer's home as supplementary data from this
    //  system's General FNE address, the home decides on it, and its delivery to this site airs the command
    //  (BACD 2.1.1.11, 2.1.1.12, 5.4); it is never aired here on its own, which would pass by the home
    if (func == ExtendedFunctions::INHIBIT || func == ExtendedFunctions::UNINHIBIT) {
        const uint8_t function = (func == ExtendedFunctions::INHIBIT) ? network::roaming::SuppDataFunction::RADIO_INHIBIT :
            network::roaming::SuppDataFunction::RADIO_UNINHIBIT;
        return m_suppData->startOperatorInhibit(function, target);
    }

    m_control->writeRF_TSDU_Ext_Func_Extended(func, arg, m_siteData.netId(), m_siteData.sysId(), dstId);
    return true;
}

/* Clears the current operating RF state back to idle. */

void Control::clearRFReject()
{
    if (m_rfState == RS_RF_REJECTED) {
        m_txQueue.clear();

        m_voice->resetRF();
        m_voice->resetNet();

        m_data->resetRF();

        if (m_network != nullptr)
            m_network->resetP25();

        m_rfState = RS_RF_LISTENING;
    }
}

/* Flag indicating whether the processor or is busy or not. */

bool Control::isBusy() const
{
    return m_rfState != RS_RF_LISTENING || m_netState != RS_NET_IDLE;
}

/* Helper to change the debug and verbose state. */

void Control::setDebugVerbose(bool debug, bool verbose)
{
    m_debug = m_voice->m_debug = m_data->m_debug = m_control->m_debug = debug;
    m_verbose = m_voice->m_verbose = m_data->m_verbose = m_control->m_verbose = verbose;
}

/* Helper to get the last transmitted destination ID. */

uint32_t Control::getLastDstId() const
{
    if (m_rfLastDstId != 0U) {
        return m_rfLastDstId;
    }

    if (m_netLastDstId != 0U) {
        return m_netLastDstId;
    }

    return 0U;
}

/* Helper to get the last transmitted source ID. */

uint32_t Control::getLastSrcId() const
{
    if (m_rfLastSrcId != 0U) {
        return m_rfLastSrcId;
    }

    if (m_netLastSrcId != 0U) {
        return m_netLastSrcId;
    }

    return 0U;
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Add data frame to the data ring buffer. */

bool Control::addFrame(const uint8_t* data, uint32_t length, bool net, bool imm)
{
    assert(data != nullptr);

    std::lock_guard<std::mutex> lock(s_queueLock);

    if (!net) {
        if (m_rfTimeoutTimer.isRunning() && m_rfTimeoutTimer.hasExpired())
            return false;
    } else {
        if (m_netTimeoutTimer.isRunning() && m_netTimeoutTimer.hasExpired())
            return false;
    }

    if (m_debug) {
        Utils::symbols("!!! *Tx P25", data + 2U, length - 2U);
    }

    uint32_t fifoSpace = m_modem->getP25Space();

    // LogDebugEx(LOG_P25, "Control::addFrame()", "fifoSpace = %u", fifoSpace);

    // is this immediate data?
    if (imm) {
        // resize immediate queue if necessary (this shouldn't really ever happen)
        uint32_t space = m_txImmQueue.freeSpace();
        if (space < (length + 2U)) {
            if (!net) {
                uint32_t queueLen = m_txImmQueue.length();
                m_txImmQueue.resize(queueLen + P25_LDU_FRAME_LENGTH_BYTES);
                LogError(LOG_P25, "overflow in the P25 queue while writing imm data; queue free is %u, needed %u; resized was %u is %u, fifoSpace = %u", space, length, queueLen, m_txImmQueue.length(), fifoSpace);
                return false;
            }
            else {
                LogError(LOG_P25, "overflow in the P25 queue while writing imm network data; queue free is %u, needed %u, fifoSpace = %u", space, length, fifoSpace);
                return false;
            }
        }

        uint8_t lenBuffer[2U];
        if (length > 255U)
            lenBuffer[0U] = (length >> 8U) & 0xFFU;
        else
            lenBuffer[0U] = 0x00U;
        lenBuffer[1U] = length & 0xFFU;

        return m_txImmQueue.addData(lenBuffer, 2U) && m_txImmQueue.addData(data, length);
    }

    // resize queue if necessary (this shouldn't really ever happen)
    uint32_t space = m_txQueue.freeSpace();
    if (space < (length + 2U)) {
        if (!net) {
            uint32_t queueLen = m_txQueue.length();
            m_txQueue.resize(queueLen + P25_LDU_FRAME_LENGTH_BYTES);
            LogError(LOG_P25, "overflow in the P25 queue while writing data; queue free is %u, needed %u; resized was %u is %u, fifoSpace = %u", space, length, queueLen, m_txQueue.length(), fifoSpace);
            return false;
        }
        else {
            LogError(LOG_P25, "overflow in the P25 queue while writing network data; queue free is %u, needed %u, fifoSpace = %u", space, length, fifoSpace);
            return false;
        }
    }

    uint8_t lenBuffer[2U];
    if (length > 255U)
        lenBuffer[0U] = (length >> 8U) & 0xFFU;
    else
        lenBuffer[0U] = 0x00U;
    lenBuffer[1U] = length & 0xFFU;

    return m_txQueue.addData(lenBuffer, 2U) && m_txQueue.addData(data, length);
}

/* Process a data frames from the network. */

void Control::processNetwork()
{
    uint32_t length = 0U;
    bool ret = false;
    UInt8Array buffer = m_network->readP25(ret, length);
    if (!ret)
        return;
    if (length == 0U)
        return;
    if (buffer == nullptr) {
        m_network->resetP25();
        return;
    }

    // a grant denial for a group homed in another system may name this host's RF talker, whose transmission it stops
    const uint8_t denialFlags = network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL | network::NET_CTRL_DST_SUID;
    const uint8_t controlByte = networkControlByte(buffer[14U]);
    const bool groupDenial = length > 22U && buffer[22U] == DUID::TDU && buffer[4U] == LCO::GROUP &&
        (controlByte & (denialFlags | network::NET_CTRL_U2U)) == denialFlags;

    if (m_netState != RS_NET_DATA) {
        // don't process network frames if the RF modem isn't in a listening state
        if (m_rfState != RS_RF_LISTENING && m_netState == RS_NET_IDLE && !groupDenial) {
            m_networkWatchdog.start();
            return;
        }
    }

    bool grantDemand = (buffer[14U] & network::NET_CTRL_GRANT_DEMAND) == network::NET_CTRL_GRANT_DEMAND;
    bool grantDenial = (buffer[14U] & network::NET_CTRL_GRANT_DENIAL) == network::NET_CTRL_GRANT_DENIAL;
    bool grantEncrypt = (buffer[14U] & network::NET_CTRL_GRANT_ENCRYPT) == network::NET_CTRL_GRANT_ENCRYPT;
    bool unitToUnit = (buffer[14U] & network::NET_CTRL_U2U) == network::NET_CTRL_U2U;
    bool inbound = (buffer[14U] & network::NET_CTRL_ISP) == network::NET_CTRL_ISP;

    // process network message header
    DUID::E duid = (DUID::E)buffer[22U];
    uint8_t MFId = buffer[15U];

    // process raw P25 data bytes
    UInt8Array data;
    uint8_t frameLength = buffer[23U];

    if (!m_network->validateP25FrameLength(frameLength, length, duid)) {
        m_network->resetP25();
        return;
    }

    if (duid == DUID::PDU) {
        frameLength = length;
        data = std::unique_ptr<uint8_t[]>(new uint8_t[length]);
        ::memset(data.get(), 0x00U, length);
        ::memcpy(data.get(), buffer.get(), length);
    }
    else {
        if (frameLength <= 24) {
            data = std::unique_ptr<uint8_t[]>(new uint8_t[frameLength]);
            ::memset(data.get(), 0x00U, frameLength);
        }
        else {
            data = std::unique_ptr<uint8_t[]>(new uint8_t[frameLength]);
            ::memset(data.get(), 0x00U, frameLength);
            ::memcpy(data.get(), buffer.get() + 24U, frameLength);
        }
    }

    // is this a PDU?
    if (duid == DUID::PDU) {
        if (m_controlOnly) {
            if (m_debug) {
                LogDebug(LOG_NET, "CC only mode, ignoring PDU from network");
            }

            return;
        }

        m_networkWatchdog.start();

        uint32_t blockLength = GET_UINT24(buffer, 8U);
        uint8_t totalBlocks = data[20U] + 1U;
        uint8_t currentBlock = buffer[21U];

        if (m_debug) {
            LogDebug(LOG_NET, "P25, duid = $%02X, MFId = $%02X, blockLength = %u, len = %u", duid, MFId, blockLength, length);
        }

        if (!m_dedicatedControl)
            m_data->processNetwork(data.get(), frameLength, currentBlock, blockLength, totalBlocks);

        return;
    }

    // handle LDU, TDU or TSDU frame
    uint8_t lco = buffer[4U];

    uint32_t srcId = GET_UINT24(buffer, 5U);
    uint32_t dstId = GET_UINT24(buffer, 8U);

    uint32_t sysId = (buffer[11U] << 8) | (buffer[12U] << 0);
    uint32_t netId = GET_UINT24(buffer, 16U);

    uint8_t lsd1 = buffer[20U];
    uint8_t lsd2 = buffer[21U];

    FrameType::E frameType = FrameType::DATA_UNIT;

    // a roaming source is named by its home identity; show the address this site uses for it on air
    m_netSourceRoaming = false;
    if ((controlByte & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID) {
        network::roaming::SUID suid;
        suid.netId = netId;
        suid.sysId = sysId;
        suid.unitId = srcId;
        if (!suid.valid()) {
            LogWarning(LOG_NET, "P25, network traffic from out-of-range SUID $%05X.$%03X.$%06X, dropped", netId, sysId, srcId);
            return;
        }

        m_netSourceRoaming = true;
        m_netSourceSuid = suid;
        srcId = networkSourceToAir(suid);
    }

    // a group named by its home identity (a group homed in another system) is aired on the talkgroup this site serves
    //  it on, and only while this site serves it; group voice and its grant and denial blocks carry the group LCO, and
    //  the inbound emergency alarm block the FNE shows from another system always names a group
    m_netDstGroup = false;
    m_netDstGroupSgid = network::roaming::SGID();
    const bool groupLco = lco == LCO::GROUP || (duid == DUID::TSDU && inbound && lco == TSBKO::ISP_EMERG_ALRM_REQ);
    const bool dstSuidGroup = (controlByte & network::NET_CTRL_DST_SUID) == network::NET_CTRL_DST_SUID && !unitToUnit &&
        groupLco && (duid != DUID::TSDU || MFId == MFG_STANDARD);
    if (dstSuidGroup) {
        network::roaming::SGID sgid;
        sgid.netId = netId;
        sgid.sysId = sysId;
        sgid.groupId = dstId;

        uint32_t wgid = 0U;
        if (!roamingGroupHeld(sgid, wgid)) {
            if (m_debug) {
                LogDebug(LOG_NET, "P25, network traffic to group $%05X.$%03X.$%04X, not served at this site, ignored", netId, sysId, dstId);
            }
            return;
        }

        m_netDstGroup = true;
        m_netDstGroupSgid = sgid;
        dstId = wgid;

        // a talker of a third system is Unit ID 0 unflagged, named in full by the talker SUID field when the master
        //  carries it; it is then a source named by its home identity like a flagged one, shown by the address it has
        //  here (its WUID, or 0)
        network::roaming::SUID talker;
        if (!m_netSourceRoaming && srcId == 0U && m_network->isP25TalkerSuidActive() &&
            network::BaseNetwork::readP25TalkerSuid(buffer.get(), length, talker) &&
            (talker.netId != sgid.netId || talker.sysId != sgid.sysId) &&
            (talker.netId != lc::LC::getSiteData().netId() || talker.sysId != lc::LC::getSiteData().sysId())) {
            m_netSourceRoaming = true;
            m_netSourceSuid = talker;
            srcId = networkSourceToAir(talker);
            netId = talker.netId;
            sysId = talker.sysId;
        }

        // the header system names the group's home; an unflagged source is a unit of this system, or 0 for a talker
        //  of a third system the master did not name
        if (!m_netSourceRoaming) {
            netId = lc::LC::getSiteData().netId();
            sysId = lc::LC::getSiteData().sysId();
        }
    }

    // a unit destination named by its home identity is shown by the address it has here; 0 when it has none
    m_netDstRoaming = false;
    if (!dstSuidGroup && (controlByte & network::NET_CTRL_DST_SUID) == network::NET_CTRL_DST_SUID) {
        network::roaming::SUID suid;
        suid.netId = netId;
        suid.sysId = sysId;
        suid.unitId = dstId;
        if (!suid.valid()) {
            LogWarning(LOG_NET, "P25, network traffic to out-of-range SUID $%05X.$%03X.$%06X, dropped", netId, sysId, dstId);
            return;
        }

        m_netDstRoaming = true;
        m_netDstSuid = suid;

        UnitParty party;
        dstId = homeUnitParty(suid, party) ? party.address : 0U;

        // the header system names the destination's home; an unflagged source is a unit of this system
        if (!m_netSourceRoaming) {
            netId = lc::LC::getSiteData().netId();
            sysId = lc::LC::getSiteData().sysId();
        }

        // trunking blocks are judged by the control signaling; other traffic for a unit not at this site is not aired
        if (dstId == 0U && duid != DUID::TSDU) {
            if (m_debug) {
                LogDebug(LOG_NET, "P25, network traffic to $%05X.$%03X.$%06X, SU not at this site, dropped", suid.netId, suid.sysId, suid.unitId);
            }
            return;
        }
    }

    // on a voice channel, an unflagged destination of a permitted unit-to-unit call may be a unit of another system:
    //  when the talker of yet another system is flagged, the FNE names the listener by its bare home Unit ID
    if (!m_authoritative && !m_netDstRoaming && m_netSourceRoaming) {
        const PermitRecord permit = permitRecord();
        if (permit.unitToUnit) {
            for (const UnitParty* party : { &permit.srcParty, &permit.dstParty }) {
                if (party->foreign && party->address != 0U && party->suid.unitId == dstId) {
                    m_netDstRoaming = true;
                    m_netDstSuid = party->suid;
                    dstId = party->address;
                    break;
                }
            }
        }
    }

    // a host carrying its own control channel has no permit; the call it granted itself with the flagged talker
    //  names the listener the same way (a unit-to-unit terminator carries no unit-to-unit flag)
    if (m_authoritative && !m_netDstRoaming && m_netSourceRoaming && !m_netDstGroup &&
        (unitToUnit || duid == DUID::TDU || duid == DUID::TDULC)) {
        UnitParty listener;
        if (m_unitCall->grantedListener(m_netSourceSuid, dstId, listener)) {
            m_netDstRoaming = true;
            m_netDstSuid = listener.suid;
            dstId = listener.address;
        }
    }

    // if the netId or sysId is missing; default to our netId and sysId
    if (netId == 0U) {
        netId = lc::LC::getSiteData().netId();
    }

    if (sysId == 0U) {
        sysId = lc::LC::getSiteData().sysId();
    }

    if (m_debug) {
        LogDebug(LOG_NET, "P25, duid = $%02X, lco = $%02X, MFId = $%02X, srcId = %u, dstId = %u, len = %u", duid, lco, MFId, srcId, dstId, length);
    }

    lc::LC control;
    data::LowSpeedData lsd;

    // is this a LDU1, is this the first of a call?
    if (duid == DUID::LDU1) {
        frameType = (FrameType::E)buffer[180U];

        if (m_debug) {
            LogDebug(LOG_NET, "P25, frameType = $%02X", frameType);
        }

        if (frameType == FrameType::HDU_VALID) {
            uint8_t algId = buffer[181U];
            uint32_t kid = (buffer[182U] << 8) | (buffer[183U] << 0);

            // copy MI data
            uint8_t mi[MI_LENGTH_BYTES];
            ::memset(mi, 0x00U, MI_LENGTH_BYTES);

            for (uint8_t i = 0; i < MI_LENGTH_BYTES; i++) {
                mi[i] = buffer[184U + i];
            }

            if (m_debug) {
                LogDebug(LOG_NET, "P25, HDU algId = $%02X, kId = $%02X", algId, kid);
                Utils::dump(1U, "P25, HDU Network MI", mi, MI_LENGTH_BYTES);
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

    // the network U2U flag marks a unit-to-unit call on every frame, including late entry without a private LC
    control.setGroup(!unitToUnit);

    control.setNetId(netId);
    control.setSysId(sysId);

    if (m_network != nullptr && m_network->disallowUnitToUnit()) {
        const bool privateCall = lco == LCO::PRIVATE || lco == LCO::PRIVATE_EXT;
        const bool voiceFrame = duid == DUID::HDU || duid == DUID::LDU1 || duid == DUID::LDU2;
        const bool callEnd = duid == DUID::TDU || duid == DUID::TDULC;

        // continuation frames such as LDU2 do not carry a voice-user LCO, so
        // retain rejection state until call end or a fresh group call header
        if (m_netRejectedU2UStream) {
            const bool newGroupCall = (duid == DUID::HDU || duid == DUID::LDU1) && !privateCall && !unitToUnit;
            if (newGroupCall) {
                m_netRejectedU2UStream = false;
            }
            else if (voiceFrame || callEnd) {
                if (callEnd)
                    m_netRejectedU2UStream = false;
                return;
            }
        }

        // reject network unit-to-unit calls if either a private call or unit-to-unit call is detected
        if (privateCall || unitToUnit) {
            if (voiceFrame) {
                m_netRejectedU2UStream = true;
                m_network->resetP25();
            }

            LogWarning(LOG_NET, "P25, rejecting network unit-to-unit call stream, lco = $%02X, srcId = %u, dstId = %u",
                lco, srcId, dstId);
            return;
        }
    }

    lsd.setLSD1(lsd1);
    lsd.setLSD2(lsd2);

    if (m_debug) {
        Utils::dump(2U, "* !!! P25 Network Frame", data.get(), frameLength);
    }

    // forward onto the specific processor for final processing and delivery
    switch (duid) {
        case DUID::HDU:
        case DUID::LDU1:
        case DUID::VSELP1:
        case DUID::VSELP2:
        case DUID::LDU2:
            if (m_controlOnly) {
                if (m_debug) {
                    LogDebug(LOG_NET, "CC only mode, ignoring HDU/LDU from network");
                }
                break;
            }

            m_networkWatchdog.start();

            // the FNE sends no grant for a talk spurt of a group homed in another system; a dedicated control channel
            //  grants a voice channel to it as to network traffic
            if (m_netDstGroup && duid == DUID::LDU1 && m_enableControl && m_dedicatedControl) {
                const bool encrypted = frameType == FrameType::HDU_VALID && control.getAlgId() != ALGO_UNENCRYPT;
                m_groupCall->processInboundVoice(srcId, dstId, m_netDstGroupSgid, encrypted ? LC_SVC_OPT_ENCRYPTION : 0x00U);
            }

            m_voice->processNetwork(data.get(), frameLength, control, lsd, duid, frameType);
            break;

        case DUID::TDU:
        case DUID::TDULC:
            // a grant denial for a group homed in another system ends the talker's request and stops the talker here
            if (m_netDstGroup && duid == DUID::TDU && grantDemand && grantDenial) {
                // header byte 13 carries the group home's deny reason (0 when there is none)
                m_groupCall->processDenied(srcId, dstId, buffer[13U]);
                return;
            }

            // is this an TDU with a grant demand?
            if (duid == DUID::TDU && m_enableControl && grantDemand) {
                // if we're non-dedicated control, and if we're not in a listening or idle state, ignore any grant
                // demands
                if (!m_dedicatedControl && (m_rfState != RS_RF_LISTENING || m_netState != RS_NET_IDLE)) {
                    return;
                }

                // if we're non-dedicated control, and if either of the talkgroup hang timers are running, ignore the grant demand
                if (!m_dedicatedControl) {
                    if (m_rfTGHang.isRunning() && !m_rfTGHang.hasExpired()) {
                        return;
                    }

                    if (m_netTGHang.isRunning() && !m_netTGHang.hasExpired()) {
                        return;
                    }
                }

                // validate source RID; a roaming source is authorized by its home system
                if (!m_netSourceRoaming && !acl::AccessControl::validateSrcId(srcId)) {
                    return;
                }

                // a telephone interconnect grant demand targets the subscriber unit in dstId
                bool telInt = (lco == LCO::TEL_INT_VCH_USER) && control.isStandardMFId();
                if (telInt) {
                    if (!m_control->m_telephoneInterconnect) {
                        return;
                    }

                    // validate the target RID
                    if (!acl::AccessControl::validateSrcId(dstId)) {
                        return;
                    }
                }
                else {
                    // validate the target ID, if the target is a talkgroup
                    if (!acl::AccessControl::validateTGId(dstId)) {
                        return;
                    }
                }

                if (grantEncrypt)
                    control.setEncrypted(true); // make sure encrypted flag is set

                uint8_t serviceOptions = (control.getEmergency() ? 0x80U : 0x00U) +     // Emergency Flag
                    (control.getEncrypted() ? 0x40U : 0x00U) +                          // Encrypted Flag
                    (control.getPriority() & 0x07U);                                    // Priority

                if (m_verbose && !m_hideRemoteGrantLog) {
                    LogInfoEx(LOG_NET, P25_TSDU_STR " remote grant demand, srcId = %u, dstId = %u, unitToUnit = %u, telInt = %u, encrypted = %u", srcId, dstId, unitToUnit, telInt, grantEncrypt);
                }

                // are we denying the grant?
                if (grantDenial) {
                    if (telInt) {
                        // the telephone interconnect gateway could not complete the call for the unit
                        m_control->writeRF_TSDU_Deny(dstId, WUID_FNE, ReasonCode::DENY_TGT_UNIT_REFUSED, TSBKO::IOSP_TELE_INT_DIAL);
                    }
                    else {
                        m_control->writeRF_TSDU_Deny(srcId, dstId, ReasonCode::DENY_PTT_COLLIDE, (!unitToUnit) ? TSBKO::IOSP_GRP_VCH : TSBKO::IOSP_UU_VCH);
                    }
                    return;
                }

                if (!m_affiliations->isGranted(dstId)) {
                    // perform grant response logic
                    if (m_control->writeRF_TSDU_Grant(srcId, dstId, serviceOptions, !unitToUnit && !telInt, true, false, 0U, telInt)) {
                        m_netLastSrcId = srcId;
                        m_netLastDstId = dstId;
                    }
                }
                else if (telInt) {
                    // repeated telephone interconnect grant demands keep the call's grant alive
                    m_affiliations->touchGrant(dstId);
                }

                return;
            }

            // telephone interconnect grants are held for the whole call and only released by the TDULC that ends it
            if (m_enableControl && m_dedicatedControl && m_control->m_telIntGrants.find(dstId) != m_control->m_telIntGrants.end()) {
                if (duid == DUID::TDULC) {
                    if (m_verbose) {
                        LogInfoEx(LOG_NET, P25_TDULC_STR ", telephone interconnect call end, srcId = %u, dstId = %u", srcId, dstId);
                    }

                    m_affiliations->releaseGrant(dstId, false);
                }
            }
            // if we're a control channel and this is a TDU trying to terminate a call release the channel
            else if (duid == DUID::TDU && m_enableControl && m_dedicatedControl && m_explicitTDUGrantRelease) {
                if (srcId == 0U && dstId == 0U) {
                    LogError(LOG_NET, "P25, invalid call, srcId = %u, dstId = %u", srcId, dstId);
                    return;
                }

                if (m_affiliations->isGranted(dstId)) {
                    // validate source RID
                    if (!acl::AccessControl::validateSrcId(srcId)) {
                        return;
                    }

                    // validate the target ID, if the target is a talkgroup
                    if (!acl::AccessControl::validateTGId(dstId)) {
                        return;
                    }

                    if (m_verbose) {
                        LogInfoEx(LOG_NET, P25_TDU_STR ", srcId = %u", srcId);
                    }

                    releaseTerminatedGrant(dstId);
                }
            }

            m_voice->processNetwork(data.get(), frameLength, control, lsd, duid, frameType);
            break;

        case DUID::TSDU:
            m_control->processNetwork(data.get(), frameLength, control, lsd, duid, inbound);
            break;

        default:
            break;
        }
}

/* Updates the roaming clients and the unit call, group call and supplementary data controls. */

void Control::clockRoaming(uint32_t ms)
{
    // roaming Serving Registration timeouts, RetryTime, refresh and Forced-query timers
    if (m_allowRoaming) {
        m_roamingClient->clock(ms);
    }

    // group affiliation answers, refresh, re-report after the FNE link returns, and local affiliation checks
    m_roamingGroupClient->clock(ms);

    // unit call control setup, answer, voice channel wait and confirm timers
    m_unitCall->clock(ms);

    // answer timers of group grant requests on groups homed in other systems
    m_groupCall->clock(ms);

    // supplementary data request, delivery and repeat timers
    m_suppData->clock(ms);
}

/* Helper to process loss of frame stream from modem. */

void Control::processFrameLoss(RPT_RF_LOSS_TYPE type)
{
    // resolve the type of RF frame loss into a human-readable string
    std::string typeStr;
    switch (type) {
    case RF_LOSS_TYPE_EXCEEDED_FRAME_THRESHOLD:
        typeStr = "exceeded frame loss threshold";
        break;
    case RF_LOSS_TYPE_LOSS_WATCHDOG:
        typeStr = "loss watchdog timeout";
        break;
    case RF_LOSS_TYPE_IN_CALL_CONTROL:
        typeStr = "in-call control request";
        break;
    case RF_LOSS_TYPE_TG_HANG_NOT_LISTENING:
        typeStr = "TG hang RF not listening";
        break;
    default:
        typeStr = "no loss type set BUGBUG";
        break;
    }

    if (m_rfState == RS_RF_AUDIO) {
        if (m_rssi != 0U) {
            ::ActivityLogEx(LOG_P25, true, "transmission lost, %s, %.1f seconds, BER: %.1f%%, RSSI: -%u/-%u/-%u dBm, loss count: %u",
                typeStr.c_str(), float(m_voice->m_rfFrames) / 5.56F, float(m_voice->m_rfErrs * 100U) / float(m_voice->m_rfBits), m_minRSSI, m_maxRSSI, m_aveRSSI / m_rssiCount, m_frameLossCnt);
        }
        else {
            ::ActivityLogEx(LOG_P25, true, "transmission lost, %s, %.1f seconds, BER: %.1f%%, loss count: %u",
                typeStr.c_str(), float(m_voice->m_rfFrames) / 5.56F, float(m_voice->m_rfErrs * 100U) / float(m_voice->m_rfBits), m_frameLossCnt);
        }

        LogInfoEx(LOG_RF, P25_TDU_STR ", transmission lost, %s, total frames: %d, bits: %d, undecodable LC: %d, errors: %d, BER: %.4f%%", 
            typeStr.c_str(), m_voice->m_rfFrames, m_voice->m_rfBits, m_voice->m_rfUndecodableLC, m_voice->m_rfErrs, float(m_voice->m_rfErrs * 100U) / float(m_voice->m_rfBits));

        m_affiliations->releaseGrant(m_voice->m_rfLC.getDstId(), false);
        m_control->writeNet_TSDU_Call_Term(m_voice->m_rfLC.getSrcId(), m_voice->m_rfLC.getDstId());

        writeRF_TDU(false);
        m_voice->m_lastDUID = DUID::TDU;
        m_voice->writeNet_TDU();

        // the control channel withdraws a voice channel's permit when its grant is released, and the permit may be
        //  the voice channel's only record of how the network names the call: release only once the terminator
        //  is named
        if (!m_enableControl) {
            notifyCC_ReleaseGrant(m_voice->m_rfLC.getDstId());
        }

        m_rfState = RS_RF_LISTENING;
        m_rfLastDstId = 0U;
        m_rfLastSrcId = 0U;
        m_rfTGHang.stop();
        m_rfLossWatchdog.stop();

        m_rfVoiceCallTermTimeout.stop();
        m_rfCallTermSrcId = 0U;
        m_rfCallTermDstId = 0U;
        m_rfCallTermSrcRoaming = false;
        m_rfCallTermSrcUnnamed = false;
        m_rfCallTermForeignGroup = false;

        m_tailOnIdle = true;

        m_rfTimeoutTimer.stop();
        m_rfTimeout = false;
        m_txQueue.clear();

        if (m_network != nullptr)
            m_network->resetP25();
    }

    if (m_rfState == RS_RF_DATA) {
        m_rfState = RS_RF_LISTENING;
        m_rfLastDstId = 0U;
        m_rfLastSrcId = 0U;
        m_rfTGHang.stop();
        m_rfLossWatchdog.stop();

        m_tailOnIdle = true;

        m_data->resetRF();

        m_rfTimeoutTimer.stop();
        m_rfTimeout = false;
        m_txQueue.clear();
    }

    m_voice->resetRF();
    m_data->resetRF();

    // if voice on control; and CC is halted restart CC
    if (m_voiceOnControl && m_ccHalted) {
        m_ccHalted = false;
        writeRF_ControlData();
    }
}

/* Helper to keep the outbound keyed on an idle, SNDCP-permitted data channel. */

void Control::handleDataChannelKeepAlive(uint32_t ms)
{
    // never key a data channel without SNDCP support, regardless of the caller
    if (!m_sndcpSupport)
        return;

    // the permit hold runs for as long as a data permit is held
    if (!m_dataChPermitHold.isRunning())
        return;

    m_dataChPermitHold.clock(ms);
    if (m_dataChPermitHold.hasExpired()) {
        // a lost unpermit must not leave the transmitter keyed indefinitely
        LogWarning(LOG_P25, "data channel permit hold expired without a control channel release, dstId = %u", m_permittedDstId);

        m_dataChPermitHold.stop();
        m_dataChKeepAlive.stop();
        return;
    }

    // once the SU transmits on this grant it no longer needs outbound frame sync, so
    // the keep-alive ends for the rest of the grant
    if (m_rfState != RS_RF_LISTENING) {
        if (m_dataChKeepAlive.isRunning() && m_debug) {
            LogDebugEx(LOG_P25, "Control::handleDataChannelKeepAlive()", "SU transmitting, data channel keep-alive ended, dstId = %u", m_permittedDstId);
        }

        m_dataChKeepAlive.stop();
        return;
    }

    m_dataChKeepAlive.clock(ms);
    if (!m_dataChKeepAlive.isRunning() || !m_dataChKeepAlive.hasExpired())
        return;

    m_dataChKeepAlive.start();

    // only fill otherwise idle air time; network traffic in progress, and any frame
    // already queued (including PDU responses), keep the carrier up
    if (m_netState != RS_NET_IDLE)
        return;
    if (peekFrameLength() != 0U)
        return;

    // a PDU held by the native-modem pacing guard must not queue behind keep-alive
    // TDUs, and filling the guard would keep the transmitter keyed when the SU answers
    if (m_data->isRFPDUPaced())
        return;

    // a TDU carries frame sync and all-idle status symbols, advertising the
    // inbound channel as free to the SU waiting to send its packet
    writeRF_TDU(true);
}

/* Helper to process an In-Call Control message. */

void Control::processInCallCtrl(network::NET_ICC::ENUM command, uint32_t dstId)
{
    switch (command) {
    case network::NET_ICC::REJECT_TRAFFIC:
        {
            if (m_rfState == RS_RF_AUDIO && m_voice->m_rfLC.getDstId() == dstId) {
                LogWarning(LOG_P25, "network requested in-call traffic reject, dstId = %u", dstId);
                if (m_affiliations->isGranted(dstId)) {
                    uint32_t srcId = m_affiliations->getGrantedSrcId(dstId);

                    m_affiliations->releaseGrant(dstId, false);
                    m_control->writeNet_TSDU_Call_Term(srcId, dstId);

                    m_voice->m_rfLC.setSrcId(srcId);
                    m_voice->m_rfLC.setDstId(dstId);
                }

                // the control channel is told of the release by the frame loss path, once the network terminator is
                //  named: it withdraws a voice channel's permit on the release, and the permit may be the only record
                //  of how the network names the call
                processFrameLoss(RF_LOSS_TYPE_IN_CALL_CONTROL);

                m_rfLastDstId = 0U;
                m_rfLastSrcId = 0U;
                m_rfTGHang.stop();
                m_rfState = RS_RF_REJECTED;
            }
        }
        break;

    default:
        break;
    }
}

/* Helper to release a grant the network made, naming its source as the network granted it. */

void Control::writeNetworkGrantRelease(uint32_t srcId, uint32_t dstId, uint8_t slot, bool unitToUnit)
{
    if (m_network == nullptr) {
        return;
    }

    // the network holds a group grant for a roaming SU under its home identity; a pool WUID never leaves the site
    //  (unit-to-unit calls with roaming parties are released by unit call control)
    network::roaming::SUID suid;
    if (!unitToUnit && roamingSource(srcId, suid)) {
        m_network->writeGrantRelease(modem::DVM_STATE::STATE_P25, suid.unitId, dstId, slot, false, false,
            suid.netId, suid.sysId);
    }
    else if (unitToUnit || !isRoamingWuid(srcId)) {
        m_network->writeGrantRelease(modem::DVM_STATE::STATE_P25, srcId, dstId, slot, unitToUnit);
    }
}

/* Helper to send a REST API request to the CC to release a channel grant at the end of a call. */

void Control::notifyCC_ReleaseGrant(uint32_t dstId)
{
    if (m_controlChData.address().empty()) {
        return;
    }

    if (m_controlChData.port() == 0) {
        return;
    }

    if (!m_notifyCC) {
        return;
    }

    dstId = voiceChannelGrantKey(dstId);

    if (m_verbose) {
        LogInfoEx(LOG_P25, "CC %s:%u, notifying CC of call termination, dstId = %u", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
    }

    // callback REST API to release the granted TG on the specified control channel
    json::object req = json::object();
    req["dstId"].set<uint32_t>(dstId);

    g_RPC->req(RPC_RELEASE_P25_TG, req, [=](json::object& req, json::object& reply) {
        if (!req["status"].is<int>()) {
            ::LogError(LOG_P25, "failed to notify the CC %s:%u of the release of, dstId = %u, invalid RPC response", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
            return;
        }

        int status = req["status"].get<int>();
        if (status != network::NetRPC::OK) {
            ::LogError(LOG_P25, "failed to notify the CC %s:%u of the release of, dstId = %u", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
            if (req["message"].is<std::string>()) {
                std::string retMsg = req["message"].get<std::string>();
                ::LogError(LOG_P25, "RPC failed, %s", retMsg.c_str());
            }
        } 
        else
            ::LogInfoEx(LOG_P25, "CC %s:%u, released grant, dstId = %u", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
    }, m_controlChData.address(), m_controlChData.port());

    m_rfLastDstId = 0U;
    m_rfLastSrcId = 0U;
    m_netLastDstId = 0U;
    m_netLastSrcId = 0U;
}

/* Helper to send a REST API request to the CC to "touch" a channel grant to refresh grant timers. */

void Control::notifyCC_TouchGrant(uint32_t dstId)
{
    if (m_controlChData.address().empty()) {
        return;
    }

    if (m_controlChData.port() == 0) {
        return;
    }

    if (!m_notifyCC) {
        return;
    }

    dstId = voiceChannelGrantKey(dstId);

    // callback REST API to touch the granted TG on the specified control channel
    json::object req = json::object();
    req["dstId"].set<uint32_t>(dstId);

    g_RPC->req(RPC_TOUCH_P25_TG, req, [=](json::object& req, json::object& reply) {
        if (!req["status"].is<int>()) {
            ::LogError(LOG_P25, "failed to notify the CC %s:%u of the touch of, dstId = %u, invalid RPC response", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
            return;
        }

        int status = req["status"].get<int>();
        if (status != network::NetRPC::OK) {
            ::LogError(LOG_P25, "failed to notify the CC %s:%u of the touch of, dstId = %u", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
            if (req["message"].is<std::string>()) {
                std::string retMsg = req["message"].get<std::string>();
                ::LogError(LOG_P25, "RPC failed, %s", retMsg.c_str());
            }
        }
        else
            ::LogInfoEx(LOG_P25, "CC %s:%u, touched grant, dstId = %u", m_controlChData.address().c_str(), m_controlChData.port(), dstId);
    }, m_controlChData.address(), m_controlChData.port());
}

/* Helper to name the grant the control channel holds for this voice channel's call. */

uint32_t Control::voiceChannelGrantKey(uint32_t dstId) const
{
    const PermitRecord permit = permitRecord();
    if (!permit.unitToUnit || permit.dstId == 0U || dstId == permit.dstId ||
        (permit.srcParty.isPlain() && permit.dstParty.isPlain())) {
        return dstId;
    }

    // either party may be the voice's destination; a party with no address here is addressed as 0 or by its home
    //  Unit ID, as isPermitted() accepts it
    for (const UnitParty* party : { &permit.srcParty, &permit.dstParty }) {
        if (dstId == party->address || (party->address == 0U && dstId == party->suid.unitId)) {
            return permit.dstId;
        }
    }

    return dstId;
}

/* Helper to write control channel frame data. */

bool Control::writeRF_ControlData()
{
    if (!m_enableControl)
        return false;

    if (m_ccFrameCnt == 254U) {
        m_ccFrameCnt = 0U;
    }

    // don't add any frames if the queue is full
    uint8_t len = (P25_TSDU_TRIPLE_FRAME_LENGTH_BYTES * 2U) + 2U;
    uint32_t space = m_txQueue.freeSpace();
    if (space < (len + 1U)) {
        return false;
    }

    const uint8_t maxSeq = 9U;
    if (m_ccSeq == maxSeq) {
        m_ccSeq = 0U;
    }

    if (!m_dedicatedControl || m_voiceOnControl) {
        if (m_netState != RS_NET_IDLE && m_rfState != RS_RF_LISTENING) {
            return false;
        }
    }

    m_control->writeRF_ControlData(m_ccFrameCnt, m_ccSeq, true);

    m_ccSeq++;
    if (m_ccSeq == maxSeq) {
        m_ccFrameCnt++;
    }

    return true;
}

/* Helper to write end of control channel frame data. */

bool Control::writeRF_ControlEnd()
{
    if (!m_enableControl)
        return false;

    m_txQueue.clear();
    m_ccPacketInterval.stop();
    m_adjSiteUpdate.stop();

    if (m_netState == RS_NET_IDLE && m_rfState == RS_RF_LISTENING) {
        for (uint32_t i = 0; i < TSBK_PCH_CCH_CNT; i++) {
            m_control->queueRF_TSBK_Ctrl(TSBKO::OSP_MOT_PSH_CCH);
        }

        writeRF_Nulls();
        return true;
    }

    return false;
}

/* Helper to write data nulls. */

void Control::writeRF_Nulls()
{
    const uint8_t NULLS_LENGTH_BYTES = 25U;

    // write null bits (0x00)
    uint8_t data[NULLS_LENGTH_BYTES + 2U];
    ::memset(data + 2U, 0x00U, NULLS_LENGTH_BYTES);

    data[0U] = modem::TAG_EOT;
    data[1U] = 0x00U;

    addFrame(data, NULLS_LENGTH_BYTES + 2U);
}

/* Helper to write TDU preamble packet burst. */

void Control::writeRF_Preamble(uint32_t preambleCount, bool force)
{
    if (!m_duplex && !force)
        return;

    if (m_isModemDFSI)
        return;

    if (preambleCount == 0) {
        preambleCount = m_tduPreambleCount;
    }

    if (!force) {
        if (m_modem->hasTX() || m_tduPreambleCount == 0U) {
            return;
        }

        if (m_ccRunning) {
            return;
        }
    }

    if (m_tduPreambleCount > MAX_PREAMBLE_TDU_CNT) {
        LogWarning(LOG_P25, "oversized TDU preamble count, reducing to maximum %u", MAX_PREAMBLE_TDU_CNT);
        preambleCount = m_tduPreambleCount = MAX_PREAMBLE_TDU_CNT;
    }

    // write TDUs if requested
    for (uint8_t i = 0U; i < preambleCount; i++) {
        writeRF_TDU(true);
    }
}

/* Helper to write a P25 TDU packet. */

void Control::writeRF_TDU(bool noNetwork, bool imm)
{
    uint8_t data[P25_TDU_FRAME_LENGTH_BYTES + 2U];
    ::memset(data + 2U, 0x00U, P25_TDU_FRAME_LENGTH_BYTES);

    // generate Sync
    Sync::addP25Sync(data + 2U);

    // generate NID
    m_nid.encode(data + 2U, DUID::TDU);

    // add status bits
    P25Utils::setStatusBitsAllIdle(data + 2U, P25_TDU_FRAME_LENGTH_BITS);

    if (!noNetwork)
        m_voice->writeNetwork(data + 2U, DUID::TDU);

    if (m_duplex) {
        data[0U] = modem::TAG_EOT;
        data[1U] = 0x00U;

        addFrame(data, P25_TDU_FRAME_LENGTH_BYTES + 2U, false, imm);
    }
}

/* Arms the RF voice call termination timer for a finished call. */

void Control::startCallTermination(uint32_t srcId, uint32_t dstId)
{
    m_rfCallTermDstId = dstId;
    m_rfCallTermSrcId = srcId;

    // a voice channel knows a roamer only through its permit, which the control channel may withdraw before the
    //  timer runs out; keep the home identity known now
    m_rfCallTermSrcSuid = network::roaming::SUID();
    m_rfCallTermSrcRoaming = roamingSource(srcId, m_rfCallTermSrcSuid);
    m_rfCallTermSrcUnnamed = !m_rfCallTermSrcRoaming && isRoamingWuid(srcId);

    // likewise a group homed in another system is known to a voice channel only through its permit; name the
    //  terminator as the call's voice was named, or not at all when its talker could not be named on the group
    m_rfCallTermForeignGroup = false;
    m_rfCallTermGroupNaming = UnitNaming();
    if (m_voice->m_rfLC.getGroup()) {
        bool foreignGroup = false;
        const bool named = rfGroupVoiceNaming(srcId, dstId, m_rfCallTermGroupNaming, foreignGroup);
        if (foreignGroup) {
            m_rfCallTermForeignGroup = named;
            m_rfCallTermSrcRoaming = m_rfCallTermSrcRoaming && named;
            m_rfCallTermSrcUnnamed = !named;
        }
    }

    m_rfVoiceCallTermTimeout.start();
}

/* (RPC Handler) Permits a TGID on a non-authoritative host. */

void Control::RPC_permittedTG(json::object& req, json::object& reply)
{
    g_RPC->defaultResponse(reply, "OK", network::NetRPC::OK);

    // validate destination ID is a integer within the JSON blob
    if (!req["dstId"].is<int>()) {
        g_RPC->defaultResponse(reply, "destination ID was not a valid integer", network::NetRPC::INVALID_ARGS);
        return;
    }

    uint32_t dstId = req["dstId"].get<uint32_t>();
    bool dataPermit = false;

    // validate destination ID is a integer within the JSON blob
    if (req["dataPermit"].is<bool>()) {
        dataPermit = (bool)req["dataPermit"].get<bool>();
    }

    bool telInt = false;
    if (req["telInt"].is<bool>()) {
        telInt = (bool)req["telInt"].get<bool>();
    }

    uint32_t srcId = 0U;
    if (req["srcId"].is<int>()) {
        srcId = req["srcId"].get<uint32_t>();
    }

    bool unitToUnit = false;
    if (req["unitToUnit"].is<bool>()) {
        unitToUnit = req["unitToUnit"].get<bool>();
    }

    // LogDebugEx(LOG_P25, "Control::RPC_permittedTG()", "callback, dstId = %u, dataPermit = %u", dstId, dataPermit);

    // a group homed in another system is named by its home identity, which its voice crosses the network by; a
    //  malformed identity refuses the permit rather than serving the talkgroup as this system's own
    network::roaming::SGID group;
    const bool groupKeys = req["roamGrpNetId"].is<int>() || req["roamGrpSysId"].is<int>() || req["roamGrpId"].is<int>();
    if (groupKeys) {
        if (!req["roamGrpNetId"].is<int>() || !req["roamGrpSysId"].is<int>() || !req["roamGrpId"].is<int>()) {
            g_RPC->defaultResponse(reply, "group home identity is incomplete", network::NetRPC::INVALID_ARGS);
            return;
        }

        group.netId = req["roamGrpNetId"].get<uint32_t>();
        group.sysId = req["roamGrpSysId"].get<uint32_t>();
        group.groupId = req["roamGrpId"].get<uint32_t>();
        const bool ownSystem = group.netId == m_siteData.netId() && group.sysId == m_siteData.sysId();
        if (dstId == 0U || unitToUnit || telInt || ownSystem || !network::roaming::SUID::validIdentity(group.netId, group.sysId) ||
            group.groupId == 0U || group.groupId > network::roaming::ROAM_MAX_GROUP_ID) {
            g_RPC->defaultResponse(reply, "group home identity is not valid", network::NetRPC::INVALID_ARGS);
            return;
        }
    }

    // the group, the roaming source and the parties complete the permit on its copy, which is stored as one unit
    applyPermit(dstId, dataPermit, telInt, srcId, unitToUnit, [&](PermitRecord& permit) {
        permit.group = group;

        // the control channel names the roaming source of the call and its WUID pool
        if (req["roamPoolStart"].is<int>() && req["roamPoolEnd"].is<int>()) {
            network::roaming::SUID suid;
            uint32_t wuid = 0U;
            if (req["roamWuid"].is<int>() && req["roamNetId"].is<int>() && req["roamSysId"].is<int>() && req["roamUnitId"].is<int>()) {
                wuid = req["roamWuid"].get<uint32_t>();
                suid.netId = req["roamNetId"].get<uint32_t>();
                suid.sysId = req["roamSysId"].get<uint32_t>();
                suid.unitId = req["roamUnitId"].get<uint32_t>();
            }

            permittedRoamingSource(permit, wuid, suid, req["roamPoolStart"].get<uint32_t>(), req["roamPoolEnd"].get<uint32_t>());
        }

        // a unit-to-unit permit describes each party that is not an own unit named by its address: a roaming SU here
        //  by its WUID and home identity, a foreign SU elsewhere by its home identity alone
        if (!permit.unitToUnit) {
            return;
        }

        const auto readParty = [&](const char* wuidKey, const char* netKey, const char* sysKey, const char* unitKey, UnitParty& party) {
            // the roaming source fields above were already read as uint32_t, which retypes them; test them that way
            if (!req[netKey].is<uint32_t>() || !req[sysKey].is<uint32_t>() || !req[unitKey].is<uint32_t>()) {
                return;
            }

            network::roaming::SUID suid;
            suid.netId = req[netKey].get<uint32_t>();
            suid.sysId = req[sysKey].get<uint32_t>();
            suid.unitId = req[unitKey].get<uint32_t>();
            if (!suid.valid()) {
                LogWarning(LOG_P25, "non-authoritative TG permit, out-of-range party SUID $%05X.$%03X.$%06X ignored", suid.netId, suid.sysId, suid.unitId);
                return;
            }

            party.suid = suid;
            party.foreign = suid.netId != m_siteData.netId() || suid.sysId != m_siteData.sysId();
            party.address = req[wuidKey].is<uint32_t>() ? req[wuidKey].get<uint32_t>() : 0U;
            party.wuid = party.address != 0U;
        };

        UnitParty src = permit.srcParty;
        UnitParty dst = permit.dstParty;
        readParty("roamWuid", "roamNetId", "roamSysId", "roamUnitId", src);
        readParty("roamDstWuid", "roamDstNetId", "roamDstSysId", "roamDstUnitId", dst);
        permittedUnitParties(permit, src, dst);
    });
}

/* (RPC Handler) Active TGID list from the authoritative CC host. */

void Control::RPC_activeTG(json::object& req, json::object& reply)
{
    g_RPC->defaultResponse(reply, "OK", network::NetRPC::OK);

    if (!req["active"].is<json::array>()) {
        g_RPC->defaultResponse(reply, "\"active\" was not a valid JSON array", network::NetRPC::INVALID_ARGS);
        return;
    }
    json::array active = req["active"].get<json::array>();

    std::lock_guard<std::mutex> lock(s_activeTGLock);
    m_activeTG.clear();

    if (active.size() > 0) {
        for (auto entry : active) {
            if (!entry.is<uint32_t>()) {
                g_RPC->defaultResponse(reply, "active TG was not a valid number", network::NetRPC::INVALID_ARGS);
                continue;
            }

            uint32_t dstId = entry.get<uint32_t>();
            if (dstId != 0U) {
                ::LogInfoEx(LOG_P25, "active TG update, dstId = %u", dstId);
                m_activeTG.push_back(dstId);
            }
        }
    }
}

/* (RPC Handler) Clear active TGID list from the authoritative CC host. */

void Control::RPC_clearActiveTG(json::object& req, json::object& reply)
{
    g_RPC->defaultResponse(reply, "OK", network::NetRPC::OK);

    if (m_activeTG.size() > 0) {
        std::lock_guard<std::mutex> lock(s_activeTGLock);
        m_activeTG.clear();
    }
}

/* (RPC Handler) Releases a granted TG. */

void Control::RPC_releaseGrantTG(json::object& req, json::object& reply)
{
    if (!m_enableControl) {
        g_RPC->defaultResponse(reply, "not P25 control channel", network::NetRPC::BAD_REQUEST);
        return;
    }

    g_RPC->defaultResponse(reply, "OK", network::NetRPC::OK);

    // validate destination ID is a integer within the JSON blob
    if (!req["dstId"].is<int>()) {
        g_RPC->defaultResponse(reply, "destination ID was not a valid integer", network::NetRPC::INVALID_ARGS);
        return;
    }

    uint32_t dstId = req["dstId"].get<uint32_t>();

    if (dstId == 0U) {
        g_RPC->defaultResponse(reply, "destination ID is an illegal TGID");
        return;
    }

    // LogDebugEx(LOG_P25, "Control::RPC_releaseGrantTG()", "callback, dstId = %u", dstId);

    if (m_verbose) {
        LogInfoEx(LOG_P25, "VC request, release TG grant, dstId = %u", dstId);
    }

    releaseGrantFromVoiceChannel(dstId);
}

/* (RPC Handler) Touches a granted TG to keep a channel grant alive. */

void Control::RPC_touchGrantTG(json::object& req, json::object& reply)
{
    if (!m_enableControl) {
        g_RPC->defaultResponse(reply, "not P25 control channel");
        return;
    }

    g_RPC->defaultResponse(reply, "OK", network::NetRPC::OK);

    // validate destination ID is a integer within the JSON blob
    if (!req["dstId"].is<int>()) {
        g_RPC->defaultResponse(reply, "destination ID was not a valid integer", network::NetRPC::INVALID_ARGS);
        return;
    }

    uint32_t dstId = req["dstId"].get<uint32_t>();

    if (dstId == 0U) {
        g_RPC->defaultResponse(reply, "destination ID is an illegal TGID");
        return;
    }

    // LogDebugEx(LOG_P25, "Control::RPC_touchGrantTG()", "callback, dstId = %u", dstId);

    uint32_t grantOwner = dstId;
    if (!m_affiliations->isGranted(grantOwner)) {
        grantOwner = m_affiliations->getU2UGrantOwner(dstId);
    }

    if (m_affiliations->isGranted(grantOwner)) {
        uint32_t chNo = m_affiliations->getGrantedCh(grantOwner);
        uint32_t srcId = m_affiliations->getGrantedSrcId(grantOwner);
        ::lookups::VoiceChData voiceCh = m_affiliations->rfCh()->getRFChData(chNo);

        if (m_verbose) {
            LogInfoEx(LOG_P25, "VC %s:%u, call in progress, srcId = %u, dstId = %u, chNo = %u-%u", voiceCh.address().c_str(), voiceCh.port(), srcId, dstId, voiceCh.chId(), chNo);
        }

        m_affiliations->touchGrant(grantOwner);
    }
}

/* Handles a voice-channel request to release or retain a completed grant. */

void Control::releaseGrantFromVoiceChannel(uint32_t dstId)
{
    uint32_t grantOwner = dstId;
    if (!m_affiliations->isGranted(grantOwner)) {
        // the VC reports the current directional target, which may not be the
        // destination-key owner of the private grant
        grantOwner = m_affiliations->getU2UGrantOwner(dstId);
    }

    if (!m_affiliations->isGranted(grantOwner)) {
        return;
    }

    uint32_t chNo = m_affiliations->getGrantedCh(grantOwner);
    uint32_t srcId = m_affiliations->getGrantedSrcId(grantOwner);
    ::lookups::VoiceChData voiceCh = m_affiliations->rfCh()->getRFChData(chNo);

    if (!m_affiliations->isGroup(grantOwner)) {
        // U2U calls are message-trunked; retain the assignment for the grant
        // hang timer so the other participant can continue on the same channel
        if (m_verbose) {
            LogInfoEx(LOG_P25, "VC %s:%u, U2U grant retained for call continuation, srcId = %u, dstId = %u, chNo = %u-%u",
                voiceCh.address().c_str(), voiceCh.port(), srcId, grantOwner, voiceCh.chId(), chNo);
        }

        m_affiliations->touchGrant(grantOwner);
        return;
    }

    if (m_verbose) {
        LogInfoEx(LOG_P25, "VC %s:%u, TG grant released, srcId = %u, dstId = %u, chNo = %u-%u", voiceCh.address().c_str(), voiceCh.port(), srcId, dstId, voiceCh.chId(), chNo);
    }

    m_affiliations->releaseGrant(grantOwner, false);
}

/* Releases the grant a network call terminator ends. */

void Control::releaseTerminatedGrant(uint32_t dstId)
{
    uint32_t grantOwner = dstId;
    if (!m_affiliations->isGranted(grantOwner)) {
        grantOwner = m_affiliations->getU2UGrantOwner(dstId);
    }

    // a unit-to-unit call with another system is message trunked: its grant is held for the other party's reply
    //  until the grant times out or the call is released
    if (grantOwner != 0U && m_affiliations->isGranted(grantOwner) && !m_affiliations->isGroup(grantOwner) &&
        m_unitCall->holdsGrant(grantOwner)) {
        if (m_verbose) {
            LogInfoEx(LOG_NET, P25_TDU_STR ", roaming unit-to-unit grant retained for call continuation, dstId = %u", grantOwner);
        }

        m_affiliations->touchGrant(grantOwner);
        return;
    }

    m_affiliations->releaseGrant(dstId, false);
}

/* Helper to retrieve LLA AM1 parameters for a given source ID. */

bool Control::getLLA_AM1_Parameters(uint32_t srcId, uint8_t* rs, uint8_t* crs, uint8_t* ks)
{
    auto it = m_llaRID.find(srcId);
    if (it != m_llaRID.end()) {
        LLAParams* params = it->second;
        if (params != nullptr) {
            if (rs != nullptr)
                ::memcpy(rs, params->rs, AUTH_KEY_LENGTH_BYTES);
            if (crs != nullptr)
                ::memcpy(crs, params->crs, AUTH_KEY_LENGTH_BYTES);
            if (ks != nullptr)
                ::memcpy(ks, params->ks, AUTH_KEY_LENGTH_BYTES);
            return true;
        }
    } else {
        LogWarning(LOG_P25, "P25, LLA key not found requesting from FNE, rsi = %u", srcId);
        m_network->writeLLAKeyReq(srcId);
    }

    return false;
}

/* Helper to clear LLA AM1 parameters for a given source ID. */

void Control::clearLLA_AM1_Parameters(uint32_t srcId)
{
    auto it = m_llaRID.find(srcId);
    if (it != m_llaRID.end()) {
        LLAParams* params = it->second;
        if (params != nullptr) {
            if (params->k != nullptr) {
                delete[] params->k;
            }

            delete[] params->rs;
            delete[] params->crs;
            delete[] params->ks;

            delete params;
        }
        m_llaRID.erase(it);

        if (m_verbose) {
            LogInfoEx(LOG_P25, "P25, cleared LLA AM1 parameters, rsi = %u", srcId);
        }
    }
}

/* Helper to process a FNE KMM LLA response. */

void Control::processLLAResponse(uint32_t srcId, p25::kmm::KeyItem* rspKi, uint8_t keyLength)
{
    using namespace p25::kmm;

    if (rspKi == nullptr)
        return;

    LogInfoEx(LOG_P25, "P25, upstream master LLA enc. key, rsi = %u", srcId);

    // initialize LLAParams structure
    LLAParams* params = new LLAParams();
    params->k = new uint8_t[AUTH_KEY_LENGTH_BYTES];
    ::memset(params->k, 0x00U, AUTH_KEY_LENGTH_BYTES);

    uint8_t keyData[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
    rspKi->getKey(keyData);
    ::memcpy(params->k, keyData, AUTH_KEY_LENGTH_BYTES);

    params->rs = new uint8_t[AUTH_KEY_LENGTH_BYTES];
    ::memset(params->rs, 0x00U, AUTH_KEY_LENGTH_BYTES);
    params->crs = new uint8_t[AUTH_KEY_LENGTH_BYTES];
    ::memset(params->crs, 0x00U, AUTH_KEY_LENGTH_BYTES);
    params->ks = new uint8_t[AUTH_KEY_LENGTH_BYTES];
    ::memset(params->ks, 0x00U, AUTH_KEY_LENGTH_BYTES);

    crypto::AES* aes = new crypto::AES(crypto::AESKeyLength::AES_128);

    // generate new RS
    uint8_t RS[AUTH_RAND_SEED_LENGTH_BYTES];
    std::uniform_int_distribution<uint32_t> dist(DVM_RAND_MIN, DVM_RAND_MAX);
    uint32_t rnd = dist(m_random);
    SET_UINT32(rnd, RS, 0U);

    rnd = dist(m_random);
    SET_UINT32(rnd, RS, 4U);

    rnd = dist(m_random);
    RS[9U] = (uint8_t)(rnd & 0xFFU);

    // expand RS to 16 bytes
    for (uint32_t i = 0; i < AUTH_RAND_SEED_LENGTH_BYTES; i++)
        params->rs[i] = RS[i];

    // complement RS
    for (uint32_t i = 0; i < AUTH_KEY_LENGTH_BYTES; i++)
        params->crs[i] = ~params->rs[i];

    // perform crypto
    uint8_t* KS = aes->encryptECB(params->rs, AUTH_KEY_LENGTH_BYTES * sizeof(uint8_t), params->k);
    ::memcpy(params->ks, KS, AUTH_KEY_LENGTH_BYTES);

    if (m_verbose) {
        LogInfoEx(LOG_P25, "P25, generated LLA AM1 parameters, rsi = %u", srcId);
    }

    // cleanup
    delete[] KS;
    delete aes;

    // store the parameters
    auto it = m_llaRID.find(srcId);
    if (it == m_llaRID.end()) {
        m_llaRID[srcId] = params;
    }
    else {
        clearLLA_AM1_Parameters(srcId);
        m_llaRID[srcId] = params;
    }

    // check if the source ID is currently awaiting registration, if so re-issue the auth demand which
    // likely deferred earlier due to missing LLA parameters
    if (std::find(m_control->m_llaDeferredAuthList.begin(), m_control->m_llaDeferredAuthList.end(), srcId) != m_control->m_llaDeferredAuthList.end()) {
        if (m_verbose) {
            LogInfoEx(LOG_P25, "P25, re-issuing deferred auth demand for rsi = %u", srcId);
        }
        
        m_control->writeRF_TSDU_Auth_Dmd(srcId);
        m_control->m_llaDeferredAuthList.erase(std::remove(m_control->m_llaDeferredAuthList.begin(), m_control->m_llaDeferredAuthList.end(), srcId), m_control->m_llaDeferredAuthList.end());
    }
}

/* Configures roaming unit registration and the roaming WUID pool. */

bool Control::configureRoaming(bool allow, const std::vector<uint32_t>& sysIds, uint32_t wuidStart, uint32_t wuidEnd)
{
    m_allowRoaming = false;
    m_roamingSysIds.clear();
    m_wuidLookup->clear();
    m_wuidLookup->setSystemRanges({}, 0U);

    // the configured range names roaming units' addresses even where roaming is off or the setup below fails
    m_wuidLookup->setKnownRange(wuidStart, wuidEnd);
    if (m_network != nullptr) {
        // a control channel broadcasts this site's WACN ID and System ID, so it always offers its identity for the
        //  FNE's login identity check, without roaming; conventional, DVRS and voice channel hosts sharing the FNE
        //  offer none and are never subject to the check
        if (m_enableControl) {
            m_network->setP25RoamingIdentity(m_siteData.netId(), m_siteData.sysId(), m_siteData.rfssId(), false);
        }
        else {
            m_network->setP25RoamingIdentity(0U, 0U, 0U);
        }

        m_network->setP25RoamingCallback(nullptr);
        m_network->setP25RoamingUnitCall(false);
        m_network->setP25RoamingSystemWuid(false, 0U, 0U);
        m_network->setP25RoamingWuidRanges(false);
    }

    m_unitCall->reset();
    m_suppData->reset();

    if (!allow) {
        return true;
    }

    if (!lookups::P25WuidLookup::validRange(wuidStart, wuidEnd)) {
        LogError(LOG_P25, "Roaming disabled, invalid roaming WUID pool, roamingWuidStart = %u, roamingWuidEnd = %u", wuidStart, wuidEnd);
        return false;
    }

    for (uint32_t entry : sysIds) {
        const uint32_t netId = (entry >> 12) & 0xFFFFFU;
        const uint32_t sysId = entry & 0xFFFU;
        if (sysId == 0U) {
            LogError(LOG_P25, "Roaming disabled, invalid roaming System ID $%X", entry);
            return false;
        }

        // a WACN ID in BEE00 - BEEFF is never accepted as a roaming home (see AGENTS.md); it cannot be configured
        if (netId >= network::roaming::ROAM_WACN_PROTECTED_START && netId <= network::roaming::ROAM_WACN_PROTECTED_END) {
            LogError(LOG_P25, "Roaming disabled, roaming system $%05X.$%03X lies in the protected WACN range BEE00 - BEEFF, which must never be used",
                netId, sysId);
            return false;
        }

        if ((netId == 0U || netId == m_siteData.netId()) && sysId == m_siteData.sysId()) {
            LogError(LOG_P25, "Roaming disabled, roaming System ID $%03X is this site's System ID", sysId);
            return false;
        }
    }

    // a home Unit ID inside the pool would collide with roaming WUIDs (TIA-102.AABD-B 6.2)
    if (m_ridLookup != nullptr && m_ridLookup->getACL()) {
        uint32_t overlaps = 0U;
        uint32_t first = 0U;
        uint32_t last = 0U;
        for (const auto& entry : m_ridLookup->table()) {
            if (!entry.second.radioEnabled() || entry.first < wuidStart || entry.first > wuidEnd) {
                continue;
            }

            first = (overlaps == 0U || entry.first < first) ? entry.first : first;
            last = (entry.first > last) ? entry.first : last;
            overlaps++;
        }

        if (overlaps > 0U) {
            LogWarning(LOG_P25, "Roaming WUID pool overlaps %u enabled RID ACL entries (%u - %u); home Unit IDs must not be assigned from the roaming pool",
                overlaps, first, last);
        }
    }

    // without unit registration timeouts, WUIDs of roaming SUs that leave without de-registering are never released
    if (m_affiliations->isDisableUnitRegTimeout()) {
        LogWarning(LOG_P25, "Roaming WUIDs are only released by de-registration while unit registration timeouts are disabled; the roaming pool can be exhausted");
    }

    m_wuidLookup->setPool(wuidStart, wuidEnd);
    m_roamingSysIds = sysIds;
    m_allowRoaming = true;

    // roaming is in effect: offer it with this site's identity
    if (m_network != nullptr) {
        m_network->setP25RoamingIdentity(m_siteData.netId(), m_siteData.sysId(), m_siteData.rfssId());
        // a control channel also offers unit call control, so units roaming here or of other systems can take part in
        //  unit-to-unit calls
        m_network->setP25RoamingUnitCall(m_enableControl);
        // a control channel also offers to take its roaming WUIDs from the FNE, so that no two sites of the system
        //  give one WUID to two roaming units; an FNE without a system WUID pool leaves the site to its own pool
        m_network->setP25RoamingSystemWuid(m_enableControl, wuidStart, wuidEnd);
        // a control channel, the only host that inhibits a unit automatically, also asks for the roaming WUID ranges
        //  of the system, so that a visitor given a WUID by another site or by the FNE is never inhibited here
        m_network->setP25RoamingWuidRanges(m_enableControl);
        m_network->setP25RoamingCallback([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
            // the roaming WUID ranges of the system, sent by this host's own FNE
            if (subFunc == network::NET_SUBFUNC::ROAM_HOST_WUID_RANGES) {
                processFneWuidRanges(data, length);
                return;
            }

            // unit-to-unit call control messages, and general responses rejecting them, go to unit call control
            if (network::roaming::P25RoamingCall::isCallMessage(subFunc, data, length)) {
                m_unitCall->processNetwork(subFunc, data, length);
                return;
            }

            // supplementary data between systems, and general responses rejecting it, go to supplementary data control
            if (network::roaming::P25RoamingSuppData::isSuppDataMessage(subFunc, data, length)) {
                m_suppData->processNetwork(subFunc, data, length);
                return;
            }

            // the confirmed group call floor wait goes to group call control
            if (network::roaming::P25RoamingGroupCall::isHostSubFunc(subFunc)) {
                m_groupCall->processNetwork(subFunc, data, length);
                return;
            }

            // the host group exchange has its own client; a general response may answer either client's request
            if (network::roaming::P25Roaming::isHostGroup(subFunc)) {
                m_roamingGroupClient->processMessage(subFunc, data, length);
                return;
            }

            if (subFunc == network::NET_SUBFUNC::ROAM_GEN_RSP) {
                m_roamingGroupClient->processMessage(subFunc, data, length);
            }

            m_roamingClient->processMessage(subFunc, data, length);
        });
    }

    return true;
}

/* Processes the roaming WUID ranges of the system the FNE reported. */

void Control::processFneWuidRanges(const uint8_t* data, uint32_t length)
{
    std::vector<network::roaming::WuidRange> ranges;
    const network::roaming::RoamDecode::E status = network::roaming::P25Roaming::decodeHostWuidRanges(data, length, ranges);
    if (status != network::roaming::RoamDecode::OK) {
        LogWarning(LOG_P25, "P25 ROAMING, malformed roaming WUID ranges, length = %u, status = %u, dropped", length, (uint32_t)status);
        return;
    }

    std::vector<std::pair<uint32_t, uint32_t>> kept;
    for (const network::roaming::WuidRange& range : ranges) {
        kept.emplace_back(range.start, range.end);
        if (m_verbose) {
            LogInfoEx(LOG_P25, "P25 ROAMING, roaming WUID range of the system, %u - %u", range.start, range.end);
        }
    }

    const uint32_t login = (m_network != nullptr) ? m_network->getLoginCount() : 0U;
    m_wuidLookup->setSystemRanges(kept, login);
    LogInfoEx(LOG_P25, "P25 ROAMING, FNE reported %u roaming WUID range(s) of the system; addresses in them are never inhibited automatically",
        (uint32_t)kept.size());
}

/* Builds the roamingGroupMap key of a group. */

uint64_t Control::roamingGroupKey(uint32_t netId, uint32_t sysId, uint32_t groupId)
{
    return ((uint64_t)(netId & 0xFFFFFU) << 28) | ((uint64_t)(sysId & 0xFFFU) << 16) | (uint64_t)(groupId & 0xFFFFU);
}

/* Parses the map of groups homed in other systems to local talkgroups (roamingGroupMap). */

bool Control::parseRoamingGroupMap(yaml::Node& node, std::unordered_map<uint64_t, uint32_t>& groupMap)
{
    groupMap.clear();

    if (node.isNone()) {
        return true;
    }

    // this YAML parser has no flow sequences; an empty value and `[]` arrive as scalars and mean an empty map
    if (node.isScalar()) {
        std::string value = node.as<std::string>("");
        value.erase(std::remove_if(value.begin(), value.end(), [](char c) { return ::isspace(static_cast<unsigned char>(c)) != 0; }), value.end());
        return value.empty() || value == "[]";
    }

    if (!node.isSequence()) {
        return false;
    }

    // reads one field: digits of the given base only, ended exactly by the given character (or the string end)
    auto field = [](const char*& p, int base, char terminator, unsigned long max, unsigned long& out) {
        const bool digit = (base == 16) ? (::isxdigit(static_cast<unsigned char>(*p)) != 0) : (::isdigit(static_cast<unsigned char>(*p)) != 0);
        if (!digit) {
            return false;
        }

        char* end = nullptr;
        out = ::strtoul(p, &end, base);
        if (*end != terminator || out > max) {
            return false;
        }

        p = (terminator == '\0') ? end : end + 1;
        return true;
    };

    for (size_t i = 0U; i < node.size(); i++) {
        const std::string value = node[i].as<std::string>("");
        const char* p = value.c_str();

        unsigned long netId = 0UL, sysId = 0UL, groupId = 0UL, tgId = 0UL;
        if (!field(p, 16, '.', 0xFFFFFUL, netId) || !field(p, 16, '.', 0xFFFUL, sysId) ||
            !field(p, 16, '=', 0xFFFFUL, groupId) || !field(p, 10, '\0', 0xFFFEUL, tgId)) {
            groupMap.clear();
            return false;
        }

        if (netId == 0UL || sysId == 0UL || groupId == 0UL || tgId == 0UL) {
            groupMap.clear();
            return false;
        }

        // a group homed in a WACN of BEE00 - BEEFF is never served here (see AGENTS.md)
        if (netId >= network::roaming::ROAM_WACN_PROTECTED_START && netId <= network::roaming::ROAM_WACN_PROTECTED_END) {
            groupMap.clear();
            return false;
        }

        const uint64_t key = roamingGroupKey((uint32_t)netId, (uint32_t)sysId, (uint32_t)groupId);
        if (groupMap.find(key) != groupMap.end()) {
            groupMap.clear();
            return false;
        }

        groupMap[key] = (uint32_t)tgId;
    }

    return true;
}

/* Finds the working talkgroup this site assigns to a group named by its home identity. */

bool Control::resolveRoamingGroup(uint32_t netId, uint32_t sysId, uint32_t groupId, uint32_t& wgid) const
{
    // a group homed in this system keeps its Group ID as the working talkgroup
    if (netId == m_siteData.netId() && sysId == m_siteData.sysId()) {
        wgid = groupId;
        return true;
    }

    // the map is roaming configuration; without allowRoaming it is not used
    if (!m_allowRoaming) {
        return false;
    }

    auto it = m_roamingGroupMap.find(roamingGroupKey(netId, sysId, groupId));
    if (it == m_roamingGroupMap.end()) {
        return false;
    }

    wgid = it->second;
    return true;
}

/* Parses the roaming home System ID list (roamingSysIds). */

bool Control::parseRoamingSysIds(yaml::Node& node, std::vector<uint32_t>& sysIds)
{
    sysIds.clear();

    // an absent key permits any other system
    if (node.isNone()) {
        return true;
    }

    // this YAML parser has no flow sequences; an empty value and the empty flow sequence `[]` (the shipped
    // default) arrive as scalars and mean an empty list
    if (node.isScalar()) {
        std::string value = node.as<std::string>("");
        value.erase(std::remove_if(value.begin(), value.end(), [](char c) { return ::isspace(static_cast<unsigned char>(c)) != 0; }), value.end());
        return value.empty() || value == "[]";
    }

    // any other scalar would otherwise read as an empty list, which permits every System ID
    if (!node.isSequence()) {
        return false;
    }

    for (size_t i = 0U; i < node.size(); i++) {
        const std::string value = node[i].as<std::string>("");

        // strtoul() would accept leading whitespace and a sign, and stop silently at trailing garbage
        if (value.empty() || !::isxdigit(static_cast<unsigned char>(value[0U]))) {
            sysIds.clear();
            return false;
        }

        char* end = nullptr;
        unsigned long netId = 0UL;
        unsigned long sysId = ::strtoul(value.c_str(), &end, 16);

        // `WACN.SYSID` names a system of another WACN; a bare System ID names a system of this site's WACN
        if (end != nullptr && *end == '.') {
            netId = sysId;
            const char* sys = end + 1;
            if (netId == 0UL || netId > 0xFFFFFUL || !::isxdigit(static_cast<unsigned char>(*sys))) {
                sysIds.clear();
                return false;
            }

            sysId = ::strtoul(sys, &end, 16);
        }

        if (end == nullptr || *end != '\0' || sysId > 0xFFFUL) {
            sysIds.clear();
            return false;
        }

        sysIds.push_back(roamingSystemEntry(static_cast<uint32_t>(netId), static_cast<uint32_t>(sysId)));
    }

    return true;
}

/* Builds a roamingSysIds entry. */

uint32_t Control::roamingSystemEntry(uint32_t netId, uint32_t sysId)
{
    return ((netId & 0xFFFFFU) << 12) | (sysId & 0xFFFU);
}

/* Checks whether a roamingSysIds entry names a system. */

bool Control::roamingSystemEntryMatches(uint32_t entry, uint32_t netId, uint32_t sysId) const
{
    // an entry without a WACN ID names a system of this site's WACN
    const uint32_t entryNetId = (entry >> 12) & 0xFFFFFU;
    return ((entryNetId == 0U) ? m_siteData.netId() : entryNetId) == netId && (entry & 0xFFFU) == sysId;
}

/* Checks whether roamingSysIds permits a home system. */

bool Control::isRoamingHomePermitted(uint32_t netId, uint32_t sysId) const
{
    if (m_roamingSysIds.empty()) {
        return true;
    }

    return std::any_of(m_roamingSysIds.begin(), m_roamingSysIds.end(),
        [this, netId, sysId](uint32_t entry) { return roamingSystemEntryMatches(entry, netId, sysId); });
}

/* Finds the registration identity an affiliation of an on-air unit is reported to the FNE by. */

bool Control::roamingGroupIdentity(uint32_t srcId, network::roaming::SUID& suid) const
{
    // a roaming SU is known to the FNE by its home identity, never by its WUID
    if (m_wuidLookup->isPoolWuid(srcId)) {
        lookups::P25WuidLookup::SUID wsuid;
        if (!m_wuidLookup->findByWuid(srcId, wsuid)) {
            return false;
        }

        suid.netId = wsuid.netId;
        suid.sysId = wsuid.sysId;
        suid.unitId = wsuid.unitId;
        return true;
    }

    suid.netId = m_siteData.netId();
    suid.sysId = m_siteData.sysId();
    suid.unitId = srcId;
    return srcId != 0U;
}

/* Fills the serving RFSS identity and reports whether the FNE link negotiated P25 roaming. */

bool Control::roamingContext(network::roaming::RfssIdentity& serving) const
{
    serving.netId = m_siteData.netId();
    serving.sysId = m_siteData.sysId();
    serving.rfssId = m_siteData.rfssId();

    // a standalone host or an FNE link without roaming cannot reach a home system
    return m_network != nullptr && m_network->isP25RoamingActive();
}

/* Gets the ROAMING protocol version the FNE link uses. */

uint8_t Control::roamingVersion() const
{
    if (m_network == nullptr) {
        return network::roaming::ROAM_VERSION;
    }

    const uint8_t version = m_network->getMasterP25Version();
    return network::roaming::P25Roaming::knownVersion(version) ? version : network::roaming::ROAM_VERSION;
}

/* Gets whether the FNE assigns this site's roaming WUIDs. */

bool Control::roamingSystemWuid() const
{
    // the answer of the last login holds while the link is down, so a site cut off from its FNE never assigns a WUID
    //  of the system pool on its own
    return m_network != nullptr && m_network->isMasterP25SystemWuid();
}

/* Gets the WUID a Serving Registration offers the FNE for a roaming SU. */

bool Control::roamingWuidOffer(const network::roaming::SUID& suid, uint32_t& wuid) const
{
    if (!roamingSystemWuid()) {
        return false;
    }

    // the WUID this site holds for the SU, otherwise the one it would take; the FNE keeps it when no other SU holds it
    const lookups::P25WuidLookup::SUID wsuid = { suid.netId, suid.sysId, suid.unitId };
    wuid = m_wuidLookup->candidate(wsuid);
    return true;
}

/* Applies a Home Deregistration. */

bool Control::processRoamingHomeDereg(const network::roaming::SUID& suid, uint8_t qualifier)
{
    // the home's internal Roamed deregistration of its own site names a Home SU: silent release
    if (suid.netId == m_siteData.netId() && suid.sysId == m_siteData.sysId()) {
        if (m_wuidLookup->isPoolWuid(suid.unitId) || !m_affiliations->isUnitReg(suid.unitId)) {
            return false;
        }

        m_affiliations->unitDereg(suid.unitId, false);
        return true;
    }

    const lookups::P25WuidLookup::SUID wsuid = { suid.netId, suid.sysId, suid.unitId };
    uint32_t wuid = 0U;
    if (!suid.valid() || !m_wuidLookup->findBySuid(wsuid, wuid)) {
        return false;
    }

    // Non-Roamed (policy removal) commands the SU to re-register; Roamed sends nothing on air
    if (qualifier == network::roaming::RoamQualifier::NON_ROAMED && m_enableControl) {
        if (m_verbose) {
            LogInfoEx(LOG_P25, "roaming home deregistration, suid = $%05X.$%03X.$%06X, wuid = %u, commanding re-registration",
                suid.netId, suid.sysId, suid.unitId, wuid);
        }

        m_control->writeRF_TSDU_U_Reg_Cmd(wuid, true);
    }

    // roamer services are denied, so no session of the SU exists to tear down; the
    //  client already forgot the roamer, so the release sends no Serving Deregistration
    m_roamingUnit->release(wsuid);
    return true;
}

/* Sends U_REG_CMD to a roamer's WUID. */

bool Control::processRoamingRegCmd(const network::roaming::SUID& suid)
{
    uint32_t wuid = 0U;
    if (!resolveNetworkTarget(suid, wuid) || !m_wuidLookup->isPoolWuid(wuid) || !m_enableControl) {
        return false;
    }

    if (m_verbose) {
        LogInfoEx(LOG_P25, "roaming home registration command, suid = $%05X.$%03X.$%06X, wuid = %u",
            suid.netId, suid.sysId, suid.unitId, wuid);
    }

    m_control->writeRF_TSDU_U_Reg_Cmd(wuid, true);
    return true;
}

/* Sends one Radio Check to a roamer's WUID for the presence check of a Confirmed query. */

bool Control::processRoamingPresenceCheck(const network::roaming::SUID& suid)
{
    uint32_t wuid = 0U;
    if (!resolveNetworkTarget(suid, wuid) || !m_wuidLookup->isPoolWuid(wuid) || !m_enableControl) {
        return false;
    }

    if (m_verbose) {
        LogInfoEx(LOG_P25, "roaming home presence check, suid = $%05X.$%03X.$%06X, wuid = %u", suid.netId, suid.sysId, suid.unitId, wuid);
    }

    // a roaming SU is away from its home, so the command takes the extended format (TIA-102.AABC-E 6.2.6), from the FNE
    //  reserved source address of this system (TIA-102.AABD-B 13.2.1)
    m_control->writeRF_TSDU_Ext_Func_Extended(ExtendedFunctions::CHECK, WUID_FNE, m_siteData.netId(), m_siteData.sysId(), wuid);
    return true;
}

/* Releases a roamer that did not answer a Forced query or the presence check of a Confirmed query. */

void Control::processRoamingRelease(const network::roaming::SUID& suid)
{
    // the client already forgot the roamer (and, for a Forced query, sent the Serving Deregistration)
    const lookups::P25WuidLookup::SUID wsuid = { suid.netId, suid.sysId, suid.unitId };
    m_roamingUnit->release(wsuid);
}

/* Converts a network SUID to the on-air target address. */

bool Control::resolveNetworkTarget(const network::roaming::SUID& suid, uint32_t& rfTarget) const
{
    // validate before any keyed lookup; the WUID table masks each field, so an out-of-range SUID could alias another SU
    if (!suid.valid()) {
        LogWarning(LOG_NET, "P25, network message for out-of-range SUID $%05X.$%03X.$%06X, dropped", suid.netId, suid.sysId, suid.unitId);
        return false;
    }

    // a receiver treats a zero WACN/System ID as its own system
    const bool ownSystem = (suid.netId == 0U && suid.sysId == 0U) ||
        (suid.netId == m_siteData.netId() && suid.sysId == m_siteData.sysId());
    if (ownSystem) {
        // a Home SU's WUID is its Unit ID; a pool WUID never names a home unit (TIA-102.AABD-B 6.2)
        if (m_wuidLookup->isPoolWuid(suid.unitId)) {
            LogWarning(LOG_NET, "P25, network message for home unit %u inside the roaming WUID pool, dropped", suid.unitId);
            return false;
        }

        rfTarget = suid.unitId;
        return true;
    }

    const lookups::P25WuidLookup::SUID wsuid = { suid.netId, suid.sysId, suid.unitId };
    uint32_t wuid = 0U;
    if (!m_wuidLookup->findBySuid(wsuid, wuid)) {
        LogWarning(LOG_NET, "P25, network message for $%05X.$%03X.$%06X, SU not registered at this site, dropped", suid.netId, suid.sysId,
            suid.unitId);
        return false;
    }

    rfTarget = wuid;
    return true;
}

/* Describes the SU at an on-air address of this site as a party of a unit-addressed service. */

bool Control::airUnitParty(uint32_t address, UnitParty& party) const
{
    if (address == 0U) {
        return false;
    }

    party = UnitParty();
    network::roaming::SUID suid;
    if (roamingSource(address, suid)) {
        party.address = address;
        party.wuid = true;
        party.foreign = suid.netId != m_siteData.netId() || suid.sysId != m_siteData.sysId();
        party.suid = suid;
        return true;
    }

    // a pool address with no roaming SU behind it names nobody
    if (isRoamingWuid(address)) {
        return false;
    }

    party = ownUnitParty(address);
    return true;
}

/* Describes the SU with a home identity as a party of a unit-addressed service. */

bool Control::homeUnitParty(const network::roaming::SUID& suid, UnitParty& party) const
{
    party = UnitParty();

    const bool ownSystem = (suid.netId == m_siteData.netId() && suid.sysId == m_siteData.sysId()) ||
        (suid.netId == 0U && suid.sysId == 0U);
    if (ownSystem) {
        // a WUID never names an SU of this system
        if (suid.unitId == 0U || isRoamingWuid(suid.unitId)) {
            return false;
        }

        party = ownUnitParty(suid.unitId);
        return true;
    }

    if (!suid.valid()) {
        return false;
    }

    party.foreign = true;
    party.suid = suid;
    party.address = networkSourceToAir(suid);
    party.wuid = party.address != 0U;
    return true;
}

/* Describes an own unit named by its Unit ID as a party of a unit-addressed service. */

UnitParty Control::ownUnitParty(uint32_t unitId) const
{
    UnitParty party;
    party.address = unitId;
    party.suid.netId = m_siteData.netId();
    party.suid.sysId = m_siteData.sysId();
    party.suid.unitId = unitId;
    return party;
}

/* Names the talker and listener of unit-to-unit voice for a network message. */

void Control::unitNaming(const UnitParty& src, const UnitParty& dst, UnitNaming& naming)
{
    naming = UnitNaming();
    naming.srcId = src.suid.unitId;
    naming.dstId = dst.suid.unitId;
    naming.dstForeign = dst.foreign;

    // one header names one home system; with parties of two foreign systems only the talker is flagged and the
    //  FNE finds the call by the bare Unit IDs
    if (src.foreign) {
        naming.netId = src.suid.netId;
        naming.sysId = src.suid.sysId;
        naming.controlFlags |= network::NET_CTRL_SRC_SUID;
    }

    if (dst.foreign && (!src.foreign || (src.suid.netId == dst.suid.netId && src.suid.sysId == dst.suid.sysId))) {
        naming.netId = dst.suid.netId;
        naming.sysId = dst.suid.sysId;
        naming.controlFlags |= network::NET_CTRL_DST_SUID;
    }
}

/* Takes a consistent copy of the voice-channel permit. */

Control::PermitRecord Control::permitRecord() const
{
    std::lock_guard<std::mutex> lock(m_permitLock);

    PermitRecord permit;
    permit.dstId = m_permittedDstId;
    permit.srcId = m_permittedSrcId;
    permit.unitToUnit = m_permittedU2U;
    permit.telInt = m_permittedTelInt;
    permit.roamWuid = m_permittedRoamWuid;
    permit.roamSuid = m_permittedRoamSuid;
    permit.srcParty = m_permittedSrcParty;
    permit.dstParty = m_permittedDstParty;
    permit.group = m_permittedGroup;
    permit.poolStart = m_roamPoolHintStart;
    permit.poolEnd = m_roamPoolHintEnd;
    return permit;
}

/* Stores a complete voice-channel permit as one unit. */

void Control::storePermitRecord(const PermitRecord& permit)
{
    std::lock_guard<std::mutex> lock(m_permitLock);

    m_permittedDstId = permit.dstId;
    m_permittedSrcId = permit.srcId;
    m_permittedU2U = permit.unitToUnit;
    m_permittedTelInt = permit.telInt;
    m_permittedRoamWuid = permit.roamWuid;
    m_permittedRoamSuid = permit.roamSuid;
    m_permittedSrcParty = permit.srcParty;
    m_permittedDstParty = permit.dstParty;
    m_permittedGroup = permit.group;
    m_roamPoolHintStart = permit.poolStart;
    m_roamPoolHintEnd = permit.poolEnd;
}

/* Applies a permit from the control channel as one unit. */

void Control::applyPermit(uint32_t dstId, bool dataPermit, bool telInt, uint32_t srcId, bool unitToUnit,
    const std::function<void(PermitRecord&)>& complete)
{
    if (!m_authoritative) {
        if (m_verbose) {
            if (dstId == 0U)
                LogInfoEx(LOG_P25, "non-authoritative TG unpermit");
            else
                LogInfoEx(LOG_P25, "non-authoritative TG permit, srcId = %u, dstId = %u, u2u = %u, telInt = %u",
                    srcId, dstId, unitToUnit, telInt);
        }

        // if this a unpermit ensure we write TDUs
        if (m_permittedDstId != 0U && dstId == 0U) {
            for (uint8_t i = 0U; i < 2U; i++)
                writeRF_TDU(true);

            m_networkWatchdog.stop();
            m_voice->resetNet();
            m_data->resetReceivedBlocks();
            m_netState = RS_NET_IDLE;
        }
    }

    // the permit is built on a copy and stored as one unit, so that the RF thread and the main loop never pair part
    //  of this permit with part of the previous one
    PermitRecord permit = permitRecord();
    if (!m_authoritative) {
        permit.dstId = dstId;
        permit.srcId = (dstId != 0U && unitToUnit) ? srcId : 0U;

        // every permit names its own roaming source
        permit.roamWuid = 0U;
        permit.roamSuid = network::roaming::SUID();
        permit.group = network::roaming::SGID();
        permit.unitToUnit = (dstId != 0U) && unitToUnit;
        permit.telInt = (dstId != 0U) && telInt;

        // both parties of a unit-to-unit permit are own units named by their addresses until the permit says otherwise
        permit.srcParty = UnitParty();
        permit.dstParty = UnitParty();
        if (permit.unitToUnit) {
            permit.srcParty = ownUnitParty(permit.srcId);
            permit.dstParty = ownUnitParty(dstId);
        }
    }

    if (complete) {
        complete(permit);
    }

    storePermitRecord(permit);

    if (m_authoritative) {
        return;
    }

    // is this a data permit?
    if (dataPermit && m_sndcpSupport) {
        m_data->sndcpInitialize(dstId);
    }

    // an SU directed here listens for outbound frame sync before it transmits
    // a packet; an idle data channel must therefore key up on its own
    if (dstId != 0U && dataPermit && m_sndcpSupport) {
        m_dataChPermitHold.start();
        m_dataChKeepAlive.start();
    }
    else {
        m_dataChPermitHold.stop();
        m_dataChKeepAlive.stop();
    }
}

/* Records the roaming SU that is the source of the permitted call in a permit copy. */

void Control::permittedRoamingSource(PermitRecord& permit, uint32_t wuid, const network::roaming::SUID& suid, uint32_t poolStart,
    uint32_t poolEnd) const
{
    permit.poolStart = poolStart;
    permit.poolEnd = poolEnd;

    if (wuid == 0U || !suid.valid()) {
        return;
    }

    permit.roamWuid = wuid;
    permit.roamSuid = suid;

    if (m_verbose) {
        LogInfoEx(LOG_P25, "non-authoritative TG permit, roaming source, netId = $%05X, sysId = $%03X, unitId = %u, wuid = %u",
            suid.netId, suid.sysId, suid.unitId, wuid);
    }
}

/* Records both parties of the unit-to-unit call permitted on a non-authoritative host. */

void Control::permittedUnitParties(PermitRecord& permit, const UnitParty& src, const UnitParty& dst) const
{
    if (!permit.unitToUnit) {
        return;
    }

    permit.srcParty = src;
    permit.dstParty = dst;

    if (m_verbose && (src.foreign || src.wuid || dst.foreign || dst.wuid)) {
        LogInfoEx(LOG_P25, "non-authoritative TG permit, unit-to-unit parties, src = $%05X.$%03X.%u (address %u), dst = $%05X.$%03X.%u (address %u)",
            src.suid.netId, src.suid.sysId, src.suid.unitId, src.address, dst.suid.netId, dst.suid.sysId, dst.suid.unitId, dst.address);
    }
}

/* Tests whether an on-air address lies in the site's roaming WUID pool, using the pool of a permit copy. */

bool Control::isRoamingWuid(uint32_t wuid, const PermitRecord& permit) const
{
    if (m_wuidLookup->isPoolWuid(wuid)) {
        return true;
    }

    return permit.poolStart != 0U && wuid >= permit.poolStart && wuid <= permit.poolEnd;
}

/* Tests a network destination against the current voice-channel permit. */

bool Control::isPermittedNetworkTarget(uint32_t dstId, bool dstSuid, bool srcSuid, uint32_t netId, uint32_t sysId) const
{
    const PermitRecord permit = permitRecord();
    if (!permit.unitToUnit) {
        return dstId == permit.dstId;
    }

    // either party of the call may be the destination, by its home Unit ID; a flagged destination must also name
    //  its home system, and an unflagged one may be a foreign listener when the talker of another system is flagged
    for (const UnitParty* party : { &permit.srcParty, &permit.dstParty }) {
        if (dstId == 0U || party->suid.unitId != dstId) {
            continue;
        }

        if (dstSuid) {
            if (party->foreign && party->suid.netId == netId && party->suid.sysId == sysId) {
                return true;
            }
        }
        else if (!party->foreign || srcSuid) {
            return true;
        }
    }

    return false;
}

/* Gets the control byte of a P25 network frame to act on. */

uint8_t Control::networkControlByte(uint8_t controlByte) const
{
    // An older or non-roaming FNE never sets these flags, so a set flag from it is not trusted to bypass the access
    //  checks. The capability is read once per call and each caller reads the byte once per frame, so one frame is
    //  judged on one value; the capability clears when the link drops and on a new login, and a frame already in
    //  flight then gets the conservative older-host treatment.
    if (m_network == nullptr || !m_network->isMasterP25Capable()) {
        return (uint8_t)(controlByte & ~(network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
    }

    return controlByte;
}

/* Finds the local talkgroup a group homed in another system is served on at this site. */

bool Control::roamingGroupHeld(const network::roaming::SGID& sgid, uint32_t& wgid) const
{
    using namespace network::roaming;

    if (!SUID::validIdentity(sgid.netId, sgid.sysId) || sgid.groupId == 0U || sgid.groupId > ROAM_MAX_GROUP_ID) {
        return false;
    }

    // a group of this system is never named by its home identity toward its own sites
    if (sgid.netId == m_siteData.netId() && sgid.sysId == m_siteData.sysId()) {
        return false;
    }

    const PermitRecord permit = permitRecord();
    if (permit.dstId != 0U && permit.group.groupId != 0U && permit.group == sgid) {
        wgid = permit.dstId;
        return true;
    }

    if (m_roamingGroupClient->heldGroup(sgid, wgid)) {
        return true;
    }

    // a host without control learns no registration; it knows a group only by the configured map
    if (!m_enableControl) {
        return resolveRoamingGroup(sgid.netId, sgid.sysId, sgid.groupId, wgid);
    }

    return false;
}

/* Finds the group homed in another system the roamingGroupMap assigns to a local talkgroup. */

bool Control::mappedRoamingGroup(uint32_t wgid, network::roaming::SGID& sgid) const
{
    // the map is roaming configuration; without allowRoaming a local talkgroup keeps its plain name
    if (!m_allowRoaming) {
        return false;
    }

    for (const auto& entry : m_roamingGroupMap) {
        if (entry.second != wgid) {
            continue;
        }

        // unpack roamingGroupKey()
        sgid.netId = (uint32_t)((entry.first >> 28) & 0xFFFFFU);
        sgid.sysId = (uint32_t)((entry.first >> 16) & 0xFFFU);
        sgid.groupId = (uint32_t)(entry.first & 0xFFFFU);
        return true;
    }

    return false;
}

/* Gives the group client the groups this site holds without an affiliated unit. */

void Control::updateRoamingGroupInterest()
{
    std::vector<network::roaming::SGID> groups;

    // a voice channel learns its group from the permit, and a control channel from affiliations
    if (m_allowRoaming && !m_enableControl && m_controlChData.address().empty()) {
        for (const auto& entry : m_roamingGroupMap) {
            // unpack roamingGroupKey()
            network::roaming::SGID sgid;
            sgid.netId = (uint32_t)((entry.first >> 28) & 0xFFFFFU);
            sgid.sysId = (uint32_t)((entry.first >> 16) & 0xFFFU);
            sgid.groupId = (uint32_t)(entry.first & 0xFFFFU);
            groups.push_back(sgid);
        }
    }

    m_roamingGroupClient->setInterest(groups);
}

/* Finds the group homed in another system that group voice from RF on a local talkgroup belongs to. */

bool Control::foreignGroupOf(uint32_t srcId, uint32_t dstId, network::roaming::SGID& sgid) const
{
    using namespace network::roaming;

    if (dstId == 0U) {
        return false;
    }

    // a voice channel knows the group from its permit
    const PermitRecord permit = permitRecord();
    if (permit.dstId == dstId && permit.group.groupId != 0U) {
        sgid = permit.group;
        return true;
    }

    if (m_groupCall->foreignGrant(dstId, sgid)) {
        return true;
    }

    uint8_t status = RoamGroupStatus::REGISTERING;
    GroupServiceProfile profile;
    if (m_roamingGroupClient->acceptedGroup(srcId, dstId, sgid, status, profile)) {
        return true;
    }

    return mappedRoamingGroup(dstId, sgid);
}

/* Names group voice from RF for the network. */

bool Control::rfGroupVoiceNaming(uint32_t srcId, uint32_t dstId, UnitNaming& naming, bool& foreign) const
{
    foreign = false;

    network::roaming::SGID sgid;
    if (!foreignGroupOf(srcId, dstId, sgid)) {
        return true;
    }

    foreign = true;
    naming = UnitNaming();
    naming.dstId = sgid.groupId;
    naming.netId = sgid.netId;
    naming.sysId = sgid.sysId;
    naming.controlFlags = network::NET_CTRL_DST_SUID;

    // the talker is flagged only as a roaming SU of the group's own system; a unit of a third system is source 0,
    //  named in full in the talker SUID field when the master carries it
    network::roaming::SUID suid;
    if (roamingSource(srcId, suid)) {
        if (suid.netId != sgid.netId || suid.sysId != sgid.sysId) {
            if (m_network == nullptr || !m_network->isP25TalkerSuidActive()) {
                return false;
            }

            naming.srcId = 0U;
            naming.talker = suid;
            return true;
        }

        naming.srcId = suid.unitId;
        naming.controlFlags |= network::NET_CTRL_SRC_SUID;
        return true;
    }

    if (isRoamingWuid(srcId)) {
        return false;
    }

    naming.srcId = srcId;
    return true;
}

/* Stops this host's RF talker when the network denies it in call. */

void Control::rejectRFTalker(uint32_t srcId, uint32_t dstId)
{
    if (m_rfState == RS_RF_AUDIO && m_voice->m_rfLC.getSrcId() == srcId && m_voice->m_rfLC.getDstId() == dstId) {
        processInCallCtrl(network::NET_ICC::REJECT_TRAFFIC, dstId);
    }
}

/* Names the parties of unit-to-unit voice from RF for the network. */

bool Control::rfUnitVoiceNaming(uint32_t srcId, uint32_t dstId, UnitNaming& naming) const
{
    UnitParty src;
    UnitParty dst;
    const PermitRecord permit = permitRecord();
    if (!m_authoritative && permit.unitToUnit) {
        if (srcId != 0U && srcId == permit.srcParty.address) {
            src = permit.srcParty;
            dst = permit.dstParty;
        }
        else if (srcId != 0U && srcId == permit.dstParty.address) {
            src = permit.dstParty;
            dst = permit.srcParty;
        }
        else {
            return false;
        }
    }
    else if (!airUnitParty(srcId, src) || !airUnitParty(dstId, dst)) {
        // a host carrying its own control channel has no permit; the call it granted itself names the parties
        if (!m_authoritative || !m_unitCall->grantedParties(srcId, dstId, src, dst)) {
            return false;
        }
    }

    unitNaming(src, dst, naming);
    return true;
}

/* Tests whether unit-to-unit voice from RF that cannot be named for the network is between own units only. */

bool Control::isPlainUnitVoice(uint32_t srcId, uint32_t dstId) const
{
    const PermitRecord permit = permitRecord();
    return !isRoamingWuid(srcId, permit) && !isRoamingWuid(dstId, permit) && !permit.srcParty.foreign && !permit.srcParty.wuid &&
        !permit.dstParty.foreign && !permit.dstParty.wuid;
}

/* Tests whether the target of unit-to-unit voice from RF is a roaming SU or a unit of another system. */

bool Control::isRFForeignUnitTarget(uint32_t srcId, uint32_t dstId) const
{
    UnitNaming naming;
    return rfUnitVoiceNaming(srcId, dstId, naming) && naming.dstForeign;
}

/* Gets the source address this site shows on air for the source of the network message being processed. */

uint32_t Control::networkSourceAddress(uint32_t srcId) const
{
    if (m_netSourceRoaming) {
        return networkSourceToAir(m_netSourceSuid);
    }

    return srcId;
}

/* Applies the roaming rules to a trunking block from the network. */

bool Control::processNetworkRoamingTSBK(lc::TSBK* tsbk, const lc::LC& control, bool inbound, uint32_t srcId, uint32_t& dstId)
{
    assert(tsbk != nullptr);

    // a group homed in another system is named by its home identity; a group voice grant answers a request
    //  of this site, an emergency alarm is handled as one on the talkgroup the group is served on here, and
    //  nothing else naming such a group is aired
    if (m_netDstGroup) {
        if (m_enableControl && tsbk->getLCO() == TSBKO::IOSP_GRP_VCH) {
            uint8_t serviceOptions = (tsbk->getEmergency() ? 0x80U : 0x00U) +   // Emergency Flag
                (tsbk->getEncrypted() ? 0x40U : 0x00U) +                        // Encrypted Flag
                (tsbk->getPriority() & 0x07U);                                  // Priority
            m_groupCall->processGranted(srcId, control.getDstId(), serviceOptions);
        }

        if (!inbound || tsbk->getLCO() != TSBKO::ISP_EMERG_ALRM_REQ) {
            return true;
        }

        dstId = control.getDstId();
        tsbk->setDstId(dstId);
    }

    // a unit destination named by its home identity is not served by network trunking blocks
    if (m_netDstRoaming) {
        LogWarning(LOG_NET, P25_TSDU_STR ", %s, service to roaming unit $%05X.$%03X.%u not supported, not aired",
            tsbk->toString(true).c_str(), m_netDstSuid.netId, m_netDstSuid.sysId, m_netDstSuid.unitId);
        return true;
    }

    // unit-to-unit service with a roaming or foreign unit is set up by unit call control, never by grants
    //  or answer blocks from the network
    if (m_netSourceRoaming && (tsbk->getLCO() == TSBKO::IOSP_UU_VCH || tsbk->getLCO() == TSBKO::IOSP_UU_ANS)) {
        LogWarning(LOG_NET, P25_TSDU_STR ", %s, unit-to-unit block naming roaming unit $%05X.$%03X.%u, not aired",
            tsbk->toString(true).c_str(), m_netSourceSuid.netId, m_netSourceSuid.sysId, m_netSourceSuid.unitId);
        return true;
    }

    return false;
}

/* Tests whether the source of a network trunking block repeated on air is one this site never places on air. */

bool Control::isUnairedNetworkSource(uint32_t srcId) const
{
    // the block names a roaming SU by its home Unit ID, which is never placed on air; on a group
    //  homed elsewhere a source of a third system is Unit ID 0
    return m_netSourceRoaming || (m_netDstGroup && srcId == 0U);
}

/* Decides whether network voice names its talker by the Source ID Extension and finds the identity it carries. */

bool Control::networkExplicitSource(uint32_t netId, uint32_t sysId, uint32_t srcId, bool unitToUnit,
    network::roaming::SUID& source, bool& homeElsewhere) const
{
    const uint32_t siteNetId = lc::LC::getSiteData().netId();
    const uint32_t siteSysId = lc::LC::getSiteData().sysId();

    // a source named by its home identity, or in a unit-to-unit call a listener named by its home identity, of a Home
    //  system (WACN ID or System ID) other than this site's requires the extension (TIA-102.AABD-B 7.1.5, 7.3.7)
    const bool srcHomeElsewhere = m_netSourceRoaming &&
        (m_netSourceSuid.netId != siteNetId || m_netSourceSuid.sysId != siteSysId);
    const bool dstHomeElsewhere = unitToUnit && m_netDstRoaming &&
        (m_netDstSuid.netId != siteNetId || m_netDstSuid.sysId != siteSysId);
    homeElsewhere = srcHomeElsewhere || dstHomeElsewhere;

    // the extension carries the talker's complete SUID: a roaming source's home identity, never the WUID or 0 the
    //  voice-user link control shows at this site; an unflagged talker beside such a listener is a unit of this system
    if (srcHomeElsewhere) {
        source = m_netSourceSuid;
        return true;
    }

    if (dstHomeElsewhere) {
        source = network::roaming::SUID{ siteNetId, siteSysId, srcId };
        return true;
    }

    // any other talker is named by the extension only with allowExplicitSourceId, when the traffic names a System ID
    //  other than this site's
    if (m_allowExplicitSourceId && sysId != siteSysId) {
        source = network::roaming::SUID{ netId, sysId, srcId };
        return true;
    }

    return false;
}

/* Names the source of a message from RF for the network. */

bool Control::rfSourceNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const
{
    // the network knows a roaming SU by its home identity; a pool WUID never leaves the site
    const uint32_t srcId = netLC.getSrcId();
    network::roaming::SUID suid;
    if (roamingSource(srcId, suid)) {
        netLC.setSrcId(suid.unitId);
        netLC.setNetId(suid.netId);
        netLC.setSysId(suid.sysId);
        controlByte |= network::NET_CTRL_SRC_SUID;
        return true;
    }

    return !isRoamingWuid(srcId);
}

/* Names both units of unit-to-unit traffic from RF for the network. */

bool Control::rfUnitNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const
{
    const uint32_t srcId = netLC.getSrcId();
    const uint32_t dstId = netLC.getDstId();
    UnitNaming naming;
    if (!rfUnitVoiceNaming(srcId, dstId, naming)) {
        // own units the lookup cannot describe (such as address 0) cross the network as received
        return isPlainUnitVoice(srcId, dstId);
    }

    netLC.setSrcId(naming.srcId);
    netLC.setDstId(naming.dstId);
    if (naming.controlFlags != 0U) {
        netLC.setNetId(naming.netId);
        netLC.setSysId(naming.sysId);
    }

    controlByte |= naming.controlFlags;
    return true;
}

/* Names voice from RF for the network. */

bool Control::rfVoiceNetworkNaming(lc::LC& netLC, uint8_t& controlByte, bool terminator, network::roaming::SUID* talker) const
{
    const uint32_t srcId = netLC.getSrcId();
    const uint32_t dstId = netLC.getDstId();
    if (netLC.getGroup()) {
        UnitNaming groupNaming;
        bool foreignGroup = false;
        if (!rfGroupVoiceNaming(srcId, dstId, groupNaming, foreignGroup)) {
            if (terminator) {
                LogWarning(LOG_RF, P25_TDU_STR ", group voice not sent to the network, talker cannot be named on the group homed elsewhere, srcId = %u, dstId = %u",
                    srcId, dstId);
            }
            return false;
        }

        if (foreignGroup) {
            // a group homed in another system is named by its home identity, never as this system's talkgroup; a talker
            //  of a third system goes in the talker SUID field, which a caller that cannot write it does not send
            if (groupNaming.talker.unitId != 0U) {
                if (talker == nullptr) {
                    return false;
                }

                *talker = groupNaming.talker;
            }

            netLC.setSrcId(groupNaming.srcId);
            netLC.setDstId(groupNaming.dstId);
            netLC.setNetId(groupNaming.netId);
            netLC.setSysId(groupNaming.sysId);
            controlByte |= groupNaming.controlFlags;
            return true;
        }

        return rfSourceNetworkNaming(netLC, controlByte);
    }

    // unit-to-unit voice names each unit as the network knows it; on a voice channel the far unit is the
    //  permitted unit that is not talking
    if (!rfUnitNetworkNaming(netLC, controlByte)) {
        if (terminator) {
            LogWarning(LOG_RF, P25_TDU_STR ", unit-to-unit voice not sent to the network, units cannot be named, srcId = %u, dstId = %u",
                srcId, dstId);
        }
        return false;
    }

    return true;
}

/* Names a terminator with link control from RF for the network. */

bool Control::rfTerminatorNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const
{
    // the network knows a roaming SU by its home identity, as on the voice path; a pool WUID never leaves the site.
    //  A terminator that names no source (such as call termination) is sent as received.
    if (netLC.getSrcId() == 0U) {
        return true;
    }

    if (netLC.getLCO() == LCO::PRIVATE) {
        return rfUnitNetworkNaming(netLC, controlByte);
    }

    // a group homed in another system is named by its home identity, as the call's voice is
    if (netLC.getLCO() == LCO::GROUP) {
        UnitNaming groupNaming;
        bool foreignGroup = false;
        if (!rfGroupVoiceNaming(netLC.getSrcId(), netLC.getDstId(), groupNaming, foreignGroup)) {
            return false;
        }

        if (foreignGroup) {
            netLC.setSrcId(groupNaming.srcId);
            netLC.setDstId(groupNaming.dstId);
            netLC.setNetId(groupNaming.netId);
            netLC.setSysId(groupNaming.sysId);
            controlByte |= groupNaming.controlFlags;
            return true;
        }
    }

    return rfSourceNetworkNaming(netLC, controlByte);
}

/* Tests whether voice from RF may be offered to the network at all. */

bool Control::isRFVoiceNetworkAddressable(uint32_t srcId, uint32_t dstId, bool group) const
{
    return !m_wuidLookup->isPoolWuid(srcId) && (group || !m_wuidLookup->isPoolWuid(dstId));
}

/* Tests whether voice from RF that holds no grant may be granted only on request through roaming call control. */

bool Control::isRFRoamingGrantRequired(uint32_t srcId, uint32_t dstId, bool group, bool emergency) const
{
    // a pool WUID is a roaming SU only while it is registered here
    network::roaming::SUID suid;
    if (m_wuidLookup->isPoolWuid(srcId) && !roamingSource(srcId, suid)) {
        return true;
    }

    // a roamer may initiate only the group calls its home's u-gcall names (BACA 3.8.2.4); its request for any other
    //  is denied, so its voice takes no grant without one
    if (group && roamingSource(srcId, suid)) {
        RoamingClient::Profile profile;
        if (m_roamingClient->roamerProfile(suid, profile) && !network::roaming::P25Roaming::groupCallPermitted(profile.groupCall, emergency)) {
            return true;
        }
    }

    if (group) {
        network::roaming::SGID sgid;
        return foreignGroupOf(srcId, dstId, sgid);
    }

    return m_wuidLookup->isPoolWuid(dstId) || isRFForeignUnitTarget(srcId, dstId);
}

/* Names a grant demand for voice from RF for the network. */

bool Control::rfGrantDemandNaming(uint32_t srcId, uint32_t dstId, bool group, lc::LC& demandLC, uint8_t& controlByte) const
{
    // a group homed in another system is named by its home identity; a talker that cannot be named on
    //  it sends no grant demand
    UnitNaming naming;
    bool foreignGroup = false;
    // a talker named only in the talker SUID field sends no grant demand, as before
    const bool named = !group || (rfGroupVoiceNaming(srcId, dstId, naming, foreignGroup) && naming.talker.unitId == 0U);
    if (foreignGroup && named) {
        demandLC.setSrcId(naming.srcId);
        demandLC.setDstId(naming.dstId);
        demandLC.setNetId(naming.netId);
        demandLC.setSysId(naming.sysId);
        controlByte |= naming.controlFlags;
    }

    return named;
}

/* Names the source of a request from RF for the network. */

network::roaming::SUID Control::rfNetworkSource(uint32_t srcId, bool roaming) const
{
    // the network knows a roaming SU by its home identity, never by its WUID
    network::roaming::SUID suid;
    if (roaming && roamingSource(srcId, suid)) {
        return suid;
    }

    network::roaming::SUID own;
    own.unitId = srcId;
    return own;
}

/* Names the source of a grant release returned to the network for a network grant. */

network::roaming::SUID Control::networkGrantSource(uint32_t srcId) const
{
    // the network's own identities are returned, a roaming source with its home system; a WUID never leaves the site
    const bool roamingSrc = m_netSourceRoaming;
    network::roaming::SUID suid;
    suid.netId = roamingSrc ? m_netSourceSuid.netId : 0U;
    suid.sysId = roamingSrc ? m_netSourceSuid.sysId : 0U;
    suid.unitId = srcId;
    return suid;
}

/* Fills the roaming fields of a group voice channel permit request. */

void Control::fillGroupPermitRoaming(json::object& req, uint32_t srcId, uint32_t dstId) const
{
    // the voice channel has no WUID table; name the site's pool and the roaming source of this call
    if (m_wuidLookup->poolStart() != 0U) {
        uint32_t poolStart = m_wuidLookup->poolStart();
        uint32_t poolEnd = m_wuidLookup->poolEnd();
        req["roamPoolStart"].set<uint32_t>(poolStart);
        req["roamPoolEnd"].set<uint32_t>(poolEnd);

        lookups::P25WuidLookup::SUID suid;
        if (m_wuidLookup->findByWuid(srcId, suid)) {
            uint32_t wuid = srcId;
            req["roamWuid"].set<uint32_t>(wuid);
            req["roamNetId"].set<uint32_t>(suid.netId);
            req["roamSysId"].set<uint32_t>(suid.sysId);
            req["roamUnitId"].set<uint32_t>(suid.unitId);
        }
    }

    // a grant for a group homed in another system names the group, which its voice crosses the network by
    network::roaming::SGID grantGroup;
    if (m_groupCall->foreignGrant(dstId, grantGroup)) {
        req["roamGrpNetId"].set<uint32_t>(grantGroup.netId);
        req["roamGrpSysId"].set<uint32_t>(grantGroup.sysId);
        req["roamGrpId"].set<uint32_t>(grantGroup.groupId);
    }
}

/* Fills the roaming fields of a unit-to-unit voice channel permit request. */

void Control::fillUnitPermitRoaming(json::object& req, const UnitParty& grantSrc, const UnitParty& grantDst, bool swapped) const
{
    // the permit names its parties in the order of the grant held for the call
    const UnitParty& src = swapped ? grantDst : grantSrc;
    const UnitParty& dst = swapped ? grantSrc : grantDst;

    // the voice channel has no WUID table; describe each unit that is not an own unit named by its
    //  address: a roaming SU here by its WUID and home identity, a foreign SU elsewhere by its identity
    if (m_wuidLookup->poolStart() != 0U) {
        uint32_t poolStart = m_wuidLookup->poolStart();
        uint32_t poolEnd = m_wuidLookup->poolEnd();
        req["roamPoolStart"].set<uint32_t>(poolStart);
        req["roamPoolEnd"].set<uint32_t>(poolEnd);
    }

    const auto describe = [&req](const char* wuidKey, const char* netKey, const char* sysKey, const char* unitKey,
        const UnitParty& party) {
        if (!party.foreign && !party.wuid) {
            return;
        }

        uint32_t netId = party.suid.netId;
        uint32_t sysId = party.suid.sysId;
        uint32_t unitId = party.suid.unitId;
        if (party.address != 0U) {
            uint32_t wuid = party.address;
            req[wuidKey].set<uint32_t>(wuid);
        }
        req[netKey].set<uint32_t>(netId);
        req[sysKey].set<uint32_t>(sysId);
        req[unitKey].set<uint32_t>(unitId);
    };

    describe("roamWuid", "roamNetId", "roamSysId", "roamUnitId", src);
    describe("roamDstWuid", "roamDstNetId", "roamDstSysId", "roamDstUnitId", dst);
}

/* Helper to process a unit de-registration from the affiliation table. */

void Control::processUnitDereg(uint32_t srcId, bool automatic)
{
    // roaming SU WUIDs are local only and return to the pool (TIA-102.AABD-B 6.6.1)
    const bool roaming = m_wuidLookup->isPoolWuid(srcId);
    if (roaming) {
        lookups::P25WuidLookup::SUID suid;
        if (m_wuidLookup->findByWuid(srcId, suid)) {
            const network::roaming::SUID roamSuid = { suid.netId, suid.sysId, suid.unitId };

            // a home-registered roamer leaving here (U_DE_REG_REQ, WUID expiry) is reported to its home and forgotten,
            //  so a later registration asks the home again; Home Deregistration and policy releases forget
            //  the roamer first, so they send nothing
            if (m_roamingClient->isRoamer(roamSuid)) {
                m_roamingClient->servingDeregistration(roamSuid);
            }

            if (m_network != nullptr) {
                m_network->announceUnitDeregistrationSUID(roamSuid);
            }
        }

        // the unit's group homed elsewhere ends with its registration here (a move to another site included), so the
        //  FNE drops this site's report now rather than at its next reconciliation
        m_roamingGroupClient->release(srcId);
        m_wuidLookup->release(srcId);
    }

    if (m_network != nullptr && !roaming)
        m_network->announceUnitDeregistration(srcId, network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);

    // fire off a U_REG_CMD to get the SU to re-affiliate; expiry can run off the RF thread, so a roaming WUID's
    //  command uses the standard MFID instead of m_lastMFID, while a home unit keeps the legacy m_lastMFID behavior
    if (m_enableControl && automatic) {
        m_control->writeRF_TSDU_U_Reg_Cmd(srcId, roaming);
    }
}
