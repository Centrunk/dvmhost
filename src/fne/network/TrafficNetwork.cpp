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
#include "common/p25/kmm/KMMFactory.h"
#include "common/json/json.h"
#include "common/Log.h"
#include "common/StopWatch.h"
#include "common/Utils.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/TagDMRData.h"
#include "network/callhandler/TagP25Data.h"
#include "network/callhandler/TagP25P2Data.h"
#include "network/callhandler/TagNXDNData.h"
#include "network/callhandler/TagAnalogData.h"
#include "network/P25OTARService.h"
#include "HostFNE.h"
#include "FNEMain.h"

using namespace network;
using namespace network::callhandler;

#include <cassert>
#include <chrono>
#include <fstream>
#include <algorithm>

// ---------------------------------------------------------------------------
//  Constants
// ---------------------------------------------------------------------------

const uint8_t MAX_PEER_LIST_BEFORE_FLUSH = 10U;
const uint32_t MAX_RID_LIST_CHUNK = 50U;

const uint32_t MAX_MISSED_ACL_UPDATES = 10U;

const uint64_t PACKET_LATE_TIME = 250U; // 250ms

// interval between P25 roaming service timer sweeps, in milliseconds
const uint32_t ROAMING_CLOCK_INTERVAL_MS = 100U;

const uint32_t FIXED_HA_UPDATE_INTERVAL = 30U; // 30s

const uint64_t ROAMING_DROP_WARN_TIME = 60000U; // 60s between warnings per peer for P25 roaming traffic not sent or not accepted

// ---------------------------------------------------------------------------
//  Static Class Members
// ---------------------------------------------------------------------------

std::timed_mutex TrafficNetwork::s_keyQueueMutex;
std::timed_mutex TrafficNetwork::s_kekKeyQueueMutex;

std::array<std::mutex, PEER_STATE_LOCK_STRIPES> TrafficNetwork::s_peerStateLocks;

// ---------------------------------------------------------------------------
//  Public Class Members
// ---------------------------------------------------------------------------

/* Initializes a new instance of the TrafficNetwork class. */

TrafficNetwork::TrafficNetwork(HostFNE* host, const std::string& address, uint16_t port, uint32_t peerId, const std::string& password,
    std::string identity, bool debug, bool kmfDebug, bool verbose, bool reportPeerPing,
    bool dmr, bool p25, bool p25P2, bool nxdn, bool analog,
    uint32_t parrotDelay, bool parrotGrantDemand, bool allowActivityTransfer, bool allowDiagnosticTransfer, 
    bool logActivityToLog, uint32_t pingTime, uint32_t updateLookupTime, uint16_t workerCnt) :
    BaseNetwork(peerId, true, debug, true, true, allowActivityTransfer, allowDiagnosticTransfer),
    m_tagDMR(nullptr),
    m_tagP25(nullptr),
    m_tagP25P2(nullptr),
    m_tagNXDN(nullptr),
    m_tagAnalog(nullptr),
    m_p25OTARService(nullptr),
    m_host(host),
    m_address(address),
    m_port(port),
    m_password(password),
    m_encryptedTrafficConn(false),
    m_isReplica(false),
    m_dmrEnabled(dmr),
    m_p25Enabled(p25),
    m_p25P2Enabled(p25P2),
    m_nxdnEnabled(nxdn),
    m_analogEnabled(analog),
    m_parrotDelay(parrotDelay),
    m_parrotDelayTimer(1000U, 0U, parrotDelay),
    m_parrotGrantDemand(parrotGrantDemand),
    m_parrotOnlyOriginating(false),
    m_parrotOverrideSrcId(0U),
    m_kmfServicesEnabled(false),
    m_kmfRsi(P25DEF::KMF_DEFAULT_RSI),
    m_kmfAllowRID0(false),
    m_kmfForgeSrcLLId(false),
    m_kmfEncKeyRequest(false),
    m_kmfPresharedKey(nullptr),
    m_kmfWarmStart(true),
    m_kmfChangeoverAfterRekey(true),
    m_kmfDebug(kmfDebug),
    m_ridLookup(nullptr),
    m_ridAliasLookup(nullptr),
    m_tidLookup(nullptr),
    m_peerListLookup(nullptr),
    m_adjSiteMapLookup(nullptr),
    m_cryptoLookup(nullptr),
    m_status(NET_STAT_INVALID),
    m_peers(),
    m_peersMutex(),
    m_peerReplicaPeers(),
    m_peerReplicaPeersMutex(),
    m_peerAffiliations(),
    m_peerAffiliationsMutex(),
    m_peerDiagnosticRules(),
    m_affiliationUpdateMutex(),
    m_unitRouteRegistry(),
    m_roamingConfig(),
    m_issiGateways(),
    m_issiGatewayConfig(),
    m_issiRoleClient(),
    m_issiGatewayHomeHandler(),
    m_foreignAffiliations(),
    m_roamingHost(nullptr),
    m_roaming(nullptr),
    m_roamingCall(nullptr),
    m_roamingGroupHost(nullptr),
    m_roamingGroupCall(nullptr),
    m_roamingSuppDataHost(nullptr),
    m_roamingSuppData(nullptr),
    m_roamingRevalidateTimer(1000U, 5U),
    m_roamingClockTimer(1000U, 0U, ROAMING_CLOCK_INTERVAL_MS),
    m_upstreamRoamingState(),
    m_issiGatewayLinks(),
    m_issiGatewayLinkEpoch(0U),
    m_subscriberOperations(5, 10),
    m_subscriberOperationProxyPending(),
    m_subscriberOperationProxyMutex(),
    m_subscriberOperationProxyNextId(1U),
    m_ccPeerMap(),
    m_peerReplicaKeyQueue(),
    m_peerReplicaKEKKeyQueue(),
    m_globalAff(nullptr),
    m_treeRoot(nullptr),
    m_treeLock(),
    m_peerReplicaHAParams(),
    m_advertisedHAAddress(),
    m_advertisedHAPort(TRAFFIC_DEFAULT_PORT),
    m_haEnabled(false),
    m_maintainenceTimer(1000U, pingTime),
    m_updateLookupTimer(1000U, (updateLookupTime * 60U)),
    m_haUpdateTimer(1000U, FIXED_HA_UPDATE_INTERVAL),
    m_patchStatusRegistry(),
    m_patchStatusEnabled(true),
    m_softConnLimit(0U),
    m_enableSpanningTree(true),
    m_logSpanningTreeChanges(false),
    m_spanningTreeFastReconnect(true),
    m_callCollisionTimeout(5U),
    m_disallowAdjStsBcast(false),
    m_disallowExtAdjStsBcast(true),
    m_disallowRadioMonitor(true),
    m_allowConvSiteAffOverride(false),
    m_disallowCallTerm(false),
    m_restrictGrantToAffOnly(false),
    m_enableRIDInCallCtrl(true),
    m_disallowInCallCtrl(false),
    m_rejectUnknownRID(false),
    m_maskOutboundPeerID(false),
    m_maskOutboundPeerIDForNonPL(false),
    m_filterTerminators(true),
    m_forceListUpdate(false),
    m_privateCallRoutingEnabled(true),
    m_privateCallUnknownDestination("reject"),
    m_privateCallLearnFromTraffic(true),
    m_privateCallRouteLifetime(300U),
    m_privateCallQueryTimeout(1000U),
    m_enableMetrics(false),
    m_metricsLogRawData(false),
    m_enableInfluxDB(false),
    m_influxServerAddress("127.0.0.1"),
    m_influxServerPort(8086U),
    m_influxServerToken(),
    m_influxOrg("dvm"),
    m_influxBucket("dvm"),
    m_enableSQLite(false),
    m_sqliteDBFile("metrics.db"),
    m_sqliteDB(nullptr),
    m_sqlitePruneAfterDays(30U),
    m_sqlitePruneIntervalMinutes(60U),
    m_jitterBufferEnabled(false),
    m_jitterMaxSize(4U),
    m_jitterMaxWait(40000U),
    m_provisioningStore(".", false),
    m_threadPool(workerCnt, "fne"),
    m_metadataUpdateThreadPool(workerCnt / 2U, "mupdt"),
    m_healthDataPlaneEpoch(0U),
    m_healthLastDataPlaneTick(0U),
    m_healthPacketsReceived(0U),
    m_healthProtocolPacketsReceived(0U),
    m_healthLastPacketReceived(0U),
    m_healthLastProtocolPacketReceived(0U),
    m_healthTasksSubmitted(0U),
    m_healthTasksCompleted(0U),
    m_healthLastTaskProgress(0U),
    m_healthTaskEnqueueFailures(0U),
    m_metadataUpdateMutex(),
    m_metadataUpdateState(),
    m_packetDataBroadcast(false),
    m_sndcpStartAddr(__IP_FROM_STR("10.10.1.10")),
    m_sndcpEndAddr(__IP_FROM_STR("10.10.1.254")),
    m_disablePacketData(false),
    m_dumpPacketData(false),
    m_verbosePacketData(false),
    m_vtunQueueMaxFrames(128U),
    m_vtunQueueMaxBytes(262144U),
    m_verifyPeerSystem(false),
    m_systemDMRNetId(1U),
    m_systemNetId(p25::defines::WACN_STD_DEFAULT),
    m_systemSysId(1U),
    m_logActivityToLog(logActivityToLog),
    m_logDenials(false),
    m_logUpstreamCallStartEnd(true),
    m_reportPeerPing(reportPeerPing),
    m_verbose(verbose),
    m_dmrCHDebug(debug),
    m_p25CHDebug(debug),
    m_nxdnCHDebug(debug),
    m_analogCHDebug(debug)
{
    assert(host != nullptr);
    assert(!address.empty());
    assert(port > 0U);
    assert(!password.empty());

    m_peers.reserve(MAX_HARD_CONN_CAP);
    m_peerReplicaPeers.reserve(MAX_HARD_CONN_CAP);
    m_peerAffiliations.reserve(MAX_HARD_CONN_CAP);
    m_ccPeerMap.reserve(MAX_HARD_CONN_CAP);

    m_tagDMR = new TagDMRData(this, debug);
    m_tagP25 = new TagP25Data(this, debug);
    m_tagP25P2 = new TagP25P2Data(this, debug);
    m_tagNXDN = new TagNXDNData(this, debug);
    m_tagAnalog = new TagAnalogData(this, debug);

    m_p25OTARService = new P25OTARService(this, m_tagP25->packetData(), kmfDebug, verbose);

    m_globalAff = new fne_lookups::AffiliationLookup("GlobalAffiliations", nullptr, false);

    m_roamingHost = new RoamingHostAdapter(this);
    m_roaming = new P25RoamingService(m_roamingHost);
    m_roamingCall = new P25RoamingCallService(m_roaming, m_roamingHost);
    m_roamingGroupHost = new RoamingGroupCallAdapter(this);
    m_roamingGroupCall = new P25RoamingGroupCallService(m_roaming, m_roamingHost, m_roamingGroupHost);
    m_roamingSuppDataHost = new RoamingSuppDataAdapter(this);
    m_roamingSuppData = new P25RoamingSuppDataService(m_roaming, m_roamingHost, m_roamingSuppDataHost);
    m_roamingRevalidateTimer.start();
    m_roamingClockTimer.start();

    SpanningTree::s_maxUpdatesBeforeReparent = (uint8_t)host->m_maxMissedPings;
    m_treeRoot = new SpanningTree(peerId, peerId, nullptr);
    m_treeRoot->identity(identity);

    /*
    ** Initialize Threads
    */

#if !defined(CATCH2_TEST_COMPILATION)
    Thread::runAsThread(this, threadParrotHandler);
#endif
}

/* Finalizes a instance of the TrafficNetwork class. */

TrafficNetwork::~TrafficNetwork()
{
    if (m_kmfServicesEnabled) {
        m_p25OTARService->close();
    }

    TrafficNetwork::MetricsLogging::finalize(this);

    delete m_p25OTARService;

    delete m_tagDMR;
    delete m_tagP25;
    delete m_tagP25P2;
    delete m_tagNXDN;
    delete m_tagAnalog;

    delete m_roamingSuppData;
    delete m_roamingSuppDataHost;
    delete m_roamingGroupCall;
    delete m_roamingGroupHost;
    delete m_roamingCall;
    delete m_roaming;
    delete m_roamingHost;
}

/* Sets this FNE's P25 system identity and roaming parameters. */

void TrafficNetwork::setP25RoamingConfig(const P25RoamingConfig& config)
{
    m_roamingConfig = config;

    // a zero identity disables the mobility service
    m_roaming->setIdentity(config.netId(), config.sysId(), config.expires());
    m_roaming->setGroupSystems(config.groupSystems());
    m_roaming->setPinnedSystems(config.peerSystems());

    // the working unit IDs of roaming units, assigned here for every site host that negotiates it
    m_roaming->setWuidPool(config.wuidStart(), config.wuidEnd());

    // the home location and radio inhibit records of this system's units survive a restart only with a state file;
    //  without one (or without roaming) no file is read or written
    m_roaming->setStateFile(config.enabled() ? config.stateFile() : std::string());
    if (config.enabled() && !config.stateFile().empty()) {
        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        m_roaming->loadState(now);
    }

    // radio inhibit and uninhibit of this system's units requested from another system
    m_roamingSuppData->setInhibitSystems(config.inhibitSystems());

    // this system's site hosts allowed to originate an operator's radio inhibit or uninhibit of a roaming unit
    m_roamingSuppData->setOperatorPeers(config.operatorPeers());

    // the idle safety net of the call roles that do not decide a call's end
    m_roamingCall->setIdleTimeout(config.callIdleTimeout() * 1000U);
    m_roamingGroupCall->setIdleTimeout(config.callIdleTimeout() * 1000U);

    // the remote ISSI systems this system's gateways may serve; without roaming none is permitted, so no gateway is
    //  admitted
    m_issiGateways.configure(config.enabled() ? config.issiGatewaySystems() : std::vector<roaming::RfssIdentity>(),
        static_cast<uint64_t>(config.issiGatewayGuardTime()) * 1000U);
}

/* Helper to set configuration options. */

void TrafficNetwork::setOptions(yaml::Node& conf, bool printOptions)
{
    m_disallowAdjStsBcast = conf["disallowAdjStsBcast"].as<bool>(false);
    m_disallowExtAdjStsBcast = conf["disallowExtAdjStsBcast"].as<bool>(true);
    m_disallowRadioMonitor = conf["disallowRadioMonitor"].as<bool>(true);
    m_allowConvSiteAffOverride = conf["allowConvSiteAffOverride"].as<bool>(true);
    m_enableRIDInCallCtrl = conf["enableRIDInCallCtrl"].as<bool>(false);
    m_disallowInCallCtrl = conf["disallowInCallCtrl"].as<bool>(false);
    m_rejectUnknownRID = conf["rejectUnknownRID"].as<bool>(false);
    m_maskOutboundPeerID = conf["maskOutboundPeerID"].as<bool>(false);
    m_maskOutboundPeerIDForNonPL = conf["maskOutboundPeerIDForNonPeerLink"].as<bool>(false);
    m_disallowCallTerm = conf["disallowCallTerm"].as<bool>(false);
    m_softConnLimit = conf["connectionLimit"].as<uint32_t>(MAX_HARD_CONN_CAP);

    if (m_softConnLimit > MAX_HARD_CONN_CAP) {
        m_softConnLimit = MAX_HARD_CONN_CAP;
    }

    // always force disable ADJ_STS_BCAST to neighbor FNE peers if the all option
    // is enabled
    if (m_disallowAdjStsBcast) {
        m_disallowExtAdjStsBcast = true;
    }

    // High Availability (HA) configuration
    yaml::Node& haParams = conf["ha"];
    m_advertisedHAAddress = haParams["advertisedWANAddress"].as<std::string>();
    m_advertisedHAPort = (uint16_t)haParams["advertisedWANPort"].as<uint32_t>(TRAFFIC_DEFAULT_PORT);
    m_haEnabled = haParams["enable"].as<bool>(false);

    if (m_haEnabled) {
        uint32_t ipAddr = __IP_FROM_STR(m_advertisedHAAddress);
        HAParameters params = HAParameters(m_peerId, ipAddr, m_advertisedHAPort);
        m_peerReplicaHAParams.push_back(params);
    }

    // jitter buffer configuration
    yaml::Node jitterConf = conf["jitterBuffer"];
    m_jitterBufferEnabled = jitterConf["enable"].as<bool>(false);
    m_jitterMaxSize = (uint16_t)jitterConf["defaultMaxSize"].as<uint32_t>(DEFAULT_JITTER_MAX_SIZE);
    m_jitterMaxWait = jitterConf["defaultMaxWait"].as<uint32_t>(DEFAULT_JITTER_MAX_WAIT);

    // clamp jitter buffer parameters
    if (m_jitterMaxSize < MIN_JITTER_MAX_SIZE)
        m_jitterMaxSize = MIN_JITTER_MAX_SIZE;
    if (m_jitterMaxSize > MAX_JITTER_MAX_SIZE)
        m_jitterMaxSize = MAX_JITTER_MAX_SIZE;
    if (m_jitterMaxWait < MIN_JITTER_MAX_WAIT)
        m_jitterMaxWait = MIN_JITTER_MAX_WAIT;
    if (m_jitterMaxWait > MAX_JITTER_MAX_WAIT)
        m_jitterMaxWait = MAX_JITTER_MAX_WAIT;

    // provisioning configuration
    yaml::Node provisioningConf = conf["provisioning"];
    const std::string provisioningPath = provisioningConf["filePath"].as<std::string>(".");
    m_provisioningStore = ProvisioningStore(provisioningPath, provisioningConf["enable"].as<bool>(false));

    // Spanning tree configuration
    m_enableSpanningTree = conf["enableSpanningTree"].as<bool>(true);

    if (!m_enableSpanningTree) {
        LogWarning(LOG_MASTER, "WARNING: Disabling the peer spanning tree is not recommended! This can cause network loops and other issues in a multi-peer FNE network.");
    }

    m_logSpanningTreeChanges = conf["logSpanningTreeChanges"].as<bool>(false);
    m_spanningTreeFastReconnect = conf["spanningTreeFastReconnect"].as<bool>(true);

    m_parrotOnlyOriginating = conf["parrotOnlyToOrginiatingPeer"].as<bool>(false);
    m_parrotOverrideSrcId = conf["parrotOverrideSrcId"].as<uint32_t>(0U);
    if (m_parrotOverrideSrcId > 0U && m_parrotOverrideSrcId > 16777200U) {
        LogWarning(LOG_MASTER, "Parrot Override Source ID %u is out of valid range (1 - 16777200), disabling override.", m_parrotOverrideSrcId);
        m_parrotOverrideSrcId = 0U;
    }

    // System Identification configuration
    yaml::Node systemIdentificationConf = conf["systemIdentification"];
    m_verifyPeerSystem = systemIdentificationConf["verify"].as<bool>(false);
    m_systemDMRNetId = systemIdentificationConf["dmrNetId"].as<uint16_t>(1U);

    m_systemNetId = (uint32_t)::strtoul(systemIdentificationConf["netId"].as<std::string>("BB800").c_str(), NULL, 16);
    m_systemNetId = p25::P25Utils::netId(m_systemNetId);

    /*
    ** By disabling these checks, you are a giant toolbag and you are being highly irresponsible and negligent ..
    ** These protections are not to stop you from using BEExx as a WACN on the trunked systems you build with this, it 
    ** is to prevent poorly programmed subscribers of business, or public safety members from ROAMING to your trunked system
    ** potentially cutting off their communications and possibly endangering their lives if they roam while in an 
    ** emergency situation. I implore you to reconsider using BEExx as a WACN and to respect the safety of others.
    */
    if (m_systemNetId >= 0xBEE00 && m_systemNetId <= 0xBEEFF) {
        ::fatal("illegal P25 WACN\n");
    }

    m_systemSysId = (uint32_t)::strtoul(systemIdentificationConf["sysId"].as<std::string>("001").c_str(), NULL, 16);
    m_systemSysId = p25::P25Utils::sysId(m_systemSysId);

    /*
    ** By disabling these checks, you are a giant toolbag and you are being highly irresponsible and negligent ..
    */
    if (m_systemSysId == 0x00A) {
        ::fatal("illegal system ID\n");
    }

    // Console patch status registry configuration
    yaml::Node patchStatusConf = conf["patchStatus"];
    m_patchStatusEnabled = patchStatusConf["enable"].as<bool>(true);
    uint32_t patchStatusDefaultTtl = patchStatusConf["defaultTtlSeconds"].as<uint32_t>(PatchStatusRegistry::DEFAULT_TTL_SECONDS);
    uint32_t patchStatusMinTtl = patchStatusConf["minTtlSeconds"].as<uint32_t>(PatchStatusRegistry::MIN_TTL_SECONDS);
    uint32_t patchStatusMaxTtl = patchStatusConf["maxTtlSeconds"].as<uint32_t>(PatchStatusRegistry::MAX_TTL_SECONDS);
    m_patchStatusRegistry.configure(patchStatusDefaultTtl, patchStatusMinTtl, patchStatusMaxTtl);

    // Packet data configuration
    yaml::Node packetDataConf = conf["packetData"];
    m_packetDataBroadcast = packetDataConf["broadcast"].as<bool>(false);

    m_sndcpStartAddr = __IP_FROM_STR("10.10.1.10");
    m_sndcpEndAddr = __IP_FROM_STR("10.10.1.254");

    yaml::Node& ipPool = packetDataConf["ipPool"];
    if (ipPool.size() > 0U) {
        std::string startAddrStr = ipPool["startAddress"].as<std::string>("10.10.1.10");
        std::string endAddrStr = ipPool["endAddress"].as<std::string>("10.10.1.254");
        m_sndcpStartAddr = __IP_FROM_STR(startAddrStr);
        m_sndcpEndAddr = __IP_FROM_STR(endAddrStr);

        if (m_sndcpStartAddr == 0U || m_sndcpEndAddr == 0U || m_sndcpStartAddr > m_sndcpEndAddr) {
            LogWarning(LOG_MASTER, "Invalid IP pool address range (%s - %s), using defaults",
                startAddrStr.c_str(), endAddrStr.c_str());
            m_sndcpStartAddr = __IP_FROM_STR("10.10.1.10");
            m_sndcpEndAddr = __IP_FROM_STR("10.10.1.254");
        }
    }

    m_disablePacketData = packetDataConf["disablePacketData"].as<bool>(false);
    m_dumpPacketData = packetDataConf["dumpPacketData"].as<bool>(false);
    m_verbosePacketData = packetDataConf["verbosePacketData"].as<bool>(false);

    // KMF (Key Management Facility) configuration
    yaml::Node kmfConf = conf["kmf"];
#if defined(ENABLE_SSL)
    m_kmfServicesEnabled = kmfConf["enable"].as<bool>(false);
    m_kmfRsi = kmfConf["rsi"].as<uint32_t>(P25DEF::KMF_DEFAULT_RSI);
    uint16_t kmfOtarPort = kmfConf["otarPort"].as<uint16_t>(64414U);
    if (m_kmfServicesEnabled && kmfOtarPort > 0U) {
        if (!m_p25OTARService->open(m_address, kmfOtarPort)) {
            m_kmfServicesEnabled = false;
            LogError(LOG_MASTER, "FNE OTAR KMF services failed to start, OTAR service disabled.");
        }
    }
#else
    uint16_t kmfOtarPort = 64414U; // hardcoded
    m_kmfServicesEnabled = false;
    LogWarning(LOG_MASTER, "FNE is compiled without OpenSSL support, KMF services are unavailable.");
#endif // ENABLE_SSL
    m_kmfAllowRID0 = kmfConf["allowRID0"].as<bool>(false);
    m_kmfForgeSrcLLId = kmfConf["forgeSrcLLId"].as<bool>(false);
    m_kmfWarmStart = kmfConf["warmStart"].as<bool>(true);
    m_kmfChangeoverAfterRekey = kmfConf["changeoverAfterRekey"].as<bool>(true);

    // scope is intentional
    {
        bool encrypted = kmfConf["encKeyRequest"].as<bool>(false);
        std::string key = kmfConf["presharedKey"].as<std::string>();
        if (!key.empty()) {
            if (key.size() == 32) {
                // bryanb: shhhhhhh....dirty nasty hacks
                key = key.append(key); // since the key is 32 characters (16 hex pairs), double it on itself for 64 characters (32 hex pairs)
                LogWarning(LOG_HOST, "Half-length KMF preshared encryption key detected, doubling key on itself.");
            }

            if (key.size() == 64) {
                if ((key.find_first_not_of("0123456789abcdefABCDEF", 2) == std::string::npos)) {
                    const char* keyPtr = key.c_str();
                    m_kmfPresharedKey = new uint8_t[AES_WRAPPED_PCKT_KEY_LEN];
                    ::memset(m_kmfPresharedKey, 0x00U, AES_WRAPPED_PCKT_KEY_LEN);

                    for (uint8_t i = 0; i < AES_WRAPPED_PCKT_KEY_LEN; i++) {
                        char t[4] = {keyPtr[0], keyPtr[1], 0};
                        m_kmfPresharedKey[i] = (uint8_t)::strtoul(t, NULL, 16);
                        keyPtr += 2 * sizeof(char);
                    }
                }
                else {
                    LogWarning(LOG_HOST, "Invalid characters in the KMF preshared encryption key. Encryption disabled.");
                    encrypted = false;
                }
            }
            else {
                LogWarning(LOG_HOST, "Invalid KMF preshared encryption key length, key should be 32 hex pairs, or 64 characters. Encryption disabled.");
                encrypted = false;
            }
        }

        m_kmfEncKeyRequest = encrypted;
    }

    m_callCollisionTimeout = conf["callCollisionTimeout"].as<uint32_t>(5U);

    uint32_t subscriberOpRetention = conf["subscriberOpRetention"].as<uint32_t>(5U);
    uint32_t subscriberOpStatusRetention = conf["subscriberOpStatusRetention"].as<uint32_t>(10U);
    m_subscriberOperations.setRetention(subscriberOpRetention, subscriberOpStatusRetention);

    m_restrictGrantToAffOnly = conf["restrictGrantToAffiliatedOnly"].as<bool>(false);
    yaml::Node& privateCallRouting = conf["privateCallRouting"];
    m_privateCallRoutingEnabled = privateCallRouting["enable"].as<bool>(false);
    m_privateCallUnknownDestination = privateCallRouting["unknownDestination"].as<std::string>("reject");
    m_privateCallLearnFromTraffic = privateCallRouting["learnFromTraffic"].as<bool>(true);
    m_privateCallRouteLifetime = privateCallRouting["routeLifetime"].as<uint32_t>(300U);
    m_privateCallQueryTimeout = privateCallRouting["queryTimeout"].as<uint32_t>(1000U);
    if (m_privateCallUnknownDestination != "reject" && m_privateCallUnknownDestination != "flood") {
        LogWarning(LOG_HOST, "Invalid privateCallRouting unknownDestination value '%s', using reject", m_privateCallUnknownDestination.c_str());
        m_privateCallUnknownDestination = "reject";
    }
    if (m_privateCallRouteLifetime == 0U) {
        LogWarning(LOG_HOST, "Invalid privateCallRouting routeLifetime of 0 seconds, using 300 seconds");
        m_privateCallRouteLifetime = 300U;
    }
    if (m_privateCallQueryTimeout == 0U) {
        LogWarning(LOG_HOST, "Invalid privateCallRouting queryTimeout of 0 milliseconds, using 1000 milliseconds");
        m_privateCallQueryTimeout = 1000U;
    }
    m_unitRouteRegistry.setLifetime(static_cast<uint64_t>(m_privateCallRouteLifetime) * 1000U);
    m_filterTerminators = conf["filterTerminators"].as<bool>(true);

    m_logDenials = conf["logDenials"].as<bool>(false);
    m_logUpstreamCallStartEnd = conf["logUpstreamCallStartEnd"].as<bool>(true);


    // Metrics configuration
    yaml::Node metricsConf = conf["metrics"];
    m_enableMetrics = metricsConf["enable"].as<bool>(false);
    m_metricsLogRawData = metricsConf["logRawData"].as<bool>(false);

    yaml::Node influxConf = metricsConf["influx"];
    m_enableInfluxDB = influxConf["enable"].as<bool>(false);
    m_influxServerAddress = influxConf["serverAddress"].as<std::string>("127.0.0.1");
    m_influxServerPort = influxConf["serverPort"].as<uint16_t>(8086U);
    m_influxServerToken = influxConf["serverToken"].as<std::string>();
    m_influxOrg = influxConf["org"].as<std::string>("dvm");
    m_influxBucket = influxConf["bucket"].as<std::string>("dvm");
    if (m_enableInfluxDB) {
        m_influxServer = influxdb::ServerInfo(m_influxServerAddress, m_influxServerPort, m_influxOrg, m_influxServerToken, m_influxBucket);
    }

    yaml::Node sqliteConf = metricsConf["sqlite"];
    m_enableSQLite = sqliteConf["enable"].as<bool>(false);
    m_sqliteDBFile = sqliteConf["file"].as<std::string>("metrics.db");
    m_sqlitePruneAfterDays = sqliteConf["pruneAfterDays"].as<uint32_t>(30U);
    m_sqlitePruneIntervalMinutes = sqliteConf["pruneIntervalMinutes"].as<uint32_t>(60U);

    if (m_sqlitePruneAfterDays == 0U) {
        m_sqlitePruneIntervalMinutes = 0U;
    } else if (m_sqlitePruneIntervalMinutes > 0U && m_sqlitePruneIntervalMinutes < 5U) {
        LogWarning(LOG_MASTER, "SQLite prune interval is too low (%u minutes), clamping to 5 minutes.", m_sqlitePruneIntervalMinutes);
        m_sqlitePruneIntervalMinutes = 5U;
    }

    TrafficNetwork::MetricsLogging::initialize(this);

    if (m_enableInfluxDB && m_enableSQLite) {
        LogWarning(LOG_MASTER, "Both InfluxDB and SQLite metrics logging are enabled. This could cause performance penalties, are you sure?");
    }

    if (!m_debug) {
        yaml::Node chDebugConf = conf["callhandlerDebug"];
        m_dmrCHDebug = chDebugConf["dmrDebug"].as<bool>(false);
        m_tagDMR->setDebug(m_dmrCHDebug);
        m_p25CHDebug = chDebugConf["p25Debug"].as<bool>(false);
        m_tagP25->setDebug(m_p25CHDebug);
        m_tagP25P2->setDebug(m_p25CHDebug);
        m_nxdnCHDebug = chDebugConf["nxdnDebug"].as<bool>(false);
        m_tagNXDN->setDebug(m_nxdnCHDebug);
        m_analogCHDebug = chDebugConf["analogDebug"].as<bool>(false);
        m_tagAnalog->setDebug(m_analogCHDebug);
    }

    if (printOptions) {
        LogInfo("    System Id: $%03X", m_systemSysId);
        LogInfo("    DMR Network Id: $%05X", m_systemDMRNetId);
        LogInfo("    P25 Network Id: $%05X", m_systemNetId);

        LogInfo("    Verify Peer System Identity: %s", m_verifyPeerSystem ? "yes" : "no");

        LogInfo("    Log Traffic Denials: %s", m_logDenials ? "yes" : "no");
        LogInfo("    Log Upstream Call Start/End Events: %s", m_logUpstreamCallStartEnd ? "yes" : "no");
        LogInfo("    Maximum Permitted Connections: %u", m_softConnLimit);

        LogInfo("    Call Collision Timeout: %us", m_callCollisionTimeout);
        if (m_callCollisionTimeout == 0U) {
            LogWarning(LOG_MASTER, "Call Collisions are disabled because the call collision timeout is set to 0 seconds. This is not recommended, and can cause undesired behavior.");
        }
        LogInfo("    Subscriber Operation Retention: %u minutes", subscriberOpRetention);
        LogInfo("    Subscriber Operation Status Retention: %u minutes", subscriberOpStatusRetention);
        LogInfo("    Restrict grant response by affiliation: %s", m_restrictGrantToAffOnly ? "yes" : "no");
        LogInfo("    Disable adjacent site broadcasts to any peers: %s", m_disallowAdjStsBcast ? "yes" : "no");
        if (m_disallowAdjStsBcast) {
            LogWarning(LOG_MASTER, "NOTICE: All P25 ADJ_STS_BCAST messages will be blocked and dropped!");
        }
        LogInfo("    Disable P25 ADJ_STS_BCAST to neighbor peers: %s", m_disallowExtAdjStsBcast ? "yes" : "no");
        LogInfo("    Disable P25 Radio Monitor to any peers: %s", m_disallowRadioMonitor ? "yes" : "no");
        LogInfo("    Allow conventional sites to override affiliation and receive all traffic: %s", m_allowConvSiteAffOverride ? "yes" : "no");
        LogInfo("    Disallow In-Call Control Feedback: %s", m_disallowInCallCtrl ? "yes" : "no");
        LogInfo("    Enable RID In-Call Control: %s", m_enableRIDInCallCtrl ? "yes" : "no");
        LogInfo("    Reject Unknown RIDs: %s", m_rejectUnknownRID ? "yes" : "no");
        LogInfo("    Disable P25 TDULC call termination broadcasts to any peers: %s", m_disallowCallTerm ? "yes" : "no");
        LogInfo("    Mask Outbound Traffic Peer ID: %s", m_maskOutboundPeerID ? "yes" : "no");
        if (m_maskOutboundPeerIDForNonPL) {
            LogInfo("    Mask Outbound Traffic Peer ID for Non-Peer Link: yes");
        }
        LogInfo("    Traffic Terminators Filtered by Destination ID: %s", m_filterTerminators ? "yes" : "no");
        LogInfo("    Private Call Routing: %s", m_privateCallRoutingEnabled ? "yes" : "no");
        if (m_privateCallRoutingEnabled) {
            LogInfo("    Private Call Unknown Destination: %s", m_privateCallUnknownDestination.c_str());
            LogInfo("    Private Call Learn From Traffic: %s", m_privateCallLearnFromTraffic ? "yes" : "no");
            LogInfo("    Private Call Route Lifetime: %u seconds", m_privateCallRouteLifetime);
            LogInfo("    Private Call Query Timeout: %u milliseconds", m_privateCallQueryTimeout);
        }
        if (m_dmrCHDebug) {
            LogInfo("    DMR Call Handler Debug: yes");
        }
        if (m_p25CHDebug) {
            LogInfo("    P25 Call Handler Debug: yes");
        }
        if (m_nxdnCHDebug) {
            LogInfo("    NXDN Call Handler Debug: yes");
        }
        if (m_analogCHDebug) {
            LogInfo("    Analog Call Handler Debug: yes");
        }

        LogInfo("High Availability Parameters");
        LogInfo("    High Availability Enabled: %s", m_haEnabled ? "yes" : "no");
        if (m_haEnabled) {
            LogInfo("    Advertised HA WAN IP: %s", m_advertisedHAAddress.c_str());
            LogInfo("    Advertised HA WAN Port: %u", m_advertisedHAPort);
        }

        LogInfo("Adaptive Jitter Buffer Parameters");
        LogInfo("    Global Jitter Buffer Enabled: %s", m_jitterBufferEnabled ? "yes" : "no");
        if (m_jitterBufferEnabled) {
            LogInfo("    Global Jitter Buffer Default Max Size: %u frames", m_jitterMaxSize);
            LogInfo("    Global Jitter Buffer Default Max Wait: %u microseconds", m_jitterMaxWait);
        }

        LogInfo("Provisioning Parameters");
        LogInfo("    Provisioning Enabled: %s", m_provisioningStore.enabled() ? "yes" : "no");
        LogInfo("    Provisioning File Path: %s", provisioningPath.c_str());

        LogInfo("Spanning Tree Parameters");
        LogInfo("    Enable Peer Spanning Tree: %s", m_enableSpanningTree ? "yes" : "no");
        LogInfo("    Log Spanning Tree Changes: %s", m_logSpanningTreeChanges ? "yes" : "no");
        LogInfo("    Spanning Tree Allow Fast Reconnect: %s", m_spanningTreeFastReconnect ? "yes" : "no");

        LogInfo("Parrot Service Parameters");
        LogInfo("    Parrot Repeat Delay: %u ms", m_parrotDelay);
        LogInfo("    Parrot Grant Demand: %s", m_parrotGrantDemand ? "yes" : "no");
        LogInfo("    Parrot Repeat to Only Originating Peer: %s", m_parrotOnlyOriginating ? "yes" : "no");
        if (m_parrotOverrideSrcId != 0U) {
            LogInfo("    Parrot Repeat Source ID Override: %u", m_parrotOverrideSrcId);
        }

        LogInfo("Console Patch Status Parameters");
        LogInfo("    Console Patch Status Enabled: %s", m_patchStatusEnabled ? "yes" : "no");
        if (m_patchStatusEnabled) {
            LogInfo("    Console Patch Status Default TTL: %us", m_patchStatusRegistry.defaultTtlSeconds());
            LogInfo("    Console Patch Status Minimum TTL: %us", m_patchStatusRegistry.minTtlSeconds());
            LogInfo("    Console Patch Status Maximum TTL: %us", m_patchStatusRegistry.maxTtlSeconds());
        }

        LogInfo("Packet Data Parameters");
        LogInfo("    Packet Data Broadcast: %s", m_packetDataBroadcast ? "yes" : "no");
        LogInfo("    IP Pool Size: %u", m_sndcpEndAddr - m_sndcpStartAddr + 1U);
        LogInfo("    Disable Packet Data: %s", m_disablePacketData ? "yes" : "no");
        LogInfo("    Dump Packet Data: %s", m_dumpPacketData ? "yes" : "no");
        LogInfo("    VTUN Queue Max Frames: %u", m_vtunQueueMaxFrames);
        LogInfo("    VTUN Queue Max Bytes: %u", m_vtunQueueMaxBytes);

        LogInfo("Key Management Facility Parameters");
        LogInfo("    OTAR KMF Services Enabled: %s", m_kmfServicesEnabled ? "yes" : "no");
        LogInfo("    OTAR KMF RSI: %u", m_kmfRsi);
        if (kmfOtarPort == 0U) {
            LogWarning(LOG_P25, "OTAR KMF Listening Port is set to 0, KMF UDP DLI services will not be available.");
        }
        LogInfo("    OTAR KMF Listening Address: %s", m_address.c_str());
        LogInfo("    OTAR KMF Listening Port: %u", kmfOtarPort);
        LogInfo("    OTAR KMF Allow RID 0 Requests: %s", m_kmfAllowRID0 ? "yes" : "no");
        if (m_kmfAllowRID0) {
            LogWarning(LOG_P25, "We are configured to allow RID 0 peer key requests, this is a security risk and shouldn't be used outside of testing environments.");
        }
        LogInfo("    OTAR KMF Forge Source LLID: %s", m_kmfForgeSrcLLId ? "yes" : "no");
        if (m_kmfForgeSrcLLId) {
            LogWarning(LOG_P25, "We are configured to forge the source LLID on KMM packets, this is a security risk and shouldn't be used outside of testing environments.");
        }
        LogInfo("    OTAR KMF Warm Start Requests Allowed: %s", m_kmfWarmStart ? "yes" : "no");
        LogInfo("    OTAR KMF Changeover After Rekey: %s", m_kmfChangeoverAfterRekey ? "yes" : "no");
        LogInfo("    OTAR KMF Peer Request Encrypted: %s", m_kmfEncKeyRequest ? "yes" : "no");
        if (!m_encryptedTrafficConn && !m_kmfEncKeyRequest) {
            LogWarning(LOG_MASTER, "Peers can make key requests, but the encrypted traffic connection is not enabled and KMF requests are not encrypted! Key requests will be sent in the clear.");
        }
        if (m_kmfDebug) {
            LogInfo("    OTAR KMF Services Debug: yes");
        }

        LogInfo("Metrics Reporting Parameters");
        LogInfo("    Metrics Reporting Enabled: %s", m_enableMetrics ? "yes" : "no");
        LogInfo("    Metrics Log Raw TSBK/CSBK/RCCH: %s", m_metricsLogRawData ? "yes" : "no");
        LogInfo("    InfluxDB Reporting Enabled: %s", m_enableInfluxDB ? "yes" : "no");
        if (m_enableInfluxDB) {
            LogInfo("    InfluxDB Address: %s", m_influxServerAddress.c_str());
            LogInfo("    InfluxDB Port: %u", m_influxServerPort);
            LogInfo("    InfluxDB Organization: %s", m_influxOrg.c_str());
            LogInfo("    InfluxDB Bucket: %s", m_influxBucket.c_str());
        }
        LogInfo("    SQLite Metrics Logging Enabled: %s", m_enableSQLite ? "yes" : "no");
        if (m_enableSQLite) {
            LogInfo("    SQLite DB File: %s", m_sqliteDBFile.c_str());
            if (m_sqlitePruneAfterDays > 0U) {
                LogInfo("    SQLite Metrics Retention: %u day(s)", m_sqlitePruneAfterDays);
                if (m_sqlitePruneIntervalMinutes > 0U) {
                    LogInfo("    SQLite Metrics Prune Interval: %u minute(s)", m_sqlitePruneIntervalMinutes);
                } else {
                    LogInfo("    SQLite Metrics Prune Interval: startup only");
                }
            } else {
                LogWarning(LOG_MASTER, "SQLite Metrics pruning is disabled. This can result in extremely large database files depending on system traffic.");
            }
        }
    }
}

/* Helper to set packet-data configuration options. */

void TrafficNetwork::setPacketDataOptions(yaml::Node& conf)
{
    m_vtunQueueMaxFrames = 128U;
    m_vtunQueueMaxBytes = 262144U;

    yaml::Node& queue = conf["queue"];
    if (queue.size() > 0U) {
        m_vtunQueueMaxFrames = queue["maxFrames"].as<uint32_t>(128U);
        m_vtunQueueMaxBytes = queue["maxBytes"].as<uint32_t>(262144U);

        if (m_vtunQueueMaxFrames == 0U) {
            LogWarning(LOG_MASTER, "VTUN queue maxFrames is 0, clamping to 1");
            m_vtunQueueMaxFrames = 1U;
        }
        if (m_vtunQueueMaxBytes == 0U) {
            LogWarning(LOG_MASTER, "VTUN queue maxBytes is 0, clamping to 512");
            m_vtunQueueMaxBytes = 512U;
        }
    }
}

/* Sets the instances of the Radio ID, Radio Alias, Talkgroup ID, Peer List, and Crypto lookup tables. */

void TrafficNetwork::setLookups(lookups::RadioIdLookup* ridLookup, lookups::RadioAliasLookup* ridAliasLookup, lookups::TalkgroupRulesLookup* tidLookup,
    lookups::PeerListLookup* peerListLookup, CryptoContainer* cryptoLookup, lookups::AdjSiteMapLookup* adjSiteMapLookup)
{
    m_ridLookup = ridLookup;
    m_ridAliasLookup = ridAliasLookup;
    m_tidLookup = tidLookup;
    m_peerListLookup = peerListLookup;
    m_cryptoLookup = cryptoLookup;
    m_adjSiteMapLookup = adjSiteMapLookup;
}

/* Sets endpoint preshared encryption key. */

void TrafficNetwork::setPresharedKey(const uint8_t* presharedKey)
{
    if (presharedKey != nullptr) {
        m_encryptedTrafficConn = true;
    }

    m_socket->setPresharedKey(presharedKey);
}

/* Process a data frames from the network. */

void TrafficNetwork::processNetwork()
{
    const uint64_t healthNow = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    m_healthDataPlaneEpoch.fetch_add(1U, std::memory_order_relaxed);
    m_healthLastDataPlaneTick.store(healthNow, std::memory_order_relaxed);

    if (m_status != NET_STAT_MST_RUNNING) {
        return;
    }

    sockaddr_storage address;
    uint32_t addrLen;
    frame::RTPHeader rtpHeader;
    frame::RTPFNEHeader fneHeader;
    int length = 0U;

    // read message
    UInt8Array buffer = m_frameQueue->read(length, address, addrLen, &rtpHeader, &fneHeader);
    if (length > 0) {
        m_healthPacketsReceived.fetch_add(1U, std::memory_order_relaxed);
        m_healthLastPacketReceived.store(healthNow, std::memory_order_relaxed);
        if (fneHeader.getFunction() == NET_FUNC::PROTOCOL) {
            m_healthProtocolPacketsReceived.fetch_add(1U, std::memory_order_relaxed);
            m_healthLastProtocolPacketReceived.store(healthNow, std::memory_order_relaxed);
        }

        if (m_debug)
            Utils::dump(1U, "TrafficNetwork::processNetwork(), Network Message", buffer.get(), length);

        uint32_t peerId = fneHeader.getPeerId();

        NetPacketRequest* req = new NetPacketRequest();
        req->obj = this;
        req->metadataObj = m_host->m_mdNetwork;
        req->peerId = peerId;

        req->address = address;
        req->addrLen = addrLen;
        req->rtpHeader = rtpHeader;
        req->fneHeader = fneHeader;

        req->pktRxTime = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

        req->length = length;
        req->buffer = new uint8_t[length];
        ::memcpy(req->buffer, buffer.get(), length);

        // enqueue the task
        const uint64_t pendingBefore = m_healthTasksSubmitted.load(std::memory_order_relaxed) - m_healthTasksCompleted.load(std::memory_order_relaxed);
        if (pendingBefore == 0U)
            m_healthLastTaskProgress.store(healthNow, std::memory_order_relaxed);

        m_healthTasksSubmitted.fetch_add(1U, std::memory_order_relaxed);

        // determine if the protocol requires ordered delivery
        const uint8_t subFunc = fneHeader.getSubFunction();
        const bool orderedProtocol = fneHeader.getFunction() == NET_FUNC::PROTOCOL &&
            (subFunc == NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR || subFunc == NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 ||
             subFunc == NET_SUBFUNC::PROTOCOL_SUBFUNC_P25_P2 || subFunc == NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN);
        if (orderedProtocol) {
            processNetworkRx(req);
            return;
        }

        // enqueue the task for unordered protocols
        if (!m_threadPool.enqueue(new_pooltask(taskNetworkRx, req))) {
            m_healthTaskEnqueueFailures.fetch_add(1U, std::memory_order_relaxed);
            m_healthTasksCompleted.fetch_add(1U, std::memory_order_relaxed);
            m_healthLastTaskProgress.store(healthNow, std::memory_order_relaxed);

            LogError(LOG_NET, "Failed to task enqueue network packet request, peerId = %u, %s:%u", peerId, 
                udp::Socket::address(address).c_str(), udp::Socket::port(address));

            if (req != nullptr) {
                if (req->buffer != nullptr)
                    delete[] req->buffer;
                delete req;
            }
        }
    }
}

/* Process network tree disconnect notification. */

void TrafficNetwork::processNetworkTreeDisconnect(uint32_t peerId, uint32_t offendingPeerId)
{
    if (m_status != NET_STAT_MST_RUNNING) {
        return;
    }

    if (!m_enableSpanningTree) {
        LogWarning(LOG_STP, "TrafficNetwork::processNetworkTreeDisconnect(), ignoring disconnect request for PEER %u, spanning tree is disabled", offendingPeerId);
        return;
    }

    PeerConnectionPtr connection = findPeer(offendingPeerId);
    if (offendingPeerId > 0 && connection != nullptr) {
        LogWarning(LOG_STP, "PEER %u (%s) NAK, server already connected via upstream master, duplicate connection dropped, connectionState = %u", offendingPeerId, connection->identWithQualifier().c_str(),
            connection->connectionState());
        writePeerNAK(offendingPeerId, createStreamId(), TAG_REPEATER_CONFIG, NET_CONN_NAK_FNE_DUPLICATE_CONN);
        disconnectPeer(offendingPeerId, connection);
        logSpanningTree();
    } else {
        // is this perhaps a peer connection of ours?
        if (m_host->m_peerNetworks.size() > 0) {
            for (auto& peer : m_host->m_peerNetworks) {
                if (peer.second != nullptr) {
                    if (peer.second->getPeerId() == peerId) {
                        LogWarning(LOG_STP, "PEER %u, upstream master requested disconnect for our peer connection, duplicate connection dropped", peerId);
                        peer.second->close();
                        return;
                    }
                }
            }
        }

        LogError(LOG_STP, "Network Tree Disconnect, upstream master requested disconnect for unknown PEER %u", offendingPeerId);
    }
}

/* Processes a replicated console patch status update. */

void TrafficNetwork::processReplicatedPatchStatus(uint32_t peerId, json::object obj)
{
    if (!m_patchStatusEnabled)
        return;

    if (!obj["peerId"].is<uint32_t>() || !obj["patches"].is<json::array>())
        return;

    // replicated payloads must always carry a real, nonzero origin FNE peer ID -- a
    // missing/zero origin is not a legitimate replication and must be rejected outright
    if (!obj["originFnePeerId"].is<uint32_t>() || obj["originFnePeerId"].get<uint32_t>() == 0U) {
        LogWarning(LOG_MASTER, "PEER %u replicated a patch status update with a missing/zero origin, rejecting", peerId);
        return;
    }

    uint32_t originFnePeerId = obj["originFnePeerId"].get<uint32_t>();
    uint32_t incomingPeerId = obj["peerId"].get<uint32_t>();

    // a replica neighbor must never be able to claim a patch status update originated
    // locally; local-origin records may only be set via the direct console ingress path
    if (originFnePeerId == m_peerId) {
        LogWarning(LOG_MASTER, "PEER %u attempted to replicate a patch status update claiming local origin, rejecting", peerId);
        return;
    }

    // a replica neighbor must never be able to mutate the record of a console that is
    // currently connected directly to this FNE -- that peer ID's true owner is local,
    // and updates to it must only come through the authenticated console ingress path
    {
        PeerConnectionPtr connection = findPeer(incomingPeerId);
        if (connection != nullptr && connection->connected() && connection->peerClass() == PEER_CONN_CLASS_CONSOLE) {
            LogWarning(LOG_MASTER, "PEER %u attempted to replicate a patch status update for locally-connected console %u, rejecting", peerId, incomingPeerId);
            return;
        }
    }

    json::object response = json::object();
    std::string errorMessage;
    bool changed = false;
    if (!m_patchStatusRegistry.publish(obj, response, errorMessage, &changed)) {
        LogWarning(LOG_MASTER, "PEER %u invalid replicated patch status payload, %s", peerId, errorMessage.c_str());
        return;
    }

    if (!changed)
        return;

    writePatchStatusToConsoles(response);
    replicatePatchStatus(obj, peerId);
}

/* Processes a packed subscriber operation proxy response received from an upstream parent. */

void TrafficNetwork::processSubscriberOperationProxyResponse(PeerNetwork* peer, const uint8_t* data, uint32_t length, uint32_t peerId)
{
    // validate the upstream peer, packet length, peer ID, and subfunction before parsing the response
    const uint32_t packetLength = SUBSCRIBER_OPERATION_HEADER_LENGTH + SUBSCRIBER_OPERATION_PROXY_RESPONSE_LENGTH;
    if (peer == nullptr || !peer->isEnabled() || !peer->isReplica() || data == nullptr || length != packetLength || peerId != peer->getPeerId()) {
        LogWarning(LOG_MASTER, "Ignoring invalid subscriber operation proxy response");
        return;
    }

    // validate the reserved bytes before parsing the response
    const uint32_t offset = SUBSCRIBER_OPERATION_HEADER_LENGTH;
    if (data[offset + 1U] != 0U || data[offset + 2U] != 0U || data[offset + 3U] != 0U) {
        LogWarning(LOG_MASTER, "Ignoring subscriber operation proxy response with nonzero reserved bytes");
        return;
    }

    // validate the result and response-found flag before looking up the pending transaction
    const uint8_t result = data[offset];
    const uint8_t responseFound = data[offset + 16U];
    if (result > SUBSCRIBER_OPERATION_PROXY_NO_ROUTE || responseFound > 1U || (result == SUBSCRIBER_OPERATION_PROXY_FOUND) != (responseFound == 1U)) {
        LogWarning(LOG_MASTER, "Ignoring malformed subscriber operation proxy response result");
        return;
    }

    // match the response to a pending transaction by transaction ID and operation ID
    const uint32_t transactionId = GET_UINT32(data, offset + 4U);
    const uint64_t operationId = GET_UINT64(data, offset + 8U);
    SubscriberOperationProxyPending pending{};

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_subscriberOperationProxyMutex);
        auto it = m_subscriberOperationProxyPending.find(transactionId);
        if (transactionId == 0U || it == m_subscriberOperationProxyPending.end() || it->second.operationId != operationId) {
            LogWarning(LOG_MASTER, "Ignoring unknown subscriber operation proxy response, transactionId = %u", transactionId);
            return;
        }

        pending = it->second;
        m_subscriberOperationProxyPending.erase(it);
    }

    // forward the response to the downstream peer when a downstream transaction is pending
    if (pending.downstreamTransactionId != 0U) {
        uint8_t response[SUBSCRIBER_OPERATION_HEADER_LENGTH + SUBSCRIBER_OPERATION_PROXY_RESPONSE_LENGTH];
        ::memcpy(response, data, sizeof(response));

        SET_UINT32(pending.downstreamTransactionId, response, offset + 4U);

        writePeer(pending.downstreamPeerId, m_peerId, { NET_FUNC::SUBSCRIBER_OP, NET_SUBFUNC::SUBSCRIBER_OP_PROXY_RESPONSE },
            response, sizeof(response), RTP_END_OF_CALL_SEQ, pending.downstreamStreamId);
        return;
    }

    // send the response to the downstream console when no downstream transaction is pending
    PeerConnectionPtr connection = findPeer(pending.downstreamPeerId);
    if (connection == nullptr || !connection->connected() || connection->peerClass() != PEER_CONN_CLASS_CONSOLE) {
        return;
    }

    json::object response = json::object();
    response["type"].set<std::string>("operation");
    response["operationId"].set<uint64_t>(operationId);

    const bool found = result == SUBSCRIBER_OPERATION_PROXY_FOUND;
    response["found"].set<bool>(found);

    json::array operations = json::array();
    if (found) {
        const SubscriberOperationStore::Protocol protocol = static_cast<SubscriberOperationStore::Protocol>(data[offset + 17U]);
        const SubscriberOperationStore::Kind kind = static_cast<SubscriberOperationStore::Kind>(data[offset + 18U]);
        const SubscriberOperationStore::State state = static_cast<SubscriberOperationStore::State>(data[offset + 19U]);
        response["protocol"].set<std::string>(SubscriberOperationStore::protocolName(protocol));
        response["operation"].set<std::string>(SubscriberOperationStore::kindName(kind));
        response["state"].set<std::string>(SubscriberOperationStore::stateName(state));

        const uint32_t targetId = GET_UINT32(data, offset + 20U)
        const uint32_t operationPeerId = GET_UINT32(data, offset + 24U)
        const uint32_t requestValue = GET_UINT32(data, offset + 28U)
        const uint32_t resultValue = GET_UINT32(data, offset + 32U)
        response["targetId"].set<uint32_t>(targetId);
        response["peerId"].set<uint32_t>(operationPeerId);
        response["requestValue"].set<uint32_t>(requestValue);
        response["resultValue"].set<uint32_t>(resultValue);

        const uint64_t createdAt = GET_UINT64(data, offset + 36U);
        const uint64_t completedAt = GET_UINT64(data, offset + 44U);
        response["createdAt"].set<uint64_t>(createdAt);
        response["completedAt"].set<uint64_t>(completedAt);

        json::object operation = response;
        operation.erase("type");
        operation.erase("found");
        operations.push_back(json::value(operation));
    } else if (result == SUBSCRIBER_OPERATION_PROXY_NO_ROUTE) {
        response["error"].set<std::string>("no upstream route");
    }

    response["operations"].set<json::array>(operations);

    const std::string payload = json::value(response).serialize();
    if (payload.length() + SUBSCRIBER_OPERATION_HEADER_LENGTH > DATA_PACKET_LENGTH)
        return;

    // build the response packet and write it to the peer metadata
    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, sizeof(buffer));
    ::memcpy(buffer + SUBSCRIBER_OPERATION_HEADER_LENGTH, payload.data(), payload.length());

    writePeerCommand(connection->id(), { NET_FUNC::SUBSCRIBER_OP, NET_SUBFUNC::SUBSCRIBER_OP_OPERATION },
        buffer, static_cast<uint32_t>(payload.length()) + SUBSCRIBER_OPERATION_HEADER_LENGTH, pending.downstreamStreamId, false);
}

/* Helper to process an downstream peer In-Call Control message. */

void TrafficNetwork::processDownstreamInCallCtrl(network::NET_ICC::ENUM command, network::NET_SUBFUNC::ENUM subFunc, uint32_t dstId, 
    uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId)
{
    if (m_disallowInCallCtrl)
        return;

    processInCallCtrl(command, subFunc, dstId, slotNo, peerId, ssrc, streamId);
}

/* Updates the timer by the passed number of milliseconds. */

void TrafficNetwork::clock(uint32_t ms)
{
    if (m_status != NET_STAT_MST_RUNNING) {
        return;
    }

    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    // expire any pending subscriber operations and remove retained results
    m_subscriberOperations.expire();
    {
        std::lock_guard<std::mutex> lock(m_subscriberOperationProxyMutex);
        for (auto it = m_subscriberOperationProxyPending.begin();
            it != m_subscriberOperationProxyPending.end();) {
            if (it->second.expiresAt <= now) {
                LogWarning(LOG_MASTER, "Subscriber operation proxy request timed out, transactionId = %u",
                    it->first);
                it = m_subscriberOperationProxyPending.erase(it);
            } else {
                ++it;
            }
        }
    }

    // check jitter buffer timeouts for all peers
    for (const auto& peer : peersSnapshot()) {
        PeerConnectionPtr connection = peer.second;
        if (connection != nullptr && connection->jitterBufferEnabled()) {
            connection->checkJitterTimeouts();
        }

        if (m_forceListUpdate && connection != nullptr) {
            peerMetadataUpdate(peer.first);
        }
    }

    // reset force flag
    if (m_forceListUpdate) {
        m_forceListUpdate = false;
    }

    m_maintainenceTimer.clock(ms);
    if (m_maintainenceTimer.isRunning() && m_maintainenceTimer.hasExpired()) {
        // check to see if any peers have been quiet (no ping) longer than allowed
        std::vector<uint32_t> peersToRemove = std::vector<uint32_t>();
        for (const auto& peer : peersSnapshot()) {
            uint32_t id = peer.first;
            PeerConnectionPtr connection = peer.second;
            if (connection != nullptr) {
                uint64_t dt = 0U;
                if (connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR || connection->isReplica())
                    dt = connection->lastPing() + ((m_host->m_pingTime * 1000) * (m_host->m_maxMissedPings * 2U));
                else
                    dt = connection->lastPing() + ((m_host->m_pingTime * 1000) * m_host->m_maxMissedPings);

                if (dt < now) {
                    LogInfoEx(LOG_MASTER, "PEER %u (%s) timed out, dt = %u, now = %u", id, connection->identWithQualifier().c_str(),
                        dt, now);

                    // set connection states for this stale connection
                    connection->connected(false);
                    connection->connectionState(NET_STAT_INVALID);

                    peersToRemove.push_back(id);
                }
            }
        }

        // remove any peers
        for (uint32_t peerId : peersToRemove) {
            PeerConnectionPtr connection = findPeer(peerId);
            disconnectPeer(peerId, connection);
        }

        // send peer updates to neighbor FNE peers
        if (m_host->m_peerNetworks.size() > 0) {
            for (auto& peer : m_host->m_peerNetworks) {
                if (peer.second != nullptr) {
                    // perform master tree maintainence tasks
                    if (peer.second->isEnabled() && peer.second->getRemotePeerId() > 0U &&
                        m_enableSpanningTree) {
                        std::lock_guard<std::mutex> guard(m_treeLock);
                        peer.second->writeSpanningTree(m_treeRoot);
                    }

                    // perform peer replica maintainence tasks
                    if (peer.second->isEnabled() && peer.second->getRemotePeerId() > 0U &&
                        peer.second->isReplica()) {
                        // attach key response handlers if not already attached
                        if (!peer.second->getAttachedKeyRSPHandler()) {
                            peer.second->setAttachedKeyRSPHandler(true); // this is the only place this should happen
                            peer.second->setKeyResponseCallback([=](p25::kmm::KeyItem ki, uint8_t algId, uint8_t keyLength) {
                                processTEKResponse(&ki, algId, keyLength);
                            });

                            peer.second->setKEKKeyResponseCallback([=](uint32_t srcId, p25::kmm::KeyItem ki, uint8_t algId, uint8_t keyLength) {
                                processKEKResponse(srcId, &ki, algId, keyLength);
                            });
                        }

                        if (peerCount() > 0U) {
                            json::array peers = json::array();
                            for (const auto& entry : peersSnapshot()) {
                                uint32_t peerId = entry.first;
                                PeerConnectionPtr connection = entry.second;
                                if (connection != nullptr) {
                                    json::object peerObj = fneConnObject(peerId, connection.get());
                                    uint32_t peerNetPeerId = peer.second->getPeerId();
                                    peerObj["parentPeerId"].set<uint32_t>(peerNetPeerId);
                                    peers.push_back(json::value(peerObj));
                                }
                            }

                            peer.second->writePeerLinkPeers(&peers);
                        }
                    }
                }
            }
        }

        if (m_patchStatusEnabled && m_patchStatusRegistry.cleanupExpired() > 0U)
            writePatchStatusToConsoles(m_patchStatusRegistry.snapshot());

        // cleanup possibly stale data calls
        m_tagDMR->packetData()->cleanupStale();
        m_tagP25->packetData()->cleanupStale();

        // expire old unit routes
        const std::vector<UnitRoute> expiredRoutes = m_unitRouteRegistry.expire(now);
        for (const UnitRoute& route : expiredRoutes) {
            LogInfoEx(LOG_MASTER, "Unit call route expired, srcId = %u, peerId = %u", route.unitId, route.peerId);
            removePeerUnitRegistration(route.peerId, route.unitId, false);
        }

        MetricsLogging::resetActiveCalls();

        m_maintainenceTimer.start();
    }

    m_updateLookupTimer.clock(ms);
    if (m_updateLookupTimer.isRunning() && m_updateLookupTimer.hasExpired()) {
        // send network metadata updates to peers
        for (const auto& peer : peersSnapshot()) {
            uint32_t id = peer.first;
            PeerConnectionPtr connection = peer.second;
            if (connection != nullptr) {
                // if this connection is a peer replica *always* send the update -- no stream checking
                if (connection->connected() && connection->isReplica()) {
                    LogInfoEx(LOG_MASTER, "PEER %u (%s), Peer Replication, updating network metadata", id, connection->identWithQualifier().c_str());

                    peerMetadataUpdate(id);
                    connection->missedMetadataUpdates(0U);
                    continue;
                }

                if (connection->connected()) {
                    if ((connection->streamCount() <= 1) || (connection->missedMetadataUpdates() > MAX_MISSED_ACL_UPDATES)) {
                        LogInfoEx(LOG_MASTER, "PEER %u (%s) updating ACL list", id, connection->identWithQualifier().c_str());
                        peerMetadataUpdate(id);
                        connection->missedMetadataUpdates(0U);
                    } else {
                        uint32_t missed = connection->missedMetadataUpdates();
                        missed++;

                        LogInfoEx(LOG_MASTER, "PEER %u (%s) skipped for metadata update, traffic in progress", id, connection->identWithQualifier().c_str());
                        connection->missedMetadataUpdates(missed);
                    }
                }
            }
        }

        m_updateLookupTimer.start();
    }

    m_globalAff->clock(ms);

    // P25 roaming: expire transactions and home records, track upstream links and re-check home authorization
    //  against the RID ACL (the 5 s interval also catches REST ACL edits)
    if (m_roamingConfig.enabled()) {
        // the services time everything from the wall clock passed in, so the tick interval only bounds how late a
        //  timeout is seen; their table sweeps need not run on every loop pass
        m_roamingClockTimer.clock(ms);
        if (m_roamingClockTimer.isRunning() && m_roamingClockTimer.hasExpired()) {
            m_roaming->clock(now);
            m_roamingCall->clock(now);
            m_roamingGroupCall->clock(now);
            m_roamingSuppData->clock(now);
            issiGatewayClock(now);
            m_roamingClockTimer.start();
        }

        updateUpstreamRoamingLinks();
        if (m_issiGatewayConfig.enabled()) {
            syncIssiGatewayHome();
        }

        m_roamingRevalidateTimer.clock(ms);
        if (m_roamingRevalidateTimer.isRunning() && m_roamingRevalidateTimer.hasExpired()) {
            m_roaming->revalidateHomeRecords(now);
            m_roamingRevalidateTimer.start();
        }
    }

    // if HA is enabled perform HA parameter updates
    if (m_haEnabled) {
        m_haUpdateTimer.clock(ms);
        if (m_haUpdateTimer.isRunning() && m_haUpdateTimer.hasExpired()) {
            // send peer updates to replica peers
            if (m_host->m_peerNetworks.size() > 0) {
                for (auto& peer : m_host->m_peerNetworks) {
                    if (peer.second != nullptr) {
                        if (peer.second->isEnabled() && peer.second->isReplica()) {
                            std::vector<HAParameters> haParams;
                            m_peerReplicaHAParams.lock(false);
                            for (auto entry : m_peerReplicaHAParams) {
                                haParams.push_back(entry);
                            }
                            m_peerReplicaHAParams.unlock();

                            peer.second->writeHAParams(haParams);
                        }
                    }
                }
            }

            m_haUpdateTimer.start();
        }
    }

    if (m_kmfServicesEnabled)
        m_p25OTARService->clock(ms);
}

/* Opens connection to the network. */

bool TrafficNetwork::open()
{
    if (m_debug)
        LogInfoEx(LOG_MASTER, "Opening Network");

    // start thread pool
    m_threadPool.start();

    // start metadata thread pool
    m_metadataUpdateThreadPool.start();

    // start FluxQL thread pool
    if (m_enableInfluxDB) {
        influxdb::detail::TSCaller::start();
    }

    m_status = NET_STAT_MST_RUNNING;
    m_maintainenceTimer.start();
    m_updateLookupTimer.start();
    
    if (m_haEnabled) {
        m_haUpdateTimer.start();
    }

    m_socket = new udp::Socket(m_address, m_port);

    // reinitialize the frame queue
    if (m_frameQueue != nullptr) {
        delete m_frameQueue;
        m_frameQueue = new FrameQueue(m_socket, m_peerId, false);
    }

    bool ret = m_socket->open();
    if (!ret) {
        m_socket->recvBufSize(524288U); // 512K recv buffer
        m_socket->sendBufSize(524288U); // 512K send buffer
        m_status = NET_STAT_INVALID;
    }

    return ret;
}

/* Closes connection to the network. */

void TrafficNetwork::close()
{
    if (m_debug)
        LogInfoEx(LOG_MASTER, "Closing Network");

    if (m_status == NET_STAT_MST_RUNNING) {
        uint8_t buffer[1U];
        ::memset(buffer, 0x00U, 1U);

        uint32_t streamId = createStreamId();
        for (const auto& peer : peersSnapshot()) {
            writePeer(peer.first, m_peerId, { NET_FUNC::MST_DISC, NET_SUBFUNC::NOP }, buffer, 1U, RTP_END_OF_CALL_SEQ, 
                streamId);
        }
    }

    m_maintainenceTimer.stop();
    m_updateLookupTimer.stop();

    // a clean shutdown writes the home state file as the tables stand (nothing without a file or a change)
    if (m_roamingConfig.enabled()) {
        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        m_roaming->saveState(now, true);
    }

    // stop thread pool
    m_threadPool.stop();
    m_threadPool.wait();

    // stop metadata thread pool
    m_metadataUpdateThreadPool.stop();
    m_metadataUpdateThreadPool.wait();

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_metadataUpdateMutex);
        m_metadataUpdateState.clear();
    }

    // stop FluxQL thread pool
    if (m_enableInfluxDB) {
        influxdb::detail::TSCaller::stop();
        influxdb::detail::TSCaller::wait();
    }

    m_socket->close();

    m_status = NET_STAT_INVALID;
}

/* Helper to create a JSON representation of a FNE peer connection. */

json::object TrafficNetwork::fneConnObject(uint32_t peerId, FNEPeerConnection *conn)
{
    json::object peerObj = json::object();
    peerObj["peerId"].set<uint32_t>(peerId);

    std::string address = conn->address();
    peerObj["address"].set<std::string>(address);
    uint16_t port = conn->port();
    peerObj["port"].set<uint16_t>(port);
    bool connected = conn->connected();
    peerObj["connected"].set<bool>(connected);
    uint32_t connectionState = (uint32_t)conn->connectionState();
    peerObj["connectionState"].set<uint32_t>(connectionState);
    uint32_t pingsReceived = conn->pingsReceived();
    peerObj["pingsReceived"].set<uint32_t>(pingsReceived);
    uint64_t lastPing = conn->lastPing();
    peerObj["lastPing"].set<uint64_t>(lastPing);
    uint32_t ccPeerId = conn->ccPeerId();
    peerObj["controlChannel"].set<uint32_t>(ccPeerId);

    json::object peerConfig = conn->config();
    if (peerConfig["rcon"].is<json::object>())
        peerConfig.erase("rcon");
    peerObj["config"].set<json::object>(peerConfig);

    json::array voiceChannels = json::array();
    auto it = std::find_if(m_ccPeerMap.begin(), m_ccPeerMap.end(), [&](auto& x) { return x.first == peerId; });
    if (it != m_ccPeerMap.end()) {
        std::vector<uint32_t> vcPeers = m_ccPeerMap[peerId];
        for (uint32_t vcEntry : vcPeers) {
            voiceChannels.push_back(json::value((double)vcEntry));
        }
    }
    peerObj["voiceChannels"].set<json::array>(voiceChannels);

    return peerObj;
}

/* Helper to reset a peer connection. */

bool TrafficNetwork::resetPeer(uint32_t peerId)
{
    if (peerId > 0) {
        PeerConnectionPtr connection = findPeer(peerId);
        if (connection != nullptr) {
            sockaddr_storage addr = connection->socketStorage();
            uint32_t addrLen = connection->sockStorageLen();

            LogInfoEx(LOG_MASTER, "PEER %u (%s) resetting peer connection", peerId, connection->identWithQualifier().c_str());

            writePeerNAK(peerId, TAG_REPEATER_LOGIN, NET_CONN_NAK_PEER_RESET, addr, addrLen);
            erasePeer(peerId);

            return true;
        }
    }

    LogWarning(LOG_MASTER, "PEER %u reset failed; peer not found", peerId);
    return false;
}

/* Helper to set the master is upstream peer replica flag. */

void TrafficNetwork::setPeerReplica(bool replica)
{
    if (!m_isReplica && replica) {
        LogInfoEx(LOG_MASTER, "Set as upstream peer replica, receiving ACL updates from upstream master");
    }

    m_isReplica = replica;

    // be very noisy about being a peer replica and having multiple upstream peers
    if (m_isReplica) {
        if (m_host->m_peerNetworks.size() > 1) {
            LogWarning(LOG_MASTER, "We are a upstream peer replica, and have multiple upstream peers? This is a bad idea. Peer Replica FNEs should have a single upstream peer connection.");
        }
    }
}

/* Sets this FNE's configuration as one of its system's ISSI gateways. */

void TrafficNetwork::setIssiGatewayConfig(const issi::GatewayConfig& config)
{
    m_issiGatewayConfig = config;

    // TODO(P25-ISGW): report ready only once the ISSI SIP transport is bound as well as configured; change when the
    //  gateway's SIP transport lands.
    issi::RoleStatusNotice notice;
    m_issiRoleClient.setReady(config.enabled(), notice);
}

/* Sends a ROAMING message from a remote ISSI system to the home FNE. */

bool TrafficNetwork::writeIssiGatewayHome(uint32_t netId, uint32_t sysId, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (!m_issiGatewayConfig.serves(netId, sysId)) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X is no system this gateway serves, subFunc = $%02X, not sent",
            netId, sysId, subFunc);
        return false;
    }

    // a standby or deposed gateway sends nothing; the epoch and version are read together with the role
    roaming::IsgwEnvelope envelope;
    uint8_t version = 0U;
    if (!m_issiRoleClient.fence(envelope.epoch, version)) {
        return false;
    }

    if (data == nullptr || length > roaming::ROAM_ISGW_INNER_MAX_LEN) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X message does not fit an envelope, subFunc = $%02X, len = %u, not sent",
            netId, sysId, subFunc, length);
        return false;
    }

    envelope.netId = netId;
    envelope.sysId = sysId;
    envelope.subFunc = subFunc;
    envelope.message.assign(data, data + length);

    uint8_t buffer[roaming::MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
    const uint32_t encoded = roaming::P25Roaming::encodeIsgwEnvelope(version, envelope, buffer, sizeof(buffer));
    if (encoded == 0U) {
        LogWarning(LOG_PEER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X message not encodable in an envelope, subFunc = $%02X, len = %u, not sent",
            netId, sysId, subFunc, length);
        return false;
    }

    auto it = m_host->m_peerNetworks.find(m_issiGatewayConfig.homePeerId());
    if (it == m_host->m_peerNetworks.end() || it->second == nullptr) {
        return false;
    }

    return it->second->writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_ENVELOPE, buffer, encoded);
}

/* Processes a ROAMING message received from an upstream master. */

void TrafficNetwork::processUpstreamRoaming(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    // the home link of a gateway is no roaming link; it carries only the gateway's exchange with its home
    if (m_issiGatewayConfig.enabled() && peerId == m_issiGatewayConfig.homePeerId()) {
        processIssiGatewayHome(peerId, subFunc, data, length);
        return;
    }

    // the ISSI gateway sub-functions belong to the home link of an admitted gateway only
    if (roaming::P25Roaming::isIsgw(subFunc)) {
        uint32_t suppressed = 0U;
        if (roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_PEER, "PEER %u P25 ROAMING, ISSI gateway message on a link that is no ISSI gateway home link, subFunc = $%02X, dropped (%u similar suppressed)",
                peerId, subFunc, suppressed);
        }
        return;
    }

    // the link may have negotiated since the last clock pass
    updateUpstreamRoamingLinks();

    P25RoamingLink link;
    link.peerId = peerId;
    link.upstream = true;
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    dispatchRoaming(link, subFunc, data, length, now);
}

// ---------------------------------------------------------------------------
//  Private Class Members
// ---------------------------------------------------------------------------

/* Finds a peer while retaining its lifetime for the caller. */

TrafficNetwork::PeerConnectionPtr TrafficNetwork::findPeer(uint32_t peerId) const
{
    std::shared_lock<std::shared_timed_mutex> lock(m_peersMutex);
    auto it = m_peers.find(peerId);
    return it != m_peers.end() ? it->second : nullptr;
}

/* Gets the current number of registered peers. */

size_t TrafficNetwork::peerCount() const
{
    std::shared_lock<std::shared_timed_mutex> lock(m_peersMutex);
    return m_peers.size();
}

/* Creates a stable snapshot of the registered peers. */

std::vector<TrafficNetwork::PeerMapPair> TrafficNetwork::peersSnapshot() const
{
    std::vector<PeerMapPair> peers;
    std::shared_lock<std::shared_timed_mutex> lock(m_peersMutex);
    peers.reserve(m_peers.size());
    for (const auto& peer : m_peers)
        peers.push_back(peer);
    return peers;
}

/* Adds or replaces a peer connection. */

void TrafficNetwork::storePeer(uint32_t peerId, const PeerConnectionPtr& connection)
{
    std::unique_lock<std::shared_timed_mutex> lock(m_peersMutex);
    m_peers[peerId] = connection;
}

/* Removes a peer connection from the registry. */

TrafficNetwork::PeerConnectionPtr TrafficNetwork::removePeer(uint32_t peerId)
{
    std::unique_lock<std::shared_timed_mutex> lock(m_peersMutex);
    auto it = m_peers.find(peerId);
    if (it == m_peers.end())
        return nullptr;

    PeerConnectionPtr connection = it->second;
    m_peers.erase(it);
    return connection;
}

/* Replaces the active peer list received from a replica peer. */

void TrafficNetwork::updateReplicatedPeers(uint32_t peerId, const json::array& peers)
{
    std::lock_guard<std::mutex> lock(m_peerReplicaPeersMutex);
    m_peerReplicaPeers[peerId] = peers;
}

/* Removes the active peer list associated with a replica peer. */

void TrafficNetwork::eraseReplicatedPeers(uint32_t peerId)
{
    std::lock_guard<std::mutex> lock(m_peerReplicaPeersMutex);
    m_peerReplicaPeers.erase(peerId);
}

/* Creates a stable snapshot of all replicated active peer lists. */

std::unordered_map<uint32_t, json::array> TrafficNetwork::replicatedPeersSnapshot() const
{
    std::lock_guard<std::mutex> lock(m_peerReplicaPeersMutex);
    return m_peerReplicaPeers;
}

/* Entry point to parrot handler thread. */

void* TrafficNetwork::threadParrotHandler(void* arg)
{
    thread_t* th = (thread_t*)arg;
    if (th != nullptr) {
#if defined(_WIN32)
        ::CloseHandle(th->thread);
#else
        ::pthread_detach(th->thread);
#endif // defined(_WIN32)

        std::string threadName("fne:parrot");
        TrafficNetwork* fne = static_cast<TrafficNetwork*>(th->obj);
        if (fne == nullptr) {
            g_killed = true;
            LogError(LOG_HOST, "[FAIL] %s", threadName.c_str());
        }

        if (g_killed) {
            delete th;
            return nullptr;
        }

        LogInfoEx(LOG_HOST, "[ OK ] %s", threadName.c_str());
#ifdef _GNU_SOURCE
        ::pthread_setname_np(th->thread, threadName.c_str());
#endif // _GNU_SOURCE

        StopWatch stopWatch;
        stopWatch.start();

        if (fne != nullptr) {
            while (!g_killed) {
                uint32_t ms = stopWatch.elapsed();
                stopWatch.start();

                fne->m_parrotDelayTimer.clock(ms);
                if (fne->m_parrotDelayTimer.isRunning() && fne->m_parrotDelayTimer.hasExpired()) {
                    // if the DMR handler has parrot frames to playback, playback a frame
                    if (fne->m_tagDMR->hasParrotFrames()) {
                        fne->m_tagDMR->playbackParrot();
                    }

                    // if the P25 handler has parrot frames to playback, playback a frame
                    if (fne->m_tagP25->hasParrotFrames()) {
                        fne->m_tagP25->playbackParrot();
                    }

                    // if the P25 Phase 2 handler has parrot frames to playback, playback a frame
                    if (fne->m_tagP25P2->hasParrotFrames()) {
                        fne->m_tagP25P2->playbackParrot();
                    }

                    // if the NXDN handler has parrot frames to playback, playback a frame
                    if (fne->m_tagNXDN->hasParrotFrames()) {
                        fne->m_tagNXDN->playbackParrot();
                    }

                    // if the analog handler has parrot frames to playback, playback a frame
                    if (fne->m_tagAnalog->hasParrotFrames()) {
                        fne->m_tagAnalog->playbackParrot();
                    }
                }

                if (!fne->m_tagDMR->hasParrotFrames() && !fne->m_tagP25->hasParrotFrames() && !fne->m_tagP25P2->hasParrotFrames() &&
                    !fne->m_tagNXDN->hasParrotFrames() && !fne->m_tagAnalog->hasParrotFrames() &&
                    fne->m_parrotDelayTimer.isRunning() && fne->m_parrotDelayTimer.hasExpired()) {
                    fne->m_parrotDelayTimer.stop();
                }

                if (!fne->m_parrotDelayTimer.isRunning()) {
                    // if the DMR handle is marked as playing back parrot frames, but has no more frames in the queue
                    // clear the playback flag
                    if (fne->m_tagDMR->isParrotPlayback() && !fne->m_tagDMR->hasParrotFrames()) {
                        LogInfoEx(LOG_MASTER, "DMR, Parrot Call End, peer = %u, srcId = %u, dstId = %u",
                                   fne->m_tagDMR->lastParrotPeerId(), fne->m_tagDMR->lastParrotSrcId(), fne->m_tagDMR->lastParrotDstId());
                        fne->m_tagDMR->clearParrotPlayback();
                    }

                    // if the P25 handle is marked as playing back parrot frames, but has no more frames in the queue
                    // clear the playback flag
                    if (fne->m_tagP25->isParrotPlayback() && !fne->m_tagP25->hasParrotFrames()) {
                        LogInfoEx(LOG_MASTER, "P25, Parrot Call End, peer = %u, srcId = %u, dstId = %u",
                                   fne->m_tagP25->lastParrotPeerId(), fne->m_tagP25->lastParrotSrcId(), fne->m_tagP25->lastParrotDstId());
                        fne->m_tagP25->clearParrotPlayback();
                    }

                    // if the P25 Phase 2 handler is marked as playing back parrot frames, but has no more frames in the queue
                    // clear the playback flag
                    if (fne->m_tagP25P2->isParrotPlayback() && !fne->m_tagP25P2->hasParrotFrames()) {
                        LogInfoEx(LOG_MASTER, "P25 Phase 2, Parrot Call End, peer = %u, srcId = %u, dstId = %u",
                                   fne->m_tagP25P2->lastParrotPeerId(), fne->m_tagP25P2->lastParrotSrcId(), fne->m_tagP25P2->lastParrotDstId());
                        fne->m_tagP25P2->clearParrotPlayback();
                    }

                    // if the NXDN handle is marked as playing back parrot frames, but has no more frames in the queue
                    // clear the playback flag
                    if (fne->m_tagNXDN->isParrotPlayback() && !fne->m_tagNXDN->hasParrotFrames()) {
                        LogInfoEx(LOG_MASTER, "NXDN, Parrot Call End, peer = %u, srcId = %u, dstId = %u",
                                   fne->m_tagNXDN->lastParrotPeerId(), fne->m_tagNXDN->lastParrotSrcId(), fne->m_tagNXDN->lastParrotDstId());
                        fne->m_tagNXDN->clearParrotPlayback();
                    }

                    // if the analog handle is marked as playing back parrot frames, but has no more frames in the queue
                    // clear the playback flag
                    if (fne->m_tagAnalog->isParrotPlayback() && !fne->m_tagAnalog->hasParrotFrames()) {
                        LogInfoEx(LOG_MASTER, "Analog, Parrot Call End, peer = %u, srcId = %u, dstId = %u",
                                   fne->m_tagAnalog->lastParrotPeerId(), fne->m_tagAnalog->lastParrotSrcId(), fne->m_tagAnalog->lastParrotDstId());
                        fne->m_tagAnalog->clearParrotPlayback();
                    }
                }

                Thread::sleep(1U);
            }
        }

        LogInfoEx(LOG_HOST, "[STOP] %s", threadName.c_str());
        delete th;
    }

    return nullptr;
}

/*
** Packet Processing
*/

/* Process a data frames from the network. */

void TrafficNetwork::taskNetworkRx(NetPacketRequest* req)
{
    if (req == nullptr)
        return;

    TrafficNetwork* network = static_cast<TrafficNetwork*>(req->obj);
    if (network == nullptr) {
        if (req->buffer != nullptr)
            delete[] req->buffer;
        delete req;
        return;
    }

    network->processNetworkRx(req);
}

/* Dispatches a received packet through common validation and packet handling. */

void TrafficNetwork::processNetworkRx(NetPacketRequest* req)
{
    if (req != nullptr) {
        uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

        TrafficNetwork* network = static_cast<TrafficNetwork*>(req->obj);
        if (network == nullptr) {
            if (req != nullptr) {
                if (req->buffer != nullptr)
                    delete[] req->buffer;
                delete req;
            }

            return;
        }

        // define a lambda function to mark the completion of a health task and update the last task progress timestamp
        const auto healthTaskComplete = [network]() {
            network->m_healthTasksCompleted.fetch_add(1U, std::memory_order_relaxed);
            const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            network->m_healthLastTaskProgress.store(now, std::memory_order_relaxed);
        };

        if (req == nullptr)
            return;

        if (req->length > 0) {
            uint32_t peerId = req->fneHeader.getPeerId();
            uint32_t ssrc = req->rtpHeader.getSSRC();
            uint32_t streamId = req->fneHeader.getStreamId();

            // determine if this packet is late (i.e. are we processing this packet more than 250ms after it was received?)
            uint64_t dt = req->pktRxTime + PACKET_LATE_TIME;
            if (dt < now) {
                std::string peerIdentity = network->resolvePeerIdentity(peerId);
                LogWarning(LOG_MASTER, "PEER %u (%s) packet processing latency >250ms, ssrc = %u, dt = %u, now = %u", peerId, peerIdentity.c_str(),
                    ssrc, dt, now);
            }

            // update current peer packet sequence and stream ID
            if (peerId > 0U && streamId != 0U) {
                PeerConnectionPtr connection = network->findPeer(peerId);
                uint16_t pktSeq = req->rtpHeader.getSequence();

                if (connection != nullptr) {
                    uint16_t lastRxSeq = 0U;

                    MULTIPLEX_RET_CODE ret = connection->verifyStream(streamId, pktSeq, req->fneHeader.getFunction(), &lastRxSeq);
                    if (ret == MUX_LOST_FRAMES) {
                        LogError(LOG_MASTER, "PEER %u (%s) stream %u possible lost frames; got %u, expected %u", peerId, connection->identWithQualifier().c_str(),
                            streamId, pktSeq, lastRxSeq);
                    }
                    else if (ret == MUX_OUT_OF_ORDER) {
                        LogError(LOG_MASTER, "PEER %u (%s) stream %u out-of-order; got %u, expected >%u", peerId, connection->identWithQualifier().c_str(),
                            streamId, pktSeq, lastRxSeq);
                    }
                }
            }

            // if we don't have a stream ID and are receiving call data -- throw an error and discard
            if (streamId == 0U && req->fneHeader.getFunction() == NET_FUNC::PROTOCOL) {
                std::string peerIdentity = network->resolvePeerIdentity(peerId);
                LogError(LOG_MASTER, "PEER %u (%s) malformed packet (no stream ID for a call?)", peerId, peerIdentity.c_str());

                if (req->buffer != nullptr)
                    delete[] req->buffer;
                delete req;

                healthTaskComplete();
                return;
            }

            static const std::unordered_map<uint8_t, PacketHandlerFunc> handlers = {
                { NET_FUNC::PROTOCOL, &TrafficNetwork::PacketHandler::protocol },

                { NET_FUNC::RPTL, &TrafficNetwork::PacketHandler::repeaterLogin },
                { NET_FUNC::RPTK, &TrafficNetwork::PacketHandler::repeaterAuth },
                { NET_FUNC::RPTC, &TrafficNetwork::PacketHandler::repeaterConfig },
                { NET_FUNC::RPT_DISC, &TrafficNetwork::PacketHandler::repeaterDisconnect },

                { NET_FUNC::PING, &TrafficNetwork::PacketHandler::ping },

                { NET_FUNC::GRANT_REL, &TrafficNetwork::PacketHandler::grantRelease },
                { NET_FUNC::GRANT_REQ, &TrafficNetwork::PacketHandler::grantRequest },

                { NET_FUNC::INCALL_CTRL, &TrafficNetwork::PacketHandler::inCallControl },

                { NET_FUNC::KEY_REQ, &TrafficNetwork::PacketHandler::keyRequest },
                { NET_FUNC::KEY_KEK_REQ, &TrafficNetwork::PacketHandler::kekKeyRequest },

                { NET_FUNC::ROAMING, &TrafficNetwork::PacketHandler::roaming },
            };

            // dispatch to the appropriate handler based on the function opcode
            uint8_t func = req->fneHeader.getFunction();

            if ((func == NET_FUNC::RPTK && !validRepeaterAuthLength(req->length)) ||
                (func == NET_FUNC::RPTC && !validRepeaterConfigLength(req->length))) {
                LogWarning(LOG_MASTER, "PEER %u malformed FNE login packet, func = $%02X, length = %d", peerId, func, req->length);

                if (req->buffer != nullptr)
                    delete[] req->buffer;
                delete req;

                healthTaskComplete();
                return;
            }

            // bryanb: temporary support to allow announce packets on the traffic port but ultimately
            //  this should be removed and handled like TRANSFER is handled here
            if (func == NET_FUNC::ANNOUNCE) {
                healthTaskComplete();

                network->m_host->m_mdNetwork->taskNetworkRx(req);

                return; // don't break, return because taskNetworkRx will cleanup req
            }

            auto it = handlers.find(func);
            if (it != handlers.end()) {
                it->second(network, req, peerId, ssrc, streamId, now);
            } else {
                Utils::dump("Unknown opcode from the peer", req->buffer, req->length);
            }
        }

        if (req->buffer != nullptr)
            delete[] req->buffer;
        delete req;

        healthTaskComplete();
    }
}

/*
** General Helper Functions
*/

/* Checks whether unit-to-unit routing is enabled and the peer is authorized to carry it. */

bool TrafficNetwork::isUnitToUnitPeerAllowed(uint32_t peerId) const
{
    if (!m_privateCallRoutingEnabled || peerId == 0U)
        return false;

    if (m_peerListLookup == nullptr)
        return true;

    lookups::PeerId peer = m_peerListLookup->find(peerId);
    return peer.peerDefault() || peer.allowUnitToUnit();
}

/* Checks whether a destination unit has an authorized route under the configured unknown-destination policy. */

bool TrafficNetwork::isUnitToUnitRouteAvailable(uint32_t dstId)
{
    if (!m_privateCallRoutingEnabled || dstId == 0U)
        return false;

    const uint32_t nextHopPeerId = findPeerUnitReg(dstId);
    if (nextHopPeerId != 0U)
        return isUnitToUnitPeerAllowed(nextHopPeerId);

    return m_privateCallUnknownDestination == "flood";
}

/* Checks whether an unknown destination should be flooded to authorized peers. */

bool TrafficNetwork::shouldFloodUnitToUnit(uint32_t dstId)
{
    if (!m_privateCallRoutingEnabled)
        return false;

    return shouldFloodUnknownUnit(dstId);
}

/* Checks whether an unknown subscriber destination should be flooded. */

bool TrafficNetwork::shouldFloodUnknownUnit(uint32_t dstId)
{
    if (dstId == 0U || m_privateCallUnknownDestination != "flood")
        return false;

    return findPeerUnitReg(dstId) == 0U;
}

/* Learns or refreshes a dynamic subscriber route from validated inbound traffic. */

void TrafficNetwork::learnUnitRouteFromTraffic(uint32_t peerId, uint32_t srcId, uint32_t ssrc)
{
    if (!m_privateCallRoutingEnabled || !m_privateCallLearnFromTraffic || !isUnitToUnitPeerAllowed(peerId) || srcId == 0U)
        return;

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    // check the current unit route for the source ID; if it is not valid or the peer ID does not match,
    // update the peer unit registration
    const UnitRoute current = m_unitRouteRegistry.resolve(srcId, now);

    // a P25-tagged unit registration names the site the unit registered on; traffic through any other peer (a voice
    //  channel of that site or another site's peer) neither moves nor untags it, so a later roam away still finds and
    //  releases the registration on the registering peer
    if (current.valid && !current.learned && current.p25Registered && current.peerId != peerId)
        return;

    if (!current.valid || current.peerId != peerId) {
        updatePeerUnitRegistration(peerId, srcId, ssrc, NET_SUBFUNC::NOP, false);
    }

    m_unitRouteRegistry.update(srcId, peerId, ssrc, true, now);
}

/* Helper to dump the current spanning tree configuration to the log. */

void TrafficNetwork::logSpanningTree(FNEPeerConnection* connection)
{
    if (!m_enableSpanningTree)
        return;

    if (m_logSpanningTreeChanges && m_treeRoot->hasChildren()) {
        if (connection != nullptr)
            LogInfoEx(LOG_STP, "PEER %u (%s) Network Tree, Tree Change, Current Tree", connection->id(), connection->identWithQualifier().c_str());
        else
            LogInfoEx(LOG_STP, "PEER %u Network Tree, Tree Display, Current Tree", m_peerId);
        SpanningTree::visualizeTreeToLog(m_treeRoot);
    }
}

/* Applies jitter buffer configuration to a peer connection. */

void TrafficNetwork::applyJitterBufferConfig(uint32_t peerId, FNEPeerConnection* connection)
{
    if (connection == nullptr) {
        return;
    }

    if (m_jitterBufferEnabled) {
        // use global settings
        connection->setJitterBufferParams(m_jitterBufferEnabled, m_jitterMaxSize, m_jitterMaxWait);
        if (m_verbose && m_jitterBufferEnabled) {
            LogInfoEx(LOG_MASTER, "PEER %u jitter buffer configured (global), maxSize = %u, maxWait = %u",
                peerId, m_jitterMaxSize, m_jitterMaxWait);
        }
    } else {
        lookups::PeerId peerEntry = m_peerListLookup->find(peerId);
        if (!peerEntry.peerDefault()) {
            connection->setJitterBufferParams(peerEntry.jitterBufferEnabled(),
                peerEntry.jitterBufferMaxSize(), peerEntry.jitterBufferMaxWait());
            if (m_verbose && peerEntry.jitterBufferEnabled()) {
                LogInfoEx(LOG_MASTER, "PEER %u jitter buffer configured (per-peer), maxSize = %u, maxWait = %u",
                    peerId, peerEntry.jitterBufferMaxSize(), peerEntry.jitterBufferMaxWait());
            }
        }
    }
}

/* Erases a stream ID from the given peer ID connection. */

void TrafficNetwork::eraseStreamPktSeq(uint32_t peerId, uint32_t streamId)
{
    if (peerId > 0) {
        PeerConnectionPtr connection = findPeer(peerId);
        if (connection != nullptr) {
            connection->erasePktSeq(streamId);
        }
    }
}

/* Helper to create a peer on the peers affiliations list. */

void TrafficNetwork::createPeerAffiliations(uint32_t peerId, std::string peerName)
{
    bool replaced = false;
    std::unordered_map<uint32_t, uint32_t> aggregate;
    std::vector<uint32_t> aggregateRegistrations;
    {
        std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
        {
            std::lock_guard<std::mutex> peerLock(m_peerAffiliationsMutex);

            auto it = m_peerAffiliations.find(peerId);
            if (it != m_peerAffiliations.end()) {
                m_peerAffiliations.erase(peerId);
                replaced = true;
            }

            lookups::ChannelLookup* chLookup = new lookups::ChannelLookup();
            std::shared_ptr<fne_lookups::AffiliationLookup> aff(
                new fne_lookups::AffiliationLookup(peerName, chLookup, m_verbose),
                [](fne_lookups::AffiliationLookup* p) {
                    if (p != nullptr) {
                        lookups::ChannelLookup* rfCh = p->rfCh();
                        if (rfCh != nullptr) {
                            delete rfCh;
                        }
                        delete p;
                    }
                });

            aff->setDisableUnitRegTimeout(true); // FNE doesn't allow unit registration timeouts (notification must come from the peers)
            aff->setDisableGrpAffTimeout(true);  // FNE doesn't allow group affiliation timeouts (notification must come from the peers)
            m_peerAffiliations.insert(peerId, aff);
        }

        if (replaced) {
            aggregate = buildAggregatedAffiliations();
            aggregateRegistrations = buildAggregatedUnitRegistrations();
        }
    }

    if (replaced) {
        publishAggregatedAffiliations(aggregate);
        publishAggregatedUnitRegistrations(aggregateRegistrations);
    }
}

/* Helper to erase the peer from the peers affiliations list. */

bool TrafficNetwork::erasePeerAffiliations(uint32_t peerId)
{
    bool erased = false;
    std::unordered_map<uint32_t, uint32_t> aggregate;
    std::vector<uint32_t> aggregateRegistrations;
    {
        std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
        {
            std::lock_guard<std::mutex> peerLock(m_peerAffiliationsMutex);

            auto it = m_peerAffiliations.find(peerId);
            if (it != m_peerAffiliations.end()) {
                m_peerAffiliations.erase(peerId);
                m_unitRouteRegistry.erasePeer(peerId);
                erased = true;
            }
        }

        if (erased) {
            aggregate = buildAggregatedAffiliations();
            aggregateRegistrations = buildAggregatedUnitRegistrations();
        }
    }

    if (erased) {
        publishAggregatedAffiliations(aggregate);
        publishAggregatedUnitRegistrations(aggregateRegistrations);
    }

    return erased;
}

/* Helper to get the peer affiliations entry for a peer. */

std::shared_ptr<fne_lookups::AffiliationLookup> TrafficNetwork::getPeerAffiliations(uint32_t peerId) const
{
    std::lock_guard<std::mutex> lock(m_peerAffiliationsMutex);

    auto it = m_peerAffiliations.find(peerId);
    if (it != m_peerAffiliations.end()) {
        return it->second;
    }

    return nullptr;
}

/* Helper to create a snapshot of all peer affiliation entries. */

std::vector<TrafficNetwork::PeerAffiliationMapPair> TrafficNetwork::peerAffiliationsSnapshot() const
{
    std::vector<TrafficNetwork::PeerAffiliationMapPair> snapshot;

    std::lock_guard<std::mutex> lock(m_peerAffiliationsMutex);
    snapshot.reserve(m_peerAffiliations.size());
    for (auto it = m_peerAffiliations.begin(); it != m_peerAffiliations.end(); ++it) {
        snapshot.push_back(*it);
    }

    return snapshot;
}

/* Applies a SUID announcement from a roaming-capable peer to the SUID tables. */

bool TrafficNetwork::processSuidAnnouncement(uint32_t peerId, uint32_t ssrc, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    PeerConnectionPtr connection = findPeer(peerId);
    if (connection == nullptr || !connection->p25RoamingCapable()) {
        LogWarning(LOG_MASTER, "PEER %u SUID announcement on a link that did not negotiate P25 roaming, subFunc = $%02X, dropped",
            peerId, subFunc);
        return false;
    }

#if defined(CATCH2_TEST_COMPILATION)
    if (m_testSuidAnnouncementHandler) {
        m_testSuidAnnouncementHandler(peerId);
    }
#endif

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    auto foreign = [this](const roaming::SUID& suid) {
        return !(m_roamingConfig.enabled() && suid.netId == m_roamingConfig.netId() && suid.sysId == m_roamingConfig.sysId());
    };

    switch (subFunc) {
    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID:
    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID:
    case NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID:
        {
            roaming::SuidAnnouncement entry;
            if (!roaming::P25Roaming::decodeSuidAnnouncement(subFunc, data, length, entry)) {
                LogWarning(LOG_MASTER, "PEER %u malformed SUID announcement, subFunc = $%02X, length = %u, dropped", peerId, subFunc, length);
                return false;
            }

            if (!foreign(entry.suid)) {
                LogWarning(LOG_MASTER, "PEER %u SUID announcement for this system's unit $%05X.$%03X.$%06X, dropped", peerId,
                    entry.suid.netId, entry.suid.sysId, entry.suid.unitId);
                return false;
            }

            // the foreign lookup and the SUID route change together, as a unit's registration and route are paired
            //  under the same mutex; an announcement still in flight when its peer was erased adds nothing
            {
                std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
                if (findPeer(peerId) != connection)
                    return false;

                // a peer holds at most what its bulk snapshot can restore; an SU it already holds is always updated
                if (subFunc != NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID) {
                    fne_lookups::P25ForeignAffiliationLookup::Entry held;
                    const bool known = m_foreignAffiliations.find(entry.suid, held) && held.peerId == peerId;
                    if (!known && m_foreignAffiliations.peerCount(peerId) >= fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER) {
                        uint32_t suppressed = 0U;
                        if (roamingIngressDropWarn(peerId, suppressed)) {
                            LogWarning(LOG_MASTER, "PEER %u SUID announcement past %u foreign SUs, suid = $%05X.$%03X.$%06X, dropped (%u similar suppressed)",
                                peerId, fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER, entry.suid.netId, entry.suid.sysId, entry.suid.unitId, suppressed);
                        }
                        return false;
                    }
                }

                if (subFunc == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID) {
                    m_foreignAffiliations.registerUnit(entry.suid, peerId);
                    m_unitRouteRegistry.updateSuid(entry.suid, peerId, ssrc, now);
                }
                else if (subFunc == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID) {
                    if (m_foreignAffiliations.deregisterUnit(entry.suid, peerId)) {
                        m_unitRouteRegistry.eraseSuid(entry.suid, peerId);
                    }
                }
                else {
                    // an affiliation behind another peer moves the SU there and ends its registration behind the old
                    //  peer; that peer's route goes with it, as the old peer can no longer deregister an SU it no
                    //  longer owns
                    uint32_t previousPeerId = 0U;
                    m_foreignAffiliations.affiliate(entry.suid, peerId, entry.talkgroup, previousPeerId);
                    if (previousPeerId != 0U) {
                        m_unitRouteRegistry.eraseSuid(entry.suid, previousPeerId);
                    }
                }
            }

            // a site that no longer registers the SU frees the system WUID held for it there, also when the site denied
            //  the SU without its home's answer and so sends no Serving Deregistration
            if (subFunc == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID) {
                P25RoamingLink roamingLink;
                roamingLink.peerId = peerId;
                roamingLink.upstream = false;
                m_roaming->releaseSystemWuid(roamingLink, entry.suid);
            }

            if (m_verbose) {
                LogInfoEx(LOG_MASTER, "PEER %u SUID announcement, subFunc = $%02X, suid = $%05X.$%03X.$%06X, tgId = %u", peerId, subFunc,
                    entry.suid.netId, entry.suid.sysId, entry.suid.unitId, entry.talkgroup);
            }
            return true;
        }

    case NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID:
        {
            std::vector<roaming::SuidAnnouncement> entries;
            if (!roaming::P25Roaming::decodeSuidBulk(subFunc, data, length, entries)) {
                LogWarning(LOG_MASTER, "PEER %u malformed SUID registration update, length = %u, dropped", peerId, length);
                return false;
            }

            std::vector<roaming::SUID> regs;
            regs.reserve(entries.size());
            for (const roaming::SuidAnnouncement& entry : entries) {
                if (foreign(entry.suid)) {
                    regs.push_back(entry.suid);
                }
            }

            // scope is intentional
            {
                std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
                if (findPeer(peerId) != connection)
                    return false;

                const std::vector<roaming::SUID> removed = m_foreignAffiliations.replacePeerRegistrations(peerId, regs);
                for (const roaming::SUID& suid : removed) {
                    m_unitRouteRegistry.eraseSuid(suid, peerId);
                }

                for (const roaming::SUID& suid : regs) {
                    m_unitRouteRegistry.updateSuid(suid, peerId, ssrc, now);
                }
            }
            return true;
        }

    case NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID:
        {
            std::vector<roaming::SuidAnnouncement> entries;
            if (!roaming::P25Roaming::decodeSuidBulk(subFunc, data, length, entries)) {
                LogWarning(LOG_MASTER, "PEER %u malformed SUID affiliation update, length = %u, dropped", peerId, length);
                return false;
            }

            std::vector<roaming::SuidAnnouncement> affs;
            affs.reserve(entries.size());
            for (const roaming::SuidAnnouncement& entry : entries) {
                if (foreign(entry.suid)) {
                    affs.push_back(entry);
                }
            }

            // an SU the snapshot moved from another peer loses its registration and route behind that peer
            {
                std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
                if (findPeer(peerId) != connection)
                    return false;

                const std::vector<fne_lookups::P25ForeignAffiliationLookup::Entry> moved = m_foreignAffiliations.replacePeerAffiliations(peerId, affs);
                for (const fne_lookups::P25ForeignAffiliationLookup::Entry& previous : moved) {
                    m_unitRouteRegistry.eraseSuid(previous.suid, previous.peerId);
                }
            }
            return true;
        }

    default:
        return false;
    }
}

/* Helper to disconnect a downstream peer. */

void TrafficNetwork::disconnectPeer(uint32_t peerId, const PeerConnectionPtr& connection)
{
    if (peerId == 0U)
        return;
    if (connection == nullptr)
        return;

    connection->connected(false);
    connection->connectionState(NET_STAT_INVALID);

    erasePeer(peerId);
}

/* Helper to erase the peer from the peers list. */

void TrafficNetwork::erasePeer(uint32_t peerId)
{
    PeerConnectionPtr removedPeer = removePeer(peerId);
    bool neighborFNE = false;
    if (removedPeer != nullptr)
        neighborFNE = removedPeer->peerClass() == PEER_CONN_CLASS_NEIGHBOR;

    // erase any CC maps for this peer
    {
        auto it = std::find_if(m_ccPeerMap.begin(), m_ccPeerMap.end(), [&](auto& x) { return x.first == peerId; });
        if (it != m_ccPeerMap.end()) {
            m_ccPeerMap.erase(peerId);
        }
    }

    // erase any peer replication entries for this peer
    eraseReplicatedPeers(peerId);

    // erase any console patch status records for this peer
    if (m_patchStatusEnabled && m_patchStatusRegistry.removePeer(peerId)) {
        json::object clearPatchStatus = json::object();
        uint32_t originFnePeerId = m_peerId;
        uint32_t ttlSeconds = m_patchStatusRegistry.defaultTtlSeconds();
        clearPatchStatus["type"].set<std::string>("publish");
        clearPatchStatus["peerId"].set<uint32_t>(peerId);
        clearPatchStatus["originFnePeerId"].set<uint32_t>(originFnePeerId);
        clearPatchStatus["ttlSeconds"].set<uint32_t>(ttlSeconds);
        clearPatchStatus["patches"].set<json::array>(json::array());
        writePatchStatusToConsoles(m_patchStatusRegistry.snapshot());
        replicatePatchStatus(clearPatchStatus);
    }

    // erase any HA parameters for this peer
    {
        auto it = std::find_if(m_peerReplicaHAParams.begin(), m_peerReplicaHAParams.end(), [&](auto& x) { return x.peerId == peerId; });
        if (it != m_peerReplicaHAParams.end()) {
            m_peerReplicaHAParams.erase(it);
        }
    }

    if (neighborFNE && m_enableSpanningTree) {
        std::lock_guard<std::mutex> guard(m_treeLock);

        // erase this peer from the master tree
        SpanningTree* tree = SpanningTree::findByPeerID(peerId);
        if (tree != nullptr) {
            if (tree->hasChildren()) {
                uint32_t totalChildren = tree->countChildren(tree);

                // netsplit be as noisy as possible about it...
                for (uint8_t i = 0U; i < 3U; i++)
                    LogWarning(LOG_MASTER, "PEER %u downstream netsplit, lost %u downstream connections", peerId, totalChildren);
            }

            LogWarning(LOG_MASTER, "PEER %u downstream netsplit, disconnected", peerId);
            SpanningTree::erasePeer(peerId);
        }

        logSpanningTree();
    }

    // cleanup foreign (SUID) registrations and their routes; erasePeerAffiliations() only removes this peer's own
    // (bare Unit ID) routes, and only when the peer has an affiliation lookup. This runs under the same mutex as the
    // SUID announcements, after the peer left the peer list, so an announcement still in flight adds nothing after it.
    {
        std::lock_guard<std::mutex> updateLock(m_affiliationUpdateMutex);
        const std::vector<roaming::SUID> foreignUnits = m_foreignAffiliations.erasePeer(peerId);
        for (const roaming::SUID& suid : foreignUnits) {
            m_unitRouteRegistry.eraseSuid(suid, peerId);
        }
    }

    // pending roaming transactions over this link complete as FAILED
    P25RoamingLink roamingLink;
    roamingLink.peerId = peerId;
    roamingLink.upstream = false;
    roamingLinkDown(roamingLink);

    // an ISSI gateway that left loses its role; another is made active only after the guard time
    const uint64_t removedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    m_issiGateways.remove(peerId, removedMs);

    // cleanup peer affiliations
    erasePeerAffiliations(peerId);
}

/* Ends every roaming transaction, call and request using a link that went down. */

void TrafficNetwork::roamingLinkDown(const P25RoamingLink& link)
{
    m_roaming->linkDown(link);
    m_roamingCall->linkDown(link);
    m_roamingGroupCall->linkDown(link);
    m_roamingSuppData->linkDown(link);
}

/* Hands a ROAMING message received on a link to the roaming service that owns its sub-function. */

void TrafficNetwork::dispatchRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t now)
{
    if (roaming::P25RoamingSuppData::isSuppDataMessage(subFunc, data, length))
        m_roamingSuppData->process(link, subFunc, data, length, now);
    else if (roaming::P25RoamingCall::isCallMessage(subFunc, data, length))
        m_roamingCall->process(link, subFunc, data, length, now);
    else if (roaming::P25RoamingGroupCall::isGroupCallMessage(subFunc, data, length))
        m_roamingGroupCall->process(link, subFunc, data, length, now);
    else
        m_roaming->process(link, subFunc, data, length, now);
}

/* Handles a ROAM_ISGW_ROLE, ROAM_ISGW_STATUS or ROAM_ISGW_ENVELOPE received from a downstream peer. */

void TrafficNetwork::processIssiGateway(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t now)
{
    uint32_t suppressed = 0U;
    if (!m_issiGateways.isGateway(peerId)) {
        if (roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_MASTER, "PEER %u P25 ROAMING, ISSI gateway message from a peer that is not an admitted gateway, subFunc = $%02X, dropped (%u similar suppressed)",
                peerId, subFunc, suppressed);
        }
        return;
    }

    switch (subFunc) {
    case NET_SUBFUNC::ROAM_ISGW_STATUS:
        {
            bool ready = false;
            uint8_t role = roaming::RoamIsgwRole::STANDBY;
            uint32_t epoch = 0U;
            const roaming::RoamDecode::E result = roaming::P25Roaming::decodeIsgwStatus(data, length, ready, role, epoch);
            if (result != roaming::RoamDecode::OK) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_MASTER, "PEER %u P25 ROAMING, malformed ISSI gateway status, result = %u, dropped (%u similar suppressed)",
                        peerId, (uint32_t)result, suppressed);
                }
                return;
            }

            m_issiGateways.status(peerId, ready, role, epoch, now);

            // a role that changed is sent at once rather than on the next clock pass
            issiGatewayClock(now);
        }
        break;

    case NET_SUBFUNC::ROAM_ISGW_ENVELOPE:
        {
            roaming::IsgwEnvelope envelope;
            const roaming::RoamDecode::E result = roaming::P25Roaming::decodeIsgwEnvelope(data, length, envelope);
            if (result != roaming::RoamDecode::OK) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_MASTER, "PEER %u P25 ROAMING, malformed ISSI gateway envelope, result = %u, dropped (%u similar suppressed)",
                        peerId, (uint32_t)result, suppressed);
                }
                return;
            }

            // Only the confirmed active gateway, at the current epoch, carries traffic, and only for a system it offered;
            //  a deposed gateway still sending under its old epoch is fenced off here.
            uint32_t activePeerId = 0U;
            uint32_t epoch = 0U;
            uint8_t version = 0U;
            if (!m_issiGateways.route(envelope.netId, envelope.sysId, activePeerId, epoch, version) || activePeerId != peerId ||
                envelope.epoch != epoch) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_MASTER, "PEER %u P25 ROAMING, ISSI gateway envelope for netId = $%05X, sysId = $%03X, epoch = %u from a gateway not active for it, subFunc = $%02X, dropped (%u similar suppressed)",
                        peerId, envelope.netId, envelope.sysId, envelope.epoch, envelope.subFunc, suppressed);
                }
                return;
            }

            // the roaming services check that the remote system's link is up and negotiated roaming
            dispatchRoaming(P25RoamingLink::issiGateway(envelope.netId, envelope.sysId), envelope.subFunc, envelope.message.data(),
                (uint32_t)envelope.message.size(), now);
        }
        break;

    case NET_SUBFUNC::ROAM_ISGW_ROLE:
    default:
        // only this FNE gives roles
        if (roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_MASTER, "PEER %u P25 ROAMING, ISSI gateway sent a message only the home sends, subFunc = $%02X, dropped (%u similar suppressed)",
                peerId, subFunc, suppressed);
        }
        break;
    }
}

/* Runs the ISSI gateway election and sends the ROAM_ISGW_ROLE messages that are due. */

void TrafficNetwork::issiGatewayClock(uint64_t now)
{
    const std::vector<IssiGatewayRoleNotice> notices = m_issiGateways.clock(now);
    for (const IssiGatewayRoleNotice& notice : notices) {
        uint8_t buffer[roaming::MSG_ROAM_ISGW_ROLE_LEN];
        const uint32_t length = roaming::P25Roaming::encodeIsgwRole(notice.version, notice.role, notice.epoch, buffer, sizeof(buffer));
        if (length == 0U) {
            continue;
        }

        writePeer(notice.peerId, m_peerId, { NET_FUNC::ROAMING, NET_SUBFUNC::ROAM_ISGW_ROLE }, buffer, length, RTP_END_OF_CALL_SEQ,
            createStreamId());
    }

    updateIssiGatewayLinks();
}

/* Handles a ROAMING message received on this ISSI gateway's link to its home FNE. */

void TrafficNetwork::processIssiGatewayHome(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    // a role sent after a new login is read against that login, not the one before it
    syncIssiGatewayHome();

    uint32_t suppressed = 0U;
    switch (subFunc) {
    case NET_SUBFUNC::ROAM_ISGW_ROLE:
        {
            uint8_t role = roaming::RoamIsgwRole::STANDBY;
            uint32_t epoch = 0U;
            const roaming::RoamDecode::E result = roaming::P25Roaming::decodeIsgwRole(data, length, role, epoch);
            if (result != roaming::RoamDecode::OK) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_PEER, "PEER %u P25 ROAMING, malformed ISSI gateway role, result = %u, dropped (%u similar suppressed)",
                        peerId, (uint32_t)result, suppressed);
                }
                return;
            }

            issi::RoleStatusNotice notice;
            if (!m_issiRoleClient.role(role, epoch, notice)) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_PEER, "PEER %u P25 ROAMING, ISSI gateway role on a home link that did not admit this FNE, role = %u, epoch = %u, dropped (%u similar suppressed)",
                        peerId, role, epoch, suppressed);
                }
                return;
            }

            writeIssiGatewayStatus(notice);
        }
        break;

    case NET_SUBFUNC::ROAM_ISGW_ENVELOPE:
        {
            roaming::IsgwEnvelope envelope;
            const roaming::RoamDecode::E result = roaming::P25Roaming::decodeIsgwEnvelope(data, length, envelope);
            if (result != roaming::RoamDecode::OK) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_PEER, "PEER %u P25 ROAMING, malformed ISSI gateway envelope, result = %u, dropped (%u similar suppressed)",
                        peerId, (uint32_t)result, suppressed);
                }
                return;
            }

            // Only the active role at the envelope's own epoch carries traffic; an envelope the home sent before an
            //  election this gateway has since lost, or before one it has yet to learn of, is fenced off here.
            if (!m_issiRoleClient.holds(envelope.epoch) || !m_issiGatewayConfig.serves(envelope.netId, envelope.sysId)) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_PEER, "PEER %u P25 ROAMING, ISSI gateway envelope for netId = $%05X, sysId = $%03X, epoch = %u this gateway does not serve, subFunc = $%02X, dropped (%u similar suppressed)",
                        peerId, envelope.netId, envelope.sysId, envelope.epoch, envelope.subFunc, suppressed);
                }
                return;
            }

            // TODO(P25-ISGW): the mobility translation (phase 6) installs the handler that carries the message to the
            //  remote system over ISSI; remove this drop when it lands.
            if (m_issiGatewayHomeHandler == nullptr) {
                if (roamingIngressDropWarn(peerId, suppressed)) {
                    LogWarning(LOG_PEER, "PEER %u P25 ROAMING, ISSI gateway envelope for netId = $%05X, sysId = $%03X has no ISSI transport, subFunc = $%02X, dropped (%u similar suppressed)",
                        peerId, envelope.netId, envelope.sysId, envelope.subFunc, suppressed);
                }
                return;
            }

            m_issiGatewayHomeHandler(envelope);
        }
        break;

    default:
        // only the home gives roles, and the home link carries no roaming of this FNE's own
        if (roamingIngressDropWarn(peerId, suppressed)) {
            LogWarning(LOG_PEER, "PEER %u P25 ROAMING, ISSI gateway home link carries only the gateway messages, subFunc = $%02X, dropped (%u similar suppressed)",
                peerId, subFunc, suppressed);
        }
        break;
    }
}

/* Follows this ISSI gateway's link to its home FNE. */

void TrafficNetwork::syncIssiGatewayHome()
{
    auto it = m_host->m_peerNetworks.find(m_issiGatewayConfig.homePeerId());
    network::PeerNetwork* home = (it != m_host->m_peerNetworks.end()) ? it->second : nullptr;

    const bool up = (home != nullptr) && home->isEnabled() && home->isP25RoamingActive();
    issi::RoleStatusNotice notice;
    if (up) {
        if (m_issiRoleClient.sync(true, home->getLoginCount(), home->isMasterP25IssiGateway(), home->getMasterP25Version(), notice)) {
            writeIssiGatewayStatus(notice);
        }
    }
    else {
        m_issiRoleClient.sync(false, 0U, false, 0U, notice);
    }
}

/* Sends ROAM_ISGW_STATUS to the home FNE on this ISSI gateway's home link. */

void TrafficNetwork::writeIssiGatewayStatus(const issi::RoleStatusNotice& notice)
{
    auto it = m_host->m_peerNetworks.find(m_issiGatewayConfig.homePeerId());
    if (it == m_host->m_peerNetworks.end() || it->second == nullptr) {
        return;
    }

    uint8_t buffer[roaming::MSG_ROAM_ISGW_STATUS_LEN];
    const uint32_t length = roaming::P25Roaming::encodeIsgwStatus(notice.version, notice.ready, notice.role, notice.epoch, buffer,
        sizeof(buffer));
    if (length == 0U) {
        return;
    }

    it->second->writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, buffer, length);
}

/* Raises or drops the ISSI gateway links. */

void TrafficNetwork::updateIssiGatewayLinks()
{
    // The election (status ingress) and the roaming clock both land here; the lock keeps them from raising or
    //  dropping the same link twice. It is taken before the roaming service locks, and the arbiter's lock is a leaf.
    std::lock_guard<std::mutex> lock(m_issiGatewayLinkMutex);

    // the epoch is read first: an active gateway confirmed after it holds this epoch or a later one, which the next
    //  pass sees as new
    const uint32_t epoch = m_issiGateways.epoch();
    const std::vector<IssiGatewayState> gateways = m_issiGateways.gateways();
    const uint32_t active = m_issiGateways.activeGateway();

    std::set<uint32_t> offered;
    for (const IssiGatewayState& gateway : gateways) {
        for (const roaming::RfssIdentity& system : gateway.systems) {
            offered.insert(roaming::SUID::systemKey(system.netId, system.sysId));
        }
    }

    // a remote system no admitted gateway offers any longer is gone
    for (auto it = m_issiGatewayLinks.begin(); it != m_issiGatewayLinks.end();) {
        if (offered.find(*it) == offered.end()) {
            P25RoamingLink link;
            link.peerId = *it;
            link.upstream = true;
            link.gateway = true;
            LogInfoEx(LOG_MASTER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X no longer offered by any ISSI gateway, link down",
                *it >> 12, *it & roaming::ROAM_MAX_SYSID);
            roamingLinkDown(link);
            it = m_issiGatewayLinks.erase(it);
        }
        else {
            ++it;
        }
    }

    if (active == 0U) {
        return;
    }

    // A newly confirmed active gateway knows nothing the previous one carried: every link it serves is raised again,
    //  which sends the registrations held toward the remote system again through it (paced on the roaming clock).
    const bool newEpoch = (epoch != m_issiGatewayLinkEpoch);
    m_issiGatewayLinkEpoch = epoch;

    for (const IssiGatewayState& gateway : gateways) {
        if (gateway.peerId != active) {
            continue;
        }

        for (const roaming::RfssIdentity& system : gateway.systems) {
            const uint32_t key = roaming::SUID::systemKey(system.netId, system.sysId);
            if (!newEpoch && m_issiGatewayLinks.find(key) != m_issiGatewayLinks.end()) {
                continue;
            }

            // TODO(P25-ISGW): negotiate unit and group call control on the ISSI gateway links once the gateway translates
            //  unit and group calls (phase 5 steps 9 and 10); remove when those land. Mobility only until then.
            // a refused claim (a system another link holds, or one pinned to downstream peers) is logged by the service
            m_roaming->linkUp(P25RoamingLink::issiGateway(system.netId, system.sysId), true, true, system.netId, system.sysId, false,
                gateway.version);
            m_issiGatewayLinks.insert(key);
        }
    }
}

/* Sends a ROAMING message on an ISSI gateway link. */

bool TrafficNetwork::writeIssiGateway(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    roaming::IsgwEnvelope envelope;
    envelope.netId = link.peerId >> 12;
    envelope.sysId = link.peerId & roaming::ROAM_MAX_SYSID;
    envelope.subFunc = subFunc;

    // the gateway is resolved at send time, so the link outlives any one gateway
    uint32_t peerId = 0U;
    uint8_t version = 0U;
    if (!m_issiGateways.route(envelope.netId, envelope.sysId, peerId, envelope.epoch, version)) {
        return false;
    }

    if (data == nullptr || length > roaming::ROAM_ISGW_INNER_MAX_LEN) {
        LogWarning(LOG_MASTER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X message does not fit an envelope, subFunc = $%02X, len = %u, not sent",
            envelope.netId, envelope.sysId, subFunc, length);
        return false;
    }

    envelope.message.assign(data, data + length);

    uint8_t buffer[roaming::MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
    const uint32_t encoded = roaming::P25Roaming::encodeIsgwEnvelope(version, envelope, buffer, sizeof(buffer));
    if (encoded == 0U) {
        LogWarning(LOG_MASTER, "P25 ROAMING, ISSI netId = $%05X, sysId = $%03X message not encodable in an envelope, subFunc = $%02X, len = %u, not sent",
            envelope.netId, envelope.sysId, subFunc, length);
        return false;
    }

    return writePeer(peerId, m_peerId, { NET_FUNC::ROAMING, NET_SUBFUNC::ROAM_ISGW_ENVELOPE }, buffer, encoded, RTP_END_OF_CALL_SEQ,
        createStreamId());
}

/* Raises or drops P25RoamingService upstream links when an upstream PeerNetwork's negotiated state changes. */

void TrafficNetwork::updateUpstreamRoamingLinks()
{
    // called from the FNE clock and from the upstream PeerNetwork's ROAMING callback (via processUpstreamRoaming); the
    //  lock keeps the two from applying the same transition twice or out of order, link state changes never send
    std::lock_guard<std::mutex> lock(m_upstreamRoamingMutex);

    for (auto& entry : m_host->m_peerNetworks) {
        // The home link of an ISSI gateway offers this system's own identity and carries only the gateway messages; it
        //  is never a roaming link of this FNE.
        if (m_issiGatewayConfig.enabled() && entry.first == m_issiGatewayConfig.homePeerId()) {
            continue;
        }

        network::PeerNetwork* peer = entry.second;
        const bool active = (peer != nullptr) && peer->isEnabled() && peer->isP25RoamingActive();
        auto state = m_upstreamRoamingState.find(entry.first);
        const bool wasActive = (state != m_upstreamRoamingState.end()) && state->second;
        if (active == wasActive) {
            continue;
        }

        m_upstreamRoamingState[entry.first] = active;

        P25RoamingLink link;
        link.peerId = entry.first;
        link.upstream = true;
        if (active) {
            // a refused claim (a system another link holds, or one pinned to downstream peers) is logged by the service
            m_roaming->linkUp(link, true, true, peer->getMasterP25NetId(), peer->getMasterP25SysId(), peer->isMasterP25UnitCall(),
                peer->getMasterP25Version(), false, peer->isMasterP25ConfirmedGroup(), 1U, peer->isMasterP25GroupCallPermission());
        }
        else {
            roamingLinkDown(link);
        }
    }
}

/* Sends an encoded ROAMING message on a downstream peer, upstream or ISSI gateway link. */

bool TrafficNetwork::RoamingHostAdapter::sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
{
    if (link.gateway) {
        return m_network->writeIssiGateway(link, subFunc, data, length);
    }

    if (link.upstream) {
        auto it = m_network->m_host->m_peerNetworks.find(link.peerId);
        if (it == m_network->m_host->m_peerNetworks.end() || it->second == nullptr) {
            return false;
        }

        return it->second->writeRoaming((NET_SUBFUNC::ENUM)subFunc, data, length);
    }

    return m_network->writePeer(link.peerId, m_network->m_peerId, { NET_FUNC::ROAMING, (NET_SUBFUNC::ENUM)subFunc }, data, length,
        RTP_END_OF_CALL_SEQ, m_network->createStreamId());
}

/* Rate-limits the warning for P25 roaming input from a peer that is refused. */

bool TrafficNetwork::RoamingHostAdapter::ingressDropWarn(uint32_t peerId, uint32_t& suppressed)
{
    return m_network->roamingIngressDropWarn(peerId, suppressed);
}

/* Checks the RID ACL: the unit must be present and enabled. */

bool TrafficNetwork::RoamingHostAdapter::isHomeUnitAuthorized(uint32_t unitId)
{
    if (m_network->m_ridLookup == nullptr) {
        return false;
    }

    // a missing entry reads radioDefault() (BACA 5.5 Gen Req 3: unknown home unit)
    lookups::RadioId rid = m_network->m_ridLookup->find(unitId);
    return !rid.radioDefault() && rid.radioEnabled();
}

/* Finds the host peer (home site) where a home unit is registered. */

uint32_t TrafficNetwork::RoamingHostAdapter::findLocalUnitPeer(uint32_t unitId)
{
    // only a P25-tagged explicit registration is released; a DMR or NXDN holder of the same Unit ID, an untagged
    //  (older host or bulk snapshot) registration and a traffic-learned route are left in place
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const UnitRoute route = m_network->m_unitRouteRegistry.resolve(unitId, now);
    if (!route.valid || route.learned || !route.p25Registered) {
        return 0U;
    }

    const uint32_t peerId = route.peerId;

    // a home site is a host peer of this FNE, never a neighbor FNE
    PeerConnectionPtr connection = m_network->findPeer(peerId);
    if (connection == nullptr || connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR) {
        return 0U;
    }

    return peerId;
}

/* Removes a home unit's registration at a home site. */

void TrafficNetwork::RoamingHostAdapter::removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId)
{
    m_network->removePeerUnitRegistration(peerId, unitId, true);
}

/* Points the SUID route at a link. */

void TrafficNetwork::RoamingHostAdapter::setUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link)
{
    // an upstream link's ID is a PeerNetwork key, and an ISSI gateway link's a remote system key, not a downstream peer
    //  ID; the unit route table only holds downstream peers, so neither is recorded here.
    //  TODO(P25-ROAM): route to units behind an upstream link; remove when the upstream link key is distinct from a peer ID
    if (link.upstream) {
        LogDebug(LOG_MASTER, "P25 ROAMING, %s %u route for suid = $%05X.$%03X.$%06X not recorded", linkName(link), link.peerId, suid.netId, suid.sysId,
            suid.unitId);
        return;
    }

    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    // a roaming route is SUID-only: it never touches the Unit ID routes of a DMR/NXDN radio sharing the unit number;
    //  consequently a learned or untagged (older host) bare Unit ID route of a P25 home unit that roams away stays in
    //  place until it expires or is removed, because erasing it could remove a DMR/NXDN radio's route.
    //  A P25-tagged registration is released through removeLocalUnitRegistration.
    m_network->m_unitRouteRegistry.updateSuid(suid, link.peerId, link.peerId, now);
}

/* Removes the SUID route when it uses the link. */

void TrafficNetwork::RoamingHostAdapter::eraseUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link)
{
    // upstream routes are never recorded (see setUnitRoute)
    if (link.upstream) {
        return;
    }

    m_network->m_unitRouteRegistry.eraseSuid(suid, link.peerId);
}

/* Looks up a group of this system in the talkgroup rules. */

bool TrafficNetwork::RoamingHostAdapter::findHomeGroup(uint32_t groupId, roaming::GroupServiceProfile& profile)
{
    if (m_network->m_tidLookup == nullptr || groupId == 0U || groupId > roaming::ROAM_MAX_GROUP_ID) {
        return false;
    }

    lookups::TalkgroupRuleGroupVoice tg = m_network->m_tidLookup->find(groupId);
    if (tg.isInvalid() || !tg.config().active()) {
        return false;
    }

    // a strapped talkgroup is secure only and a clear talkgroup clear only; a selectable talkgroup leaves g-sec at
    //  its default (both)
    roaming::GroupServiceProfile out;
    if (tg.config().strapping() == lookups::TG_STRAPPING_STRAPPED) {
        out.present |= roaming::ROAM_GSP_SEC;
        out.security = roaming::ROAM_GSP_SEC_SECURE;
    }
    else if (tg.config().strapping() == lookups::TG_STRAPPING_CLEAR) {
        out.present |= roaming::ROAM_GSP_SEC;
        out.security = roaming::ROAM_GSP_SEC_CLEAR;
    }

    // a group listed in p25RoamingConfirmedGroups states its confirmed call setup time (g-ccsetupT); any other group
    //  leaves it absent, which is 0 (unconfirmed)
    const uint16_t setupTime = m_network->m_roamingConfig.confirmedSetupTime(groupId);
    if (setupTime != 0U) {
        out.present |= roaming::ROAM_GSP_CCSETUPT;
        out.ccSetupTime = setupTime;
    }

    profile = out;
    return true;
}

/* Gets the unit-to-unit service profile this home states for its units. */

roaming::UnitProfile TrafficNetwork::RoamingHostAdapter::homeUnitProfile(uint32_t unitId)
{
    // the configuration states one profile for every home unit; BACA's absent values cover the rest
    (void)unitId;
    return m_network->m_roamingConfig.unitProfile();
}

/* Checks whether the RID ACL lists a home unit, enabled or disabled. */

bool TrafficNetwork::RoamingHostAdapter::isHomeUnitKnown(uint32_t unitId)
{
    if (m_network->m_ridLookup == nullptr) {
        return false;
    }

    // a missing entry reads radioDefault(); a present but disabled entry is a known unit that is not authorized
    lookups::RadioId rid = m_network->m_ridLookup->find(unitId);
    return !rid.radioDefault();
}

/* Tells a host that its talker may not transmit (or must stop) on a group. */

void TrafficNetwork::RoamingGroupCallAdapter::groupFloorDenied(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t reason)
{
    if (m_network->m_tagP25 != nullptr) {
        m_network->m_tagP25->writeGroupFloorDenied(peerId, sgid, talker, reason);
    }
}

/* Tells a host that the grant request of its talker on a group was granted. */

void TrafficNetwork::RoamingGroupCallAdapter::groupFloorGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions)
{
    if (m_network->m_tagP25 != nullptr) {
        m_network->m_tagP25->writeGroupFloorGranted(peerId, sgid, talker, serviceOptions);
    }
}

/* Tells this system's sites holding the group that a talker of another system was granted its floor. */

void TrafficNetwork::RoamingGroupCallAdapter::groupHomeFloorGranted(const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions)
{
    if (m_network->m_tagP25 != nullptr) {
        m_network->m_tagP25->writeGroupHomeFloorGranted(sgid, talker, serviceOptions);
    }
}

/* Grants a grant request of one of this system's sites that group call control held for a confirmed call. */

void TrafficNetwork::RoamingGroupCallAdapter::groupHomeRequestGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker,
    uint8_t serviceOptions)
{
    if (m_network->m_tagP25 != nullptr) {
        m_network->m_tagP25->writeGroupHomeRequestGranted(peerId, sgid, talker, serviceOptions);
    }
}

/* Gets the host peers of this system's sites holding at least one affiliation to a group homed here. */

std::vector<uint32_t> TrafficNetwork::RoamingGroupCallAdapter::groupHomeSites(uint32_t groupId)
{
    std::set<uint32_t> sites;
    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second == nullptr || peer.second->peerClass() == PEER_CONN_CLASS_NEIGHBOR) {
            continue;
        }

        // a link to another system takes part in the call as a segment, not as a site
        P25RoamingLink link;
        link.peerId = peer.first;
        link.upstream = false;
        uint32_t netId = 0U, sysId = 0U;
        if (m_network->m_roaming != nullptr && m_network->m_roaming->foreignSystem(link, netId, sysId)) {
            continue;
        }

        std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(peer.first);
        if (aff != nullptr && aff->hasGroupAff(groupId)) {
            sites.insert(peer.first);
        }
    }

    // a roamer's affiliation is held with its SUID registration
    for (const fne_lookups::P25ForeignAffiliationLookup::Entry& entry : m_network->m_foreignAffiliations.snapshot()) {
        if (entry.registered && entry.talkgroup == groupId && entry.peerId != 0U) {
            sites.insert(entry.peerId);
        }
    }

    return std::vector<uint32_t>(sites.begin(), sites.end());
}

/* Gets the local talkgroup a unit at a host is affiliated to. */

uint32_t TrafficNetwork::RoamingSuppDataAdapter::localGroupAffiliation(uint32_t peerId, const roaming::SUID& suid, bool own)
{
    // a roamer's local affiliation is held with its SUID registration, never by its Unit ID
    if (!own) {
        fne_lookups::P25ForeignAffiliationLookup::Entry entry;
        if (m_network->m_foreignAffiliations.find(suid, entry) && entry.registered && entry.peerId == peerId) {
            return entry.talkgroup;
        }
        return 0U;
    }

    std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(peerId);
    if (aff == nullptr) {
        return 0U;
    }

    std::unordered_map<uint32_t, uint32_t> table = aff->grpAffTable();
    auto it = table.find(suid.unitId);
    return (it != table.end()) ? it->second : 0U;
}

/* Gets the host peers holding at least one affiliation to a talkgroup. */

std::vector<uint32_t> TrafficNetwork::RoamingSuppDataAdapter::localGroupPeers(uint32_t groupId)
{
    std::vector<uint32_t> peers;
    for (const auto& peer : m_network->peersSnapshot()) {
        if (peer.second == nullptr || peer.second->peerClass() == PEER_CONN_CLASS_NEIGHBOR) {
            continue;
        }

        std::shared_ptr<fne_lookups::AffiliationLookup> aff = m_network->getPeerAffiliations(peer.first);
        if (aff != nullptr && aff->hasGroupAff(groupId)) {
            peers.push_back(peer.first);
        }
    }

    return peers;
}

/* Shows an emergency alarm or its cancellation from another system to this FNE's own peers. */

void TrafficNetwork::RoamingSuppDataAdapter::groupEmergency(const roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers)
{
    if (m_network->m_tagP25 != nullptr) {
        m_network->m_tagP25->writeGroupEmergency(msg, hostPeers);
    }
}

/* Helper to determine if the peer is local to this master. */

bool TrafficNetwork::isPeerLocal(uint32_t peerId)
{
    return findPeer(peerId) != nullptr;
}

/* Helper to find the unit registration for the given source ID. */

uint32_t TrafficNetwork::findPeerUnitReg(uint32_t srcId)
{
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return m_unitRouteRegistry.resolve(srcId, now).peerId;
}

/* Helper to resolve the peer ID to its identity string. */

std::string TrafficNetwork::resolvePeerIdentity(uint32_t peerId)
{
    PeerConnectionPtr peer = findPeer(peerId);
    return peer != nullptr ? peer->identWithQualifier() : std::string();
}

/* Helper to complete setting up a repeater login request. */

void TrafficNetwork::setupRepeaterLogin(uint32_t peerId, uint32_t streamId, const PeerConnectionPtr& connection)
{
    std::uniform_int_distribution<uint32_t> dist(DVM_RAND_MIN, DVM_RAND_MAX);
    connection->salt(dist(m_random));

    LogInfoEx(LOG_MASTER, "PEER %u started login from, %s:%u", peerId, connection->address().c_str(), connection->port());

    connection->connectionState(NET_STAT_WAITING_AUTHORISATION);
    storePeer(peerId, connection);

    // transmit salt to peer
    uint8_t salt[4U];
    ::memset(salt, 0x00U, 4U);
    SET_UINT32(connection->salt(), salt, 0U);

    writePeerACK(peerId, streamId, salt, 4U);
    LogInfoEx(LOG_MASTER, "PEER %u RPTL ACK, challenge response sent for login", peerId);
}

/* Helper to process an In-Call Control message. */

void TrafficNetwork::processInCallCtrl(network::NET_ICC::ENUM command, network::NET_SUBFUNC::ENUM subFunc, uint32_t dstId, 
    uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId)
{
    if (m_debug)
        LogDebugEx(LOG_HOST, "TrafficNetwork::processInCallCtrl()", "peerId = %u, command = $%02X, subFunc = $%02X, dstId = %u, slot = %u, ssrc = %u, streamId = %u", 
            peerId, command, subFunc, dstId, slotNo, ssrc, streamId);

    if (m_disallowInCallCtrl) {
        LogWarning(LOG_MASTER, "PEER %u In-Call Control disabled, ignoring ICC request, dstId = %u, slot = %u, ssrc = %u, streamId = %u", 
            peerId, dstId, slotNo, ssrc, streamId);
        return;
    }

    switch (command) {
    case network::NET_ICC::REJECT_TRAFFIC:
    case network::NET_ICC::DMR_RC_CEASE_TRANSMIT:
    case network::NET_ICC::DMR_RC_REQUEST_CEASE_TRANSMIT:
    case network::NET_ICC::DMR_RC_MAXIMUM_POWER:
    case network::NET_ICC::DMR_RC_MINIMUM_POWER:
    case network::NET_ICC::DMR_RC_POWER_INCREASE_ONE_STEP:
    case network::NET_ICC::DMR_RC_POWER_DECREASE_ONE_STEP:
        {
            const bool callTakeover = (command == network::NET_ICC::REJECT_TRAFFIC);

            // is this a local peer?
            if (ssrc > 0) {
                PeerConnectionPtr connection = findPeer(ssrc);
                if (connection != nullptr) {
                    // validate peer (simple validation really)
                    if (connection->connected()) {
                        LogInfoEx(LOG_MASTER, "PEER %u In-Call Control Request to Local Peer, dstId = %u, slot = %u, ssrc = %u, streamId = %u", peerId, dstId, slotNo, ssrc, streamId);

                        // send ICC request to local peer
                        writePeerICC(ssrc, streamId, subFunc, command, dstId, slotNo, true);

                        if (callTakeover) {
                            // flag the protocol call handler to allow call takeover on the next audio frame
                            switch (subFunc) {
                            case NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR:             // Encapsulated DMR data frame
                                m_tagDMR->triggerCallTakeover(dstId);
                                break;

                            case NET_SUBFUNC::PROTOCOL_SUBFUNC_P25:             // Encapsulated P25 data frame
                                m_tagP25->triggerCallTakeover(dstId);
                                break;

                            case NET_SUBFUNC::PROTOCOL_SUBFUNC_P25_P2:          // Encapsulated P25 Phase 2 data frame
                                m_tagP25P2->triggerCallTakeover(dstId);
                                break;

                            case NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN:            // Encapsulated NXDN data frame
                                m_tagNXDN->triggerCallTakeover(dstId);
                                break;

                            case NET_SUBFUNC::PROTOCOL_SUBFUNC_ANALOG:          // Encapsulated analog data frame
                                m_tagAnalog->triggerCallTakeover(dstId);
                                break;

                            default:
                                break;
                            }
                        }
                    }
                }
            } else {
                // collect target neighbors while holding the peers lock, then send after unlock
                // to avoid lock re-entry via writePeerICC() -> writePeerQueue().
                std::vector<uint32_t> neighborPeers;
                bool localRequestPeer = false;
                std::vector<PeerMapPair> peers = peersSnapshot();
                localRequestPeer = std::any_of(peers.begin(), peers.end(), [&](const PeerMapPair& peer) { return peer.first == peerId; });
                for (const auto& peer : peers) {
                    if (peer.second == nullptr)
                        continue;
                    if (peerId != peer.first) {
                        PeerConnectionPtr conn = peer.second;
                        if (peerId == ssrc) {
                            // skip the peer if it is the source peer
                            continue;
                        }

                        if (conn->peerClass() == PEER_CONN_CLASS_NEIGHBOR) {
                            neighborPeers.push_back(peer.first);
                        }
                    }
                }

                // send ICC request to any peers connected to us that are neighbor FNEs
                for (auto& neighborPeerId : neighborPeers) {
                    LogInfoEx(LOG_MASTER, "PEER %u In-Call Control Request to Neighbors, peerId = %u, dstId = %u, slot = %u, ssrc = %u, streamId = %u", peerId, neighborPeerId, dstId, slotNo, ssrc, streamId);

                    // send ICC request to local peer
                    writePeerICC(neighborPeerId, streamId, subFunc, command, dstId, slotNo, true, false, ssrc);
                }

                if (callTakeover) {
                    // flag the protocol call handler to allow call takeover on the next audio frame
                    switch (subFunc) {
                    case NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR:             // Encapsulated DMR data frame
                        m_tagDMR->triggerCallTakeover(dstId);
                        break;

                    case NET_SUBFUNC::PROTOCOL_SUBFUNC_P25:             // Encapsulated P25 data frame
                        m_tagP25->triggerCallTakeover(dstId);
                        break;

                    case NET_SUBFUNC::PROTOCOL_SUBFUNC_P25_P2:          // Encapsulated P25 Phase 2 data frame
                        m_tagP25P2->triggerCallTakeover(dstId);
                        break;

                    case NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN:            // Encapsulated NXDN data frame
                        m_tagNXDN->triggerCallTakeover(dstId);
                        break;

                    case NET_SUBFUNC::PROTOCOL_SUBFUNC_ANALOG:          // Encapsulated analog data frame
                        m_tagAnalog->triggerCallTakeover(dstId);
                        break;

                    default:
                        break;
                    }
                }

                // send further up the network tree (only if ICC request came from a local peer)
                if (m_host->m_peerNetworks.size() > 0 && localRequestPeer) {
                    writePeerICC(peerId, streamId, subFunc, command, dstId, slotNo, true, true, ssrc);
                }
            }
        }
        break;

    default:
        break;
    }
}

/* Releases a global grant when its owner and call parties match. */

bool TrafficNetwork::processGrantRelease(uint32_t srcId, uint32_t dstId, bool unitToUnit, uint32_t peerId,
    bool failed)
{
    uint32_t grantOwner = dstId;
    if (unitToUnit && (!m_globalAff->isGranted(grantOwner) || m_globalAff->isGroup(grantOwner) || m_globalAff->getGrantedSrcId(grantOwner) != srcId)) {
        grantOwner = m_globalAff->getGrantedBySrcId(dstId);
    }

    if (!m_globalAff->isGranted(grantOwner))
        return false;
    if (m_globalAff->getSSRCByGrant(grantOwner) != peerId)
        return false;
    if (m_globalAff->isGroup(grantOwner) == unitToUnit)
        return false;

    const uint32_t grantedSrcId = m_globalAff->getGrantedSrcId(grantOwner);
    const bool matchingDirection = grantedSrcId == srcId && grantOwner == dstId;
    const bool matchingReverseDirection = unitToUnit && grantedSrcId == dstId && grantOwner == srcId;
    if (!matchingDirection && !matchingReverseDirection)
        return false;

    if (failed) {
        LogWarning(LOG_MASTER, "PEER %u failed to commit grant locally, releasing, srcId = %u, dstId = %u",
            peerId, srcId, dstId);
    }

    m_globalAff->releaseGrant(grantOwner, false);
    return true;
}

/* Helper to send the network metadata to the specified peer in a separate thread. */

void TrafficNetwork::peerMetadataUpdate(uint32_t peerId)
{
    if (peerId == 0U) {
        return;
    }

    bool enqueueTask = false;

    // scope is intentional
    {
        std::lock_guard<std::mutex> lock(m_metadataUpdateMutex);
        MetadataUpdateState& state = m_metadataUpdateState[peerId];

        if (state.inFlight) {
            // coalesce duplicate requests while one update is running
            LogWarning(LOG_MASTER, "PEER %u metadata update already in flight, coalescing duplicate request", peerId);
            state.pending = true;
            return;
        }

        if (state.pending) {
            // a request is already queued for this peer
            LogWarning(LOG_MASTER, "PEER %u metadata update already pending, coalescing duplicate request", peerId);
            return;
        }

        state.pending = true;
        enqueueTask = true;
    }

    if (!enqueueTask) {
        return;
    }

    MetadataUpdateRequest* req = new MetadataUpdateRequest();
    req->obj = this;
    req->peerId = peerId;

    // enqueue the task
    if (!m_metadataUpdateThreadPool.enqueue(new_pooltask(taskMetadataUpdate, req))) {
        LogError(LOG_NET, "Failed to task enqueue metadata update, peerId = %u", peerId);

        // scope is intentional
        {
            std::lock_guard<std::mutex> lock(m_metadataUpdateMutex);
            auto it = m_metadataUpdateState.find(peerId);
            if (it != m_metadataUpdateState.end()) {
                it->second.pending = false;
                if (!it->second.inFlight) {
                    m_metadataUpdateState.erase(it);
                }
            }
        }

        if (req != nullptr) {
            delete req;
        }
    }
}

/* Helper to send the network metadata to the specified peer in a separate thread. */

void TrafficNetwork::taskMetadataUpdate(MetadataUpdateRequest* req)
{
    if (req != nullptr) {
        TrafficNetwork* network = static_cast<TrafficNetwork*>(req->obj);
        if (network == nullptr) {
            if (req != nullptr)
                delete req;
            return;
        }

        if (req == nullptr)
            return;

        while (true) {
            // scope is intentional
            {
                std::lock_guard<std::mutex> lock(network->m_metadataUpdateMutex);

                // check if there is a pending metadata update for this peer
                MetadataUpdateState& state = network->m_metadataUpdateState[req->peerId];
                if (!state.pending) {
                    // no pending metadata update for this peer, exit the loop
                    state.inFlight = false;
                    network->m_metadataUpdateState.erase(req->peerId);
                    break;
                }

                // check if the peer connection is still valid and connected
                PeerConnectionPtr connection = network->findPeer(req->peerId);
                if (connection != nullptr) {
                    if (!connection->connected()) {
                        // peer connection is not connected, skip the metadata update
                        LogWarning(LOG_MASTER, "PEER %u (%s) not connected, skipping metadata update", req->peerId, connection->identWithQualifier().c_str());
                        state.pending = false;
                        state.inFlight = false;
                        network->m_metadataUpdateState.erase(req->peerId);
                        break;
                    }
                } else {
                    // peer connection is not found, skip the metadata update
                    LogWarning(LOG_MASTER, "PEER %u not found, skipping metadata update", req->peerId);
                    state.pending = false;
                    state.inFlight = false;
                    network->m_metadataUpdateState.erase(req->peerId);
                    break;
                }

                state.pending = false;
                state.inFlight = true;
            }

            std::string peerIdentity = network->resolvePeerIdentity(req->peerId);

            PeerConnectionPtr connection = network->findPeer(req->peerId);
            if (connection != nullptr) {
                if (connection->connected()) {
                    uint32_t streamId = network->createStreamId();

                    // if the connection is a downstream neighbor FNE peer, and peer is participating in peer link,
                    // send the peer proper configuration data
                    if (connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR && connection->isReplica()) {
                        LogInfoEx(LOG_MASTER, "PEER %u (%s) sending replica network metadata updates", req->peerId, peerIdentity.c_str());

                        network->writeWhitelistRIDs(req->peerId, streamId, true);
                        network->writeTGIDs(req->peerId, streamId, true);
                        network->writePeerList(req->peerId, streamId);
                        network->writeRadioAliasList(req->peerId, streamId);

                        network->writeHAParameters(req->peerId, streamId, true);
                    }
                    else {
                        LogInfoEx(LOG_MASTER, "PEER %u (%s) sending network metadata updates", req->peerId, peerIdentity.c_str());

                        network->writeWhitelistRIDs(req->peerId, streamId, false);
                        network->writeBlacklistRIDs(req->peerId, streamId);
                        network->writeTGIDs(req->peerId, streamId, false);
                        network->writeDeactiveTGIDs(req->peerId, streamId);
                        network->writeTGAdmissions(req->peerId, streamId);

                        network->writeHAParameters(req->peerId, streamId, false);
                    }
                }
            }
        }

        delete req;
    }
}

/*
** Console Patch Registry
*/

/* Helper to send patch status state to one console peer. */

bool TrafficNetwork::writePatchStatusToPeer(uint32_t peerId, json::object obj)
{
    if (peerId == 0U)
        return false;
    if (!m_patchStatusEnabled)
        return false;

    PeerConnectionPtr connection = findPeer(peerId);
    return connection != nullptr && writePatchStatusPayload(connection.get(), obj);
}

/* Helper to broadcast patch status state to connected console peers. */

void TrafficNetwork::writePatchStatusToConsoles(json::object obj, uint32_t exceptPeerId)
{
    if (!m_patchStatusEnabled)
        return;

    for (const auto& peer : peersSnapshot()) {
        if (peer.first == exceptPeerId)
            continue;
        if (peer.second == nullptr)
            continue;
        if (!peer.second->connected() || peer.second->peerClass() != PEER_CONN_CLASS_CONSOLE)
            continue;

        writePatchStatusPayload(peer.second.get(), obj);
    }
}

/* Helper to replicate patch status state to neighboring FNE peers. */

void TrafficNetwork::replicatePatchStatus(json::object obj, uint32_t exceptPeerId)
{
    if (!m_patchStatusEnabled)
        return;

    obj["type"].set<std::string>("publish");

    if (m_host->m_peerNetworks.size() > 0U) {
        for (auto peer : m_host->m_peerNetworks) {
            if (peer.first == exceptPeerId)
                continue;
            if (peer.second != nullptr && peer.second->isEnabled() && peer.second->isReplica())
                peer.second->writePatchStatus(obj);
        }
    }

    for (const auto& peer : peersSnapshot()) {
        if (peer.first == exceptPeerId)
            continue;
        if (peer.second == nullptr)
            continue;
        if (!peer.second->connected() || peer.second->peerClass() != PEER_CONN_CLASS_NEIGHBOR || !peer.second->isReplica())
            continue;

        writePatchStatusReplicationPayload(peer.second.get(), obj);
    }
}

/* Helper to serialize and queue a patch status transfer payload. */

bool TrafficNetwork::writePatchStatusPayload(FNEPeerConnection* connection, json::object obj)
{
    if (connection == nullptr)
        return false;
    if (!m_patchStatusEnabled)
        return false;
    if (m_host->m_mdNetwork == nullptr)
        return false;
    if (!connection->connected())
        return false;
    if (connection->peerClass() != PEER_CONN_CLASS_CONSOLE)
        return false;

    obj["type"].set<std::string>("registry");
    json::value v = json::value(obj);
    std::string payload = std::string(v.serialize());
    uint32_t len = static_cast<uint32_t>(payload.length());
    if ((len + 11U) > DATA_PACKET_LENGTH) {
        LogError(LOG_MASTER, "PEER %u (%s) patch status registry payload too large, len = %u", connection->id(), connection->identWithQualifier().c_str(), len);
        return false;
    }

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);
    // writePeerCommand adds six reserved bytes; keep JSON at wire offset 11.
    ::memcpy(buffer + 5U, payload.c_str(), len);

    if (m_debug) {
        LogDebug(LOG_MASTER, "PEER %u (%s) sending patch status registry, len = %u", connection->id(), connection->identWithQualifier().c_str(), len);
    }

    return writePeerCommand(connection->id(), { NET_FUNC::TRANSFER, NET_SUBFUNC::TRANSFER_SUBFUNC_PATCH_STATUS }, 
        buffer, len + 5U, createStreamId(), false);
}

/* Helper to serialize and queue a patch status replication payload. */

bool TrafficNetwork::writePatchStatusReplicationPayload(FNEPeerConnection* connection, json::object obj)
{
    if (connection == nullptr)
        return false;
    if (!m_patchStatusEnabled)
        return false;
    if (!connection->connected())
        return false;
    if (connection->peerClass() != PEER_CONN_CLASS_NEIGHBOR || !connection->isReplica())
        return false;

    obj["type"].set<std::string>("publish");
    json::value v = json::value(obj);
    std::string json = std::string(v.serialize());

    size_t len = json.length() + 9U;
    DECLARE_CHAR_ARRAY(buffer, len);

    ::memcpy(buffer + 0U, TAG_PEER_REPLICA, 4U);
    ::snprintf(buffer + 8U, json.length() + 1U, "%s", json.c_str());

    PacketBuffer pkt(true, "Peer Replication, Patch Status");
    pkt.encode((uint8_t*)buffer, len);

    uint32_t streamId = createStreamId();
    LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, Patch Status, blocks %u, streamId = %u", connection->id(),
        connection->identWithQualifier().c_str(), pkt.fragments.size(), streamId);
    if (pkt.fragments.size() > 0U) {
        for (auto frag : pkt.fragments) {
            writePeer(connection->id(), m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_PATCH_STATUS },
                frag.second->data, FRAG_SIZE, RTP_END_OF_CALL_SEQ, streamId);
            Thread::sleep(60U); // pace block transmission
        }
    }

    pkt.clear();
    return true;
}

/*
** ACL Message Writing
*/

/* Helper to send the list of whitelisted RIDs to the specified peer. */

void TrafficNetwork::writeWhitelistRIDs(uint32_t peerId, uint32_t streamId, bool sendReplica)
{
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    // sending REPL style RID list to replica neighbor FNE peers
    if (sendReplica) {
        PeerConnectionPtr connection = findPeer(peerId);
        if (connection != nullptr) {
            // save out radio ID table to disk
            std::string tempFile;
            if (m_isReplica) {
                std::ostringstream s;
                std::random_device rd;
                std::mt19937 mt(rd());
                std::uniform_int_distribution<uint32_t> dist(0x00U, 0xFFFFFFFFU);
                s << "/tmp/rid_acl.dat." << dist(mt);

                tempFile = s.str();
                std::string origFile = m_ridLookup->filename();
                m_ridLookup->filename(tempFile);
                m_ridLookup->commit(true);
                m_ridLookup->filename(origFile);
            } else {
                tempFile = m_ridLookup->filename();
            }

            // read entire file into string buffer
            std::stringstream b;
            std::ifstream stream(tempFile);
            if (stream.is_open()) {
                while (stream.peek() != EOF) {
                    b << (char)stream.get();
                }

                stream.close();
            }

            if (m_isReplica)
                ::remove(tempFile.c_str());

            // convert to a byte array
            uint32_t len = b.str().size();
            DECLARE_UINT8_ARRAY(buffer, len);
            ::memcpy(buffer, b.str().data(), len);

            PacketBuffer pkt(true, "Peer Replication, RID List");
            bool success = pkt.encode((uint8_t*)buffer, len);
            if (!success) {
                LogError(LOG_REPL, "PEER %u (%s) Peer Replication, RID List, failed to encode packet", peerId, connection->identWithQualifier().c_str());
                return;
            }

            LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, RID List, blocks %u, streamId = %u", peerId, connection->identWithQualifier().c_str(),
                pkt.fragments.size(), streamId);
            if (pkt.fragments.size() > 0U) {
                for (auto frag : pkt.fragments) {
                    writePeer(peerId, m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_RID_LIST }, 
                        frag.second->data, FRAG_SIZE, 0U, streamId);
                    Thread::sleep(60U); // pace block transmission
                }
            }

            pkt.clear();
        }

        return;
    }

    // send radio ID white/black lists
    std::vector<uint32_t> ridWhitelist;
    for (auto entry : m_ridLookup->table()) {
        uint32_t id = entry.first;
        if (entry.second.radioEnabled()) {
            ridWhitelist.push_back(id);
        }
    }

    if (ridWhitelist.size() == 0U) {
        return;
    }

    // send a chunk of RIDs to the peer
    PeerConnectionPtr connection = findPeer(peerId);
    if (connection != nullptr) {
        uint32_t chunkCnt = (ridWhitelist.size() / MAX_RID_LIST_CHUNK) + 1U;
        for (uint32_t i = 0U; i < chunkCnt; i++) {
            size_t listSize = ridWhitelist.size();
            if (chunkCnt > 1U) {
                listSize = MAX_RID_LIST_CHUNK;

                if (i == chunkCnt - 1U) {
                    // this is a disgusting dirty hack...
                    listSize = ::abs((long)((i * MAX_RID_LIST_CHUNK) - ridWhitelist.size()));
                }
            }

            if (listSize > ridWhitelist.size()) {
                listSize = ridWhitelist.size();
            }

            // Ignore lists of size 0 (happens on even multiples of 50, TODO: there's probably a better fix for this)
            if (listSize == 0) {
                continue;
            }

            // build dataset
            uint16_t bufSize = 4U + (listSize * 4U);
            DECLARE_UINT8_ARRAY(payload, bufSize);

            SET_UINT32(listSize, payload, 0U);

            // write whitelisted IDs to whitelist payload
            uint32_t offs = 4U;
            for (uint32_t j = 0; j < listSize; j++) {
                uint32_t id = ridWhitelist.at(j + (i * MAX_RID_LIST_CHUNK));

                if (m_debug)
                    LogDebug(LOG_MASTER, "PEER %u (%s) whitelisting RID %u (%d / %d)", peerId, connection->identWithQualifier().c_str(),
                        id, i, j);

                SET_UINT32(id, payload, offs);
                offs += 4U;
            }

            writePeerCommand(peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_SUBFUNC_WL_RID },
                payload, bufSize, streamId, true);
        }

        connection->lastPing(now);
    }
}

/* Helper to send the list of whitelisted RIDs to the specified peer. */

void TrafficNetwork::writeBlacklistRIDs(uint32_t peerId, uint32_t streamId)
{
    uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    // send radio ID blacklist
    std::vector<uint32_t> ridBlacklist;
    for (auto entry : m_ridLookup->table()) {
        uint32_t id = entry.first;
        if (!entry.second.radioEnabled()) {
            ridBlacklist.push_back(id);
        }
    }

    if (ridBlacklist.size() == 0U) {
        return;
    }

    // send a chunk of RIDs to the peer
    PeerConnectionPtr connection = findPeer(peerId);
    if (connection != nullptr) {
        uint32_t chunkCnt = (ridBlacklist.size() / MAX_RID_LIST_CHUNK) + 1U;
        for (uint32_t i = 0U; i < chunkCnt; i++) {
            size_t listSize = ridBlacklist.size();
            if (chunkCnt > 1U) {
                listSize = MAX_RID_LIST_CHUNK;
                
                if (i == chunkCnt - 1U) {
                    // this is a disgusting dirty hack...
                    listSize = ::abs((long)((i * MAX_RID_LIST_CHUNK) - ridBlacklist.size()));
                }
            }

            if (listSize > ridBlacklist.size()) {
                listSize = ridBlacklist.size();
            }

            // Ignore lists of size 0 (happens on even multiples of 50, TODO: there's probably a better fix for this)
            if (listSize == 0) {
                continue;
            }

            // build dataset
            uint16_t bufSize = 4U + (listSize * 4U);
            DECLARE_UINT8_ARRAY(payload, bufSize);

            SET_UINT32(listSize, payload, 0U);

            // write blacklisted IDs to blacklist payload
            uint32_t offs = 4U;
            for (uint32_t j = 0; j < listSize; j++) {
                uint32_t id = ridBlacklist.at(j + (i * MAX_RID_LIST_CHUNK));

                if (m_debug)
                    LogDebug(LOG_MASTER, "PEER %u (%s) blacklisting RID %u (%d / %d)", peerId, connection->identWithQualifier().c_str(),
                        id, i, j);

                SET_UINT32(id, payload, offs);
                offs += 4U;
            }

            writePeerCommand(peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_SUBFUNC_BL_RID },
                payload, bufSize, streamId, true);
        }

        connection->lastPing(now);
    }
}

/* Helper to send the list of active TGIDs to the specified peer. */

void TrafficNetwork::writeTGIDs(uint32_t peerId, uint32_t streamId, bool sendReplica)
{
    if (!m_tidLookup->sendTalkgroups()) {
        return;
    }

    // sending REPL style TGID list to replica neighbor FNE peers
    if (sendReplica) {
        PeerConnectionPtr connection = findPeer(peerId);
        if (connection != nullptr) {
            std::string tempFile;
            if (m_isReplica) {
                std::ostringstream s;
                std::random_device rd;
                std::mt19937 mt(rd());
                std::uniform_int_distribution<uint32_t> dist(0x00U, 0xFFFFFFFFU);
                s << "/tmp/talkgroup_rules.yml." << dist(mt);

                tempFile = s.str();
                std::string origFile = m_tidLookup->filename();
                m_tidLookup->filename(tempFile);
                m_tidLookup->commit(true);
                m_tidLookup->filename(origFile);
            } else {
                tempFile = m_tidLookup->filename();
            }

            // read entire file into string buffer
            std::stringstream b;
            std::ifstream stream(tempFile);
            if (stream.is_open()) {
                while (stream.peek() != EOF) {
                    b << (char)stream.get();
                }

                stream.close();
            }

            if (m_isReplica)
                ::remove(tempFile.c_str());

            // convert to a byte array
            uint32_t len = b.str().size();
            DECLARE_UINT8_ARRAY(buffer, len);
            ::memcpy(buffer, b.str().data(), len);

            PacketBuffer pkt(true, "Peer Replication, TGID List");
            bool success = pkt.encode((uint8_t*)buffer, len);
            if (!success) {
                LogError(LOG_REPL, "PEER %u (%s) Peer Replication, TGID List, failed to encode packet", peerId, connection->identWithQualifier().c_str());
                return;
            }

            LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, TGID List, blocks %u, streamId = %u", peerId, connection->identWithQualifier().c_str(),
                pkt.fragments.size(), streamId);
            if (pkt.fragments.size() > 0U) {
                for (auto frag : pkt.fragments) {
                    writePeer(peerId, m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_TALKGROUP_LIST }, 
                        frag.second->data, FRAG_SIZE, 0U, streamId);
                    Thread::sleep(60U); // pace block transmission
                }
            }

            pkt.clear();
        }

        return;
    }

    std::vector<std::pair<uint32_t, uint8_t>> tgidList;
    for (auto entry : m_tidLookup->groupVoice()) {
        std::vector<uint32_t> inclusion = entry.config().inclusion();
        std::vector<uint32_t> exclusion = entry.config().exclusion();
        std::vector<uint32_t> preferred = entry.config().preferred();

        // peer inclusion lists take priority over exclusion lists
        if (inclusion.size() > 0) {
            auto it = std::find(inclusion.begin(), inclusion.end(), peerId);
            if (it == inclusion.end()) {
                // LogDebug(LOG_MASTER, "PEER %u TGID %u TS %u -- not included peer", peerId, entry.source().tgId(), entry.source().tgSlot());
                continue;
            }
        }
        else {
            if (exclusion.size() > 0) {
                auto it = std::find(exclusion.begin(), exclusion.end(), peerId);
                if (it != exclusion.end()) {
                    // LogDebug(LOG_MASTER, "PEER %u TGID %u TS %u -- excluded peer", peerId, entry.source().tgId(), entry.source().tgSlot());
                    continue;
                }
            }
        }

        // determine if the peer is non-preferred
        bool nonPreferred = false;
        if (preferred.size() > 0) {
            auto it = std::find(preferred.begin(), preferred.end(), peerId);
            if (it == preferred.end()) {
                nonPreferred = true;
            }
        }

        if (entry.config().active()) {
            uint8_t slotNo = entry.source().tgSlot();

            // set the $80 bit of the slot number to flag non-preferred
            if (nonPreferred) {
                slotNo |= 0x80U;
            }

            // set the $40 bit of the slot number to identify if this TG is by affiliation or not
            if (entry.config().affiliated()) {
                slotNo |= 0x40U;
            }

            // set the $20 bit of the slot number to identify if this TG is strapped or not
            if (entry.config().strapping() == lookups::TG_STRAPPING_STRAPPED) {
                slotNo |= 0x20U;
            }

            // set the $10 bit of the slot number to identify if this TG is clear only
            if (entry.config().strapping() == lookups::TG_STRAPPING_CLEAR) {
                slotNo |= 0x10U;
            }

            tgidList.push_back({ entry.source().tgId(), slotNo });
        }
    }

    // build dataset
    DECLARE_UINT8_ARRAY(payload, 4U + (tgidList.size() * 5U));

    SET_UINT32(tgidList.size(), payload, 0U);

    // write talkgroup IDs to active TGID payload
    uint32_t offs = 4U;
    for (std::pair<uint32_t, uint8_t> tg : tgidList) {
        if (m_debug) {
            std::string peerIdentity = resolvePeerIdentity(peerId);
            LogDebug(LOG_MASTER, "PEER %u (%s) activating TGID %u TS %u", peerId, peerIdentity.c_str(),
                tg.first, tg.second & 0x03U);
        }
        SET_UINT32(tg.first, payload, offs);
        payload[offs + 4U] = tg.second;
        offs += 5U;
    }

    writePeerCommand(peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_SUBFUNC_ACTIVE_TGS },
        payload, 4U + (tgidList.size() * 5U), streamId, true);
}

/* Helper to send the list of deactivated TGIDs to the specified peer. */

void TrafficNetwork::writeDeactiveTGIDs(uint32_t peerId, uint32_t streamId)
{
    if (!m_tidLookup->sendTalkgroups()) {
        return;
    }

    std::vector<std::pair<uint32_t, uint8_t>> tgidList;
    for (auto entry : m_tidLookup->groupVoice()) {
        std::vector<uint32_t> inclusion = entry.config().inclusion();
        std::vector<uint32_t> exclusion = entry.config().exclusion();

        // peer inclusion lists take priority over exclusion lists
        if (inclusion.size() > 0) {
            auto it = std::find(inclusion.begin(), inclusion.end(), peerId);
            if (it == inclusion.end()) {
                // LogDebug(LOG_MASTER, "PEER %u TGID %u TS %u -- not included peer", peerId, entry.source().tgId(), entry.source().tgSlot());
                continue;
            }
        }
        else {
            if (exclusion.size() > 0) {
                auto it = std::find(exclusion.begin(), exclusion.end(), peerId);
                if (it != exclusion.end()) {
                    // LogDebug(LOG_MASTER, "PEER %u TGID %u TS %u -- excluded peer", peerId, entry.source().tgId(), entry.source().tgSlot());
                    continue;
                }
            }
        }

        if (!entry.config().active()) {
            tgidList.push_back({ entry.source().tgId(), entry.source().tgSlot() });
        }
    }

    // build dataset
    DECLARE_UINT8_ARRAY(payload, 4U + (tgidList.size() * 5U));

    SET_UINT32(tgidList.size(), payload, 0U);

    // write talkgroup IDs to deactive TGID payload
    uint32_t offs = 4U;
    for (std::pair<uint32_t, uint8_t> tg : tgidList) {
        if (m_debug) {
            std::string peerIdentity = resolvePeerIdentity(peerId);
            LogDebug(LOG_MASTER, "PEER %u (%s) deactivating TGID %u TS %u", peerId, peerIdentity.c_str(),
                tg.first, tg.second);
        }
        SET_UINT32(tg.first, payload, offs);
        payload[offs + 4U] = tg.second;
        offs += 5U;
    }

    writePeerCommand(peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_SUBFUNC_DEACTIVE_TGS }, 
        payload, 4U + (tgidList.size() * 5U), streamId, true);
}

/* Sends the restricted RID admission lists for talkgroups visible to a peer. */

void TrafficNetwork::writeTGAdmissions(uint32_t peerId, uint32_t streamId)
{
    if (!m_tidLookup->sendTalkgroups()) {
        return;
    }

    std::vector<lookups::TalkgroupRuleGroupVoice> admissions;
    uint64_t payloadLength = 4U;

    for (lookups::TalkgroupRuleGroupVoice entry : m_tidLookup->groupVoice()) {
        const std::vector<uint32_t> inclusion = entry.config().inclusion();
        const std::vector<uint32_t> exclusion = entry.config().exclusion();

        if (!inclusion.empty() && std::find(inclusion.begin(), inclusion.end(), peerId) == inclusion.end()) {
            continue;
        }
        if (inclusion.empty() && std::find(exclusion.begin(), exclusion.end(), peerId) != exclusion.end()) {
            continue;
        }

        std::vector<uint32_t> permittedRIDs = entry.config().permittedRIDs();
        permittedRIDs.erase(std::remove(permittedRIDs.begin(), permittedRIDs.end(), 0U), permittedRIDs.end());
        std::sort(permittedRIDs.begin(), permittedRIDs.end());
        permittedRIDs.erase(std::unique(permittedRIDs.begin(), permittedRIDs.end()), permittedRIDs.end());
        if (permittedRIDs.empty()) {
            continue;
        }

        lookups::TalkgroupRuleConfig config = entry.config();
        config.permittedRIDs(permittedRIDs);
        entry.config(config);
        admissions.push_back(entry);
        payloadLength += 9U + static_cast<uint64_t>(permittedRIDs.size()) * 4U;
    }

    if (payloadLength > 8192U * 1024U) {
        LogError(LOG_MASTER, "PEER %u talkgroup RID admission dataset exceeds PacketBuffer limit", peerId);
        return;
    }

    // build dataset
    DECLARE_UINT8_ARRAY(payload, static_cast<uint32_t>(payloadLength));
    SET_UINT32(admissions.size(), payload, 0U);

    uint32_t offs = 4U;
    for (const lookups::TalkgroupRuleGroupVoice& entry : admissions) {
        const std::vector<uint32_t> permittedRIDs = entry.config().permittedRIDs();
        SET_UINT32(entry.source().tgId(), payload, offs);
        payload[offs + 4U] = entry.source().tgSlot();

        SET_UINT32(permittedRIDs.size(), payload, offs + 5U);
        offs += 9U;

        for (uint32_t rid : permittedRIDs) {
            SET_UINT32(rid, payload, offs);
            offs += 4U;
        }
    }

    PacketBuffer pkt(true, "Talkgroup RID Admission");
    if (!pkt.encode(payload, static_cast<uint32_t>(payloadLength))) {
        LogError(LOG_MASTER, "PEER %u talkgroup RID admission dataset failed to encode", peerId);
        return;
    }

    if (m_debug) {
        LogInfoEx(LOG_MASTER, "PEER %u sending RID admission lists for %u talkgroups in %u blocks", peerId,
            static_cast<uint32_t>(admissions.size()), static_cast<uint32_t>(pkt.fragments.size()));
    }

    for (auto frag : pkt.fragments) {
        writePeer(peerId, m_peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_SUBFUNC_TG_ADMIT },
            frag.second->data, FRAG_SIZE, 0U, streamId);
        Thread::sleep(60U);
    }
    pkt.clear();
}

/* Helper to send the list of radio aliases to the specified peer. */

void TrafficNetwork::writeRadioAliasList(uint32_t peerId, uint32_t streamId)
{
    // sending REPL style RID alias list to replica neighbor FNE peers
    PeerConnectionPtr connection = findPeer(peerId);
    if (connection != nullptr) {
        std::string tempFile;
        if (m_isReplica) {
            std::ostringstream s;
            std::random_device rd;
            std::mt19937 mt(rd());
            std::uniform_int_distribution<uint32_t> dist(0x00U, 0xFFFFFFFFU);
            s << "/tmp/rid_alias.dat." << dist(mt);

            tempFile = s.str();
            std::string origFile = m_ridAliasLookup->filename();
            m_ridAliasLookup->filename(tempFile);
            m_ridAliasLookup->commit(true);
            m_ridAliasLookup->filename(origFile);
        } else {
            tempFile = m_ridAliasLookup->filename();
        }

        // read entire file into string buffer
        std::stringstream b;
        std::ifstream stream(tempFile);
        if (stream.is_open()) {
            while (stream.peek() != EOF) {
                b << (char)stream.get();
            }

            stream.close();
        }

        if (m_isReplica)
            ::remove(tempFile.c_str());

        // convert to a byte array
        uint32_t len = b.str().size();
        DECLARE_UINT8_ARRAY(buffer, len);
        ::memcpy(buffer, b.str().data(), len);

        PacketBuffer pkt(true, "Peer Replication, RID Alias List");
        bool success = pkt.encode((uint8_t*)buffer, len);
        if (!success) {
            LogError(LOG_REPL, "PEER %u (%s) Peer Replication, RID Alias List, failed to encode packet", peerId, connection->identWithQualifier().c_str());
            return;
        }

        LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, RID Alias List, blocks %u, streamId = %u", peerId, connection->identWithQualifier().c_str(),
            pkt.fragments.size(), streamId);
        if (pkt.fragments.size() > 0U) {
            for (auto frag : pkt.fragments) {
                writePeer(peerId, m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_RID_ALIAS_LIST }, 
                    frag.second->data, FRAG_SIZE, 0U, streamId);
                Thread::sleep(60U); // pace block transmission
            }
        }

        pkt.clear();
    }

    return;
}

/* Helper to send the list of peers to the specified peer. */

void TrafficNetwork::writePeerList(uint32_t peerId, uint32_t streamId)
{
    // sending REPL style PID list to replica neighbor FNE peers
    PeerConnectionPtr connection = findPeer(peerId);
    if (connection != nullptr) {
        std::string tempFile;
        if (m_isReplica) {
            std::ostringstream s;
            std::random_device rd;
            std::mt19937 mt(rd());
            std::uniform_int_distribution<uint32_t> dist(0x00U, 0xFFFFFFFFU);
            s << "/tmp/peer_list.dat." << dist(mt);

            tempFile = s.str();
            std::string origFile = m_peerListLookup->filename();
            m_peerListLookup->filename(tempFile);
            m_peerListLookup->commit(true);
            m_peerListLookup->filename(origFile);
        } else {
            tempFile = m_peerListLookup->filename();
        }

        // read entire file into string buffer
        std::stringstream b;
        std::ifstream stream(tempFile);
        if (stream.is_open()) {
            while (stream.peek() != EOF) {
                b << (char)stream.get();
            }

            stream.close();
        }

        if (m_isReplica)
            ::remove(tempFile.c_str());

        // convert to a byte array
        uint32_t len = b.str().size();
        DECLARE_UINT8_ARRAY(buffer, len);
        ::memcpy(buffer, b.str().data(), len);

        PacketBuffer pkt(true, "Peer Replication, PID List");
        bool success = pkt.encode((uint8_t*)buffer, len);
        if (!success) {
            LogError(LOG_REPL, "PEER %u (%s) Peer Replication, PID List, failed to encode packet", peerId, connection->identWithQualifier().c_str());
            return;
        }

        LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, PID List, blocks %u, streamId = %u", peerId, connection->identWithQualifier().c_str(),
            pkt.fragments.size(), streamId);
        if (pkt.fragments.size() > 0U) {
            for (auto frag : pkt.fragments) {
                writePeer(peerId, m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_PEER_LIST }, 
                    frag.second->data, FRAG_SIZE, 0U, streamId);
                Thread::sleep(60U); // pace block transmission
            }
        }

        pkt.clear();
    }

    return;
}

/* Helper to send the HA parameters to the specified peer. */

void TrafficNetwork::writeHAParameters(uint32_t peerId, uint32_t streamId, bool sendReplica)
{
    if (!m_haEnabled) {
        return;
    }

    uint32_t len = 4U + (m_peerReplicaHAParams.size() * HA_PARAMS_ENTRY_LEN);
    DECLARE_UINT8_ARRAY(buffer, len);

    SET_UINT32((len - 4U), buffer, 0U);

    uint32_t offs = 4U;
    m_peerReplicaHAParams.lock(false);
    for (uint32_t i = 0U; i < m_peerReplicaHAParams.size(); i++) {
        uint32_t peerId = m_peerReplicaHAParams[i].peerId;
        uint32_t ipAddr = m_peerReplicaHAParams[i].masterIP;
        uint16_t port = m_peerReplicaHAParams[i].masterPort;

        SET_UINT32(peerId, buffer, offs);
        SET_UINT32(ipAddr, buffer, offs + 4U);
        SET_UINT16(port, buffer, offs + 8U);

        offs += HA_PARAMS_ENTRY_LEN;
    }
    m_peerReplicaHAParams.unlock();

    // sending REPL style HA parameters list to replica neighbor FNE peers
    if (sendReplica) {
        PeerConnectionPtr connection = findPeer(peerId);
        if (connection != nullptr) {
            LogInfoEx(LOG_REPL, "PEER %u (%s) Peer Replication, HA parameters, streamId = %u", peerId, connection->identWithQualifier().c_str(), streamId);
            writePeer(peerId, m_peerId, { NET_FUNC::REPL, NET_SUBFUNC::REPL_HA_PARAMS}, 
                buffer, len, 0U, streamId);
        }
    }

    writePeerCommand(peerId, { NET_FUNC::MASTER, NET_SUBFUNC::MASTER_HA_PARAMS },
        buffer, len, streamId, true);
}

/* Helper to send a network tree disconnect to the specified peer. */

void TrafficNetwork::writeTreeDisconnect(uint32_t peerId, uint32_t offendingPeerId)
{
    if (!m_enableSpanningTree)
        return;

    if (peerId == 0)
        return;
    if (offendingPeerId == 0U)
        return;

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    SET_UINT32(offendingPeerId, buffer, 0U);                                   // Offending Peer ID

    writePeerCommand(peerId, { NET_FUNC::NET_TREE, NET_SUBFUNC::NET_TREE_DISC }, buffer, 4U, RTP_END_OF_CALL_SEQ, createStreamId());
}

/* Helper to send a In-Call Control command to the specified peer. */

bool TrafficNetwork::writePeerICC(uint32_t peerId, uint32_t streamId, NET_SUBFUNC::ENUM subFunc, NET_ICC::ENUM command, uint32_t dstId, uint8_t slotNo,
    bool systemReq, bool toUpstream, uint32_t ssrc)
{
    if (peerId == 0)
        return false;
    if (!m_enableRIDInCallCtrl && !systemReq)
        return false;
    if (dstId == 0U)
        return false;

    if (systemReq && ssrc == 0U)
        ssrc = peerId;

    if (m_debug)
        LogDebugEx(LOG_HOST, "TrafficNetwork::writePeerICC()", "peerId = %u, command = $%02X, subFunc = $%02X, dstId = %u, slot = %u, ssrc = %u, streamId = %u", 
            peerId, command, subFunc, dstId, slotNo, ssrc, streamId);

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    if (systemReq) {
        SET_UINT32(ssrc, buffer, 6U);                                           // Peer ID
    } else {
        SET_UINT32(peerId, buffer, 6U);                                         // Peer ID
    }
    buffer[10U] = (uint8_t)command;                                             // In-Call Control Command
    SET_UINT24(dstId, buffer, 11U);                                             // Destination ID
    buffer[14U] = slotNo;                                                       // DMR/P25P2 Slot No

    // are we sending this ICC request upstream?
    if (toUpstream && systemReq) {
        if (m_host->m_peerNetworks.size() > 0U) {
            for (auto& peer : m_host->m_peerNetworks) {
                if (peer.second != nullptr) {
                    if (peer.first == ssrc) {
                        // skip the peer if it is the source peer
                        continue;
                    }

                    if (peer.second->isEnabled()) {
                        LogInfoEx(LOG_MASTER, "PEER %u In-Call Control Request to Upstream, command = $%02X, dstId = %u, slot = %u, ssrc = %u, streamId = %u", peerId, command, dstId, slotNo, ssrc, streamId);
                        peer.second->writeMaster({ NET_FUNC::INCALL_CTRL, subFunc }, buffer, 15U, RTP_END_OF_CALL_SEQ, streamId, false, 0U, ssrc);
                    }
                }
            }
        }

        return true;
    }
    else {
        LogInfoEx(LOG_MASTER, "PEER %u In-Call Control Request, command = $%02X, dstId = %u, slot = %u, ssrc = %u, streamId = %u", peerId, command, dstId, slotNo, ssrc, streamId);
        return writePeer(peerId, ssrc, { NET_FUNC::INCALL_CTRL, subFunc }, buffer, 15U, RTP_END_OF_CALL_SEQ, streamId);
    }
}

/*
** Generic Message Writing
*/

/* Helper to send a data message to the specified peer with a explicit packet sequence. */

bool TrafficNetwork::writePeer(uint32_t peerId, uint32_t ssrc, FrameQueue::OpcodePair opcode, const uint8_t* data,
    uint32_t length, uint16_t pktSeq, uint32_t streamId, bool incPktSeq) const
{
    return writePeerQueue(nullptr, peerId, ssrc, opcode, data, length, pktSeq, streamId, incPktSeq);
}

/* Helper to queue a data message to the specified peer with a explicit packet sequence. */

bool TrafficNetwork::writePeerQueue(udp::BufferQueue* buffers, uint32_t peerId, uint32_t ssrc, FrameQueue::OpcodePair opcode, 
    const uint8_t* data, uint32_t length, uint16_t pktSeq, uint32_t streamId, bool incPktSeq) const
{
    if (streamId == 0U) {
        LogError(LOG_NET, "BUGBUG: PEER %u, trying to send data with a streamId of 0?", peerId);
    }

    PeerConnectionPtr connection = findPeer(peerId);
    if (connection != nullptr) {
        // P25 roaming content reaches only a peer that understands it
        if (!peerAcceptsP25Roaming(connection, opcode, data, length)) {
            return false;
        }

#if defined(CATCH2_TEST_COMPILATION)
        if (m_testPeerPayloadWriteHandler) {
            m_testPeerPayloadWriteHandler(peerId, opcode, data, length);
            return true;
        }
        if (m_testPeerWriteHandler) {
            m_testPeerWriteHandler(peerId, opcode, data, length);
            return true;
        }
#endif
        sockaddr_storage addr = connection->socketStorage();
        uint32_t addrLen = connection->sockStorageLen();

        if (incPktSeq && pktSeq != RTP_END_OF_CALL_SEQ) {
            pktSeq = connection->incPktSeq(streamId);
        }
#if DEBUG_RTP_MUX
        if (m_debug)
            LogDebugEx(LOG_NET, "TrafficNetwork::writePeerQueue()", "PEER %u, streamId = %u, pktSeq = %u", peerId, streamId, pktSeq);
#endif
        if (m_maskOutboundPeerID)
            ssrc = m_peerId; // mask the source SSRC to our own peer ID
        else {
            if ((connection->peerClass() == PEER_CONN_CLASS_NEIGHBOR && !connection->isReplica()) && m_maskOutboundPeerIDForNonPL) {
                // if the peer is a downstream FNE neighbor peer, and not a replica peer, we need to send the packet
                // to the neighbor FNE peer with our peer ID as the source instead of the originating peer
                // because we have routed it
                ssrc = m_peerId;
            }

            if (ssrc == 0U) {
                LogError(LOG_NET, "BUGBUG: PEER %u, trying to send data with a ssrc of 0?, pktSeq = %u, streamId = %u", peerId, pktSeq, streamId);
                ssrc = m_peerId; // fallback to our own peer ID
            }
        }

        if (buffers == nullptr) {
            return m_frameQueue->write(data, length, streamId, peerId, ssrc, opcode, pktSeq, addr, addrLen);
        } else {
            m_frameQueue->enqueueMessage(buffers, data, length, streamId, peerId, ssrc, opcode, pktSeq, addr, addrLen);
            return true;
        }
    }

    return false;
}

/* Helper to determine if a downstream peer accepts a message carrying P25 roaming content. */

bool TrafficNetwork::peerAcceptsP25Roaming(const PeerConnectionPtr& connection, FrameQueue::OpcodePair opcode, const uint8_t* data,
    uint32_t length) const
{
    const P25_ROAMING_CONTENT::ENUM content = p25RoamingContent(opcode, data, length);
    if (content == P25_ROAMING_CONTENT::NONE || connection->p25RoamingCapable()) {
        return true;
    }

    // an ISSI gateway's link carries no roaming of its own, only the gateway sub-functions, and only while it is
    //  admitted
    if (opcode.first == NET_FUNC::ROAMING && roaming::P25Roaming::isIsgw(opcode.second) &&
        m_issiGateways.isGateway(connection->id())) {
        return true;
    }

    // a host that understands home identities shows a roaming party correctly without negotiating roaming (conventional,
    //  DVRS and voice channel hosts); SysView and console peers receive what they always did. An FNE link carries a
    //  home identity only when roaming is negotiated on it
    if (content == P25_ROAMING_CONTENT::HOME_IDENTITY) {
        const PEER_CONN_CLASS peerClass = connection->peerClass();
        if ((peerClass != PEER_CONN_CLASS_NEIGHBOR && connection->p25HomeIdentity()) ||
            peerClass == PEER_CONN_CLASS_SYSVIEW || peerClass == PEER_CONN_CLASS_CONSOLE) {
            return true;
        }
    }

    const uint32_t peerId = connection->id();
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    bool warn = false;
    {
        std::lock_guard<std::mutex> lock(m_roamingDropWarnMutex);
        auto it = m_roamingDropWarnTime.find(peerId);
        if (it == m_roamingDropWarnTime.end() || now - it->second >= ROAMING_DROP_WARN_TIME) {
            m_roamingDropWarnTime[peerId] = now;
            warn = true;
        }
    }

    if (warn) {
        LogWarning(LOG_MASTER, "PEER %u (%s) did not negotiate P25 roaming, P25 roaming traffic not sent, function = $%02X, subFunction = $%02X",
            peerId, connection->identWithQualifier().c_str(), opcode.first, opcode.second);
    }

    return false;
}

/* Helper to rate-limit the warning for P25 traffic from a peer dropped for a party named by its home identity. */

bool TrafficNetwork::roamingIngressDropWarn(uint32_t peerId, uint32_t& suppressed) const
{
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    suppressed = 0U;

    std::lock_guard<std::mutex> lock(m_roamingIngressWarnMutex);
    auto it = m_roamingIngressWarn.find(peerId);
    if (it == m_roamingIngressWarn.end()) {
        m_roamingIngressWarn[peerId] = std::make_pair(now, 0U);
        return true;
    }

    if (now - it->second.first >= ROAMING_DROP_WARN_TIME) {
        suppressed = it->second.second;
        it->second = std::make_pair(now, 0U);
        return true;
    }

    it->second.second++;
    return false;
}

/* Helper to send a command message to the specified peer. */

bool TrafficNetwork::writePeerCommand(uint32_t peerId, FrameQueue::OpcodePair opcode,
    const uint8_t* data, uint32_t length, uint32_t streamId, bool incPktSeq) const
{
    if (peerId == 0)
        return false;

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    if (data != nullptr && length > 0U) {
        ::memcpy(buffer + 6U, data, length);
    }

    uint32_t len = length + 6U;
    return writePeer(peerId, m_peerId, opcode, buffer, len, RTP_END_OF_CALL_SEQ, streamId, incPktSeq);
}

/* Helper to send a ACK response to the specified peer. */

bool TrafficNetwork::writePeerACK(uint32_t peerId, uint32_t streamId, const uint8_t* data, uint32_t length)
{
    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    SET_UINT32(peerId, buffer, 0U);                                           // Peer ID

    if (data != nullptr && length > 0U) {
        ::memcpy(buffer + 6U, data, length);
    }

    return writePeer(peerId, m_peerId, { NET_FUNC::ACK, NET_SUBFUNC::NOP }, buffer, length + 10U, RTP_END_OF_CALL_SEQ, 
        streamId);
}

/* Helper to log a warning specifying which NAK reason is being sent a peer. */

void TrafficNetwork::logPeerNAKReason(uint32_t peerId, const char* tag, NET_CONN_NAK_REASON reason)
{
    switch (reason) {
    case NET_CONN_NAK_MODE_NOT_ENABLED:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; digital mode not enabled on FNE", peerId, tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_ILLEGAL_PACKET:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; illegal/unknown packet", peerId ,tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_FNE_UNAUTHORIZED:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; unauthorized", peerId, tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_BAD_CONN_STATE:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; bad connection state", peerId ,tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_INVALID_CONFIG_DATA:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; invalid configuration data", peerId, tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_FNE_MAX_CONN:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; FNE has reached maximum permitted connections", peerId, tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_PEER_RESET:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; FNE demanded connection reset", peerId, tag, (uint16_t)reason);
        break;
    case NET_CONN_NAK_PEER_ACL:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; ACL rejection", peerId, tag, (uint16_t)reason);
        break;

    case NET_CONN_NAK_FNE_DUPLICATE_CONN:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; duplicate connection drop", peerId, tag, (uint16_t)reason);
        break;

    case NET_CONN_NAK_GENERAL_FAILURE:
    default:
        LogWarning(LOG_MASTER, "PEER %u NAK %s, reason = %u; general failure", peerId, tag, (uint16_t)reason);
        break;
    }
}

/* Helper to send a NAK response to the specified peer. */

bool TrafficNetwork::writePeerNAK(uint32_t peerId, uint32_t streamId, const char* tag, NET_CONN_NAK_REASON reason)
{
    if (peerId == 0)
        return false;
    if (tag == nullptr)
        return false;

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    SET_UINT32(peerId, buffer, 6U);                                             // Peer ID
    SET_UINT16((uint16_t)reason, buffer, 10U);                                  // Reason

    logPeerNAKReason(peerId, tag, reason);
    return writePeer(peerId, m_peerId, { NET_FUNC::NAK, NET_SUBFUNC::NOP }, buffer, 12U, RTP_END_OF_CALL_SEQ, streamId);
}

/* Helper to send a NAK response to the specified peer. */

bool TrafficNetwork::writePeerNAK(uint32_t peerId, const char* tag, NET_CONN_NAK_REASON reason, sockaddr_storage& addr, uint32_t addrLen)
{
    if (peerId == 0)
        return false;
    if (tag == nullptr)
        return false;

    uint8_t buffer[DATA_PACKET_LENGTH];
    ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

    SET_UINT32(peerId, buffer, 6U);                                             // Peer ID
    SET_UINT16((uint16_t)reason, buffer, 10U);                                  // Reason

    logPeerNAKReason(peerId, tag, reason);
    LogWarning(LOG_MASTER, "PEER %u NAK %s -> %s:%u", peerId, tag, udp::Socket::address(addr).c_str(), udp::Socket::port(addr));
#if defined(CATCH2_TEST_COMPILATION)
    // a NAK addressed to a raw socket address bypasses writePeer(); tests capture it the same way
    if (m_testPeerWriteHandler) {
        m_testPeerWriteHandler(peerId, { NET_FUNC::NAK, NET_SUBFUNC::NOP }, buffer, 12U);
        return true;
    }
#endif
    return m_frameQueue->write(buffer, 12U, createStreamId(), peerId, m_peerId,
        { NET_FUNC::NAK, NET_SUBFUNC::NOP }, RTP_END_OF_CALL_SEQ, addr, addrLen);
}

/*
** Key Request
*/

/* Sends a TEK query to each enabled upstream replica master. */

bool TrafficNetwork::requestUpstreamTEK(uint16_t kid, uint8_t algId, uint32_t requestingRSI)
{
    bool sent = false;
    for (auto& peer : m_host->m_peerNetworks) {
        PeerNetwork* upstream = peer.second;
        if (upstream == nullptr || !upstream->isEnabled() || !upstream->isReplica())
            continue;

        // attach key response handlers if not already attached
        if (!upstream->getAttachedKeyRSPHandler()) {
            upstream->setAttachedKeyRSPHandler(true);
            upstream->setKeyResponseCallback([this](p25::kmm::KeyItem ki, uint8_t responseAlgId, uint8_t keyLength) {
                processTEKResponse(&ki, responseAlgId, keyLength);
            });

            upstream->setKEKKeyResponseCallback([this](uint32_t rsi, p25::kmm::KeyItem ki, uint8_t responseAlgId, uint8_t keyLength) {
                processKEKResponse(rsi, &ki, responseAlgId, keyLength);
            });
        }

        sent = upstream->writeKeyReq(kid, algId, requestingRSI) || sent;
    }
    return sent;
}

/* Sends a UKEK query to each enabled upstream replica master. */

bool TrafficNetwork::requestUpstreamUKEK(uint32_t rsi)
{
    bool sent = false;
    for (auto& peer : m_host->m_peerNetworks) {
        PeerNetwork* upstream = peer.second;
        if (upstream == nullptr || !upstream->isEnabled() || !upstream->isReplica())
            continue;

        // attach key response handlers if not already attached
        if (!upstream->getAttachedKeyRSPHandler()) {
            upstream->setAttachedKeyRSPHandler(true);
            upstream->setKeyResponseCallback([this](p25::kmm::KeyItem ki, uint8_t responseAlgId, uint8_t keyLength) {
                processTEKResponse(&ki, responseAlgId, keyLength);
            });

            upstream->setKEKKeyResponseCallback([this](uint32_t responseRSI, p25::kmm::KeyItem ki, uint8_t responseAlgId, uint8_t keyLength) {
                processKEKResponse(responseRSI, &ki, responseAlgId, keyLength);
            });
        }

        sent = upstream->writeUKEKReq(rsi) || sent;
    }
    return sent;
}

/*
** Internal KMM Callback.
*/

/* Helper to process a FNE KMM TEK response. */

void TrafficNetwork::processTEKResponse(p25::kmm::KeyItem* rspKi, uint8_t algId, uint8_t keyLength)
{
    using namespace p25::defines;
    using namespace p25::kmm;

    if (rspKi == nullptr)
        return;

    LogInfoEx(LOG_PEER, "upstream master enc. key, algId = $%02X, kID = $%04X", algId, rspKi->kId());

    if (m_p25OTARService != nullptr)
        m_p25OTARService->cacheUpstreamTEK(*rspKi, algId, keyLength);

    s_keyQueueMutex.lock();

    std::vector<uint32_t> peersToRemove;
    for (auto entry : m_peerReplicaKeyQueue) {
        uint16_t keyId = entry.second;
        if (keyId == rspKi->kId() && algId > 0U) {
            uint32_t peerId = entry.first;

            uint8_t key[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
            ::memset(key, 0x00U, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
            rspKi->getKey(key);

            if (m_debug) {
                LogDebugEx(LOG_HOST, "TrafficNetwork::processTEKResponse()", "keyLength = %u", keyLength);
                Utils::dump(1U, "TrafficNetwork::processTEKResponse(), Key", key, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
            }

            // build response buffer
            uint8_t buffer[DATA_PACKET_LENGTH];
            ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

            KMMModifyKey modifyKeyRsp = KMMModifyKey();
            modifyKeyRsp.setDecryptInfoFmt(m_kmfEncKeyRequest ? KMM_DECRYPT_PEER_ENC : KMM_DECRYPT_INSTRUCT_NONE);
            modifyKeyRsp.setAlgId(algId);
            modifyKeyRsp.setKId(0U);

            KeysetItem ks = KeysetItem();
            ks.keysetId(1U);
            ks.algId(algId);
            ks.keyLength(keyLength);

            p25::kmm::KeyItem ki = p25::kmm::KeyItem();
            ki.keyFormat(KMM_KEY_FORMAT_TEK);
            ki.kId(rspKi->kId());
            ki.sln(rspKi->sln());
            ki.setKey(key, keyLength);

            ks.push_back(ki);
            modifyKeyRsp.setKeysetItem(ks);

            modifyKeyRsp.encode(buffer + 11U);

            writePeer(peerId, m_peerId, { NET_FUNC::KEY_RSP, NET_SUBFUNC::NOP }, buffer, modifyKeyRsp.fullLength() + 11U,
                RTP_END_OF_CALL_SEQ, createStreamId());

            peersToRemove.push_back(peerId);
        }
    }

    // remove peers who were sent keys
    for (auto& peerId : peersToRemove)
        m_peerReplicaKeyQueue.erase(peerId);

    s_keyQueueMutex.unlock();
}

/* Helper to process a FNE KMM UKEK/LLA response. */

void TrafficNetwork::processKEKResponse(uint32_t srcId, p25::kmm::KeyItem* rspKi, uint8_t algId, uint8_t keyLength)
{
    using namespace p25::defines;
    using namespace p25::kmm;

    if (rspKi == nullptr)
        return;

    LogInfoEx(LOG_PEER, "upstream master LLA enc. key, rsi = %u", srcId);

    if (algId == ALGO_AES_256 && m_p25OTARService != nullptr)
        m_p25OTARService->cacheUpstreamUKEK(srcId, *rspKi, algId, keyLength);

    s_kekKeyQueueMutex.lock();

    std::vector<uint32_t> peersToRemove;
    for (auto entry : m_peerReplicaKEKKeyQueue) {
        uint8_t requestedAlgId = (uint8_t)(entry.second >> 24U);
        uint32_t requestingRid = entry.second & 0xFFFFFFU;
        if (requestingRid == srcId && requestedAlgId == algId) {
            uint32_t peerId = entry.first;

            uint8_t key[P25DEF::MAX_ENC_KEY_LENGTH_BYTES];
            ::memset(key, 0x00U, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
            rspKi->getKey(key);

            if (m_debug) {
                LogDebugEx(LOG_HOST, "TrafficNetwork::processKEKResponse()", "keyLength = %u", keyLength);
                Utils::dump(1U, "TrafficNetwork::processKEKResponse(), Key", key, P25DEF::MAX_ENC_KEY_LENGTH_BYTES);
            }

            // build response buffer
            uint8_t buffer[DATA_PACKET_LENGTH];
            ::memset(buffer, 0x00U, DATA_PACKET_LENGTH);

            KMMModifyKey modifyKeyRsp = KMMModifyKey();
            modifyKeyRsp.setDecryptInfoFmt(m_kmfEncKeyRequest ? KMM_DECRYPT_PEER_ENC : KMM_DECRYPT_INSTRUCT_NONE);
            modifyKeyRsp.setAlgId(algId);
            modifyKeyRsp.setKId(0U);
            modifyKeyRsp.setSrcLLId(WUID_FNE);
            modifyKeyRsp.setDstLLId(srcId);

            KeysetItem ks = KeysetItem();
            ks.keysetId(1U);
            ks.algId(algId);
            ks.keyLength(keyLength);

            p25::kmm::KeyItem ki = p25::kmm::KeyItem();
            ki.keyFormat(KMM_KEY_FORMAT_TEK);
            ki.kId(rspKi->kId());
            ki.sln(rspKi->sln());
            ki.setKey(key, keyLength);

            ks.push_back(ki);
            modifyKeyRsp.setKeysetItem(ks);

            modifyKeyRsp.encode(buffer + 11U);

            writePeer(peerId, m_peerId, { NET_FUNC::KEY_KEK_RSP, NET_SUBFUNC::NOP }, buffer, modifyKeyRsp.fullLength() + 11U,
                RTP_END_OF_CALL_SEQ, createStreamId());

            peersToRemove.push_back(peerId);
        } else {
            LogError(LOG_PEER, "upstream master UKEK/LLA enc. key, peerId = %u, requestingRSI = %u, rsi = %u -- mismatch!", entry.first, requestingRid, srcId);
        }
    }

    // remove peers who were sent keys
    for (auto& peerId : peersToRemove)
        m_peerReplicaKEKKeyQueue.erase(peerId);

    s_kekKeyQueueMutex.unlock();
}
