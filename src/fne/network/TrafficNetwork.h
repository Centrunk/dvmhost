// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2023-2026 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @defgroup fne_network FNE Networking
 * @brief Implementation for the FNE networking.
 * @ingroup fne
 *
 * @defgroup fne_callhandler Call Handlers
 * @brief Implementation for the FNE call handlers.
 * @ingroup fne_network
 *
 * @defgroup fne_packetdata Packet Data Handlers
 * @brief Implementation for the FNE packet data handlers.
 * @ingroup fne_callhandler
 *
 * @file TrafficNetwork.h
 * @ingroup fne_network
 * @file TrafficNetwork.cpp
 * @ingroup fne_network
 */
#if !defined(__TRAFFIC_NETWORK_H__)
#define __TRAFFIC_NETWORK_H__

#include "fne/Defines.h"
#include "common/concurrent/unordered_map.h"
#include "common/concurrent/shared_unordered_map.h"
#include "common/json/json.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/AdjSiteMapLookup.h"
#include "common/network/BaseNetwork.h"
#include "common/network/Network.h"
#include "common/network/PacketBuffer.h"
#include "common/ThreadPool.h"
#include "fne/lookups/AffiliationLookup.h"
#include "fne/network/influxdb/InfluxDB.h"
#include "fne/network/FNEPeerConnection.h"
#include "fne/network/SpanningTree.h"
#include "fne/network/SubscriberOperationStore.h"
#include "fne/network/UnitRouteRegistry.h"
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/P25IssiGatewayArbiter.h"
#include "fne/network/issi/GatewayConfig.h"
#include "fne/network/issi/RoleClient.h"
#include "fne/lookups/P25ForeignAffiliationLookup.h"
#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingCallService.h"
#include "fne/network/P25RoamingGroupCallService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "fne/network/HAParameters.h"
#include "fne/network/ProvisioningStore.h"
#include "fne/network/PeerDiagnosticRules.h"
#include "fne/PatchStatusRegistry.h"
#include "fne/CryptoContainer.h"

#include "fne/sqlite3/sqlite3.h"

#include <string>
#include <cstdint>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <atomic>
#include <array>
#include <set>
#if defined(CATCH2_TEST_COMPILATION)
#include <functional>
#endif

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

#if defined(CATCH2_TEST_COMPILATION)
class FNETestHooks;
#endif

class HOST_SW_API HostFNE;
namespace fne_restapi { class HOST_SW_API RESTAPI; }
namespace network { namespace callhandler { class HOST_SW_API TagDMRData; } }
namespace network { namespace callhandler { namespace packetdata { class HOST_SW_API DMRPacketData; } } }
namespace network { namespace callhandler { class HOST_SW_API TagP25Data; } }
namespace network { namespace callhandler { namespace packetdata { class HOST_SW_API P25PacketData; } } }
namespace network { namespace callhandler { class HOST_SW_API TagP25P2Data; } }
namespace network { class HOST_SW_API P25OTARService; }
namespace network { class HOST_SW_API MetadataNetwork; }
namespace network { class HOST_SW_API PeerNetwork; }
namespace network { namespace callhandler { class HOST_SW_API TagNXDNData; } }
namespace network { namespace callhandler { class HOST_SW_API TagAnalogData; } }

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    #define MAX_QUEUED_PEER_MSGS 5U

    /**
     * @brief DVM states.
     */
    enum DVM_STATE {
        STATE_IDLE = 0U,        //!< Idle
        // DMR
        STATE_DMR = 1U,         //!< Digital Mobile Radio
        // Project 25
        STATE_P25 = 2U,         //!< Project 25
        // NXDN
        STATE_NXDN = 3U,        //!< NXDN
    };

    #define DB_ERRSTR_DISABLED_SRC_RID "disabled source RID"
    #define DB_ERRSTR_DISABLED_DST_RID "disabled destination RID"
    #define DB_ERRSTR_INV_TALKGROUP "illegal/invalid talkgroup"
    #define DB_ERRSTR_DISABLED_TALKGROUP "disabled talkgroup"
    #define DB_ERRSTR_ENC_TALKGROUP_CLR "encrypted talkgroup with clear traffic"
    #define DB_ERRSTR_CLR_TALKGROUP_ENC "clear talkgroup with encrypted traffic"
    #define DB_ERRSTR_INV_SLOT "invalid slot for talkgroup"
    #define DB_ERRSTR_RID_NOT_PERMITTED "RID not permitted for talkgroup"
    #define DB_ERRSTR_ILLEGAL_RID_ACCESS "illegal/unknown RID attempted access"
    #define DB_ERRSTR_CALL_NOT_PERMITTED "call not permitted for talkgroup"

    const uint32_t MAX_HARD_CONN_CAP = 250U;
    const size_t PEER_STATE_LOCK_STRIPES = 256U;

    const int32_t REPEATER_PCKT_HDR_LEN = 8;
    const int32_t REPEATER_AUTH_HASH_LEN = 32;
    const int32_t TRANSFER_PCKT_HDR_LEN = 11;

    const uint32_t SUBSCRIBER_OPERATION_HEADER_LENGTH = 11U;
    const uint32_t SUBSCRIBER_OPERATION_PROXY_REQUEST_LENGTH = 16U;
    const uint32_t SUBSCRIBER_OPERATION_PROXY_RESPONSE_LENGTH = 52U;
    const uint32_t SUBSCRIBER_OPERATION_PROXY_TIMEOUT_MS = 5000U;
    const uint8_t SUBSCRIBER_OPERATION_PROXY_HOP_LIMIT = 16U;

    /**
     * @brief Result codes for subscriber operation proxy responses.
     * @ingroup fne_network
     */
    enum SubscriberOperationProxyResult : uint8_t {
        SUBSCRIBER_OPERATION_PROXY_FOUND = 0U,
        SUBSCRIBER_OPERATION_PROXY_NOT_FOUND = 1U,
        SUBSCRIBER_OPERATION_PROXY_NO_ROUTE = 2U
    };

    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API MetadataNetwork;
    class HOST_SW_API TrafficNetwork;

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Represents the data required for a network metadata update request thread.
     * @ingroup fne_network
     */
    struct MetadataUpdateRequest : thread_t {
        uint32_t peerId;        //!< Peer ID for this request.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Correlation state for one subscriber operation query forwarded upstream.
     * @ingroup fne_network
     */
    struct SubscriberOperationProxyPending {
        uint32_t downstreamPeerId;               //!< Console or downstream FNE peer ID.
        uint32_t downstreamStreamId;             //!< Original downstream stream ID.
        uint32_t downstreamTransactionId;        //!< Downstream proxy transaction ID, or zero for a console.
        uint64_t operationId;                    //!< Requested subscriber operation ID.
        uint64_t expiresAt;                      //!< Expiration time in Unix milliseconds.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Represents the data required for a network packet handler thread.
     * @ingroup fne_network
     */
    struct NetPacketRequest : thread_t {
        uint32_t peerId;                    //!< Peer ID for this request.
        void* metadataObj;                  //!< Network metadata network object.

        sockaddr_storage address;           //!< IP Address and Port. 
        uint32_t addrLen;                   //!< 
        frame::RTPHeader rtpHeader;         //!< RTP Header
        frame::RTPFNEHeader fneHeader;      //!< RTP FNE Header
        int length = 0U;                    //!< Length of raw data buffer
        uint8_t* buffer = nullptr;          //!< Raw data buffer

        uint64_t pktRxTime;                 //!< Packet receive time
        bool healthMetadataTracked = false; //!< Health task originated on metadata port.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the core traffic networking logic.
     * @ingroup fne_network
     */
    class HOST_SW_API TrafficNetwork : public BaseNetwork {
    public:
        /**
         * @brief Initializes a new instance of the TrafficNetwork class.
         * @param host Instance of the HostFNE class.
         * @param address Network Hostname/IP address to listen on.
         * @param port Network port number.
         * @param peerId Unique ID on the network.
         * @param password Network authentication password.
         * @param identity Textual identity of this FNE (this is used when peering with upstream FNEs).
         * @param debug Flag indicating whether network debug is enabled.
         * @param kmfDebug Flag indicating whether P25 OTAR KMF services debug is enabled.
         * @param verbose Flag indicating whether network verbose logging is enabled.
         * @param reportPeerPing Flag indicating whether peer pinging is reported.
         * @param dmr Flag indicating whether DMR is enabled.
         * @param p25 Flag indicating whether P25 is enabled.
         * @param p25P2 Flag indicating whether P25 Phase 2 is enabled.
         * @param nxdn Flag indicating whether NXDN is enabled.
         * @param analog Flag indicating whether analog is enabled.
         * @param parrotDelay Delay for end of call to parrot TG playback.
         * @param parrotGrantDemand Flag indicating whether a parrot TG will generate a grant demand.
         * @param allowActivityTransfer Flag indicating that the system activity logs will be sent to the network.
         * @param allowDiagnosticTransfer Flag indicating that the system diagnostic logs will be sent to the network.
         * @param logActivityToLog Flag indicating whether activity logs should be written to the log file.
         * @param pingTime Peer ping time in seconds.
         * @param updateLookupTime ACL rule update time in minutes.
         * @param workerCnt Number of worker threads.
         */
        TrafficNetwork(HostFNE* host, const std::string& address, uint16_t port, uint32_t peerId, const std::string& password,
            std::string identity, bool debug, bool kmfDebug, bool verbose, bool reportPeerPing,
            bool dmr, bool p25, bool p25P2, bool nxdn, bool analog,
            uint32_t parrotDelay, bool parrotGrantDemand, bool allowActivityTransfer, bool allowDiagnosticTransfer, 
            bool logActivityToLog, uint32_t pingTime, uint32_t updateLookupTime, uint16_t workerCnt);
        /**
         * @brief Finalizes a instance of the TrafficNetwork class.
         */
        ~TrafficNetwork() override;

        /**
         * @brief Helper to set configuration options.
         * @param conf Instance of the yaml::Node class.
         * @param printOptions Flag indicating whether or not options should be printed to log.
         */
        void setOptions(yaml::Node& conf, bool printOptions);
        /**
         * @brief Sets packet-data options from the top-level VTUN configuration.
         * @param conf VTUN configuration node.
         */
        void setPacketDataOptions(yaml::Node& conf);

        /**
         * @brief Gets the current status of the network.
         * @returns NET_CONN_STATUS Current network status.
         */
        NET_CONN_STATUS getStatus() { return m_status; }

        /**
         * @brief Gets the instance of the DMR call handler.
         * @returns callhandler::TagDMRData* Instance of the TagDMRData call handler.
         */
        callhandler::TagDMRData* dmrTrafficHandler() const { return m_tagDMR; }
        /**
         * @brief Gets the instance of the P25 call handler.
         * @returns callhandler::TagP25Data* Instance of the TagP25Data call handler.
         */
        callhandler::TagP25Data* p25TrafficHandler() const { return m_tagP25; }
        /**
         * @brief Gets the instance of the P25 Phase 2 call handler.
         */
        callhandler::TagP25P2Data* p25P2TrafficHandler() const { return m_tagP25P2; }
        /**
         * @brief Gets the instance of the NXDN call handler.
         * @returns callhandler::TagNXDNData* Instance of the TagNXDNData call handler.
         */
        callhandler::TagNXDNData* nxdnTrafficHandler() const { return m_tagNXDN; }
        /**
         * @brief Gets the instance of the analog call handler.
         * @returns callhandler::TagAnalogData* Instance of the TagAnalogData call handler.
         */
        callhandler::TagAnalogData* analogTrafficHandler() const { return m_tagAnalog; }

        /**
         * @brief Gets the subscriber operation store.
         * @returns SubscriberOperationStore& Subscriber operation store.
         */
        SubscriberOperationStore& subscriberOperations() { return m_subscriberOperations; }

        /**
         * @brief Sets the instances of the Radio ID, Radio Alias, Talkgroup ID, Peer List, and Crypto lookup tables.
         * @param ridLookup Radio ID Lookup Table Instance
         * @param ridAliasLookup Radio Alias Lookup Table Instance
         * @param tidLookup Talkgroup Rules Lookup Table Instance
         * @param peerListLookup Peer List Lookup Table Instance
         * @param cryptoLookup Crypto Container Lookup Table Instance
         * @param adjSiteMapLookup Adjacent Site Map Lookup Table Instance
         */
        void setLookups(lookups::RadioIdLookup* ridLookup, lookups::RadioAliasLookup* ridAliasLookup, lookups::TalkgroupRulesLookup* tidLookup, 
            lookups::PeerListLookup* peerListLookup, CryptoContainer* cryptoLookup, lookups::AdjSiteMapLookup* adjSiteMapLookup);
        /**
         * @brief Sets endpoint preshared encryption key.
         * @param presharedKey Encryption preshared key for networking.
         */
        void setPresharedKey(const uint8_t* presharedKey);

        /**
         * @brief Process data frames from the network.
         */
        void processNetwork();

        /**
         * @brief Process network tree disconnect notification.
         * @param offendingPeerId Offending Peer ID.
         */
        void processNetworkTreeDisconnect(uint32_t peerId, uint32_t offendingPeerId);
        /**
         * @brief Processes a replicated console patch status update.
         * @param peerId Peer ID that delivered the replication update.
         * @param obj Patch status JSON payload.
         */
        void processReplicatedPatchStatus(uint32_t peerId, json::object obj);
        /**
         * @brief Processes a packed subscriber operation proxy response received from an upstream parent.
         * @param peer Upstream peer network that supplied the response.
         * @param data Packed response buffer.
         * @param length Length of the packed response buffer.
         * @param peerId Destination peer ID carried in the response.
         */
        void processSubscriberOperationProxyResponse(PeerNetwork* peer, const uint8_t* data, uint32_t length, uint32_t peerId);
        /**
         * @brief Helper to process an downstream peer In-Call Control message.
         * @param command In-Call Control Command.
         * @param subFunc Network Sub-Function.
         * @param dstId Destination ID.
         * @param slotNo Slot Number.
         * @param peerId Peer ID.
         * @param ssrc RTP synchronization source ID.
         * @param streamId Stream ID.
         */
        void processDownstreamInCallCtrl(network::NET_ICC::ENUM command, network::NET_SUBFUNC::ENUM subFunc, uint32_t dstId, 
            uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId);

        /**
         * @brief Updates the timer by the passed number of milliseconds.
         * @param ms Number of milliseconds.
         */
        void clock(uint32_t ms) override;

        /**
         * @brief Opens connection to the network.
         * @returns bool True, if networking has started, otherwise false.
         */
        bool open() override;

        /**
         * @brief Closes connection to the network.
         */
        void close() override;

        /**
         * @brief Helper to create a JSON representation of a FNE peer connection.
         * @param peerId Peer ID.
         * @param conn FNE Peer Connection.
         * @return json::object 
         */
        json::object fneConnObject(uint32_t peerId, FNEPeerConnection* conn);

        /**
         * @brief Helper to reset a peer connection.
         * @param peerId Peer ID to reset.
         * @returns bool True, if connection state is reset, otherwise false.
         */
        bool resetPeer(uint32_t peerId);

        /**
         * @brief Helper to set the master is upstream peer replica flag.
         * @param replica Flag indicating the master is a peer replica.
         */
        void setPeerReplica(bool replica);

        /**
         * @brief Sets this FNE's P25 system identity and roaming parameters. Call before open().
         * @param config Loaded roaming configuration.
         */
        void setP25RoamingConfig(const P25RoamingConfig& config);
        /**
         * @brief Gets this FNE's P25 system identity and roaming parameters.
         * @returns const P25RoamingConfig& Roaming configuration.
         */
        const P25RoamingConfig& p25RoamingConfig() const { return m_roamingConfig; }
        /**
         * @brief Gets the P25 roaming mobility service.
         * @returns P25RoamingService* Roaming service (never nullptr).
         */
        P25RoamingService* roaming() const { return m_roaming; }
        /**
         * @brief Gets the arbiter of this system's ISSI gateway set.
         * @returns P25IssiGatewayArbiter& ISSI gateway arbiter.
         */
        P25IssiGatewayArbiter& issiGateways() { return m_issiGateways; }
        /**
         * @brief Sets this FNE's configuration as one of its system's ISSI gateways. Call before the upstream peers are
         *  created. An enabled configuration makes the gateway ready to serve.
         * @param config Loaded ISSI gateway configuration (disabled when this FNE is no gateway).
         */
        void setIssiGatewayConfig(const issi::GatewayConfig& config);
        /**
         * @brief Gets this FNE's configuration as one of its system's ISSI gateways.
         * @returns const issi::GatewayConfig& ISSI gateway configuration.
         */
        const issi::GatewayConfig& issiGatewayConfig() const { return m_issiGatewayConfig; }
        /**
         * @brief Gets this FNE's role in its system's ISSI gateway set, as its home FNE gives it; the ISSI transport
         *  sends and answers traffic only while it reports the gateway active.
         * @returns const issi::RoleClient& ISSI gateway role client.
         */
        const issi::RoleClient& issiRoleClient() const { return m_issiRoleClient; }
        /**
         * @brief Sets the handler that receives each ROAMING message the home FNE sends this ISSI gateway for one of the
         *  remote ISSI systems it serves, once the envelope passed the gateway's epoch fence. Set before the upstream
         *  peers are opened; the handler runs on the home link's thread.
         * @param handler Handler receiving the envelope: its remote system, epoch, carried sub-function and message.
         */
        void setIssiGatewayHomeHandler(std::function<void(const roaming::IsgwEnvelope&)>&& handler) { m_issiGatewayHomeHandler = handler; }
        /**
         * @brief Sends a ROAMING message from a remote ISSI system to the home FNE, wrapped in ROAM_ISGW_ENVELOPE at the
         *  epoch of the active role this ISSI gateway holds.
         * @param netId Remote system WACN ID.
         * @param sysId Remote system System ID.
         * @param subFunc ROAMING sub-function of the carried message (never an ISGW one).
         * @param[in] data Encoded ROAMING message, its common header first.
         * @param length Message length in bytes (roaming::ROAM_HEADER_LEN - roaming::ROAM_ISGW_INNER_MAX_LEN).
         * @returns bool True if sent; false when this FNE does not serve as the active gateway, does not serve the
         *  system, or the message does not fit an envelope.
         */
        bool writeIssiGatewayHome(uint32_t netId, uint32_t sysId, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Gets the P25 roaming unit-to-unit call control service.
         * @returns P25RoamingCallService* Call control service (never nullptr).
         */
        P25RoamingCallService* roamingCall() const { return m_roamingCall; }
        /**
         * @brief Gets the P25 roaming group call control service.
         * @returns P25RoamingGroupCallService* Group call control service (never nullptr).
         */
        P25RoamingGroupCallService* roamingGroupCall() const { return m_roamingGroupCall; }
        /**
         * @brief Processes a ROAMING message received from an upstream master (PeerNetwork callback).
         * @param peerId Upstream link's own peer ID (the HostFNE peer network key).
         * @param subFunc ROAMING sub-function.
         * @param[in] data ROAMING message.
         * @param length Message length in bytes.
         */
        void processUpstreamRoaming(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Gets runtime diagnostic suppression rules owned by this network.
         * @returns Thread-safe rule store; valid for this network's lifetime.
         */
        PeerDiagnosticRules& peerDiagnosticRules() { return m_peerDiagnosticRules; }

    private:
#if defined(CATCH2_TEST_COMPILATION)
        friend class ::FNETestHooks;
        std::function<void(uint32_t, FrameQueue::OpcodePair, const uint8_t*, uint32_t)> m_testPeerWriteHandler;
        std::function<bool(FrameQueue::OpcodePair, const uint8_t*, uint32_t)> m_testSubscriberOperationProxyWriteHandler;
        std::function<void(uint32_t, FrameQueue::OpcodePair, const uint8_t*, uint32_t)> m_testPeerPayloadWriteHandler;
        std::function<void(uint32_t)> m_testSuidAnnouncementHandler;         //!< Runs with the peer ID once a SUID announcement's peer was found.
#endif
        friend class MetadataNetwork;
        friend class callhandler::TagDMRData;
        friend class callhandler::packetdata::DMRPacketData;
        callhandler::TagDMRData* m_tagDMR;
        friend class callhandler::TagP25Data;
        friend class callhandler::packetdata::P25PacketData;
        callhandler::TagP25Data* m_tagP25;
        friend class callhandler::TagP25P2Data;
        callhandler::TagP25P2Data* m_tagP25P2;
        friend class callhandler::TagNXDNData;
        callhandler::TagNXDNData* m_tagNXDN;
        friend class callhandler::TagAnalogData;
        callhandler::TagAnalogData* m_tagAnalog;

        friend class P25OTARService;
        P25OTARService* m_p25OTARService;

        friend class ::fne_restapi::RESTAPI;
        HostFNE* m_host;

        std::string m_address;
        uint16_t m_port;

        std::string m_password;

        bool m_encryptedTrafficConn;

        bool m_isReplica;

        bool m_dmrEnabled;
        bool m_p25Enabled;
        bool m_p25P2Enabled;
        bool m_nxdnEnabled;
        bool m_analogEnabled;

        uint32_t m_parrotDelay;
        Timer m_parrotDelayTimer;
        bool m_parrotGrantDemand;
        bool m_parrotOnlyOriginating;
        uint32_t m_parrotOverrideSrcId;

        bool m_kmfServicesEnabled;
        uint32_t m_kmfRsi;
        bool m_kmfAllowRID0;
        bool m_kmfForgeSrcLLId;
        bool m_kmfEncKeyRequest;
        uint8_t* m_kmfPresharedKey;
        bool m_kmfWarmStart;
        bool m_kmfChangeoverAfterRekey;
        bool m_kmfDebug;

        lookups::RadioIdLookup* m_ridLookup;
        lookups::RadioAliasLookup* m_ridAliasLookup;
        lookups::TalkgroupRulesLookup* m_tidLookup;
        lookups::PeerListLookup* m_peerListLookup;
        lookups::AdjSiteMapLookup* m_adjSiteMapLookup;

        CryptoContainer* m_cryptoLookup;

        NET_CONN_STATUS m_status;

        using PeerConnectionPtr = std::shared_ptr<network::FNEPeerConnection>;
        using PeerMapPair = std::pair<uint32_t, PeerConnectionPtr>;
        std::unordered_map<uint32_t, PeerConnectionPtr> m_peers;
        mutable std::shared_timed_mutex m_peersMutex;
        std::unordered_map<uint32_t, json::array> m_peerReplicaPeers;
        mutable std::mutex m_peerReplicaPeersMutex;
        typedef std::pair<uint32_t, std::shared_ptr<fne_lookups::AffiliationLookup>> PeerAffiliationMapPair;
        concurrent::unordered_map<uint32_t, std::shared_ptr<fne_lookups::AffiliationLookup>> m_peerAffiliations;
        mutable std::mutex m_peerAffiliationsMutex;
        PeerDiagnosticRules m_peerDiagnosticRules;
        mutable std::mutex m_affiliationUpdateMutex;
        UnitRouteRegistry m_unitRouteRegistry;
        P25RoamingConfig m_roamingConfig;
        P25IssiGatewayArbiter m_issiGateways;
        issi::GatewayConfig m_issiGatewayConfig;
        issi::RoleClient m_issiRoleClient;
        std::function<void(const roaming::IsgwEnvelope&)> m_issiGatewayHomeHandler;
        fne_lookups::P25ForeignAffiliationLookup m_foreignAffiliations;

        /**
         * @brief Connects the P25RoamingService to this network's peers, upstream links, routes and RID ACL.
         * @ingroup fne_network
         */
        class RoamingHostAdapter : public P25RoamingServiceHost {
        public:
            /**
             * @brief Initializes a new instance of the RoamingHostAdapter class.
             * @param network Owning traffic network.
             */
            explicit RoamingHostAdapter(TrafficNetwork* network) : m_network(network) { /* stub */ }

            /**
             * @brief Sends an encoded ROAMING message on a downstream peer or upstream link.
             * @param link Destination link.
             * @param subFunc ROAMING sub-function.
             * @param[in] data Encoded message.
             * @param length Message length in bytes.
             * @returns bool True if sent; otherwise, false.
             */
            bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override;
            /**
             * @brief Checks the RID ACL: the unit must be present and enabled.
             * @param unitId Home Unit ID.
             * @returns bool True if authorized; otherwise, false.
             */
            bool isHomeUnitAuthorized(uint32_t unitId) override;
            /**
             * @brief Finds the host peer (home site) where a home unit holds a P25-tagged explicit registration.
             * @param unitId Home Unit ID.
             * @returns uint32_t Host peer ID, or 0 when the unit's route is learned, untagged, DMR or NXDN, or on a
             *  neighbor FNE.
             */
            uint32_t findLocalUnitPeer(uint32_t unitId) override;
            /**
             * @brief Removes a home unit's registration at a home site.
             * @param peerId Host peer ID.
             * @param unitId Home Unit ID.
             */
            void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override;
            /**
             * @brief Points the SUID route at a link. Runs with the P25RoamingService mutex held, so it touches only
             *  the UnitRouteRegistry (a leaf lock).
             * @param suid Subscriber SUID.
             * @param link Next-hop link.
             */
            void setUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link) override;
            /**
             * @brief Removes the SUID route when it uses the link. Runs with the P25RoamingService mutex held, so it
             *  touches only the UnitRouteRegistry (a leaf lock).
             * @param suid Subscriber SUID.
             * @param link Next-hop link.
             */
            void eraseUnitRoute(const roaming::SUID& suid, const P25RoamingLink& link) override;
            /**
             * @brief Looks up a group of this system in the talkgroup rules: an active rule homes the group here. Only
             *  the encryption strapping maps to a group service attribute (g-sec); every other attribute is left absent
             *  and reads as its default.
             * @param groupId Group ID of this system (16-bit).
             * @param[out] profile Group service profile; written only when the group is homed here.
             * @returns bool True if an active talkgroup rule holds the group; otherwise, false.
             */
            bool findHomeGroup(uint32_t groupId, roaming::GroupServiceProfile& profile) override;
            /**
             * @brief Gets the unit-to-unit service profile this home states for its units (from the roaming configuration).
             * @param unitId Home Unit ID.
             * @returns roaming::UnitProfile Unit service profile.
             */
            roaming::UnitProfile homeUnitProfile(uint32_t unitId) override;
            /**
             * @brief Checks whether the RID ACL lists a home unit, enabled or disabled; a disabled entry is a known unit
             *  that is not authorized.
             * @param unitId Home Unit ID.
             * @returns bool True if the unit has a RID ACL entry; otherwise, false.
             */
            bool isHomeUnitKnown(uint32_t unitId) override;
            /**
             * @brief Rate-limits the warning for P25 roaming input from a peer that is refused (roamingIngressDropWarn()).
             * @param peerId Peer ID.
             * @param[out] suppressed Number of such warnings for the peer suppressed since the last one logged.
             * @returns bool True if the warning should be logged now; otherwise, false.
             */
            bool ingressDropWarn(uint32_t peerId, uint32_t& suppressed) override;

        private:
            TrafficNetwork* m_network;
        };
        RoamingHostAdapter* m_roamingHost;
        P25RoamingService* m_roaming;
        P25RoamingCallService* m_roamingCall;

        /**
         * @brief Answers a host's group floor request for the P25RoamingGroupCallService through the P25 call handler.
         * @ingroup fne_network
         */
        class RoamingGroupCallAdapter : public P25RoamingGroupCallHost {
        public:
            /**
             * @brief Initializes a new instance of the RoamingGroupCallAdapter class.
             * @param network Owning traffic network.
             */
            explicit RoamingGroupCallAdapter(TrafficNetwork* network) : m_network(network) { /* stub */ }

            /**
             * @brief Tells a host that its talker may not transmit (or must stop) on a group, by a grant denial.
             * @param peerId Host peer ID.
             * @param sgid Group.
             * @param talker Talker.
             * @param reason Group home's deny reason (GroupPttDeny::E), or 0 when the denial has none.
             */
            void groupFloorDenied(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t reason) override;
            /**
             * @brief Tells a host that the grant request of its talker on a group was granted, by a group voice grant.
             * @param peerId Host peer ID.
             * @param sgid Group.
             * @param talker Talker.
             * @param serviceOptions Service options of the talk spurt.
             */
            void groupFloorGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions) override;
            /**
             * @brief Tells this system's sites holding the group that a talker of another system was granted its floor,
             *  by the group voice grant a grant request at one of them would have sent.
             * @param sgid Group homed in this system.
             * @param talker Talker.
             * @param serviceOptions Service options of the talk spurt.
             */
            void groupHomeFloorGranted(const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions) override;
            /**
             * @brief Grants a grant request of one of this system's sites on a group homed here that group call control
             *  held for a confirmed call, as the request would have been granted at once.
             * @param peerId Host peer ID of the site (its control channel host).
             * @param sgid Group homed in this system.
             * @param talker Talker.
             * @param serviceOptions Service options of the request.
             */
            void groupHomeRequestGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions) override;
            /**
             * @brief Gets the host peers of this system's sites (never neighbor FNEs or links to another system) holding
             *  at least one affiliation to a group homed here, by a unit of this system or a roamer.
             * @param groupId Group ID of a group homed in this system.
             * @returns std::vector<uint32_t> Host peer IDs.
             */
            std::vector<uint32_t> groupHomeSites(uint32_t groupId) override;

        private:
            TrafficNetwork* m_network;
        };
        RoamingGroupCallAdapter* m_roamingGroupHost;
        P25RoamingGroupCallService* m_roamingGroupCall;

        /**
         * @brief Reads this FNE's peer affiliations for the P25RoamingSuppDataService.
         * @ingroup fne_network
         */
        class RoamingSuppDataAdapter : public P25RoamingSuppDataHost {
        public:
            /**
             * @brief Initializes a new instance of the RoamingSuppDataAdapter class.
             * @param network Owning traffic network.
             */
            explicit RoamingSuppDataAdapter(TrafficNetwork* network) : m_network(network) { /* stub */ }

            /**
             * @brief Gets the local talkgroup a unit at a host is affiliated to: a home unit from the peer's affiliation
             *  table, a roamer from its SUID registration.
             * @param peerId Host peer ID.
             * @param suid Unit, by home identity.
             * @param own Flag indicating the unit is homed in this system.
             * @returns uint32_t Talkgroup of this system, or 0 when the unit is not affiliated there.
             */
            uint32_t localGroupAffiliation(uint32_t peerId, const roaming::SUID& suid, bool own) override;
            /**
             * @brief Gets the host peers (never neighbor FNEs) holding at least one affiliation to a talkgroup.
             * @param groupId Talkgroup of this system.
             * @returns std::vector<uint32_t> Host peer IDs.
             */
            std::vector<uint32_t> localGroupPeers(uint32_t groupId) override;
            /**
             * @brief Shows an emergency alarm or its cancellation from another system to this FNE's own peers as the
             *  emergency alarm trunking block of a local alarm.
             * @param msg Group-addressed EMERG_ALARM or EMERG_ALARM_CANCEL request.
             * @param hostPeers Host peers holding the group here.
             */
            void groupEmergency(const roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override;

        private:
            TrafficNetwork* m_network;
        };
        RoamingSuppDataAdapter* m_roamingSuppDataHost;
        P25RoamingSuppDataService* m_roamingSuppData;
        Timer m_roamingRevalidateTimer;
        Timer m_roamingClockTimer;
        std::unordered_map<uint32_t, bool> m_upstreamRoamingState;
        std::mutex m_upstreamRoamingMutex;
        /** @brief Remote system keys (roaming::SUID::systemKey()) whose ISSI gateway links are up. */
        std::set<uint32_t> m_issiGatewayLinks;
        /** @brief Election epoch whose confirmed active gateway last raised the ISSI gateway links (0 for none). */
        uint32_t m_issiGatewayLinkEpoch;
        /** @brief Lock for m_issiGatewayLinks; taken before any roaming service lock, never while one is held. */
        std::mutex m_issiGatewayLinkMutex;
        /** @brief Time (ms since the epoch) of the last warning per peer for P25 roaming traffic not sent to it. */
        mutable std::unordered_map<uint32_t, uint64_t> m_roamingDropWarnTime;
        /** @brief Lock for m_roamingDropWarnTime (writePeerQueue() runs on several threads). */
        mutable std::mutex m_roamingDropWarnMutex;
        /**
         * @brief Time (ms since the epoch) of the last warning and the count of warnings suppressed since, per peer, for
         *  P25 traffic from it dropped because it names a party by home identity that this FNE does not accept from it.
         */
        mutable std::unordered_map<uint32_t, std::pair<uint64_t, uint32_t>> m_roamingIngressWarn;
        /** @brief Lock for m_roamingIngressWarn (peer traffic is processed on several threads). */
        mutable std::mutex m_roamingIngressWarnMutex;
        SubscriberOperationStore m_subscriberOperations;
        std::unordered_map<uint32_t, SubscriberOperationProxyPending> m_subscriberOperationProxyPending;
        std::mutex m_subscriberOperationProxyMutex;
        std::atomic<uint32_t> m_subscriberOperationProxyNextId;
        concurrent::shared_unordered_map<uint32_t, std::vector<uint32_t>> m_ccPeerMap;
        static std::timed_mutex s_keyQueueMutex;
        std::unordered_map<uint32_t, uint16_t> m_peerReplicaKeyQueue;
        static std::timed_mutex s_kekKeyQueueMutex;
        std::unordered_map<uint32_t, uint32_t> m_peerReplicaKEKKeyQueue; // value packs algId in high byte, and RSI in low 24 bits

        fne_lookups::AffiliationLookup* m_globalAff;

        SpanningTree* m_treeRoot;
        std::mutex m_treeLock;

        concurrent::vector<HAParameters> m_peerReplicaHAParams;
        std::string m_advertisedHAAddress;
        uint16_t m_advertisedHAPort;
        bool m_haEnabled;

        Timer m_maintainenceTimer;
        Timer m_updateLookupTimer;
        Timer m_haUpdateTimer;

        PatchStatusRegistry m_patchStatusRegistry;
        bool m_patchStatusEnabled;

        uint32_t m_softConnLimit;

        bool m_enableSpanningTree;
        bool m_logSpanningTreeChanges;
        bool m_spanningTreeFastReconnect;

        uint32_t m_callCollisionTimeout;

        bool m_disallowAdjStsBcast;
        bool m_disallowExtAdjStsBcast;
        bool m_disallowRadioMonitor;
        bool m_allowConvSiteAffOverride;
        bool m_disallowCallTerm;
        bool m_restrictGrantToAffOnly;
        bool m_enableRIDInCallCtrl;
        bool m_disallowInCallCtrl;
        bool m_rejectUnknownRID;

        bool m_maskOutboundPeerID;
        bool m_maskOutboundPeerIDForNonPL;

        bool m_filterTerminators;

        bool m_forceListUpdate;

        bool m_privateCallRoutingEnabled;
        std::string m_privateCallUnknownDestination;
        bool m_privateCallLearnFromTraffic;
        uint32_t m_privateCallRouteLifetime;
        uint32_t m_privateCallQueryTimeout;

        bool m_enableMetrics;
        bool m_metricsLogRawData;

        bool m_enableInfluxDB;
        std::string m_influxServerAddress;
        uint16_t m_influxServerPort;
        std::string m_influxServerToken;
        std::string m_influxOrg;
        std::string m_influxBucket;
        influxdb::ServerInfo m_influxServer;

        bool m_enableSQLite;
        std::string m_sqliteDBFile;
        sqlite3* m_sqliteDB;
        uint32_t m_sqlitePruneAfterDays;
        uint32_t m_sqlitePruneIntervalMinutes;

        bool m_jitterBufferEnabled;
        uint16_t m_jitterMaxSize;
        uint32_t m_jitterMaxWait;

        ProvisioningStore m_provisioningStore;

        ThreadPool m_threadPool;
        ThreadPool m_metadataUpdateThreadPool;

        // passive health telemetry -- these counters are intentionally lock-free so
        // the REST thread can diagnose a stalled worker without waiting
        // for a lock held by that worker
        std::atomic<uint64_t> m_healthDataPlaneEpoch;
        std::atomic<uint64_t> m_healthLastDataPlaneTick;
        std::atomic<uint64_t> m_healthPacketsReceived;
        std::atomic<uint64_t> m_healthProtocolPacketsReceived;
        std::atomic<uint64_t> m_healthLastPacketReceived;
        std::atomic<uint64_t> m_healthLastProtocolPacketReceived;
        std::atomic<uint64_t> m_healthTasksSubmitted;
        std::atomic<uint64_t> m_healthTasksCompleted;
        std::atomic<uint64_t> m_healthLastTaskProgress;
        std::atomic<uint64_t> m_healthTaskEnqueueFailures;

        /**
         * @brief Represents the state of a metadata update for a given peer ID.
         * @ingroup fne_network
         */
        struct MetadataUpdateState {
            /**
             * @brief Flag indicating whether a metadata update is currently in flight for this peer ID.
             */
            bool inFlight = false;
            /**
             * @brief Flag indicating whether a metadata update is pending for this peer ID.
             */
            bool pending = false;
        };
        std::mutex m_metadataUpdateMutex;
        std::unordered_map<uint32_t, MetadataUpdateState> m_metadataUpdateState;

        bool m_packetDataBroadcast;
        uint32_t m_sndcpStartAddr;
        uint32_t m_sndcpEndAddr;
        bool m_disablePacketData;
        bool m_dumpPacketData;
        bool m_verbosePacketData;

        uint32_t m_vtunQueueMaxFrames;
        uint32_t m_vtunQueueMaxBytes;

        bool m_verifyPeerSystem;
        uint16_t m_systemDMRNetId;
        uint32_t m_systemNetId;
        uint32_t m_systemSysId;

        bool m_logActivityToLog;
        bool m_logDenials;
        bool m_logUpstreamCallStartEnd;
        bool m_reportPeerPing;
        bool m_verbose;

        bool m_dmrCHDebug;
        bool m_p25CHDebug;
        bool m_nxdnCHDebug;
        bool m_analogCHDebug;

        static std::array<std::mutex, PEER_STATE_LOCK_STRIPES> s_peerStateLocks;

        /**
         * @brief Gets the mutex for a specific peer ID.
         * @param peerId The ID of the peer.
         * @return A reference to the mutex associated with the peer ID.
         */
        static std::mutex& getPeerStateLock(uint32_t peerId) { return s_peerStateLocks[peerId % PEER_STATE_LOCK_STRIPES]; }

        /**
         * @brief Finds a peer while retaining its lifetime for the caller.
         * @param peerId Peer ID to find.
         * @return Shared peer connection, or nullptr when the peer is absent.
         */
        PeerConnectionPtr findPeer(uint32_t peerId) const;
        /**
         * @brief Gets the current number of registered peers.
         * @return Number of registered peers.
         */
        size_t peerCount() const;
        /**
         * @brief Creates a stable snapshot of the registered peers.
         * @return Peer IDs and shared peer connections.
         */
        std::vector<PeerMapPair> peersSnapshot() const;
        /**
         * @brief Adds or replaces a peer connection.
         * @param peerId Peer ID to store.
         * @param connection Shared peer connection.
         */
        void storePeer(uint32_t peerId, const PeerConnectionPtr& connection);
        /**
         * @brief Removes a peer connection from the registry.
         * @param peerId Peer ID to remove.
         * @return Removed shared peer connection, or nullptr when absent.
         */
        PeerConnectionPtr removePeer(uint32_t peerId);

        /**
         * @brief Replaces the active peer list received from a replica peer.
         * @param peerId Peer ID that supplied the active peer list.
         * @param peers Active peer list reported by the replica peer.
         */
        void updateReplicatedPeers(uint32_t peerId, const json::array& peers);
        /**
         * @brief Removes the active peer list associated with a replica peer.
         * @param peerId Peer ID whose replicated active peer list should be removed.
         */
        void eraseReplicatedPeers(uint32_t peerId);
        /**
         * @brief Creates a stable snapshot of all replicated active peer lists.
         * @return Map of replica peer IDs to their reported active peer lists.
         */
        std::unordered_map<uint32_t, json::array> replicatedPeersSnapshot() const;

        /**
         * @brief Entry point to parrot handler thread.
         * @param arg Instance of the thread_t structure.
         * @returns void* (Ignore)
         */
        static void* threadParrotHandler(void* arg);

        /*
        ** Packet Processing
        */

        using PacketHandlerFunc = void (*)(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

        /**
         * @brief Implements the packet handler functions for the TrafficNetwork class.
         */
        class PacketHandler {
        public:
            /**
             * @brief Handles NET_FUNC::PROTOCOL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void protocol(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::RPTL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void repeaterLogin(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);
            /**
             * @brief Handles NET_FUNC::RPTK packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void repeaterAuth(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);
            /**
             * @brief Handles NET_FUNC::RPTC packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void repeaterConfig(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);
            /**
             * @brief Handles NET_FUNC::RPT_DISC packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void repeaterDisconnect(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::PING packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void ping(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::GRANT_REQ packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void grantRequest(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::GRANT_REL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void grantRelease(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::INCALL_CTRL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void inCallControl(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::KEY_REQ packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void keyRequest(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);
            /**
             * @brief Handles NET_FUNC::KEY_KEK_REQ packets.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void kekKeyRequest(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);

            /**
             * @brief Handles NET_FUNC::ROAMING packets from downstream peers.
             * @param network Instance of the TrafficNetwork class.
             * @param req Instance of the NetPacketRequest structure.
             * @param peerId Peer ID.
             * @param ssrc RTP synchronization source ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             */
            static void roaming(TrafficNetwork* network, NetPacketRequest* req, uint32_t peerId, uint32_t ssrc, uint32_t streamId, uint64_t now);
        };

        /**
         * @brief Entry point to process a given network packet.
         * @param req Instance of the NetPacketRequest structure.
         */
        static void taskNetworkRx(NetPacketRequest* req);

        /**
         * @brief Dispatches a received packet through common validation and packet handling.
         * @param req Instance of the NetPacketRequest structure; consumed by this method.
         */
        void processNetworkRx(NetPacketRequest* req);

        /*
        ** General Helper Functions
        */

        /**
         * @brief Checks if the passed length is valid for a repeater authentication packet.
         * @param length Length of the packet.
         * @returns bool True, if the length is valid for a repeater authentication packet, otherwise false.
         */
        static constexpr bool validRepeaterAuthLength(int length) { return length == REPEATER_PCKT_HDR_LEN + REPEATER_AUTH_HASH_LEN; }

        /**
         * @brief Checks whether unit-to-unit routing is enabled and the peer is authorized to carry it.
         * @param peerId Peer ID for an ingress or egress link.
         * @returns bool True if the peer may carry unit-to-unit traffic; otherwise, false.
         */
        bool isUnitToUnitPeerAllowed(uint32_t peerId) const;

        /**
         * @brief Checks whether a destination unit has an authorized route under the configured unknown-destination policy.
         * @param dstId Destination unit ID.
         * @returns bool True if the unit has an authorized route or legacy flooding is configured; otherwise, false.
         */
        bool isUnitToUnitRouteAvailable(uint32_t dstId);

        /**
         * @brief Checks whether an unknown destination should be flooded to authorized peers.
         * @param dstId Destination unit ID.
         * @returns bool True if no route exists and unknown-destination flooding is enabled.
         */
        bool shouldFloodUnitToUnit(uint32_t dstId);

        /**
         * @brief Checks whether an unknown subscriber destination should be flooded.
         * @param dstId Destination unit ID.
         * @returns bool True if no route exists and the shared unknown-destination policy permits flooding.
         */
        bool shouldFloodUnknownUnit(uint32_t dstId);

        /**
         * @brief Learns or refreshes a dynamic subscriber route from validated inbound traffic. A P25-tagged unit
         *  registration held by another peer is left unchanged.
         * @param peerId Immediate ingress peer ID.
         * @param srcId Source subscriber unit ID.
         * @param ssrc RTP synchronization source ID.
         */
        void learnUnitRouteFromTraffic(uint32_t peerId, uint32_t srcId, uint32_t ssrc);

        /**
         * @brief Checks if the passed length is valid for a repeater configuration packet.
         * @param length Length of the packet.
         * @returns bool True, if the length is valid for a repeater configuration packet, otherwise false.
         */
        static constexpr bool validRepeaterConfigLength(int length) { return length > REPEATER_PCKT_HDR_LEN && length <= (int)(DATA_PACKET_LENGTH); }

        /**
         * @brief Helper to dump the current spanning tree configuration to the log.
         * @param connection Instance of the FNEPeerConnection class.
         */
        void logSpanningTree(FNEPeerConnection* connection = nullptr);

        /**
         * @brief Applies jitter buffer configuration to a peer connection.
         * @param peerId Peer ID.
         * @param connection Instance of the FNEPeerConnection class.
         */
        void applyJitterBufferConfig(uint32_t peerId, FNEPeerConnection* connection);

        /**
         * @brief Erases a stream ID from the given peer ID connection.
         * @param peerId Peer ID.
         * @param streamId Stream ID.
         */
        void eraseStreamPktSeq(uint32_t peerId, uint32_t streamId);

        /**
         * @brief Helper to create a peer on the peers affiliations list.
         * @param peerId Peer ID.
         * @param peerName Textual peer name for the given peer ID.
         */
        void createPeerAffiliations(uint32_t peerId, std::string peerName);
        /**
         * @brief Helper to erase the peer from the peers affiliations list.
         * @param peerId Peer ID.
         * @returns bool True, if the peer affiliations were deleted, otherwise false.
         */
        bool erasePeerAffiliations(uint32_t peerId);
        /**
         * @brief Helper to get the peer affiliations entry for a peer.
         * @param peerId Peer ID.
         * @returns std::shared_ptr<fne_lookups::AffiliationLookup> Shared affiliations lookup instance.
         */
        std::shared_ptr<fne_lookups::AffiliationLookup> getPeerAffiliations(uint32_t peerId) const;
        /**
         * @brief Helper to create a snapshot of all peer affiliation entries.
         * @returns std::vector<PeerAffiliationMapPair> Snapshot of peer affiliation entries.
         */
        std::vector<PeerAffiliationMapPair> peerAffiliationsSnapshot() const;
        
        /**
         * @brief Applies a SUID announcement from a roaming-capable peer to the SUID tables.
         * @param peerId Announcing peer ID.
         * @param ssrc RTP synchronization source ID.
         * @param subFunc Announcement sub-function (ANNC_SUBFUNC_*_SUID).
         * @param[in] data Announcement payload.
         * @param length Payload length in bytes.
         * @returns bool True if the announcement was applied; false if dropped.
         */
        bool processSuidAnnouncement(uint32_t peerId, uint32_t ssrc, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Helper to disconnect a downstream peer.
         * @param peerId Peer ID.
         * @param connection Instance of the FNEPeerConnection class.
         */
        void disconnectPeer(uint32_t peerId, const PeerConnectionPtr& connection);
        /**
         * @brief Helper to erase the peer from the peers list.
         * @note The connection remains alive while any worker retains a shared reference.
         * @param peerId Peer ID.
         */
        void erasePeer(uint32_t peerId);
        /**
         * @brief Ends every roaming transaction, call and request using a link that went down.
         * @param link Link that went down.
         */
        void roamingLinkDown(const P25RoamingLink& link);
        /**
         * @brief Hands a ROAMING message received on a link to the roaming service that owns its sub-function.
         * @param link Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Encoded message.
         * @param length Message length in bytes.
         * @param now Current time in milliseconds.
         */
        void dispatchRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t now);
        /**
         * @brief Handles a ROAM_ISGW_ROLE, ROAM_ISGW_STATUS or ROAM_ISGW_ENVELOPE received from a downstream peer.
         * @param peerId Peer ID.
         * @param subFunc ROAMING sub-function (an ISGW one).
         * @param[in] data Encoded message.
         * @param length Message length in bytes.
         * @param now Current time in milliseconds.
         */
        void processIssiGateway(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t now);
        /**
         * @brief Runs the ISSI gateway election, sends the ROAM_ISGW_ROLE messages that are due and raises or drops the
         *  ISSI gateway links.
         * @param now Current time in milliseconds.
         */
        void issiGatewayClock(uint64_t now);
        /**
         * @brief Handles a ROAMING message received on this ISSI gateway's link to its home FNE.
         * @param peerId Home link's own peer ID (the HostFNE peer network key).
         * @param subFunc ROAMING sub-function.
         * @param[in] data Encoded message.
         * @param length Message length in bytes.
         */
        void processIssiGatewayHome(uint32_t peerId, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Follows this ISSI gateway's link to its home FNE: reports the gateway's status after each login that
         *  admitted it, and demotes the gateway at once when the link is down.
         */
        void syncIssiGatewayHome();
        /**
         * @brief Sends ROAM_ISGW_STATUS to the home FNE on this ISSI gateway's home link.
         * @param notice Status to send.
         */
        void writeIssiGatewayStatus(const issi::RoleStatusNotice& notice);
        /**
         * @brief Raises the ISSI gateway link of each remote system the confirmed active gateway serves, and drops the
         *  link of each remote system no admitted gateway offers any longer. The links are raised again for every newly
         *  confirmed epoch, so the registrations sent toward each remote system are sent again through the new active
         *  gateway, which holds none of the previous gateway's state (see P25RoamingService::linkUp()). A link stays up
         *  while no gateway is active (during a failover), so the records and transactions bound to it survive; what is
         *  sent on it meanwhile is lost and left to the roaming services' own retransmission and timeouts.
         */
        void updateIssiGatewayLinks();
        /**
         * @brief Sends a ROAMING message on an ISSI gateway link: wrapped in ROAM_ISGW_ENVELOPE with the current epoch
         *  to the confirmed active gateway serving the link's remote system.
         * @param link ISSI gateway link.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Encoded message.
         * @param length Message length in bytes.
         * @returns bool True if sent; false when no confirmed active gateway serves the system, or the message does not
         *  fit an envelope.
         */
        bool writeIssiGateway(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Raises or drops P25RoamingService upstream links when an upstream PeerNetwork's negotiated state changes.
         */
        void updateUpstreamRoamingLinks();
        /**
         * @brief Helper to determine if a downstream peer accepts a message carrying P25 roaming content. The ROAMING
         *  function and SUID announcements need P25 roaming negotiated on the connection; a party named by its home
         *  identity also reaches a host that said it understands home identities (p25HomeIdentity), and a SysView or
         *  console peer as before. An older host or FNE never receives either; the first refusal per peer in each
         *  warning interval is logged.
         * @param connection Peer connection.
         * @param opcode Opcode.
         * @param[in] data Message buffer.
         * @param length Length of the message buffer in bytes.
         * @returns bool True, if the message may be written to the peer; otherwise, false.
         */
        bool peerAcceptsP25Roaming(const PeerConnectionPtr& connection, FrameQueue::OpcodePair opcode, const uint8_t* data,
            uint32_t length) const;
        /**
         * @brief Helper to rate-limit the warning for P25 traffic from a peer that is dropped because it names a party by
         *  its home identity (NET_CTRL_SRC_SUID / NET_CTRL_DST_SUID, or the home system or party flags of a grant
         *  request or release) where this FNE does not accept it from that peer, as when P25 roaming is not enabled or
         *  not negotiated. Only the warning is limited; the caller drops the traffic either way. The first such warning
         *  per peer in each warning interval is logged and the rest are counted.
         * @param peerId Peer ID.
         * @param[out] suppressed Number of such warnings for the peer suppressed since the last one logged.
         * @returns bool True, if the warning should be logged now; otherwise, false.
         */
        bool roamingIngressDropWarn(uint32_t peerId, uint32_t& suppressed) const;
        /**
         * @brief Helper to determine if the peer is local to this master.
         * @param peerId Peer ID.
         * @returns bool True, if peer is local, otherwise false.
         */
        bool isPeerLocal(uint32_t peerId);

        /**
         * @brief Helper to find the unit registration for the given source ID.
         * @param srcId Source Radio ID.
         * @returns uint32_t Peer ID, or 0 if not found.
         */
        uint32_t findPeerUnitReg(uint32_t srcId);

        /**
         * @brief Helper to resolve the peer ID to its identity string.
         * @param peerId Peer ID.
         * @returns std::string Textual peer name for the given peer ID.
         */
        std::string resolvePeerIdentity(uint32_t peerId);

        /**
         * @brief Helper to complete setting up a repeater login request.
         * @param peerId Peer ID.
         * @param streamId Stream ID for the login sequence.
         * @param connection Instance of the FNEPeerConnection class.
         */
        void setupRepeaterLogin(uint32_t peerId, uint32_t streamId, const PeerConnectionPtr& connection);

        /**
         * @brief Helper to process an In-Call Control message.
         * @param command In-Call Control Command.
         * @param subFunc Network Sub-Function.
         * @param dstId Destination ID.
         * @param slotNo Slot Number.
         * @param peerId Peer ID.
         * @param ssrc RTP synchronization source ID.
         * @param streamId Stream ID for this message.
         */
        void processInCallCtrl(network::NET_ICC::ENUM command, network::NET_SUBFUNC::ENUM subFunc, uint32_t dstId, 
            uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId);

        /**
         * @brief Releases a global grant when its originating peer and call parties match.
         * @param srcId Source subscriber ID.
         * @param dstId Destination subscriber or talkgroup ID.
         * @param unitToUnit Flag indicating an individual-call grant.
         * @param peerId Authenticated peer requesting the release.
         * @param failed Flag indicating local RF grant commit failed.
         * @return True if a matching active grant was released; otherwise false.
         */
        bool processGrantRelease(uint32_t srcId, uint32_t dstId, bool unitToUnit, uint32_t peerId,
            bool failed = false);

        /**
         * @brief Helper to send the network metadata to the specified peer in a separate thread.
         * @param peerId Peer ID.
         */
        void peerMetadataUpdate(uint32_t peerId);
        /**
         * @brief Entry point to send the network metadata to the specified peer in a separate thread.
         * @param req Instance of the MetadataUpdateRequest structure.
         */
        static void taskMetadataUpdate(MetadataUpdateRequest* req);

        /*
        ** Console Patch Registry
        */

        /**
         * @brief Gets the console patch status registry.
         * @return PatchStatusRegistry& Patch status registry.
         */
        PatchStatusRegistry& patchStatusRegistry() { return m_patchStatusRegistry; }
        /**
         * @brief Flag indicating whether console patch status handling is enabled.
         * @returns bool True, if enabled.
         */
        bool patchStatusEnabled() const { return m_patchStatusEnabled; }
        /**
         * @brief Sends patch status registry state to one console peer.
         * @param peerId Destination peer ID.
         * @param obj Patch status JSON payload.
         * @returns bool True, if the message was queued, otherwise false.
         */
        bool writePatchStatusToPeer(uint32_t peerId, json::object obj);
        /**
         * @brief Broadcasts patch status registry state to connected console peers.
         * @param obj Patch status JSON payload.
         * @param exceptPeerId Optional peer ID to skip.
         */
        void writePatchStatusToConsoles(json::object obj, uint32_t exceptPeerId = 0U);
        /**
         * @brief Replicates patch status state to neighboring FNE peers.
         * @param obj Patch status JSON payload.
         * @param exceptPeerId Optional peer ID to skip.
         */
        void replicatePatchStatus(json::object obj, uint32_t exceptPeerId = 0U);

        /**
         * @brief Serializes and queues a patch status transfer payload.
         * @param connection Destination connection.
         * @param obj Patch status JSON payload.
         * @returns bool True, if message was queued, otherwise false.
         */
        bool writePatchStatusPayload(FNEPeerConnection* connection, json::object obj);
        /**
         * @brief Serializes and queues a patch status replication payload.
         * @param connection Destination neighbor connection.
         * @param obj Patch status JSON payload.
         * @returns bool True, if message was queued, otherwise false.
         */
        bool writePatchStatusReplicationPayload(FNEPeerConnection* connection, json::object obj);

        /*
        ** ACL Message Writing
        */

        /**
         * @brief Helper to send the list of whitelisted RIDs to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the active/whitelisted RIDs message.
         *  The message is variable bytes in length. This layout does not apply for peer replication
         *  messages, as those messages are a packet buffered message of the entire RID ACL file.
         * 
         *  The RID ACL is chunked and sent in blocks of a maximum of 50 RIDs per message.
         * 
         *  Each radio ID ACL entry is 4 bytes.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Number of entries                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Radio ID                                 |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param sendReplica Flag indicating the RID transfer is to an neighbor replica peer.
         */
        void writeWhitelistRIDs(uint32_t peerId, uint32_t streamId, bool sendReplica);
        /**
         * @brief Helper to send the list of blacklisted RIDs to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the deactivated/blacklisted RIDs message.
         *  The message is variable bytes in length. 
         * 
         *  The RID ACL is chunked and sent in blocks of a maximum of 50 RIDs per message.
         * 
         *  Each radio ID ACL entry is 4 bytes.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Number of entries                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Radio ID                                 |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         */
        void writeBlacklistRIDs(uint32_t peerId, uint32_t streamId);
        /**
         * @brief Helper to send the list of active TGIDs to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the active TGs message.
         *  The message is variable bytes in length. This layout does not apply for peer replication
         *  messages, as those messages are a packet buffered message of the entire talkgroup ACL file.
         * 
         *  Each talkgroup ACL entry is 5 bytes.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Number of entries                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Talkgroup ID                             |N|A| Slot    |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * 
         *  N = Non-Preferred Flag
         *  A = Affiliated Flag
         * 
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param sendReplica Flag indicating the TGID transfer is to an neighbor replica peer.
         */
        void writeTGIDs(uint32_t peerId, uint32_t streamId, bool sendReplica);
        /**
         * @brief Helper to send the list of deactivated TGIDs to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the deactivated TGs message.
         *  The message is variable bytes in length.
         * 
         *  Each talkgroup ACL entry is 5 bytes.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Number of entries                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Talkgroup ID                             | R | Slot    |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         */
        void writeDeactiveTGIDs(uint32_t peerId, uint32_t streamId);
        /**
         * @brief Sends the restricted RID admission lists for talkgroups visible to a peer.
         * @details The complete dataset is compressed and fragmented with PacketBuffer. Its uncompressed
         *  form begins with a 32-bit entry count. Each entry contains a 32-bit TGID, an 8-bit DMR slot,
         *  a 32-bit RID count, and that many 32-bit RIDs. Only restricted talkgroups are present; an empty
         *  dataset clears all received restrictions. All multi-byte fields use network byte order.
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         */
        void writeTGAdmissions(uint32_t peerId, uint32_t streamId);
        /**
         * @brief Helper to send the list of radio aliases to the specified peer.
         * @note This doesn't have a data layout document because it is *only* sent as a packet buffered message.
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         */
        void writeRadioAliasList(uint32_t peerId, uint32_t streamId);
        /**
         * @brief Helper to send the list of peers to the specified peer.
         * @note This doesn't have a data layout document because it is *only* sent as a packet buffered message.
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         */
        void writePeerList(uint32_t peerId, uint32_t streamId);
        /**
         * @brief Helper to send the HA parameters to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the HA parameters message.
         *  The message is variable bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Total length of all included entries                          |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Peer ID                                                |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: IP Address                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Entry: Port                   |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param sendReplica Flag indicating the HA transfer is to an neighbor replica peer.
         */
        void writeHAParameters(uint32_t peerId, uint32_t streamId, bool sendReplica);

        /**
         * @brief Helper to send a network tree disconnect to the specified peer.
         *  This will cause the peer to issue a link disconnect to the offending peer to prevent network loops.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the tree disconnect message.
         *  The message is 4 bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Offending Peer ID                                             |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param offendingPeerId Offending Peer ID.
         */
        void writeTreeDisconnect(uint32_t peerId, uint32_t offendingPeerId);

        /**
         * @brief Helper to send a In-Call Control command to the specified peer.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the In-Call control message.
         *  The message is 15 bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Reserved                                                      |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      |                               | Peer ID                       |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Peer ID                       | ICC Command   | Destination   |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Destination ID                | Slot          |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param subFunc Network Sub-Function.
         * @param command In-Call Control Command.
         * @param dstId Destination ID.
         * @param slotNo DMR slot.
         * @param systemReq Flag indicating the ICC request is a system generated one not a automatic RID rule generated one.
         * @param toUpstream Flag indicating the ICC request is directed at an upstream peer.
         * @param ssrc RTP synchronization source ID.
         */
        bool writePeerICC(uint32_t peerId, uint32_t streamId, NET_SUBFUNC::ENUM subFunc = NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR, 
            NET_ICC::ENUM command = NET_ICC::NOP, uint32_t dstId = 0U, uint8_t slotNo = 0U, bool systemReq = false, bool toUpstream = false,
            uint32_t ssrc = 0U);

        /*
        ** Generic Message Writing
        */

        /**
         * @brief Helper to send a data message to the specified peer with a explicit packet sequence.
         * @param peerId Destination Peer ID.
         * @param ssrc RTP synchronization source ID.
         * @param opcode FNE network opcode pair.
         * @param[in] data Buffer containing message to send to peer.
         * @param length Length of buffer.
         * @param pktSeq RTP packet sequence for this message.
         * @param streamId Stream ID for this message.
         * @param incPktSeq Flag indicating the message should increment the packet sequence after transmission.
         */
        bool writePeer(uint32_t peerId, uint32_t ssrc, FrameQueue::OpcodePair opcode, const uint8_t* data, uint32_t length, 
            uint16_t pktSeq, uint32_t streamId, bool incPktSeq = false) const;
        /**
         * @brief Helper to queue a data message to the specified peer with a explicit packet sequence.
         * @param[in] buffers Buffer to contain queued messages.
         * @param peerId Destination Peer ID.
         * @param ssrc RTP synchronization source ID.
         * @param opcode FNE network opcode pair.
         * @param[in] data Buffer containing message to send to peer.
         * @param length Length of buffer.
         * @param pktSeq RTP packet sequence for this message.
         * @param streamId Stream ID for this message.
         * @param queueOnly Flag indicating this message should be queued for transmission.
         * @param incPktSeq Flag indicating the message should increment the packet sequence after transmission.
         * @param directWrite Flag indicating this message should be immediately directly written.
         */
        bool writePeerQueue(udp::BufferQueue* buffers, uint32_t peerId, uint32_t ssrc, FrameQueue::OpcodePair opcode, 
            const uint8_t* data, uint32_t length, uint16_t pktSeq, uint32_t streamId, bool incPktSeq = false) const;

        /**
         * @brief Helper to send a command message to the specified peer.
         * @param peerId Peer ID.
         * @param opcode FNE network opcode pair.
         * @param[in] data Buffer containing message to send to peer.
         * @param length Length of buffer.
         * @param streamId Stream ID for this message.
         * @param incPktSeq Flag indicating the message should increment the packet sequence after transmission.
         */
        bool writePeerCommand(uint32_t peerId, FrameQueue::OpcodePair opcode, const uint8_t* data, uint32_t length, 
            uint32_t streamId, bool incPktSeq) const;

        /**
         * @brief Helper to send a ACK response to the specified peer.
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param[in] data Buffer containing response data to send to peer.
         * @param length Length of buffer.
         */
        bool writePeerACK(uint32_t peerId, uint32_t streamId, const uint8_t* data = nullptr, uint32_t length = 0U);

        /**
         * @brief Helper to log a warning specifying which NAK reason is being sent a peer.
         * @param peerId Peer ID.
         * @param tag Tag.
         * @param reason NAK reason.
         */
        void logPeerNAKReason(uint32_t peerId, const char* tag, NET_CONN_NAK_REASON reason);
        /**
         * @brief Helper to send a NAK response to the specified peer.
         * @param peerId Peer ID.
         * @param streamId Stream ID for this message.
         * @param tag Tag.
         * @param reason NAK reason.
         */
        bool writePeerNAK(uint32_t peerId, uint32_t streamId, const char* tag, NET_CONN_NAK_REASON reason = NET_CONN_NAK_GENERAL_FAILURE);
        /**
         * @brief Helper to send a NAK response to the specified peer.
         * @param peerId Peer ID.
         * @param tag Tag.
         * @param reason NAK reason.
         * @param addr IP Address and Port.
         * @param addrLen 
         */
        bool writePeerNAK(uint32_t peerId, const char* tag, NET_CONN_NAK_REASON reason, sockaddr_storage& addr, uint32_t addrLen);

        /*
        ** Key Request
        */

        /** 
         * @brief Sends a TEK query to each enabled upstream replica master. 
         * @param kid Key ID for the TEK query.
         * @param algId Algorithm ID for the TEK query.
         * @param requestingRSI RSI of the requesting entity.
         */
        bool requestUpstreamTEK(uint16_t kid, uint8_t algId, uint32_t requestingRSI);
        /** 
         * @brief Sends a UKEK query to each enabled upstream replica master. 
         * @param rsi RSI of the requesting entity.
         */
        bool requestUpstreamUKEK(uint32_t rsi);

        /*
        ** Internal KMM Callback.
        */

        /**
         * @brief Helper to process a FNE KMM TEK response.
         * @param ki Key Item.
         * @param algId Algorithm ID.
         * @param algId Algorithm ID.
         * @param keyLength Length of key in bytes.
         */
        void processTEKResponse(p25::kmm::KeyItem* ki, uint8_t algId, uint8_t keyLength);

        /**
         * @brief Helper to process a FNE KMM UKEK/LLA response.
         * @param srcId Source Radio ID for the UKEK/LLA response.
         * @param ki Key Item.
         * @param keyLength Length of key in bytes.
         */
        void processKEKResponse(uint32_t srcId, p25::kmm::KeyItem* ki, uint8_t algId, uint8_t keyLength);

        /*
        ** NET_FUNC::ANNOUNCE Helper Functions (packet/Announce.cpp)
        */

        /**
         * @brief Adds or updates one peer affiliation and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param srcId Source Radio ID.
         * @param dstId Talkgroup ID.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool updatePeerAffiliation(uint32_t peerId, uint32_t srcId, uint32_t dstId);
        /**
         * @brief Removes one peer affiliation and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param srcId Source Radio ID.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool removePeerAffiliation(uint32_t peerId, uint32_t srcId);
        /**
         * @brief Replaces one peer's affiliations and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param affiliations Complete source-to-talkgroup affiliation snapshot.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool replacePeerAffiliations(uint32_t peerId, const std::unordered_map<uint32_t, uint32_t>& affiliations);
        /**
         * @brief Rebuilds the aggregate downstream affiliation snapshot.
         * @note The caller must hold m_affiliationUpdateMutex.
         * @returns std::unordered_map<uint32_t, uint32_t> Aggregate affiliation snapshot.
         */
        std::unordered_map<uint32_t, uint32_t> buildAggregatedAffiliations();
        /**
         * @brief Publishes an aggregate downstream affiliation snapshot upstream.
         * @param affiliations Complete aggregate source-to-talkgroup affiliation snapshot.
         */
        void publishAggregatedAffiliations(const std::unordered_map<uint32_t, uint32_t>& affiliations);
        /**
         * @brief Adds one peer unit registration and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param srcId Source Radio ID.
         * @param ssrc Originating peer ID.
         * @param protocol Protocol carried by the unit registration announcement (NET_SUBFUNC::PROTOCOL_SUBFUNC_*),
         *  or NET_SUBFUNC::NOP when it carried none (older host) or the registration was learned from traffic; only a
         *  PROTOCOL_SUBFUNC_P25 registration counts as a home unit registering on a home site.
         * @param log Flag indicating whether the registration should be logged.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool updatePeerUnitRegistration(uint32_t peerId, uint32_t srcId, uint32_t ssrc, NET_SUBFUNC::ENUM protocol, bool log = true);
        /**
         * @brief Removes one peer unit registration and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param srcId Source Radio ID.
         * @param log Flag indicating whether the deregistration should be logged.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool removePeerUnitRegistration(uint32_t peerId, uint32_t srcId, bool log = true);
        /**
         * @brief Replaces one peer's unit registrations and publishes the aggregate upstream.
         * @param peerId Peer ID.
         * @param registrations Complete source ID registration snapshot.
         * @param ssrc Originating peer ID.
         * @returns bool True, if the peer affiliation lookup exists, otherwise false.
         */
        bool replacePeerUnitRegistrations(uint32_t peerId, const std::vector<uint32_t>& registrations, uint32_t ssrc);
        /**
         * @brief Rebuilds the aggregate downstream unit registration snapshot.
         * @note The caller must hold m_affiliationUpdateMutex.
         * @returns std::vector<uint32_t> Aggregate unit registration snapshot.
         */
        std::vector<uint32_t> buildAggregatedUnitRegistrations();
        /**
         * @brief Publishes an aggregate downstream unit registration snapshot upstream.
         * @param registrations Complete aggregate source ID registration snapshot.
         */
        void publishAggregatedUnitRegistrations(const std::vector<uint32_t>& registrations);

        /*
        ** NET_FUNC::SUBSCRIBER_OP Helper Functions (packet/SubscriberOperation.cpp)
        */

        /**
         * @brief Proxies a subscriber operation result query to the upstream replica parent.
         * @param downstreamPeerId Console or downstream FNE peer ID awaiting the response.
         * @param downstreamStreamId Stream ID supplied by the downstream requestor.
         * @param downstreamTransactionId Proxy transaction ID supplied by a downstream FNE, or zero for a console.
         * @param operationId Subscriber operation ID to query.
         * @param hopLimit Number of additional upstream hops permitted.
         * @returns True if the request was forwarded, otherwise false.
         */
        bool proxySubscriberOperation(uint32_t downstreamPeerId, uint32_t downstreamStreamId, uint32_t downstreamTransactionId,
            uint64_t operationId, uint8_t hopLimit);

        /*
        ** Metrics Helpers
        */

        /**
         * @brief Implements the packet handler functions for the TrafficNetwork class.
         */
        class MetricsLogging {
        public:
            /**
             * @brief Initializes metric sinks for the specified TrafficNetwork instance.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void initialize(TrafficNetwork* network);
            /**
             * @brief Finalizes metric sinks for the specified TrafficNetwork instance.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void finalize(TrafficNetwork* network);

            /**
             * @brief Increments the active call counter.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void incrementActiveCalls(TrafficNetwork* network);
            /**
             * @brief Decrements the active call counter with floor at zero.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void decrementActiveCalls(TrafficNetwork* network);
            /**
             * @brief Resets the active call counter to zero.
             */
            static void resetActiveCalls();
            /**
             * @brief Increments the total processed calls counter.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void incrementCallsProcessed(TrafficNetwork* network);
            /**
             * @brief Increments the total call collisions counter.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void incrementCallCollisions(TrafficNetwork* network);
            /**
             * @brief Increments the total call switches counter.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void incrementCallSwitches(TrafficNetwork* network);
            /**
             * @brief Resets the total processed calls counter to zero.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void resetCallsProcessed(TrafficNetwork* network);
            /**
             * @brief Resets the total call collisions counter to zero.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void resetCallCollisions(TrafficNetwork* network);
            /**
             * @brief Resets the total call switches counter to zero.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void resetCallSwitches(TrafficNetwork* network);
            /**
             * @brief Gets the active call counter.
             * @return Active call counter value.
             */
            static int32_t getTotalActiveCalls();
            /**
             * @brief Gets the total processed calls counter.
             * @return Total processed calls counter value.
             */
            static uint64_t getTotalCallsProcessed();
            /**
             * @brief Gets the total call collisions counter.
             * @return Total call collisions counter value.
             */
            static uint64_t getTotalCallCollisions();
            /**
             * @brief Gets the total call switches counter.
             * @return Total call switches counter value.
             */
            static uint64_t getTotalCallSwitches();

            /**
             * @brief Logs a activity transfer event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param identity Peer identity string.
             * @param msg Activity payload.
             */
            static void logActivity(TrafficNetwork* network, uint32_t peerId, const std::string& identity, const std::string& msg);

            /**
             * @brief Logs a activity transfer event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param identity Peer identity string.
             * @param msg Activity payload.
             */
            static void logDiag(TrafficNetwork* network, uint32_t peerId, const std::string& identity, const std::string& msg);
            /**
             * @brief Logs a peer that was forwarded protocol traffic for an active call stream.
             * @param network Pointer to the TrafficNetwork instance.
             * @param streamId Active call stream ID.
             * @param peerId Forwarded peer ID.
             */
            static void logCallForwarded(const TrafficNetwork* network, uint32_t streamId, uint32_t peerId);
            /**
             * @brief Logs a call event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param mode Call mode.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param srcId Source ID.
             * @param dstId Destination ID.
             * @param durationMs Call duration in milliseconds.
             */
            static void logCallEvent(TrafficNetwork* network, const char* mode, uint32_t peerId, uint32_t streamId, uint32_t srcId, uint32_t dstId, uint64_t durationMs);
            /**
             * @brief Logs a call event with slot number.
             * @param network Pointer to the TrafficNetwork instance.
             * @param mode Call mode.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param srcId Source ID.
             * @param dstId Destination ID.
             * @param durationMs Call duration in milliseconds.
             * @param slotNo Slot number.
             */
            static void logCallEvent(TrafficNetwork* network, const char* mode, uint32_t peerId, uint32_t streamId, uint32_t srcId, uint32_t dstId, uint64_t durationMs, uint8_t slotNo);
            /**
             * @brief Logs a call error event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param srcId Source ID.
             * @param dstId Destination ID.
             * @param message Error message.
             */
            static void logCallErrorEvent(TrafficNetwork* network, uint32_t peerId, uint32_t streamId, uint32_t srcId, uint32_t dstId, const std::string& message);
            /**
             * @brief Logs a call error event with slot number.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param srcId Source ID.
             * @param dstId Destination ID.
             * @param message Error message.
             * @param slotNo Slot number.
             */
            static void logCallErrorEvent(TrafficNetwork* network, uint32_t peerId, uint32_t streamId, uint32_t srcId, uint32_t dstId, const std::string& message, uint8_t slotNo);
            /**
             * @brief Logs a call collision event with slot number.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param srcId Source ID.
             * @param dstId Destination ID.
             * @param slotNo Slot number.
             * @param rxPeerId Received peer ID.
             * @param rxStreamId Received stream ID.
             * @param rxSrcId Received source ID.
             * @param rxDstId Received destination ID.
             * @param rxSlot Received slot number.
             */
            static void logCallCollisionEvent(TrafficNetwork* network, uint32_t peerId, uint32_t streamId, uint32_t srcId, uint32_t dstId, uint8_t slotNo,
                uint32_t rxPeerId, uint32_t rxStreamId, uint32_t rxSrcId, uint32_t rxDstId, uint8_t rxSlot);
            /**
             * @brief Logs a P25 TSBK raw event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param lco LCO tag value.
             * @param tsbk TSBK description.
             * @param raw Raw payload string.
             */
            static void logTSBKEvent(TrafficNetwork* network, uint32_t peerId, const std::string& lco, const std::string& tsbk, const std::string& raw);
            /**
             * @brief Logs a DMR CSBK raw event.
             * @param network Pointer to the TrafficNetwork instance.
             * @param peerId Peer ID.
             * @param lco LCO tag value.
             * @param csbk CSBK description.
             * @param raw Raw payload string.
             */
            static void logCSBKEvent(TrafficNetwork* network, uint32_t peerId, const std::string& lco, const std::string& csbk, const std::string& raw);

        private:
            static std::atomic<int32_t> s_totalActiveCalls;
            static std::atomic<uint64_t> s_totalCallsProcessed;
            static std::atomic<uint64_t> s_totalCallCollisions;
            static std::atomic<uint64_t> s_totalCallSwitches;

            /**
             * @brief Checks if the SQLite database for the specified TrafficNetwork instance is blank.
             * @param network Pointer to the TrafficNetwork instance.
             * @return True if the SQLite database is blank, false otherwise.
             */
            static bool isSQLiteBlank(TrafficNetwork* network);
            /**
             * @brief Initializes the SQLite database for the specified TrafficNetwork instance.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void initializeSQLite(TrafficNetwork* network);
            /**
             * @brief Ensures SQLite tables required for persisted metrics counters exist.
             * @param network Pointer to the TrafficNetwork instance.
             * @return True if the table exists (or was created), false on error.
             */
            static bool ensureSQLiteCounterTable(TrafficNetwork* network);
            /**
             * @brief Ensures all SQLite metrics tables and indexes exist.
             * @param network Pointer to the TrafficNetwork instance.
             * @return True if all schema objects exist (or were created), false on error.
             */
            static bool ensureSQLiteMetricTables(TrafficNetwork* network);
            /**
             * @brief Loads persisted metrics counters from SQLite.
             * @param network Pointer to the TrafficNetwork instance.
             */
            static void loadSQLiteCounters(TrafficNetwork* network);
            /**
             * @brief Persists a single metrics counter to SQLite.
             * @param network Pointer to the TrafficNetwork instance.
             * @param key Counter key.
             * @param value Counter value.
             */
            static void persistSQLiteCounter(TrafficNetwork* network, const char* key, uint64_t value);
        };
    };
} // namespace network

#endif // __TRAFFIC_NETWORK_H__
