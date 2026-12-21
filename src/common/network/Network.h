// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2017-2026 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file Network.h
 * @ingroup network_core
 * @file Network.cpp
 * @ingroup network_core
 */
#if !defined(__NETWORK_H__)
#define __NETWORK_H__

#include "common/Defines.h"
#include "common/network/BaseNetwork.h"
#include "common/network/RTPHeader.h"
#include "common/network/RTPFNEHeader.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/PacketBuffer.h"
#include "common/network/Provisioning.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/p25/kmm/KeysetItem.h"

#include <atomic>
#include <string>
#include <cstdint>
#include <functional>
#include <utility>
#include <unordered_map>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief This structure represents a peer metadata.
     * @ingroup network_core
     */
    struct PeerMetadata {
        /** @name Identity and Frequency */
        std::string identity;                   //!< Peer Identity
        uint32_t rxFrequency;                   //!< Peer Rx Frequency
        uint32_t txFrequency;                   //!< Peer Tx Frequency
        /** @} */

        /** @name System Info */
        uint32_t power;                         //!< Peer Tx Power (W)
        float latitude;                         //!< Location Latitude (decmial notation)
        float longitude;                        //!< Location Longitude (decmial notation)
        int height;                             //!< Height (M)
        std::string location;                   //!< Textual Location
        uint16_t dmrNetId;                      //!< DMR Network ID
        uint32_t netId;                         //!< Network ID
        uint32_t sysId;                         //!< System ID
        uint8_t rfssId;                         //!< RFSS ID
        uint8_t siteId;                         //!< Site ID
        /** @} */

        /** @name Channel Data */
        float txOffsetMhz;                      //!< Tx Offset (MHz)
        float chBandwidthKhz;                   //!< Channel Bandwidth (kHz)
        uint8_t channelId;                      //!< Channel ID
        uint32_t channelNo;                     //!< Channel Number
        /** @} */

        /** @name RCON */
        std::string restApiPassword;            //!< REST API Password
        uint16_t restApiPort;                   //!< REST API Port
        /** @} */

        /** @name Flags */
        bool isConventional;                    //!< Flag indicating peer is a conventional peer.
        /** @} */
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Represents high availiability IP address data.
     * @ingroup network_core
     */
    struct PeerHAIPEntry {
    public:
        /**
         * @brief Initializes a new instance of the PeerHAIPEntry class
         */
        PeerHAIPEntry() :
            masterAddress(),
            masterPort(TRAFFIC_DEFAULT_PORT)
        {
            /* stub **/
        }

        /**
         * @brief Initializes a new instance of the PeerHAIPEntry class
         * @param address Master IP Address.
         * @param port Master Port.
         */
        PeerHAIPEntry(std::string address, uint16_t port) :
            masterAddress(address),
            masterPort(port)
        {
            /* stub */
        }

        /**
         * @brief Equals operator. Copies this PeerHAIPEntry to another PeerHAIPEntry.
         * @param data Instance of PeerHAIPEntry to copy.
         */
        PeerHAIPEntry& operator=(const PeerHAIPEntry& data)
        {
            if (this != &data) {
                masterAddress = data.masterAddress;
                masterPort = data.masterPort;
            }

            return *this;
        }

    public:
        std::string masterAddress;  //!< Master IP Address.
        uint16_t masterPort;        //!< Master Port.
    };

    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    #define DEFAULT_RETRY_TIME 10U // 10 seconds
    #define DUPLICATE_CONN_RETRY_TIME 3600U // 60 minutes

    #define MAX_RETRY_BEFORE_RECONNECT 4U
    #define MAX_RETRY_HA_RECONNECT 2U
    #define MAX_RETRY_DUP_RECONNECT 2U

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the core peer networking logic.
     * @ingroup network_core
     */
    class DVM_COMMON_API Network : public BaseNetwork {
    public:
        /**
         * @brief Receive packet preprocessing result.
         * @ingroup network_core
         */
        enum class RX_PACKET_PREPROCESS_RESULT : uint8_t {
            ACCEPT, //!< Continue normal receive stream processing.
            DROP    //!< Discard the packet without changing receive stream state.
        };

        /**
         * @brief Protocol receive packet preprocessor callback.
         * @param data Pointer to the packet data.
         * @param length Length of the packet data.
         * @param streamId Stream ID.
         * @param rxStreamId Receive stream ID.
         */
        using RxPacketPreprocessor = std::function<RX_PACKET_PREPROCESS_RESULT(const uint8_t* data, uint32_t length, uint32_t streamId, uint32_t rxStreamId)>;
        /**
         * @brief Callback for ICC commands that include a slot number.
         * @param command ICC command.
         * @param dstId Destination ID.
         * @param slotNo Slot number.
         * @param peerId Peer ID.
         * @param ssrc RTP SSRC.
         * @param streamId Stream ID.
         */
        using ICCSlotCallback = std::function<void(NET_ICC::ENUM command, uint32_t dstId, uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId)>;
        /**
         * @brief Callback for ICC commands that do not include a slot number.
         * @param command ICC command.
         * @param dstId Destination ID.
         * @param peerId Peer ID.
         * @param ssrc RTP SSRC.
         * @param streamId Stream ID.
         */
        using ICCCallback = std::function<void(NET_ICC::ENUM command, uint32_t dstId, uint32_t peerId, uint32_t ssrc, uint32_t streamId)>;
        /**
         * @brief Callback for key responses.
         * @param ki Key item.
         * @param algId Algorithm ID.
         * @param keyLength Key length.
         */
        using KeyResponseCallback = std::function<void(p25::kmm::KeyItem ki, uint8_t algId, uint8_t keyLength)>;
        /**
         * @brief Callback for KEK key responses.
         * @param rsi RSI.
         * @param ki Key item.
         * @param algId Algorithm ID.
         * @param keyLength Key length.
         */
        using KEKKeyResponseCallback = std::function<void(uint32_t rsi, p25::kmm::KeyItem ki, uint8_t algId, uint8_t keyLength)>;

        /**
         * @brief Completion callback for a provisioning transaction, invoked by clock().
         * @param bundle Authenticated response when error is empty; otherwise unused. Valid only during the callback.
         * @param error Empty for an authenticated response (inspect its status), or a local failure reason.
         */
        using ProvisioningResponseCallback = std::function<void(const provisioning::Bundle& bundle, const std::string& error)>;

        /**
         * @brief Initializes a new instance of the Network class.
         * @param address Network Hostname/IP address to connect to.
         * @param port Network port number.
         * @param localPort Local network port number to bind to.
         * @param peerId Unique ID on the network.
         * @param password Network authentication password.
         * @param duplex Flag indicating full-duplex operation.
         * @param debug Flag indicating whether network debug is enabled.
         * @param dmr Flag indicating whether DMR is enabled.
         * @param p25 Flag indicating whether P25 is enabled.
         * @param nxdn Flag indicating whether NXDN is enabled.
         * @param analog Flag indicating whether analog is enabled.
         * @param slot1 Flag indicating whether DMR slot 1 is enabled for network traffic.
         * @param slot2 Flag indicating whether DMR slot 2 is enabled for network traffic.
         * @param allowActivityTransfer Flag indicating that the system activity logs will be sent to the network.
         * @param allowDiagnosticTransfer Flag indicating that the system diagnostic logs will be sent to the network.
         * @param updateLookup Flag indicating that the system will accept radio ID and talkgroup ID lookups from the network.
         * @param disallowUnitToUnit Flag indicating that network unit-to-unit traffic will be discarded.
         */
        Network(const std::string& address, uint16_t port, uint16_t localPort, uint32_t peerId, const std::string& password,
            bool duplex, bool debug, bool dmr, bool p25, bool nxdn, bool analog, bool slot1, bool slot2, 
            bool allowActivityTransfer, bool allowDiagnosticTransfer, bool updateLookup, bool saveLookup, bool disallowUnitToUnit = false);
        /**
         * @brief Finalizes a instance of the Network class.
         */
        ~Network() override;

        /**
         * @brief Writes a grant request unless unit-to-unit network traffic is disabled.
         * @param mode DVM protocol mode requesting the grant.
         * @param srcId Source subscriber ID.
         * @param dstId Destination subscriber or talkgroup ID.
         * @param slot DMR slot number, or zero for protocols without slots.
         * @param unitToUnit Flag indicating an individual-call grant request.
         * @param serviceOptions Protocol service-options octet for the requested grant.
         * @param srcNetId Home WACN ID of the party named by its home identity (0 = own system).
         * @param srcSysId Home System ID of the party named by its home identity (0 = own system).
         * @param roamFlags ROAM_GRANT_REQ_DST and ROAM_GRANT_REQ_SRC_OWN flags; zero names the source only.
         * @param talker Optional source named in full in bytes 24 - 31 (see BaseNetwork::writeGrantReq()); sent only
         *  when the master carries the talker SUID field (isP25TalkerSuidActive()).
         * @return True if the request was written; otherwise false.
         */
        bool writeGrantReq(const uint8_t mode, const uint32_t srcId, const uint32_t dstId,
            const uint8_t slot, const bool unitToUnit, const uint8_t serviceOptions,
            const uint32_t srcNetId = 0U, const uint32_t srcSysId = 0U, const uint8_t roamFlags = 0U,
            const roaming::SUID* talker = nullptr);

        /**
         * @brief Releases a grant previously assigned by the connected FNE.
         * @param mode DVM protocol mode owning the grant.
         * @param srcId Source subscriber ID.
         * @param dstId Destination subscriber or talkgroup ID.
         * @param slot DMR or P25 Phase 2 slot number, or zero when not applicable.
         * @param unitToUnit Flag indicating an individual-call grant.
         * @param failed Flag indicating local RF grant commit failed.
         * @param srcNetId Home WACN ID of a source named by its home identity (0 = own system).
         * @param srcSysId Home System ID of a source named by its home identity (0 = own system).
         * @return True if the release was written; otherwise false.
         */
        virtual bool writeGrantRelease(const uint8_t mode, const uint32_t srcId, const uint32_t dstId,
            const uint8_t slot, const bool unitToUnit, const bool failed = false,
            const uint32_t srcNetId = 0U, const uint32_t srcSysId = 0U);

        /**
         * @brief Determines whether the connected FNE can currently own grant decisions.
         * @return True when the authenticated network session is running; otherwise false.
         */
        bool hasGrantAuthority() const;

        /**
         * @brief Send one authenticated provisioning request to the master's metadata port.
         *  Call after enable(true) and open(), before login or while running. Drive receipt and timeout
         *  with clock() on the same thread. Pre-login registration pauses while the request is pending.
         * @param type Executable type requesting configuration.
         * @param timeoutMs Total transaction timeout in milliseconds, from 1 through 120000.
         * @return True after a request was sent; false for invalid state, an overlapping request, or send failure.
         */
        bool writeProvisioningRequest(provisioning::PeerType type, uint32_t timeoutMs = 30000U);
        /**
         * @brief Cancel pending reassembly without invoking the completion callback.
         * Also called by close(), open(), and enable(false). Use on the network's clock thread.
         */
        void cancelProvisioning();
        /**
         * @brief Determine whether a provisioning response is still outstanding.
         * @return True while an explicitly requested transaction is pending.
         */
        bool hasPendingProvisioning() const { return m_provisioningStreamId != 0U; }
        /**
         * @brief Install the provisioning completion callback.
         * The callback may start a new request; transaction state is cleared before invocation.
         * @param callback Response/error callback, or empty to disable notification. Use on the network's clock thread.
         */
        void setProvisioningResponseCallback(ProvisioningResponseCallback&& callback) { m_provisioningResponseCallback = std::move(callback); }

        /**
         * @brief Resets the DMR ring buffer for the given slot.
         * @param slotNo DMR slot ring buffer to reset.
         */
        void resetDMR(uint32_t slotNo) override;
        /**
         * @brief Resets the P25 ring buffer.
         */
        void resetP25() override;
        /**
         * @brief Resets the P25 Phase 2 ring buffer.
         */
        void resetP25P2(uint32_t slotNo) override;
        /**
         * @brief Resets the NXDN ring buffer.
         */
        void resetNXDN() override;
        /**
         * @brief Resets the analog ring buffer.
         */
        void resetAnalog() override;
        
        /**
         * @brief Sets the instances of the Radio ID and Talkgroup ID lookup tables.
         * @param ridLookup Radio ID Lookup Table Instance
         * @param tidLookup Talkgroup Rules Lookup Table Instance
         */
        void setLookups(lookups::RadioIdLookup* ridLookup, lookups::TalkgroupRulesLookup* tidLookup);
        /**
         * @brief Sets the instance of the Radio Alias lookup table.
         * @param ridAliasLookup Radio Alias Lookup Table Instance.
         */
        void setRadioAliasLookups(lookups::RadioAliasLookup* ridAliasLookup);

        /**
         * @brief Sets metadata configuration settings from the modem.
         * @param identity Peer Identity.
         * @param rxFrequency Rx Frequency (Informational Only).
         * @param txFrequency Tx Frequency (Informational Only).
         * @param txOffsetMhz Tx Offset in MHz (Informational Only).
         * @param chBandwidthKhz Channel Bandwidth in kHz (Informational Only).
         * @param channelId Channel ID (Informational Only).
         * @param channelNo Channel Number (Informational Only).
         * @param power RF Power Level (Informational Only).
         * @param latitude Geographic Latitude (Informational Only).
         * @param longitude Geographic Longitude (Informational Only).
         * @param height Station Height in Meters (Informational Only).
         * @param location Textual Location (Informational Only).
         * @param dmrNetId DMR Network ID (Informational Only).
         * @param netId Network ID (Informational Only).
         * @param sysId System ID (Informational Only).
         * @param rfssId RFSS ID (Informational Only).
         * @param siteId Site ID (Informational Only).
         */
        void setMetadata(const std::string& identity, uint32_t rxFrequency, uint32_t txFrequency, float txOffsetMhz, float chBandwidthKhz,
            uint8_t channelId, uint32_t channelNo, uint32_t power, float latitude, float longitude, int height, const std::string& location,
            uint16_t dmrNetId, uint32_t netId, uint32_t sysId, uint8_t rfssId, uint8_t siteId);
        /**
         * @brief Sets REST API configuration settings from the modem.
         * @param password REST API Password.
         * @param port REST API Port.
         */
        void setRESTAPIData(const std::string& password, uint16_t port);
        /**
         * @brief Sets a flag indicating whether the conventional option is sent to the FNE.
         * @param conv Flag indicating conventional operation.
         */
        void setConventional(bool conv) { m_metadata->isConventional = conv; }
        /**
         * @brief Sets endpoint preshared encryption key.
         * @param presharedKey Encryption preshared key for networking.
         */
        void setPresharedKey(const uint8_t* presharedKey);
        /**
         * @brief Sets endpoint preshared encryption key for peer key requests.
         * @param presharedKey Encryption preshared key for networking.
         */
        void setKMFPresharedKey(const uint8_t* presharedKey);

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
         * @brief Flag indicating if this network connection enabled.
         * @returns bool Flag indicating if this network connection enabled.
         */
        bool isEnabled() const { return m_enabled; }
        /**
         * @brief Sets flag enabling network communication.
         * @param enabled Flag indicating if this network connection enabled.
         */
        void enable(bool enabled);

        /**
         * @brief Helper to clear the duplicate connection flag.
         */
        void clearDuplicateConnFlag() { m_flaggedDuplicateConn = false; }

        /**
         * @brief Helper to set the peer connected callback.
         * @param callback 
         */
        void setPeerConnectedCallback(std::function<void()>&& callback) { m_peerConnectedCallback = callback; }
        /**
         * @brief Helper to set the peer disconnected callback.
         * @param callback 
         */
        void setPeerDisconnectedCallback(std::function<void()>&& callback) { m_peerDisconnectedCallback = callback; }

        /**
         * @brief Sets the optional DMR receive packet preprocessor.
         * @param callback Callback invoked before DMR receive stream selection, or an empty callback to disable preprocessing.
         */
        void setDMRRxPacketPreprocessor(RxPacketPreprocessor&& callback) { m_dmrRxPacketPreprocessor = callback; }
        /**
         * @brief Sets the optional P25 receive packet preprocessor.
         * @param callback Callback invoked before P25 receive stream selection, or an empty callback to disable preprocessing.
         */
        void setP25RxPacketPreprocessor(RxPacketPreprocessor&& callback) { m_p25RxPacketPreprocessor = callback; }
        /**
         * @brief Sets the optional P25 Phase 2 receive packet preprocessor.
         * @param callback Callback invoked before P25 Phase 2 receive stream selection, or an empty callback to disable preprocessing.
         */
        void setP25P2RxPacketPreprocessor(RxPacketPreprocessor&& callback) { m_p25P2RxPacketPreprocessor = callback; }
        /**
         * @brief Sets the optional NXDN receive packet preprocessor.
         * @param callback Callback invoked before NXDN receive stream selection, or an empty callback to disable preprocessing.
         */
        void setNXDNRxPacketPreprocessor(RxPacketPreprocessor&& callback) { m_nxdnRxPacketPreprocessor = callback; }
        /**
         * @brief Sets the optional analog receive packet preprocessor.
         * @param callback Callback invoked before analog receive stream selection, or an empty callback to disable preprocessing.
         */
        void setAnalogRxPacketPreprocessor(RxPacketPreprocessor&& callback) { m_analogRxPacketPreprocessor = callback; }

        /**
         * @brief Helper to set the DMR In-Call Control callback.
         * @param callback 
         */
        void setDMRICCCallback(ICCSlotCallback&& callback) { m_dmrInCallCallback = callback; }
        /**
         * @brief Helper to set the P25 In-Call Control callback.
         * @param callback 
         */
        void setP25ICCCallback(ICCCallback&& callback) { m_p25InCallCallback = callback; }
        /**
         * @brief Helper to set the P25 Phase 2 In-Call Control callback.
         * @param callback 
         */
        void setP25P2ICCCallback(ICCSlotCallback&& callback) { m_p25P2InCallCallback = callback; }
        /**
         * @brief Helper to set the NXDN In-Call Control callback.
         * @param callback 
         */
        void setNXDNICCCallback(ICCCallback&& callback) { m_nxdnInCallCallback = callback; }
        /**
         * @brief Helper to set the analog In-Call Control callback.
         * @param callback 
         */
        void setAnalogICCCallback(ICCCallback&& callback) { m_analogInCallCallback = callback; }

        /**
         * @brief Helper to set the enc. key response callback.
         * @param callback 
         */
        void setKeyResponseCallback(KeyResponseCallback&& callback) { m_keyRespCallback = callback; }
        /**
         * @brief Helper to set the UKEK/LLA encryption key response callback.
         * @param callback 
         */
        void setKEKKeyResponseCallback(KEKKeyResponseCallback&& callback) { m_kekKeyRespCallback = callback; }

        /**
         * @brief Sets the P25 identity offered to the master for the login identity check and roaming negotiation.
         *  A zero or out-of-range WACN ID or System ID withdraws the offer.
         * @param netId P25 WACN ID (20-bit).
         * @param sysId P25 System ID (12-bit).
         * @param rfssId P25 RFSS ID (0 for a downstream FNE).
         * @param roaming Flag indicating P25 roaming is offered; when false the identity is offered for the
         *  master's login identity check only and roaming is never negotiated.
         */
        void setP25RoamingIdentity(uint32_t netId, uint32_t sysId, uint8_t rfssId, bool roaming = true);
        /**
         * @brief Gets whether P25 roaming is active on the link to the master.
         * @returns bool True if this peer offered roaming, the master answered capable and the link is running; otherwise, false.
         */
        bool isP25RoamingActive() const;
        /**
         * @brief Gets the master's P25 WACN ID learned from the RPTC ACK.
         * @returns uint32_t Master WACN ID, or 0 when roaming is not negotiated.
         */
        uint32_t getMasterP25NetId() const { return m_masterP25NetId; }
        /**
         * @brief Gets the master's P25 System ID learned from the RPTC ACK.
         * @returns uint32_t Master System ID, or 0 when roaming is not negotiated.
         */
        uint32_t getMasterP25SysId() const { return m_masterP25SysId; }
        /**
         * @brief Sets whether this peer offers unit call control with its P25 roaming offer (the unit service profile in
         *  the Serving Registration Response and the CALL_* ROAMING sub-functions).
         * @param unitCall Flag indicating unit call control is offered.
         */
        void setP25RoamingUnitCall(bool unitCall) { m_p25RoamingUnitCall = unitCall; }
        /**
         * @brief Gets whether the master answered that it supports unit call control.
         * @returns bool True if this peer offered unit call control and the master's RPTC ACK confirmed it; otherwise, false.
         */
        bool isMasterP25UnitCall() const { return m_masterP25UnitCall; }
        /**
         * @brief Sets whether this peer offers to take the working unit IDs of its roaming units from the master (system
         *  WUIDs), and the roaming WUID pool every assigned WUID must lie in. Offered only with unit call control.
         * @param systemWuid Flag indicating system WUIDs are offered.
         * @param wuidStart First WUID of this peer's roaming WUID pool.
         * @param wuidEnd Last WUID of this peer's roaming WUID pool.
         */
        void setP25RoamingSystemWuid(bool systemWuid, uint32_t wuidStart, uint32_t wuidEnd)
        {
            m_p25RoamingSystemWuid = systemWuid;
            m_p25RoamingWuidStart = wuidStart;
            m_p25RoamingWuidEnd = wuidEnd;
        }
        /**
         * @brief Gets whether the master answered that it assigns this peer's roaming WUIDs.
         * @returns bool True if this peer offered system WUIDs with unit call control and the master's RPTC ACK confirmed
         *  both; otherwise, false.
         */
        bool isMasterP25SystemWuid() const { return m_masterP25SystemWuid; }
        /**
         * @brief Sets whether this peer asks the master for the roaming WUID ranges of its system (ROAM_HOST_WUID_RANGES).
         *  Offered only with roaming; the master answers with the message itself, not with an RPTC ACK bit.
         * @param wuidRanges Flag indicating the ranges are asked for.
         */
        void setP25RoamingWuidRanges(bool wuidRanges) { m_p25RoamingWuidRanges = wuidRanges; }
        /**
         * @brief Sets the remote ISSI systems this peer serves as one of the master's ISSI gateways, offered with its P25
         *  roaming offer (the RPTC p25Roaming isgw object). The master's system identity must be the identity this peer
         *  offers. An empty list withdraws the gateway offer. Set before the link is opened; a later change is sent at
         *  the next login.
         * @param systems Remote ISSI systems served (RFSS ID unused); at most roaming::ROAM_ISGW_MAX_SYSTEMS.
         */
        void setP25RoamingIssiGateway(const std::vector<roaming::RfssIdentity>& systems) { m_p25RoamingIsgwSystems = systems; }
        /**
         * @brief Gets whether this peer offers itself to the master as an ISSI gateway.
         * @returns bool True if remote ISSI systems are set and P25 roaming is offered; otherwise, false.
         */
        bool isP25RoamingIssiGatewayOffered() const { return m_p25RoamingOffered && !m_p25RoamingIsgwSystems.empty(); }
        /**
         * @brief Gets whether the master admitted this peer as one of its ISSI gateways.
         * @returns bool True if this peer offered itself as an ISSI gateway and the master's RPTC ACK confirmed it with
         *  CONFIG_ACK_ISGW; otherwise, false.
         */
        bool isMasterP25IssiGateway() const { return m_masterP25IssiGateway; }
        /**
         * @brief Gets the number of logins to the master completed since this instance was created. A value read with
         *  data received from the master identifies the login it belongs to: data of an earlier login no longer holds.
         * @returns uint32_t Count of RPTC ACKs that completed a login.
         */
        uint32_t getLoginCount() const { return m_loginCount; }
        /**
         * @brief Gets whether the master answered that it runs the confirmed group call procedures (the site host RF
         *  status and floor wait), which this peer offers with unit call control.
         * @returns bool True if this peer offered unit call control and the master's RPTC ACK confirmed the procedures
         *  with it; otherwise, false.
         */
        bool isMasterP25ConfirmedGroup() const { return m_masterP25ConfirmedGroup; }
        /**
         * @brief Gets whether the master writes and reads the group call permission bits of the Serving Registration
         *  Response flags octet on this link (BACA 3.8.2.4 u-gcall).
         * @returns bool True if this peer offered P25 roaming and the master's RPTC ACK confirmed the bits; otherwise,
         *  false.
         */
        bool isMasterP25GroupCallPermission() const { return m_masterP25GroupCallPermission; }
        /**
         * @brief Gets whether the master carries the talker SUID field on this link: a talker of a third system on a
         *  group homed in another system is named in full in the packet pad of P25 messages and in GRANT_REQ bytes
         *  24 - 31.
         * @returns bool True if the RPTC ACK carried the P25 roaming capability and talker SUID bits (this peer always
         *  offers the field) and the link is running; otherwise, false.
         */
        bool isP25TalkerSuidActive() const { return m_masterP25TalkerSuid && m_masterP25Capable && m_status == NET_STAT_RUNNING; }
        /**
         * @brief Gets the ROAMING protocol version negotiated with the master (the version octet of its RPTC ACK; a
         *  6 byte roaming payload means version 1).
         * @returns uint8_t Negotiated version, valid while P25 roaming is active.
         */
        uint8_t getMasterP25Version() const { return m_masterP25Version; }
        /**
         * @brief Gets whether the master this peer is logged in to answered P25 roaming capable, that is whether it
         *  understands P25 parties named by their home identity (NET_CTRL_SRC_SUID / NET_CTRL_DST_SUID and the home
         *  system of a grant request or release), whether or not this peer offered roaming. The same rule decides
         *  whether such a message is sent to the master.
         * @returns bool True if the RPTC ACK carried the P25 roaming capability bit and the link is running; false for
         *  an older master or while not logged in.
         */
        bool isMasterP25Capable() const { return masterAcceptsP25Roaming(P25_ROAMING_CONTENT::HOME_IDENTITY); }

        /**
         * @brief Helper to set the P25 roaming message callback (invoked for NET_FUNC::ROAMING from the master).
         * @param callback Callback receiving the ROAMING sub-function, payload and payload length.
         */
        void setP25RoamingCallback(std::function<void(uint8_t, const uint8_t*, uint32_t)>&& callback) { m_p25RoamingCallback = callback; }

        /**
         * @brief Writes a P25 ROAMING mobility or call control message to the master.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Encoded ROAMING message.
         * @param length Message length in bytes (at most roaming::MSG_ROAM_ANY_MAX_LEN, or roaming::MSG_ROAM_SD_MAX_LEN
         *  for a supplementary data sub-function).
         * @returns bool True if the message was sent; false if roaming is not negotiated, the sub-function is one of the
         *  ISSI gateway sub-functions (see writeIssiGateway()) or the message is invalid.
         */
        virtual bool writeRoaming(NET_SUBFUNC::ENUM subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Writes a ROAM_ISGW_STATUS or ROAM_ISGW_ENVELOPE to the master, on a link the master admitted this peer
         *  as one of its ISSI gateways.
         * @param subFunc ROAMING sub-function (ROAM_ISGW_STATUS or ROAM_ISGW_ENVELOPE).
         * @param[in] data Encoded ROAMING message.
         * @param length Message length in bytes (at most roaming::MSG_ROAM_ISGW_ENVELOPE_MAX_LEN).
         * @returns bool True if the message was sent; false if the master did not admit this peer as an ISSI gateway,
         *  the sub-function is not one a gateway sends or the message is invalid.
         */
        bool writeIssiGateway(NET_SUBFUNC::ENUM subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Announces the registration of a foreign SU by SUID (ANNC_SUBFUNC_UNIT_REG_SUID).
         * @param suid Foreign SUID.
         * @returns bool True if sent; false if roaming is not negotiated or the SUID is out of range.
         */
        virtual bool announceUnitRegistrationSUID(const roaming::SUID& suid);
        /**
         * @brief Announces the deregistration of a foreign SU by SUID (ANNC_SUBFUNC_UNIT_DEREG_SUID).
         * @param suid Foreign SUID.
         * @returns bool True if sent; false if roaming is not negotiated or the SUID is out of range.
         */
        virtual bool announceUnitDeregistrationSUID(const roaming::SUID& suid);
        /**
         * @brief Announces a foreign SU's group affiliation by SUID (ANNC_SUBFUNC_GRP_AFFIL_SUID).
         * @param suid Foreign SUID.
         * @param talkgroup Local talkgroup ID.
         * @returns bool True if sent; false if roaming is not negotiated or a field is out of range.
         */
        virtual bool announceGroupAffiliationSUID(const roaming::SUID& suid, uint32_t talkgroup);
        /**
         * @brief Announces the complete foreign unit registration list by SUID (ANNC_SUBFUNC_UNIT_REGS_SUID).
         * @param regs Foreign SUIDs registered at this site.
         * @returns bool True if sent; false if roaming is not negotiated or an entry is invalid.
         */
        virtual bool announceUnitRegUpdateSUID(const std::vector<roaming::SUID>& regs);
        /**
         * @brief Announces the complete foreign affiliation list by SUID (ANNC_SUBFUNC_AFFILS_SUID).
         * @param affs Foreign SUIDs and their local talkgroups.
         * @returns bool True if sent; false if roaming is not negotiated or an entry is invalid.
         */
        virtual bool announceAffiliationUpdateSUID(const std::vector<roaming::SuidAnnouncement>& affs);

    public:
        /**
         * @brief Last received RTP sequence number.
         */
        DECLARE_RO_PROPERTY_PLAIN(uint16_t, pktLastSeq);

        /**
         * @brief Flag indicating that network unit-to-unit traffic is discarded.
         */
        DECLARE_RO_PROPERTY_PLAIN(bool, disallowUnitToUnit);

    protected:
        std::string m_address;
        uint16_t m_port;

        std::string m_configuredAddress;
        uint16_t m_configuredPort;

        std::vector<PeerHAIPEntry> m_haIPs;
        uint8_t m_currentHAIP;

        std::string m_password;

        bool m_enabled;

        bool m_dmrEnabled;
        bool m_p25Enabled;
        bool m_nxdnEnabled;
        bool m_analogEnabled;

        bool m_updateLookup;
        bool m_saveLookup;

        lookups::RadioIdLookup* m_ridLookup;
        lookups::TalkgroupRulesLookup* m_tidLookup;
        lookups::RadioAliasLookup* m_ridAliasLookup;

        PacketBuffer m_tgAdmissionPkt;
        uint32_t m_tgAdmissionStreamId;

        PacketBuffer m_radioAliasSyncPkt;

        PacketBuffer m_provisioningPkt;
        provisioning::Request m_provisioningRequest;
        uint32_t m_provisioningStreamId;
        uint32_t m_provisioningRemainingMs;
        sockaddr_storage m_provisioningAddress;
        ProvisioningResponseCallback m_provisioningResponseCallback;

        uint8_t* m_salt;

        uint8_t* m_kmfPresharedKey;

        bool m_initRetry;
        Timer m_retryTimer;
        uint8_t m_retryCount;
        uint8_t m_maxRetryCount;
        bool m_flaggedDuplicateConn;
        Timer m_timeoutTimer;

        uint32_t m_pingsReceived;

        uint32_t* m_rxDMRStreamId;
        uint32_t m_rxP25StreamId;
        uint32_t* m_rxP25P2StreamId;
        uint32_t m_rxNXDNStreamId;
        uint32_t m_rxAnalogStreamId;

        uint16_t m_pktSeq;
        uint32_t m_loginStreamId;

        PeerMetadata* m_metadata;
        RTPStreamMultiplex* m_mux;

        uint32_t m_remotePeerId;

        /**
         * @brief Flag indicating this peer will not perform peer ID checking and will process most incoming packets.
         */
        bool m_promiscuousPeer;
        /**
         * @brief Flag indicating this peer will not handle protocol processing internally, and will forward processing
         *  to the defined user packet handler.
         */
        bool m_userHandleProtocol;
        /**
         * @brief Flag indicating this peer will not disable networking services on a master ACL NAK.
         */
        bool m_neverDisableOnACLNAK;
        /**
         * @brief Flag indicating this peer will pass encryption keys without a preshared key set.
         */
        bool m_passKeysWithNoPresharedKey;

        /**
         * @brief Peer Connected Function Callback.
         *  (This is called once this peer connects (or reconnects) to an upstream master.)
         */
        std::function<void()> m_peerConnectedCallback;
        /**
         * @brief Peer Disconnected Function Callback.
         *  (This is called once this peer disconnects from an upstream master.)
         */
        std::function<void()> m_peerDisconnectedCallback;

        /**
         * @brief Optional DMR receive packet preprocessor.
         *  (This is called before DMR receive stream selection.)
         */
        RxPacketPreprocessor m_dmrRxPacketPreprocessor;
        /**
         * @brief Optional P25 receive packet preprocessor.
         *  (This is called before P25 receive stream selection.)
         */
        RxPacketPreprocessor m_p25RxPacketPreprocessor;
        /**
         * @brief Optional P25 Phase 2 receive packet preprocessor.
         *  (This is called before P25 Phase 2 receive stream selection.)
         */
        RxPacketPreprocessor m_p25P2RxPacketPreprocessor;
        /**
         * @brief Optional NXDN receive packet preprocessor.
         *  (This is called before NXDN receive stream selection.)
         */
        RxPacketPreprocessor m_nxdnRxPacketPreprocessor;
        /**
         * @brief Optional analog receive packet preprocessor.
         *  (This is called before analog receive stream selection.)
         */
        RxPacketPreprocessor m_analogRxPacketPreprocessor;

        /**
         * @brief DMR In-Call Control Function Callback.
         *  (This is called when the master sends a In-Call Control request.)
         */
        ICCSlotCallback m_dmrInCallCallback;
        /**
         * @brief P25 In-Call Control Function Callback.
         *  (This is called once the master sends a In-Call Control request.)
         */
        ICCCallback m_p25InCallCallback;
        /**
         * @brief P25 Phase 2 In-Call Control Function Callback.
         *  (This is called once the master sends a In-Call Control request.)
         */
        ICCSlotCallback m_p25P2InCallCallback;
        /**
         * @brief NXDN In-Call Control Function Callback.
         *  (This is called once the master sends a In-Call Control request.)
         */
        ICCCallback m_nxdnInCallCallback;
        /**
         * @brief Analog In-Call Control Function Callback.
         *  (This is called once the master sends a In-Call Control request.)
         */
        ICCCallback m_analogInCallCallback;

        /**
         * @brief Encryption Key Response Function Callback.
         *  (This is called once the master responds to a key request.)
         */
        KeyResponseCallback m_keyRespCallback;
        /**
         * @brief LLA/UKEK Encryption Key Response Function Callback.
         *  (This is called once the master responds to a key KEK request.)
         */
        KEKKeyResponseCallback m_kekKeyRespCallback;

        /** @brief Flag indicating this peer offers a P25 identity to the master. */
        bool m_p25RoamingConfigured;
        /** @brief Flag indicating the offered P25 identity also offers P25 roaming. */
        bool m_p25RoamingOffered;
        /** @brief Offered P25 WACN ID. */
        uint32_t m_p25RoamingNetId;
        /** @brief Offered P25 System ID. */
        uint32_t m_p25RoamingSysId;
        /** @brief Offered P25 RFSS ID. */
        uint8_t m_p25RoamingRfssId;
        /** @brief Flag indicating the P25 roaming offer includes unit call control. */
        bool m_p25RoamingUnitCall;
        /** @brief Flag indicating the P25 roaming offer includes taking system WUIDs from the master. */
        bool m_p25RoamingSystemWuid;
        /** @brief First WUID of the offered roaming WUID pool. */
        uint32_t m_p25RoamingWuidStart;
        /** @brief Last WUID of the offered roaming WUID pool. */
        uint32_t m_p25RoamingWuidEnd;
        /** @brief Flag indicating the P25 roaming offer asks for the roaming WUID ranges of the master's system. */
        bool m_p25RoamingWuidRanges;
        /** @brief Remote ISSI systems offered as one of the master's ISSI gateways (empty for no gateway offer). */
        std::vector<roaming::RfssIdentity> m_p25RoamingIsgwSystems;
        /** @brief Count of completed logins to the master (written by the RPTC ACK receive path, read from other threads). */
        std::atomic<uint32_t> m_loginCount;
        /**
         * @brief Flag indicating the master answered P25 roaming capable to this peer's offer.
         *  (Written by the RPTC ACK receive path and read from other threads; the master identity is stored before
         *  the flag is raised and the flag is cleared before the identity.)
         */
        std::atomic<bool> m_p25RoamingActive;
        /** @brief Master P25 WACN ID from the RPTC ACK. */
        std::atomic<uint32_t> m_masterP25NetId;
        /** @brief Master P25 System ID from the RPTC ACK. */
        std::atomic<uint32_t> m_masterP25SysId;
        /** @brief Flag indicating the master confirmed unit call control in the RPTC ACK. */
        std::atomic<bool> m_masterP25UnitCall;
        /** @brief Flag indicating the master confirmed in the RPTC ACK that it assigns this peer's roaming WUIDs. */
        std::atomic<bool> m_masterP25SystemWuid;
        /** @brief Flag indicating the master confirmed the confirmed group call procedures in the RPTC ACK. */
        std::atomic<bool> m_masterP25ConfirmedGroup;
        /** @brief Flag indicating the master confirmed the group call permission bits in the RPTC ACK. */
        std::atomic<bool> m_masterP25GroupCallPermission;
        /** @brief ROAMING protocol version negotiated in the RPTC ACK. */
        std::atomic<uint8_t> m_masterP25Version;
        /**
         * @brief Flag indicating the RPTC ACK carried the P25 roaming capability bit, whether or not this peer offered
         *  roaming; such a master understands parties named by their home identity and protocol-tagged unit
         *  registrations. An older master never sets it.
         */
        std::atomic<bool> m_masterP25Capable;
        /** @brief Flag indicating the RPTC ACK carried the talker SUID bit with the P25 roaming capability bit. */
        std::atomic<bool> m_masterP25TalkerSuid;
        /** @brief Flag indicating the master admitted this peer as an ISSI gateway in the RPTC ACK. */
        std::atomic<bool> m_masterP25IssiGateway;

        /**
         * @brief P25 Roaming Message Callback.
         *  (This is called for each NET_FUNC::ROAMING frame received on a negotiated link.)
         */
        std::function<void(uint8_t subFunc, const uint8_t* data, uint32_t length)> m_p25RoamingCallback;

        /**
         * @brief Function pointer type for packet handlers.
         * @param network Instance of the Network class.
         * @param peerId Peer ID.
         * @param streamId Stream ID.
         * @param now Current time in milliseconds.
         * @param fneHeader RTP FNE Header.
         * @param rtpHeader RTP Header.
         * @param buffer Buffer containing the packet data.
         * @param length Length of buffer.
         * @returns bool True, if the packet was handled, otherwise false.
         */
        using PacketHandlerFunc = bool (*)(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
            const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

        /**
         * @brief Implements the packet handler functions for the MetadataNetwork class.
         */
        class PacketHandler {
        public:
            /**
             * @brief Reassemble and authenticate a provisioning response from the selected metadata endpoint.
             * @param network Owning network instance; non-owning for this callback.
             * @param peerId Frame destination identity.
             * @param streamId Transaction stream identifier.
             * @param now Current Unix time in milliseconds.
             * @param fneHeader FNE routing header.
             * @param rtpHeader RTP framing header.
             * @param[in] buffer Fragment bytes valid for this callback.
             * @param length Available fragment bytes.
             * @return True if the provisioning opcode was consumed.
             */
            static bool provision(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::PROTOCOL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool protocol(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::MASTER packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool master(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::RADIO_ALIAS_SYNC packets.
             * @param network Instance of the Network class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing the received message.
             * @param length Length of buffer.
             * @returns bool True, if packet processing should stop, otherwise false.
             */
            static bool radioAliasSync(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::INCALL_CTRL packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool inCallControl(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::NAK packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool nak(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);
            /**
             * @brief Handles NET_FUNC::ACK packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool ack(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::KEY_RSP packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool keyResponse(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);
            /**
             * @brief Handles NET_FUNC::KEY_KEK_RSP packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool kekKeyResponse(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::MST_DISC packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool masterDisconnect(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::PONG packets.
             * @param network Instance of the TrafficNetwork class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing message to send to peer.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool pong(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);

            /**
             * @brief Handles NET_FUNC::ROAMING packets.
             * @param network Instance of the Network class.
             * @param peerId Peer ID.
             * @param streamId Stream ID.
             * @param now Current time in milliseconds.
             * @param fneHeader RTP FNE Header.
             * @param rtpHeader RTP Header.
             * @param buffer Buffer containing the ROAMING message.
             * @param length Length of buffer.
             * @returns bool True, if the packet was handled, otherwise false.
             */
            static bool roaming(Network* network, uint32_t peerId, uint32_t streamId, uint64_t now,
                const frame::RTPFNEHeader& fneHeader, const frame::RTPHeader& rtpHeader, const uint8_t* buffer, int length);
        };

        /**
         * @brief Helper to verify the given RTP sequence for the given RTP stream.
         * @param[out] lastRxSeq Last Received Sequence.
         * @return MULTIPLEX_RET_CODE Return code.
         */
        MULTIPLEX_RET_CODE verifyStream(uint16_t* lastRxSeq);

        /**
         * @brief Optionally consumes an accepted protocol frame with its transport metadata.
         * @param subFunction Protocol subfunction.
         * @param[in] data Frame payload, valid only during this call.
         * @param length Payload length in bytes.
         * @param streamId Stream ID carried by this frame.
         * @param ssrc Forwarded RTP source; may identify a masking FNE instead of the original peer.
         * @returns bool True if consumed, false to use the existing receive ring buffer.
         */
        virtual bool queueProtocolFrame(uint8_t subFunction, const uint8_t* data, uint32_t length,
            uint32_t streamId, uint32_t ssrc);

        /**
         * @brief User overrideable handler that allows user code to process network packets not handled by this class.
         * @param peerId Peer ID.
         * @param opcode FNE network opcode pair.
         * @param[in] data Buffer containing message to send to peer.
         * @param length Length of buffer.
         * @param streamId Stream ID.
         * @param fneHeader RTP FNE Header.
         * @param rtpHeader RTP Header.
         */
        virtual void userPacketHandler(uint32_t peerId, FrameQueue::OpcodePair opcode, const uint8_t* data = nullptr, uint32_t length = 0U,
            uint32_t streamId = 0U, const frame::RTPFNEHeader& fneHeader = frame::RTPFNEHeader(), const frame::RTPHeader& rtpHeader = frame::RTPHeader());
        /**
         * @brief User overrideable handler that allows user code to process NAKs received from the master.
         * @param peerId Peer ID.
         * @param reason Reason code.
         * @param fneHeader RTP FNE Header.
         * @param rtpHeader RTP Header.
         */
        virtual bool userNakHandler(uint32_t peerId, uint16_t reason, const frame::RTPFNEHeader& fneHeader = frame::RTPFNEHeader(), const frame::RTPHeader& rtpHeader = frame::RTPHeader());

        /**
         * @brief Writes login request to the network.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the repeater/end point login message.
         *  The message is 8 bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Protocol Tag (RPTL)                                           |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Peer ID                                                       |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @returns bool True, if login request was sent, otherwise false.
         */
        bool writeLogin();
        /**
         * @brief Writes network authentication challenge.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the repeater/end point login message.
         *  The message is 40 bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Protocol Tag (RPTK)                                           |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Peer ID                                                       |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | 30 bytes of SHA-256 ......................................... |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * \endcode
         * @returns bool True, if authorization response was sent, otherwise false.
         */
        bool writeAuthorisation();
        /**
         * @brief Writes modem configuration to the network.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the repeater/end point login message.
         *  The message is 40 bytes in length.
         * 
         *  Byte 0               1               2               3
         *  Bit  7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0 7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Protocol Tag (RPTC)                                           |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Reserved                                                      |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         *      | Variable Length JSON Payload ................................ |
         *      +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
         * 
         * The JSON payload is variable length and looks like this:
         *  {
         *      "identity": "<Peer Identity String>",
         *      "rxFrequency": <Peer Rx Frequency in Hz>,
         *      "txFrequency": <Peer Tx Frequency in Hz>,
         *      "info":
         *      {
         *          "latitude": <Peer Geographical Latitude>,
         *          "longitude": <Peer Geographical Longitude>,
         *          "height": <Peer Height (in meters)>,
         *          "location": "<Textual String Describing Peer Location>"
         *      },
         *      "channel":
         *      {
         *          "txPower": <Peer Transmit Power (in W)>,
         *          "txOffsetMhz": <Peer Transmit Offset (in MHz)>,
         *          "chBandwidthKhz": <Peer Channel Bandwidth (in KHz>,
         *          "channelId": <Channel ID from the IDEN channel bandplan>,
         *          "channelNo": <Channel Number from the IDEN channel bandplan>,
         *      },
         *      "software": "<Textual hardcoded string containing software watermark>",
         *  }
         * 
         * These are extra parameters used in the root of the above JSON.
         *  {
         *      "externalPeer": <Boolean flag indicating whether or not this peer is a linked CFNE peer>,
         *      "masterPeerId": <Linked CFNE peer's FNE master peer ID>,
         * 
         *      "conventionalPeer": <Boolean flag indicating whether or not this is a conventional peer>,
         * 
         *      "sysView": <Boolean flag indicating whether or not this peer is a SysView peer>,
         *
         *      "p25HomeIdentity": <Boolean flag, always true from this host, indicating it understands P25 parties named
         *          by their home identity (NET_CTRL_SRC_SUID / NET_CTRL_DST_SUID) and the extended RPTC ACK>,
         *
         *      "p25TalkerSuid": <Boolean flag, always true from this host, indicating it reads and writes the talker
         *          SUID field naming a talker of a third system on a group homed in another system>,
         *  }
         * \endcode
         * @returns bool True, if configuration response was sent, otherwise false.
         */
        virtual bool writeConfig();
        /**
         * @brief Appends the p25Roaming object to an RPTC configuration when this peer offers a P25 identity.
         * @param[in,out] config RPTC configuration JSON.
         */
        void appendP25RoamingConfig(json::object& config) const;
        /**
         * @brief Encodes and writes a single SUID announcement when roaming is negotiated.
         * @param subFunc Announcement sub-function.
         * @param suid Foreign SUID.
         * @param talkgroup Local talkgroup ID (GRP_AFFIL_SUID only).
         * @returns bool True if sent; otherwise, false.
         */
        bool writeSuidAnnouncement(NET_SUBFUNC::ENUM subFunc, const roaming::SUID& suid, uint32_t talkgroup);
        /**
         * @brief Writes a network stay-alive ping.
         * \code{.unparsed}
         *  Below is the representation of the data layout for the repeater/end point login message.
         *  The message is 1 bytes in length.
         * 
         *  Byte 0
         *  Bit  7 6 5 4 3 2 1 0
         *      +-+-+-+-+-+-+-+-+
         *      | Reserved      |
         *      +-+-+-+-+-+-+-+-+
         * \endcode
         * @returns bool True, if stay-alive ping was sent, otherwise false.
         */
        bool writePing();

        /**
         * @brief Tests whether the master accepts a message carrying P25 roaming content.
         * @param content P25 roaming content of the message.
         * @returns bool True, if the ROAMING function and SUID announcements are negotiated on this link, or other
         *  roaming content goes to a master that answered P25 roaming capable; otherwise, false.
         */
        bool masterAcceptsP25Roaming(P25_ROAMING_CONTENT::ENUM content) const override;

    private:
        /**
         * @brief Clear transaction state before notifying its owner of completion or failure.
         * @param bundle Authenticated response on success; unused for errors.
         * @param error Empty for a valid response, or a local failure reason without payload contents.
         */
        void completeProvisioning(const provisioning::Bundle& bundle, const std::string& error);
    };
} // namespace network

#endif // __NETWORK_H__
