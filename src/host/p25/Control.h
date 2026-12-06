// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2016,2017 Jonathan Naylor, G4KLX
 *  Copyright (C) 2017-2026 Bryan Biedenkapp, N2PLL
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @defgroup host_p25 Project 25
 * @brief Implementation for the TIA-102 Project 25 standard.
 * @ingroup host
 *
 * @defgroup host_p25_tsbk Trunk Signalling Block
 * @brief Implementation for the data handling for the Project 25 standard (TSDU/TSBK)
 * @ingroup host_p25
 * 
 * @file Control.h
 * @ingroup host_p25
 * @file Control.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_CONTROL_H__)
#define __P25_CONTROL_H__

#include "Defines.h"
#include "common/p25/NID.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/RTPFNEHeader.h"
#include "common/network/Network.h"
#include "common/p25/kmm/KeysetItem.h"
#include "common/p25/SiteData.h"
#include "common/RingBuffer.h"
#include "common/StopWatch.h"
#include "common/Timer.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/yaml/Yaml.h"
#include "p25/UnitParty.h"
#include "p25/packet/Data.h"
#include "p25/packet/Voice.h"
#include "p25/packet/ControlSignaling.h"
#include "p25/lookups/P25AffiliationLookup.h"
#include "p25/lookups/P25WuidLookup.h"
#include "p25/RoamingClient.h"
#include "p25/RoamingGroupClient.h"
#include "modem/Modem.h"

#include <cstdio>
#include <vector>
#include <unordered_map>
#include <random>
#include <mutex>
#include <functional>

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

#if defined(CATCH2_TEST_COMPILATION)
class HostTestHooks;
#endif

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    namespace packet { class HOST_SW_API Voice; }
    namespace packet { class HOST_SW_API Data; }
    namespace packet { class HOST_SW_API Trunk; }
    class HOST_SW_API UnitCallControl;
    class HOST_SW_API GroupCallControl;
    class HOST_SW_API SuppDataControl;
    class HOST_SW_API RoamingUnitControl;
    class HOST_SW_API RoamingGroupControl;
    namespace lookups { class HOST_SW_API P25AffiliationLookup; }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief This class implements core controller logic for handling P25.
     * @ingroup host_p25
     */
    class HOST_SW_API Control {
    public:
        /**
         * @brief Initializes a new instance of the Control class.
         * @param authoritative Flag indicating whether or not the DVM is grant authoritative.
         * @param nac P25 Network Access Code.
         * @param callHang Amount of hangtime for a P25 call.
         * @param queueSize Modem frame buffer queue size (bytes).
         * @param modem Instance of the Modem class.
         * @param network Instance of the BaseNetwork class.
         * @param timeout Transmit timeout.
         * @param tgHang Amount of time to hang on the last talkgroup mode from RF.
         * @param duplex Flag indicating full-duplex operation.
         * @param chLookup Instance of the ChannelLookup class.
         * @param ridLookup Instance of the RadioIdLookup class.
         * @param ridAliasLookup Instance of the RadioAliasLookup class.
         * @param tidLookup Instance of the TalkgroupRulesLookup class.
         * @param idenTable Instance of the IdenTableLookup class.
         * @param rssi Instance of the RSSIInterpolator class.
         * @param dumpPDUData Flag indicating whether PDU data is dumped to the log.
         * @param repeatPDU Flag indicating whether incoming PDUs will be repeated automatically.
         * @param dumpTSBKData Flag indicating whether TSBK data is dumped to the log.
         * @param debug Flag indicating whether P25 debug is enabled.
         * @param verbose Flag indicating whether P25 verbose logging is enabled.
         */
        Control(bool authoritative, uint32_t nac, uint32_t callHang, uint32_t queueSize, modem::Modem* modem, network::Network* network,
            uint32_t timeout, uint32_t tgHang, bool duplex, ::lookups::ChannelLookup* chLookup, ::lookups::RadioIdLookup* ridLookup,
            ::lookups::RadioAliasLookup* ridAliasLookup,
            ::lookups::TalkgroupRulesLookup* tidLookup, ::lookups::IdenTableLookup* idenTable, ::lookups::RSSIInterpolator* rssiMapper,
            bool dumpPDUData, bool repeatPDU, bool dumpTSBKData, bool debug, bool verbose);
        /**
         * @brief Finalizes a instance of the Control class.
         */
        ~Control();

        /**
         * @brief Clears the P25 roaming callback this controller installed and drops its network pointer.
         *  Host deletes the network at shutdown while this controller lives until ~Host; call this
         *  before the network is destroyed so no callback or pointer into it outlives it.
         */
        void detachNetwork();

        /**
         * @brief Resets the data states for the RF interface.
         */
        void reset();

        /**
         * @brief Helper to set P25 configuration options.
         * @param conf Instance of the yaml::Node class.
         * @param cwCallsign CW callsign of this host.
         * @param controlChData Control Channel data.
         * @param pSuperGroup 
         * @param netId P25 Network ID.
         * @param sysId P25 System ID.
         * @param rfssId P25 RFSS ID.
         * @param siteId P25 Site ID.
         * @param channelId Channel ID.
         * @param channelNo Channel Number.
         * @param printOptions Flag indicating whether or not options should be printed to log.
         */
        void setOptions(yaml::Node& conf, const std::string cwCallsign, const ::lookups::VoiceChData controlChData,
            uint32_t netId, uint32_t sysId, uint8_t rfssId, uint8_t siteId, uint8_t channelId, uint32_t channelNo, bool printOptions);

        /** @name CC Control */
        /**
         * @brief Gets a flag indicating whether the control channel is running.
         * @returns bool Flag indicating whether the control channel is running.
         */
        bool getCCRunning() const { return m_ccRunning; }
        /**
         * @brief Sets a flag indicating whether the control channel is running.
         * @param ccRunning Flag indicating whether the control channel is running.
         */
        void setCCRunning(bool ccRunning) { m_ccPrevRunning = m_ccRunning; m_ccRunning = ccRunning; }
        /**
         * @brief Gets a flag indicating whether the control channel is running.
         * @returns bool Flag indicating whether the control channel is running.
         */
        bool getCCHalted() const { return m_ccHalted; }
        /**
         * @brief Sets a flag indicating whether the control channel is halted.
         * @param ccHalted Flag indicating whether the control channel is halted.
         */
        void setCCHalted(bool ccHalted) { m_ccHalted = ccHalted; }
        /** @} */

        /** @name Frame Processing */
        /**
         * @brief Process a data frame from the RF interface.
         * @param data Buffer containing data frame.
         * @param len Length of data frame.
         * @returns bool True, if frame was successfully processed, otherwise false.
         */
        bool processFrame(uint8_t* data, uint32_t len);
        /**
         * @brief Get the frame data length for the next frame in the data ring buffer.
         * @returns uint32_t Length of frame data retrieved.
         */
        uint32_t peekFrameLength();
        /**
         * @brief Helper to determine whether or not the internal frame queue is full.
         * @returns bool True if frame queue is full, otherwise false.
         */
        bool isQueueFull();
        /**
         * @brief Get frame data from data ring buffer.
         * @param[out] data Buffer to store frame data.
         * @param[out] imm Flag indicating whether the frame is immediate.
         * @returns uint32_t Length of frame data retrieved.
         */
        uint32_t getFrame(uint8_t* data, bool* imm = nullptr);
        /** @} */

        /**
         * @brief Helper to write end of voice call frame data.
         * @returns bool True, if end of voice call was written, otherwise false.
         */
        bool writeRF_VoiceEnd();

        /** @name Data Clocking */
        /**
         * @brief Updates the processor.
         */
        void clock();
        /**
         * @brief Updates the adj. site tables and affiliations.
         * @param ms Number of milliseconds.
         */
        void clockSiteData(uint32_t ms);
        /** @} */

        /**
         * @brief Permits a TGID on a non-authoritative host.
         * @param dstId Destination ID.
         * @param dataPermit Flag indicating this permit is for data.
         * @param telInt Flag indicating this permit is for a telephone interconnect call to the unit in dstId.
         */
        void permittedTG(uint32_t dstId, bool dataPermit = false, bool telInt = false,
            uint32_t srcId = 0U, bool unitToUnit = false);
        /**
         * @brief Records the roaming SU that is the source of the permitted call on a non-authoritative host.
         *  The control channel owns the WUID table; a voice channel learns the one mapping it needs with the permit.
         * @param wuid Working Unit ID the roaming SU uses on air (0 when the source is not a roaming SU registered at this site).
         * @param suid Home identity of the roaming SU.
         * @param poolStart First WUID of the site's roaming pool (0 when the site has none).
         * @param poolEnd Last WUID of the site's roaming pool.
         */
        void permittedRoamingSource(uint32_t wuid, const network::roaming::SUID& suid, uint32_t poolStart, uint32_t poolEnd);
        /**
         * @brief Finds the home identity of a roaming SU transmitting at this site.
         * @param wuid On-air source address.
         * @param[out] suid Home identity of the roaming SU.
         * @returns bool True if the address is the WUID of a roaming SU known here; otherwise, false.
         */
        bool roamingSource(uint32_t wuid, network::roaming::SUID& suid) const;
        /**
         * @brief Tests whether an on-air address lies in the site's roaming WUID pool.
         * @param wuid On-air address.
         * @returns bool True if the address is a pool WUID; otherwise, false.
         */
        bool isRoamingWuid(uint32_t wuid) const;
        /**
         * @brief Tests whether an on-air address lies in a roaming WUID range of the system the FNE reported at the
         *  current login (ROAM_HOST_WUID_RANGES): a pool another site or the FNE assigns from.
         * @param wuid On-air address.
         * @returns bool True if the address lies in such a range; false for any other address, or when the FNE reported
         *  none at the current login.
         */
        bool isFneRoamingRangeWuid(uint32_t wuid) const;
        /**
         * @brief Converts the home identity of a network source to the source address this site shows on air.
         * @param suid Home identity from the network.
         * @returns uint32_t WUID of the roaming SU when it is registered here; otherwise 0, because a foreign
         *  Unit ID is never placed in an on-air address field.
         */
        uint32_t networkSourceToAir(const network::roaming::SUID& suid) const;
        /**
         * @brief Tests traffic identities against the current voice-channel permit.
         * @param srcId Source radio ID.
         * @param dstId Destination ID.
         * @param group Flag indicating group traffic.
         * @returns bool True when the traffic matches the active permit.
         */
        bool isPermitted(uint32_t srcId, uint32_t dstId, bool group) const;
        /**
         * @brief Determines whether this control channel currently owns grant decisions.
         * @return True for configured authority or disconnected-network fallback.
         */
        bool isGrantAuthoritative() const;
        /**
         * @brief Grants a TGID on a non-authoritative host.
         * @param srcId Source Radio ID.
         * @param dstId Destination ID.
         * @param grp Flag indicating group grant.
         */
        void grantTG(uint32_t srcId, uint32_t dstId, bool grp);
        /** @} */

        /**
         * @brief Writes a call alert from this system's FNE to a unit at this site, as an operator command. An own
         *  unit at its home takes the abbreviated format as before; a roaming SU holding a WUID here takes the
         *  extended format, which names it by its home identity and the source by this system's identity.
         * @param dstId Address of the unit at this site: its Unit ID, or a roaming SU's WUID.
         */
        void writeRF_OperatorCallAlert(uint32_t dstId);
        /**
         * @brief Writes an extended function command from this system's FNE to a unit at this site, as an operator
         *  command. An own unit at its home takes the abbreviated format as before; a roaming SU holding a WUID here
         *  takes the extended format for radio check. A roamer's inhibit and uninhibit are sent to the roamer's home
         *  as supplementary data from this system's General FNE address and reach the roamer as the home's delivery
         *  to this site; nothing is aired for them here on its own. No other extended function is sent to a roaming
         *  SU.
         * @param func Extended Function Operation.
         * @param arg Function Argument (the Source ID for radio check, inhibit and uninhibit; a roamer's inhibit and
         *  uninhibit always name this system's General FNE address).
         * @param dstId Address of the unit at this site: its Unit ID, or a roaming SU's WUID.
         * @returns bool True if the command was written, or a roamer's inhibit or uninhibit was sent to its home; false
         *  if the function is not sent to a roaming SU, or a roamer's inhibit or uninhibit could not be sent (no
         *  roaming with the FNE, or no FNE link).
         */
        bool writeRF_OperatorExtFunc(uint32_t func, uint32_t arg, uint32_t dstId);

        /**
         * @brief Gets instance of the NID class.
         * @returns NID Instance of the NID class.
         */
        NID nid() { return m_nid; }
        /**
         * @brief Gets instance of the ControlSignaling class.
         * @returns ControlSignaling* Instance of the ControlSignaling class.
         */
        packet::ControlSignaling* control() { return m_control; }
        /**
         * @brief Gets instance of the P25AffiliationLookup class.
         * @returns P25AffiliationLookup Instance of the P25AffiliationLookup class.
         */
        lookups::P25AffiliationLookup* affiliations() { return m_affiliations; }

        /**
         * @brief Returns the current operating RF state of the P25 controller.
         * @returns RPT_RF_STATE 
         */
        RPT_RF_STATE getRFState() const { return m_rfState; }
        /**
         * @brief Clears the current operating RF state back to idle.
         */
        void clearRFReject();

        /**
         * @brief Flag indicating whether the processor or is busy or not.
         * @returns bool True, if processor is busy, otherwise false.
         */
        bool isBusy() const;

        /**
         * @brief Flag indicating whether debug is enabled or not.
         * @returns bool True, if debugging is enabled, otherwise false.
         */
        bool getDebug() const { return m_debug; };
        /**
         * @brief Flag indicating whether verbosity is enabled or not.
         * @returns bool True, if verbose logging is enabled, otherwise false.
         */
        bool getVerbose() const { return m_verbose; };
        /**
         * @brief Helper to change the debug and verbose state.
         * @param debug Flag indicating whether debug is enabled or not.
         * @param verbose Flag indicating whether verbosity is enabled or not.
         */
        void setDebugVerbose(bool debug, bool verbose);

        /**
         * @brief Helper to get the last transmitted destination ID.
         * @returns uint32_t Last transmitted Destination ID.
         */
        uint32_t getLastDstId() const;
        /**
         * @brief Helper to get the last transmitted source ID.
         * @returns uint32_t Last transmitted source radio ID.
         */
        uint32_t getLastSrcId() const;

    private:
        friend class packet::Voice;
#if defined(CATCH2_TEST_COMPILATION)
        friend class ::HostTestHooks;
#endif
        packet::Voice* m_voice;
        friend class packet::Data;
        packet::Data* m_data;
        friend class packet::ControlSignaling;
        friend class UnitCallControl;
        friend class GroupCallControl;
        friend class SuppDataControl;
        friend class RoamingUnitControl;
        friend class RoamingGroupControl;
        packet::ControlSignaling* m_control;
        friend class lookups::P25AffiliationLookup;

        bool m_authoritative;

        uint32_t m_nac;
        uint32_t m_txNAC;
        uint32_t m_timeout;

        modem::Modem* m_modem;
        bool m_isModemDFSI;
        network::Network* m_network;

        bool m_ignorePDUCRC;

        bool m_inhibitUnauth;
        bool m_legacyGroupGrnt;
        bool m_legacyGroupReg;

        bool m_duplex;
        bool m_enableControl;
        bool m_dedicatedControl;
        bool m_voiceOnControl;
        bool m_controlOnly;
        bool m_ackTSBKRequests;
        bool m_allowRoaming;
        std::vector<uint32_t> m_roamingSysIds;
        bool m_roamingAllowUnverified;
        std::unordered_map<uint64_t, uint32_t> m_roamingGroupMap;
        bool m_roamingStrictGroups;
        bool m_allowRFGrantTGSteering;
        bool m_disableNetworkHDU;
        bool m_hideRemoteGrantLog;
        bool m_allowExplicitSourceId;
        bool m_convNetGrantDemand;
        bool m_sndcpSupport;
        bool m_ignoreAffiliationCheck;
        bool m_demandUnitRegForRefusedAff;
        bool m_dfsiFDX;
        bool m_forceAllowTG0;
        bool m_immediateCallTerm;
        bool m_explicitTDUGrantRelease;
        bool m_disableDenyResponse;

        uint32_t m_defaultNetIdleTalkgroup;

        ::lookups::IdenTableLookup* m_idenTable;
        ::lookups::RadioIdLookup* m_ridLookup;
        ::lookups::RadioAliasLookup* m_ridAliasLookup;
        ::lookups::TalkgroupRulesLookup* m_tidLookup;
        lookups::P25AffiliationLookup* m_affiliations;
        lookups::P25WuidLookup* m_wuidLookup;
        RoamingClient* m_roamingClient;
        RoamingGroupClient* m_roamingGroupClient;
        UnitCallControl* m_unitCall;                    //!< Unit-to-unit call control (owned; created with m_control).
        GroupCallControl* m_groupCall;                  //!< Grant control for groups homed in other systems (owned).
        SuppDataControl* m_suppData;                    //!< Supplementary data service control (owned).
        RoamingUnitControl* m_roamingUnit;              //!< Roaming SU service policy, registration and release control (owned).
        RoamingGroupControl* m_roamingGroup;            //!< Group mobility control for groups homed in other systems (owned).
        ::lookups::VoiceChData m_controlChData;

        ::lookups::IdenTable m_idenEntry;

        std::vector<uint32_t> m_activeTG;

        RingBuffer<uint8_t> m_txImmQueue;
        RingBuffer<uint8_t> m_txQueue;
        static std::mutex s_queueLock;

        RPT_RF_STATE m_rfState;
        uint32_t m_rfLastDstId;
        uint32_t m_rfLastSrcId;
        RPT_NET_STATE m_netState;
        uint32_t m_netLastDstId;
        uint32_t m_netLastSrcId;
        bool m_netRejectedU2UStream;

        /**
         * @brief Copy of the voice-channel permit, taken or stored as one unit under m_permitLock. The permit handler
         *  runs on the RPC thread while the RF frame thread and the main loop read the permit, so a reader works on a
         *  copy and never pairs part of one permit with part of another.
         * @ingroup host_p25
         */
        struct PermitRecord {
            uint32_t dstId = 0U;                        //!< Permitted destination ID (m_permittedDstId; 0 when none).
            uint32_t srcId = 0U;                        //!< Source of a permitted unit-to-unit call (m_permittedSrcId).
            bool unitToUnit = false;                    //!< Flag indicating a unit-to-unit permit (m_permittedU2U).
            bool telInt = false;                        //!< Flag indicating a telephone interconnect permit (m_permittedTelInt).
            uint32_t roamWuid = 0U;                     //!< WUID of the roaming source of the call (m_permittedRoamWuid; 0 when none).
            network::roaming::SUID roamSuid;            //!< Home identity of the roaming source (m_permittedRoamSuid).
            UnitParty srcParty;                         //!< Source party of a unit-to-unit permit (m_permittedSrcParty).
            UnitParty dstParty;                         //!< Destination party of a unit-to-unit permit (m_permittedDstParty).
            network::roaming::SGID group;               //!< Home identity of a permitted group of another system (m_permittedGroup).
            uint32_t poolStart = 0U;                    //!< First WUID of the site's roaming pool (m_roamPoolHintStart; 0 when none).
            uint32_t poolEnd = 0U;                      //!< Last WUID of the site's roaming pool (m_roamPoolHintEnd).
        };

        uint32_t m_permittedDstId;
        uint32_t m_permittedSrcId;
        bool m_permittedU2U;
        bool m_permittedTelInt;
        uint32_t m_permittedRoamWuid;
        network::roaming::SUID m_permittedRoamSuid;
        UnitParty m_permittedSrcParty;
        UnitParty m_permittedDstParty;
        network::roaming::SGID m_permittedGroup;
        uint32_t m_roamPoolHintStart;
        uint32_t m_roamPoolHintEnd;
        // Guards the permit fields above as one unit; a leaf lock held only to copy them, never while calling out,
        //  so it may be taken under any call control mutex. The pre-existing readers of m_permittedDstId,
        //  m_permittedSrcId, m_permittedU2U and m_permittedTelInt still read them without it.
        mutable std::mutex m_permitLock;

        bool m_netSourceRoaming;
        network::roaming::SUID m_netSourceSuid;
        bool m_netDstRoaming;
        network::roaming::SUID m_netDstSuid;
        bool m_netDstGroup;
        network::roaming::SGID m_netDstGroupSgid;

        bool m_tailOnIdle;
        bool m_ccRunning;
        bool m_ccPrevRunning;
        bool m_ccHalted;

        Timer m_rfTimeoutTimer;
        Timer m_rfTGHang;
        Timer m_rfLossWatchdog;
        Timer m_netTimeoutTimer;
        Timer m_netTGHang;
        Timer m_networkWatchdog;

        Timer m_adjSiteUpdate;
        Timer m_activeTGUpdate;

        Timer m_ccPacketInterval;
        Timer m_dataChKeepAlive;
        Timer m_dataChPermitHold;

        uint32_t m_rfCallTermSrcId;
        uint32_t m_rfCallTermDstId;
        network::roaming::SUID m_rfCallTermSrcSuid;
        bool m_rfCallTermSrcRoaming;
        bool m_rfCallTermSrcUnnamed;
        bool m_rfCallTermForeignGroup;              //!< Flag indicating the finished call was on a group homed in another system.
        UnitNaming m_rfCallTermGroupNaming;         //!< Network naming of the talker and group of such a call, captured when it ended.
        Timer m_rfVoiceCallTermTimeout;

        StopWatch m_interval;

        uint32_t m_hangCount;
        uint32_t m_tduPreambleCount;

        uint8_t m_frameLossCnt;
        uint8_t m_frameLossThreshold;

        uint8_t m_ccFrameCnt;
        uint8_t m_ccSeq;

        std::mt19937 m_random;

        /**
         * @brief Struct to hold LLA data for a given Radio ID for FNE KMM LLA responses.
         */
        struct LLAParams {
            uint8_t* k;
            uint8_t* rs;
            uint8_t* crs;
            uint8_t* ks;
        };
        std::unordered_map<uint32_t, LLAParams*> m_llaRID;

        NID m_nid;

        SiteData m_siteData;

        ::lookups::RSSIInterpolator* m_rssiMapper;
        uint8_t m_rssi;
        uint8_t m_maxRSSI;
        uint8_t m_minRSSI;
        uint32_t m_aveRSSI;
        uint32_t m_rssiCount;

        bool m_rfTimeout;
        bool m_netTimeout;

        static std::mutex s_activeTGLock;
        bool m_ccNotifyActiveTG;

        bool m_disableAdjSiteBroadcast;

        bool m_notifyCC;

        bool m_ignorePktAdmission;
        bool m_ccDebug;
        bool m_verbose;
        bool m_debug;

        /**
         * @brief Add data frame to the data ring buffer.
         * @param data Frame data to add to Tx queue.
         * @param length Length of data to add.
         * @param net Flag indicating whether the data came from the network or not
         * @param imm Flag indicating whether or not the data is priority and is added to the immediate queue.
         */
        bool addFrame(const uint8_t* data, uint32_t length, bool net = false, bool imm = false);

        /**
         * @brief Process a data frames from the network.
         */
        void processNetwork();
        /**
         * @brief Updates the roaming clients and the unit call, group call and supplementary data controls.
         * @param ms Number of milliseconds since the last clock.
         */
        void clockRoaming(uint32_t ms);
        /**
         * @brief Helper to process loss of frame stream from modem.
         * @param type Type of RF frame loss.
         */
        void processFrameLoss(RPT_RF_LOSS_TYPE type);
        /**
         * @brief Helper to keep the outbound keyed on an idle, SNDCP-permitted data channel.
         * @param ms Elapsed time in milliseconds since the last clock.
         */
        void handleDataChannelKeepAlive(uint32_t ms);
        /**
         * @brief Helper to process an In-Call Control message.
         * @param command In-Call Control Command.
         * @param dstId Destination ID.
         */
        void processInCallCtrl(network::NET_ICC::ENUM command, uint32_t dstId);

        /**
         * @brief Helper to release a grant the network made, naming its source as the network granted it.
         *  A roaming source of a group grant is named by its home identity; a pool WUID with no known identity is
         *  never sent.
         * @param srcId On-air source address of the grant.
         * @param dstId Destination address of the grant.
         * @param slot Slot number, or zero when not applicable.
         * @param unitToUnit Flag indicating an individual-call grant.
         */
        void writeNetworkGrantRelease(uint32_t srcId, uint32_t dstId, uint8_t slot, bool unitToUnit);
        /**
         * @brief Helper to send a REST API request to the CC to release a channel grant at the end of a call.
         * @param dstId Destination ID.
         */
        void notifyCC_ReleaseGrant(uint32_t dstId);
        /**
         * @brief Helper to send a REST API request to the CC to "touch" a channel grant to refresh grant timers.
         * @param dstId Destination ID.
         */
        void notifyCC_TouchGrant(uint32_t dstId);
        /**
         * @brief Helper to name the grant the control channel holds for this voice channel's call, for a touch or
         *  release. The control channel keys the grant of a unit-to-unit call with a party that is not an own unit
         *  named by its address by the permit's destination, which the voice's destination address need not be (a
         *  party with no address at this site is addressed as 0); such a permit's destination is used for an
         *  address naming either party. Any other address is the grant's key as before.
         * @param dstId Destination address of the voice.
         * @returns uint32_t Destination ID the control channel holds the grant under.
         */
        uint32_t voiceChannelGrantKey(uint32_t dstId) const;

        /**
         * @brief Helper to write control channel frame data.
         * @returns bool True, if control data is written, otherwise false.
         */
        bool writeRF_ControlData();
        /**
         * @brief Helper to write end of control channel frame data.
         * @returns bool True, if end of control channel is written, otherwise false.
         */
        bool writeRF_ControlEnd();

        /**
         * @brief Helper to write data nulls.
         */
        void writeRF_Nulls();
        /**
         * @brief Helper to write TDU preamble packet burst.
         * @param preambleCount Number of preamble TDUs to transmit.
         * @param force Force transmitting preamble TDUs.
         */
        void writeRF_Preamble(uint32_t preambleCount = 0, bool force = false);
        /**
         * @brief Helper to write a P25 TDU packet.
         * @param noNetwork Flag indicating this TDU shouldn't be written to the network.
         * @param imm Flag indicating the TDU should be written to the immediate queue.
         */
        void writeRF_TDU(bool noNetwork, bool imm = false);
        /**
         * @brief Arms the RF voice call termination timer for a finished call.
         *  The home identity of a roaming source, and of a group homed in another system, is captured here, so the
         *  network terminator sent when the timer runs out names them as the call's voice did even if the permit
         *  that named them was withdrawn meanwhile.
         * @param srcId On-air source address of the finished call.
         * @param dstId Destination address of the finished call.
         */
        void startCallTermination(uint32_t srcId, uint32_t dstId);

        /** @name Traffic Permit Control */
        /**
         * @brief (RPC Handler) Permits a TGID on a non-authoritative host.
         * @param req JSON request.
         * @param reply JSON response.
         */
        void RPC_permittedTG(json::object& req, json::object& reply);
        /**
         * @brief (RPC Handler) Active TGID list from the authoritative CC host.
         * @param req JSON request.
         * @param reply JSON response.
         */
        void RPC_activeTG(json::object& req, json::object& reply);
        /**
         * @brief (RPC Handler) Clear active TGID list from the authoritative CC host.
         * @param req JSON request.
         * @param reply JSON response.
         */
        void RPC_clearActiveTG(json::object& req, json::object& reply);
        /**
         * @brief (RPC Handler) Releases a granted TG.
         * @param req JSON request.
         * @param reply JSON response.
         */
        void RPC_releaseGrantTG(json::object& req, json::object& reply);
        /**
         * @brief (RPC Handler) Touches a granted TG to keep a channel grant alive.
         * @param req JSON request.
         * @param reply JSON response.
         */
        void RPC_touchGrantTG(json::object& req, json::object& reply);
        /** @} */

        /**
         * @brief Handles a voice-channel request to release or retain a completed grant.
         * @param dstId Destination-keyed grant owner reported by the voice channel.
         */
        void releaseGrantFromVoiceChannel(uint32_t dstId);
        /**
         * @brief Releases the grant a network call terminator ends. The unit-to-unit grant of a call unit call control
         *  holds is retained (touched) for the other party's reply instead, as a voice channel's release retains it.
         * @param dstId Destination ID the terminator names here.
         */
        void releaseTerminatedGrant(uint32_t dstId);

        /**
         * @brief Helper to retrieve LLA AM1 parameters for a given source ID.
         * @param srcId Source ID.
         * @param[out] rs Buffer to store generated RS parameter.
         * @param[out] crs Buffer to store generated CRS parameter.
         * @param[out] ks Buffer to store generated KS parameter.
         * @returns bool True, if LLA AM1 parameters were successfully retrieved, otherwise false
         */
        bool getLLA_AM1_Parameters(uint32_t srcId, uint8_t* rs, uint8_t* crs, uint8_t* ks);
        /**
         * @brief Helper to clear LLA AM1 parameters for a given source ID.
         * @param srcId Source ID.
         */
        void clearLLA_AM1_Parameters(uint32_t srcId);

        /**
         * @brief Helper to process a FNE KMM LLA response.
         * @param srcId Source Radio ID for the LLA response.
         * @param ki Key Item.
         * @param keyLength Length of key in bytes.
         */
        void processLLAResponse(uint32_t srcId, p25::kmm::KeyItem* ki, uint8_t keyLength);

        /**
         * @brief Configures roaming unit registration and the roaming WUID pool.
         *  Any validation error is logged and leaves roaming disabled; there is no permissive fallback.
         * @param allow Flag indicating whether SUs homed to other systems (of this or another WACN) may register.
         * @param sysIds Home systems permitted to roam here, as roamingSystemEntry() values; empty permits any other
         *  system. An entry in the WACN range BEE00 - BEEFF, or naming this site's system, is a validation error.
         * @param wuidStart First WUID of the roaming pool (inclusive).
         * @param wuidEnd Last WUID of the roaming pool (inclusive).
         * @returns bool True if the configuration was applied (including disabling roaming); false on validation error.
         */
        bool configureRoaming(bool allow, const std::vector<uint32_t>& sysIds, uint32_t wuidStart, uint32_t wuidEnd);
        /**
         * @brief Processes the roaming WUID ranges of the system the FNE reported (ROAM_HOST_WUID_RANGES), replacing those
         *  reported before. A malformed message is dropped and changes nothing.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         */
        void processFneWuidRanges(const uint8_t* data, uint32_t length);
        /**
         * @brief Parses the roaming home system list (roamingSysIds).
         *  An absent key, an empty value, or `[]` is an empty list. Each entry is a System ID (hexadecimal, at
         *  most $FFF) naming a system of this site's WACN, or `WACN.SYSID` (hexadecimal, WACN ID 1 - $FFFFF)
         *  naming a system of that WACN. Any other scalar, or any malformed entry, is rejected rather than read as
         *  an empty (permit any system) list.
         * @param node roamingSysIds configuration node.
         * @param[out] sysIds Parsed entries as roamingSystemEntry() values; empty when the key is absent.
         * @returns bool True if the key is absent or a list of well formed entries; otherwise, false.
         */
        static bool parseRoamingSysIds(yaml::Node& node, std::vector<uint32_t>& sysIds);
        /**
         * @brief Builds a roamingSysIds entry: the WACN ID in bits 31 - 12 and the System ID in bits 11 - 0.
         * @param netId WACN ID, or 0 for this site's WACN.
         * @param sysId System ID.
         * @returns uint32_t roamingSysIds entry.
         */
        static uint32_t roamingSystemEntry(uint32_t netId, uint32_t sysId);
        /**
         * @brief Checks whether a roamingSysIds entry names a system.
         * @param entry roamingSysIds entry (roamingSystemEntry()).
         * @param netId WACN ID of the system.
         * @param sysId System ID of the system.
         * @returns bool True if the entry names the system; otherwise, false.
         */
        bool roamingSystemEntryMatches(uint32_t entry, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Checks whether roamingSysIds permits an SU of a home system to register here.
         * @param netId WACN ID of the home system.
         * @param sysId System ID of the home system.
         * @returns bool True if the list is empty or names the system; otherwise, false.
         */
        bool isRoamingHomePermitted(uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Parses the map of groups homed in other systems to local talkgroups (roamingGroupMap).
         *  Each entry is `WACN.SYSID.GROUPID=TGID`: the group's home WACN ID, System ID and Group ID in
         *  hexadecimal, and the local talkgroup in decimal (1 - 65534). An absent key, an empty value, or `[]`
         *  is an empty map.
         * @param node roamingGroupMap configuration node.
         * @param[out] groupMap Parsed map, keyed by roamingGroupKey().
         * @returns bool True if the key is absent or a list of valid, unique entries; otherwise, false.
         */
        static bool parseRoamingGroupMap(yaml::Node& node, std::unordered_map<uint64_t, uint32_t>& groupMap);
        /**
         * @brief Builds the roamingGroupMap key of a group.
         * @param netId Group home WACN ID (20-bit).
         * @param sysId Group home System ID (12-bit).
         * @param groupId Group ID within its home system (16-bit).
         * @returns uint64_t Map key.
         */
        static uint64_t roamingGroupKey(uint32_t netId, uint32_t sysId, uint32_t groupId);
        /**
         * @brief Finds the working talkgroup this site assigns to a group named by its home identity.
         * @param netId Group home WACN ID.
         * @param sysId Group home System ID.
         * @param groupId Group ID within its home system.
         * @param[out] wgid Working talkgroup: the Group ID itself for a group homed in this system, otherwise
         *  the roamingGroupMap entry.
         * @returns bool True if the group is homed here or mapped (the map applies only with allowRoaming); otherwise, false.
         */
        bool resolveRoamingGroup(uint32_t netId, uint32_t sysId, uint32_t groupId, uint32_t& wgid) const;

        /**
         * @brief Fills the serving RFSS identity (this site) and reports whether the FNE link negotiated P25 roaming.
         * @param[out] serving Serving RFSS identity.
         * @returns bool True if a home system can be reached; false for a standalone host or a non-roaming link.
         */
        bool roamingContext(network::roaming::RfssIdentity& serving) const;
        /**
         * @brief Gets the ROAMING protocol version the FNE link uses, for encoding every ROAMING message this host sends.
         * @returns uint8_t Version negotiated with the FNE at login; ROAM_VERSION for a standalone host or when the
         *  network reports no implemented version.
         */
        uint8_t roamingVersion() const;
        /**
         * @brief Gets whether the FNE assigns this site's roaming WUIDs (system WUIDs negotiated at the last login).
         * @returns bool True if the FNE assigns them; otherwise, false (the site assigns from its own pool).
         */
        bool roamingSystemWuid() const;
        /**
         * @brief Gets the WUID a Serving Registration offers the FNE for a roaming SU when the FNE assigns this site's
         *  roaming WUIDs.
         * @param suid Roaming SUID.
         * @param[out] wuid WUID this site holds for the SU, otherwise the lowest free pool WUID (0 for none).
         * @returns bool True if the FNE assigns this site's roaming WUIDs; otherwise, false.
         */
        bool roamingWuidOffer(const network::roaming::SUID& suid, uint32_t& wuid) const;
        /**
         * @brief Finds the registration identity an on-air unit's group affiliation is reported to the FNE by: the
         *  home identity of a roaming SU, or this system's identity and the unit's address for any other unit.
         * @param srcId On-air unit address.
         * @param[out] suid Registration identity.
         * @returns bool True if found; false for a pool WUID no roamer holds or address 0.
         */
        bool roamingGroupIdentity(uint32_t srcId, network::roaming::SUID& suid) const;
        /**
         * @brief Applies a Home Deregistration.
         * @param suid SUID named by the home.
         * @param qualifier Roamed or Non-Roamed.
         * @returns bool True if this host held the SU; false for Not Found.
         */
        bool processRoamingHomeDereg(const network::roaming::SUID& suid, uint8_t qualifier);
        /**
         * @brief Sends U_REG_CMD to a roamer's WUID (Forced query).
         * @param suid Roaming SUID.
         * @returns bool True if the SU has a WUID here; otherwise, false.
         */
        bool processRoamingRegCmd(const network::roaming::SUID& suid);
        /**
         * @brief Sends one Radio Check to a roamer's WUID for the presence check of a Confirmed query.
         * @param suid Roaming SUID.
         * @returns bool True if the Radio Check was aired; false if the SU has no WUID here or this is not a control
         *  channel.
         */
        bool processRoamingPresenceCheck(const network::roaming::SUID& suid);
        /**
         * @brief Releases a roamer that did not answer a Forced query or the presence check of a Confirmed query.
         * @param suid Roaming SUID.
         */
        void processRoamingRelease(const network::roaming::SUID& suid);
        /**
         * @brief Converts a network SUID to the on-air target address.
         * @param suid SUID from the network.
         * @param[out] rfTarget Unit ID (own system) or WUID (roamer registered here).
         * @returns bool True if the SU can be addressed here; false (logged) if the message must be dropped.
         */
        bool resolveNetworkTarget(const network::roaming::SUID& suid, uint32_t& rfTarget) const;
        /**
         * @brief Describes the SU at an on-air address of this site as a party of a unit-addressed service.
         * @param address On-air address (own Unit ID or WUID).
         * @param[out] party Party description.
         * @returns bool True if the address names an own unit or a roaming SU known here; false for 0 or a pool
         *  address with no roaming SU behind it.
         */
        bool airUnitParty(uint32_t address, UnitParty& party) const;
        /**
         * @brief Describes the SU with a home identity as a party of a unit-addressed service.
         * @param suid Home identity; this system (or WACN ID and System ID 0) names an own unit.
         * @param[out] party Party description; the address is the SU's WUID when it is registered here and 0 when
         *  a foreign SU has no address here.
         * @returns bool True if the identity can name a party; false for an own Unit ID of 0 or inside the WUID
         *  pool, or an out-of-range foreign identity.
         */
        bool homeUnitParty(const network::roaming::SUID& suid, UnitParty& party) const;
        /**
         * @brief Describes an own unit named by its Unit ID as a party of a unit-addressed service.
         * @param unitId Unit ID of the own unit, which is also its address here.
         * @returns UnitParty Party description naming this system as the unit's home.
         */
        UnitParty ownUnitParty(uint32_t unitId) const;
        /**
         * @brief Names the talker and listener of unit-to-unit voice for a network message, as the FNE's call
         *  control names them: each by its home Unit ID, the talker flagged with its home system when it is of
         *  another system, and the listener flagged when the talker is not or both share one home system.
         * @param src Talking party.
         * @param dst Listening party.
         * @param[out] naming Network identities and message header flags.
         */
        static void unitNaming(const UnitParty& src, const UnitParty& dst, UnitNaming& naming);
        /**
         * @brief Takes a consistent copy of the voice-channel permit under the permit lock.
         * @returns PermitRecord Copy of the current permit.
         */
        PermitRecord permitRecord() const;
        /**
         * @brief Stores a complete voice-channel permit as one unit under the permit lock.
         * @param permit Permit to store.
         */
        void storePermitRecord(const PermitRecord& permit);
        /**
         * @brief Applies a permit from the control channel: builds the whole permit on a copy, lets the caller complete
         *  it, stores it as one unit and then runs the RF and data side effects with the permit lock released.
         * @param dstId Destination ID (0 to unpermit).
         * @param dataPermit Flag indicating this permit is for data.
         * @param telInt Flag indicating this permit is for a telephone interconnect call to the unit in dstId.
         * @param srcId Source ID of a unit-to-unit permit.
         * @param unitToUnit Flag indicating a unit-to-unit permit.
         * @param complete Completes the roaming part of the permit on the copy before it is stored (may be empty);
         *  it runs without the permit lock and also runs on an authoritative host, where the rest of the permit is
         *  left unchanged.
         */
        void applyPermit(uint32_t dstId, bool dataPermit, bool telInt, uint32_t srcId, bool unitToUnit,
            const std::function<void(PermitRecord&)>& complete);
        /**
         * @brief Records the roaming SU that is the source of the permitted call in a permit copy.
         * @param[in,out] permit Permit copy to complete.
         * @param wuid Working Unit ID the roaming SU uses on air (0 when the source is not a roaming SU registered at this site).
         * @param suid Home identity of the roaming SU.
         * @param poolStart First WUID of the site's roaming pool (0 when the site has none).
         * @param poolEnd Last WUID of the site's roaming pool.
         */
        void permittedRoamingSource(PermitRecord& permit, uint32_t wuid, const network::roaming::SUID& suid, uint32_t poolStart,
            uint32_t poolEnd) const;
        /**
         * @brief Records both parties of the unit-to-unit call permitted on a non-authoritative host in a permit copy.
         * @param[in,out] permit Permit copy to complete.
         * @param src Source party of the permit.
         * @param dst Destination party of the permit.
         */
        void permittedUnitParties(PermitRecord& permit, const UnitParty& src, const UnitParty& dst) const;
        /**
         * @brief Tests whether an on-air address lies in the site's roaming WUID pool, using the pool of a permit copy.
         * @param wuid On-air address.
         * @param permit Permit copy naming the pool.
         * @returns bool True if the address is a pool WUID; otherwise, false.
         */
        bool isRoamingWuid(uint32_t wuid, const PermitRecord& permit) const;
        /**
         * @brief Tests a network destination against the current voice-channel permit.
         * @param dstId Destination ID from the message header.
         * @param dstSuid Flag indicating the destination is named by its home Unit ID (NET_CTRL_DST_SUID).
         * @param srcSuid Flag indicating the source is named by its home Unit ID (NET_CTRL_SRC_SUID).
         * @param netId WACN ID from the message header.
         * @param sysId System ID from the message header.
         * @returns bool True when the destination is the permitted talkgroup, or either party of the permitted
         *  unit-to-unit call by its home Unit ID: a flagged destination with its home system, an unflagged one as an
         *  own unit, or as a unit of another system when the source of yet another system is flagged.
         */
        bool isPermittedNetworkTarget(uint32_t dstId, bool dstSuid, bool srcSuid, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Gets the control byte of a P25 network frame to act on: as received when the master this host is
         *  logged in to answered P25 roaming capable, otherwise with the home identity flags (NET_CTRL_SRC_SUID and
         *  NET_CTRL_DST_SUID) cleared, so the frame is judged as an older host judges it (the RID and TGID access
         *  checks run and the header WACN ID and System ID are not read as a home system). Every host read of those
         *  flags goes through this.
         * @param controlByte Control byte as received (message header byte 14).
         * @returns uint8_t Control byte to act on.
         */
        uint8_t networkControlByte(uint8_t controlByte) const;
        /**
         * @brief Finds the local talkgroup a group homed in another system, named by its home identity on the network,
         *  is served on at this site: the talkgroup of the voice channel permit naming the group, the talkgroup on which
         *  units here hold the group, or on a host without control (which learns no registration) the
         *  roamingGroupMap entry.
         * @param sgid Group named by its home identity.
         * @param[out] wgid Local talkgroup.
         * @returns bool True if the group is served here; false for a group of this system, an out-of-range identity
         *  or a group no unit here holds.
         */
        bool roamingGroupHeld(const network::roaming::SGID& sgid, uint32_t& wgid) const;
        /**
         * @brief Finds the group homed in another system the roamingGroupMap assigns to a local talkgroup.
         * @param wgid Local talkgroup.
         * @param[out] sgid Group homed in another system.
         * @returns bool True if allowRoaming is set and the map holds an entry for the talkgroup; otherwise, false.
         */
        bool mappedRoamingGroup(uint32_t wgid, network::roaming::SGID& sgid) const;
        /**
         * @brief Gives the group client the groups this site holds without an affiliated unit: on a host with
         *  allowRoaming and neither a control channel nor a control channel to take permits from (conventional, DVRS),
         *  every roamingGroupMap group, so the FNE registers it and carries its inbound voice here; otherwise none.
         */
        void updateRoamingGroupInterest();
        /**
         * @brief Finds the group homed in another system that group voice from RF on a local talkgroup belongs to:
         *  the voice channel permit's group, a grant group call control made for the group, the talker's accepted
         *  affiliation to the group, or the roamingGroupMap entry of the talkgroup.
         * @param srcId On-air source address.
         * @param dstId Local talkgroup.
         * @param[out] sgid Group homed in another system.
         * @returns bool True if the talkgroup serves a group homed in another system; otherwise, false.
         */
        bool foreignGroupOf(uint32_t srcId, uint32_t dstId, network::roaming::SGID& sgid) const;
        /**
         * @brief Names group voice from RF for the network, as the FNE's group call control names it: a group homed in
         *  another system by its Group ID with its home system (NET_CTRL_DST_SUID), the talker by its home Unit ID
         *  flagged when it is a roaming SU of that system, and by its Unit ID when it is an own unit. A roaming SU of a
         *  third system is source 0 unflagged, named in full in the talker SUID field, when the master carries it.
         * @param srcId On-air source address.
         * @param dstId Local talkgroup.
         * @param[out] naming Network identities and message header flags; untouched for a group of this system.
         * @param[out] foreign Flag indicating the talkgroup serves a group homed in another system.
         * @returns bool True if the voice can be sent to the network; false for a talker of a third system the master
         *  cannot be told of, or a pool WUID without a roaming SU, on a group homed in another system.
         */
        bool rfGroupVoiceNaming(uint32_t srcId, uint32_t dstId, UnitNaming& naming, bool& foreign) const;
        /**
         * @brief Stops this host's RF talker when the network denies it in call (as an in-call traffic reject).
         * @param srcId Talker (on-air address).
         * @param dstId Talkgroup.
         */
        void rejectRFTalker(uint32_t srcId, uint32_t dstId);
        /**
         * @brief Names the parties of unit-to-unit voice from RF for the network.
         *  On a voice channel with a unit-to-unit permit the far party is the permitted party that is not
         *  transmitting, whatever the radio's link control destination holds.
         * @param srcId On-air source address.
         * @param dstId On-air destination address.
         * @param[out] naming Network identities and message header flags.
         * @returns bool True if the voice can be named for the network; otherwise, false.
         */
        bool rfUnitVoiceNaming(uint32_t srcId, uint32_t dstId, UnitNaming& naming) const;
        /**
         * @brief Tests whether unit-to-unit voice from RF that cannot be named for the network is between own units
         *  only, so it may cross the network as received.
         * @param srcId On-air source address.
         * @param dstId On-air destination address.
         * @returns bool True if neither address is a pool WUID and neither permitted party is a roaming or foreign
         *  SU; otherwise, false.
         */
        bool isPlainUnitVoice(uint32_t srcId, uint32_t dstId) const;
        /**
         * @brief Tests whether the target of unit-to-unit voice from RF is a roaming SU or a unit of another system,
         *  which is authorized by its home system rather than by this site's RID ACL.
         * @param srcId On-air source address.
         * @param dstId On-air destination address.
         * @returns bool True if the voice can be named for the network and its destination is a unit of another
         *  system; otherwise, false.
         */
        bool isRFForeignUnitTarget(uint32_t srcId, uint32_t dstId) const;
        /**
         * @brief Names the source of a message from RF for the network: a roaming SU by its home Unit ID with its home
         *  system (NET_CTRL_SRC_SUID); any other source as received.
         * @param[in,out] netLC Link control for the network, holding the on-air source address; rewritten in place.
         * @param[in,out] controlByte Network message control byte; NET_CTRL_SRC_SUID is added for a roaming SU.
         * @returns bool True if the message can be sent to the network; false for a pool WUID without a roaming SU,
         *  which never leaves the site.
         */
        bool rfSourceNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const;
        /**
         * @brief Names both units of unit-to-unit traffic from RF for the network, each as the network knows it.
         *  Own units the lookup cannot describe (such as address 0) are left as received.
         * @param[in,out] netLC Link control for the network, holding the on-air source and destination addresses;
         *  rewritten in place.
         * @param[in,out] controlByte Network message control byte; the naming message header flags are added.
         * @returns bool True if the traffic can be sent to the network; false if the units cannot be named and are
         *  not own units only.
         */
        bool rfUnitNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const;
        /**
         * @brief Names voice from RF for the network: a group homed in another system by its home identity, a roaming
         *  talker on a group of this system by its home identity, and unit-to-unit voice by each unit as the network
         *  knows it.
         * @param[in,out] netLC Link control for the network, a copy of the RF voice link control; rewritten in place.
         * @param[in,out] controlByte Network message control byte (0 on entry); the naming message header flags are added.
         * @param terminator Flag indicating the frame is a terminator, on which voice that is not sent is logged.
         * @param[out] talker Optional talker of a third system to name in the talker SUID field; all zero when the frame
         *  names its talker in the header.
         * @returns bool True if the voice can be sent to the network; otherwise, false.
         */
        bool rfVoiceNetworkNaming(lc::LC& netLC, uint8_t& controlByte, bool terminator, network::roaming::SUID* talker = nullptr) const;
        /**
         * @brief Names a terminator with link control from RF for the network: a private call by each unit as the
         *  network knows it, any other by its source. A terminator that names no source is left as received.
         * @param[in,out] netLC Link control for the network, holding the terminator's LCO and on-air addresses;
         *  rewritten in place.
         * @param[in,out] controlByte Network message control byte (0 on entry); the naming message header flags are added.
         * @returns bool True if the terminator can be sent to the network; otherwise, false.
         */
        bool rfTerminatorNetworkNaming(lc::LC& netLC, uint8_t& controlByte) const;
        /**
         * @brief Tests whether voice from RF may be offered to the network at all: neither the talker nor the
         *  destination of unit-to-unit voice may be a pool WUID, which never leaves the site.
         * @param srcId On-air source address.
         * @param dstId On-air destination address.
         * @param group Flag indicating group voice.
         * @returns bool True if no pool WUID is involved; otherwise, false.
         */
        bool isRFVoiceNetworkAddressable(uint32_t srcId, uint32_t dstId, bool group) const;
        /**
         * @brief Tests whether voice from RF that holds no grant may be granted only on request through roaming call
         *  control, never by a legacy self-grant: voice on a group homed in another system (whose home holds the
         *  floor), unit-to-unit voice to a roaming SU or a unit of another system, voice from a pool WUID that
         *  names no roaming SU registered here, or group voice from a roaming SU whose home does not permit it that
         *  kind of group call (u-gcall), whose request is denied.
         * @param srcId On-air source address.
         * @param dstId On-air destination address.
         * @param group Flag indicating group voice.
         * @param emergency Flag indicating the voice is an emergency call.
         * @returns bool True if the voice requires a grant from a request; otherwise, false.
         */
        bool isRFRoamingGrantRequired(uint32_t srcId, uint32_t dstId, bool group, bool emergency = false) const;
        /**
         * @brief Names a grant demand for voice from RF for the network: a group homed in another system by its home
         *  identity.
         * @param srcId On-air source address.
         * @param dstId Destination address.
         * @param group Flag indicating group voice.
         * @param[in,out] demandLC Link control of the grant demand; rewritten in place for a group homed elsewhere.
         * @param[in,out] controlByte Network message control byte; the naming message header flags are added.
         * @returns bool True if the grant demand can be sent; false for a talker that cannot be named in the header on a
         *  group homed in another system.
         */
        bool rfGrantDemandNaming(uint32_t srcId, uint32_t dstId, bool group, lc::LC& demandLC, uint8_t& controlByte) const;
        /**
         * @brief Names the source of a request from RF for the network: a roaming SU by its home identity, never by
         *  its WUID.
         * @param srcId On-air source address.
         * @param roaming Flag indicating the source is a roaming SU candidate (a pool WUID); when false the source is
         *  named as received without a lookup.
         * @returns network::roaming::SUID Home identity of a roaming SU; otherwise the address with WACN ID and
         *  System ID 0 (own system).
         */
        network::roaming::SUID rfNetworkSource(uint32_t srcId, bool roaming) const;
        /**
         * @brief Names the source of a grant release returned to the network for a network grant: the source as the
         *  network named it, a roaming source with its home system.
         * @param srcId Source as the network named it.
         * @returns network::roaming::SUID Source with its home system when the network source is roaming; otherwise
         *  with WACN ID and System ID 0 (own system).
         */
        network::roaming::SUID networkGrantSource(uint32_t srcId) const;
        /**
         * @brief Gets the source address this site shows on air for the source of the network message being
         *  processed: a roaming source, named by its home identity, by networkSourceToAir(); any other source as the
         *  message names it.
         * @param srcId Source as the network message names it.
         * @returns uint32_t Source address on air at this site.
         */
        uint32_t networkSourceAddress(uint32_t srcId) const;
        /**
         * @brief Applies the roaming rules to a trunking block from the network that names a group homed in another
         *  system or a unit by its home identity. On a group homed in another system a group voice grant answers a
         *  request of this site (GroupCallControl::processGranted()), an inbound emergency alarm is handled as one on
         *  the talkgroup the group is served on here, and nothing else is aired; a block naming a unit destination by
         *  its home identity, or a unit-to-unit block naming a roaming source, is not aired.
         * @param tsbk Trunking block from the network; an inbound emergency alarm on a group homed elsewhere is
         *  addressed to the local talkgroup in place.
         * @param control Link control of the network message, holding the local talkgroup of a group homed elsewhere.
         * @param inbound Flag indicating the block is an inbound (ISP) block.
         * @param srcId Source address this site shows on air (networkSourceAddress()).
         * @param[in,out] dstId Destination address; set to the local talkgroup for an inbound emergency alarm on a
         *  group homed elsewhere.
         * @returns bool True if the block was fully processed here and is not aired; otherwise, false.
         */
        bool processNetworkRoamingTSBK(lc::TSBK* tsbk, const lc::LC& control, bool inbound, uint32_t srcId, uint32_t& dstId);
        /**
         * @brief Tests whether the source of a network trunking block repeated on air is one this site never places
         *  on air: a roaming SU named by its home Unit ID, or on a group homed elsewhere a source of a third system,
         *  which has Unit ID 0.
         * @param srcId Source address this site shows on air (networkSourceAddress()).
         * @returns bool True if the block must not be aired; otherwise, false.
         */
        bool isUnairedNetworkSource(uint32_t srcId) const;
        /**
         * @brief Decides whether the voice-user link control of the network voice being aired is followed by the
         *  Source ID Extension, and finds the complete SUID of the talker it carries (TIA-102.AABF-D 7.3.32). The
         *  extension is required whenever the talker, or in a unit-to-unit call either party, named by its home
         *  identity is of a Home system (WACN ID or System ID) other than this site's (TIA-102.AABD-B 7.1.5, 7.3.7),
         *  whatever allowExplicitSourceId says; for any other talker allowExplicitSourceId adds it when the traffic
         *  names a System ID other than this site's.
         * @param netId WACN ID of the network voice (this site's when the network gave none).
         * @param sysId System ID of the network voice (this site's when the network gave none).
         * @param srcId Source address of the network voice as aired at this site.
         * @param unitToUnit Flag indicating the voice is a unit-to-unit call.
         * @param[out] source Complete SUID of the talker: a roaming source's home identity, never the WUID or 0 the
         *  voice-user link control shows as its source address at this site.
         * @param[out] homeElsewhere Flag indicating a party is of another Home system, so that every voice-user link
         *  control aired names the talker by the extension.
         * @returns bool True if the voice-user link control is followed by the Source ID Extension; otherwise, false.
         */
        bool networkExplicitSource(uint32_t netId, uint32_t sysId, uint32_t srcId, bool unitToUnit,
            network::roaming::SUID& source, bool& homeElsewhere) const;
        /**
         * @brief Fills the roaming fields of a group voice channel permit request. The voice channel has no WUID
         *  table, so the site's pool and the roaming source of the call are named, and a group homed in another
         *  system is named by its home identity.
         * @param[in,out] req Permit request.
         * @param srcId On-air source address of the grant.
         * @param dstId Granted talkgroup.
         */
        void fillGroupPermitRoaming(json::object& req, uint32_t srcId, uint32_t dstId) const;
        /**
         * @brief Fills the roaming fields of a unit-to-unit voice channel permit request: the site's pool, and each
         *  unit that is not an own unit named by its address (a roaming SU here by its WUID and home identity, a
         *  foreign SU elsewhere by its home identity).
         * @param[in,out] req Permit request.
         * @param grantSrc Source party of the grant.
         * @param grantDst Destination party of the grant.
         * @param swapped Flag indicating the grant is held under the source party's address (the destination has no
         *  address here), so the permit names its parties in that order: the destination party as the source.
         */
        void fillUnitPermitRoaming(json::object& req, const UnitParty& grantSrc, const UnitParty& grantDst, bool swapped) const;

        /**
         * @brief Helper to process a unit de-registration from the affiliation table.
         *  Roaming WUIDs are returned to the pool and never announced as bare IDs; a home-registered roamer is
         *  reported to its home by Serving Deregistration, and a roamer's deregistration is announced by SUID.
         * @param srcId Unit or working unit ID that was de-registered.
         * @param automatic Flag indicating timer-driven de-registration.
         */
        void processUnitDereg(uint32_t srcId, bool automatic);
    };
} // namespace p25

#endif // __P25_CONTROL_H__
