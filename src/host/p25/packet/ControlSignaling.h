// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2017-2026 Bryan Biedenkapp, N2PLL
 *
 */
/**
 * @file ControlSignaling.h
 * @ingroup host_p25
 * @file ControlSignaling.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_PACKET_CONTROL_SIGNALING_H__)
#define __P25_PACKET_CONTROL_SIGNALING_H__

#include "Defines.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/data/DataBlock.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/AMBT.h"
#include "common/p25/lc/TDULC.h"
#include "common/Timer.h"
#include "p25/Control.h"
#include "p25/UnitParty.h"
#include "p25/lookups/P25WuidLookup.h"

#include <cstdio>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <algorithm>

class HostTestHooks;

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    namespace packet { class HOST_SW_API Voice; }
    namespace packet { class HOST_SW_API Data; }
    class HOST_SW_API UnitCallControl;
    class HOST_SW_API GroupCallControl;
    class HOST_SW_API SuppDataControl;
    class HOST_SW_API RoamingUnitControl;
    class HOST_SW_API RoamingGroupControl;
    namespace lookups { class HOST_SW_API P25AffiliationLookup; }
    class HOST_SW_API Control;

    namespace packet
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief This class implements handling logic for P25 TSDU and TDULC packets.
         * @ingroup host_p25
         */
        class HOST_SW_API ControlSignaling {
        public:
            /** @name Frame Processing */
            /**
             * @brief Process a data frame from the RF interface.
             * @param data Buffer containing data frame.
             * @param len Length of data frame.
             * @param preDecodedTSBK Pre-decoded TSBK.
             * @returns bool True, if data frame is processed, otherwise false.
             */
            bool process(uint8_t* data, uint32_t len, std::unique_ptr<lc::TSBK> preDecodedTSBK = nullptr);
            /**
             * @brief Process a data frame from the network.
             * @param data Buffer containing data frame.
             * @param len Length of data frame.
             * @param control Link Control Data.
             * @param lsd Low Speed Data.
             * @param duid Data Unit ID.
             * @param inbound Flag indicating an inbound service packet received from RF.
             * @returns bool True, if data frame is processed, otherwise false.
             */
            bool processNetwork(uint8_t* data, uint32_t len, lc::LC& control, data::LowSpeedData& lsd,
                defines::DUID::E& duid, bool inbound = false);
            /** @} */

            /**
             * @brief Helper used to process AMBTs from PDU data.
             * @param dataHeader Instance of a PDU data header.
             * @param blocks Array of PDU data blocks.
             */
            bool processMBT(data::DataHeader& dataHeader, data::DataBlock* blocks);

            /**
             * @brief Helper to write P25 adjacent site information to the network.
             */
            void writeAdjSSNetwork();

            /** @name Externally Callable TSBK Commands */
            /**
             * @brief Helper to write a call alert packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             */
            void writeRF_TSDU_Call_Alrt(uint32_t srcId, uint32_t dstId);
            /**
             * @brief Helper to write a radio monitor packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param txMult Tx Multiplier.
             */
            void writeRF_TSDU_Radio_Mon(uint32_t srcId, uint32_t dstId, uint8_t txMult);
            /**
             * @brief Helper to write a extended function packet.
             * @param func Extended Function Operation.
             * @param arg Function Argument.
             * @param dstId Destination Radio ID.
             * @param standardMFId Flag indicating the packet always uses the standard MFID and neither reads nor resets the last RF MFID.
             */
            void writeRF_TSDU_Ext_Func(uint32_t func, uint32_t arg, uint32_t dstId, bool standardMFId = false);
            /**
             * @brief Helper to write a group affiliation query packet.
             * @param dstId Destination Radio ID.
             * @param standardMFId Flag indicating the query and its retries always use the standard MFID and the first
             *  query neither reads nor resets the last RF MFID.
             */
            void writeRF_TSDU_Grp_Aff_Q(uint32_t dstId, bool standardMFId = false);
            /**
             * @brief Helper to write a unit registration command packet.
             * @param dstId Destination Radio ID.
             * @param standardMFId Flag indicating the command always uses the standard MFID and neither reads nor resets the last RF MFID.
             */
            void writeRF_TSDU_U_Reg_Cmd(uint32_t dstId, bool standardMFId = false);
            /**
             * @brief Helper to write a emergency alarm packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             */
            void writeRF_TSDU_Emerg_Alrm(uint32_t srcId, uint32_t dstId);
            /**
             * @brief Helper to write a raw TSBK packet.
             * @param tsbk Raw TSBK buffer to write.
             */
            void writeRF_TSDU_Raw(const uint8_t* tsbk);
            /** @} */

            /**
             * @brief Helper to change the conventional fallback state.
             * @param verbose Flag indicating whether conventional fallback is enabled.
             */
            void setConvFallback(bool fallback);

            /**
             * @brief Helper to change the last MFId value.
             * @param mfId Manufacturer ID.
             */
            void setLastMFId(uint8_t mfId) { m_lastMFID = mfId; }


            /**
             * @brief Flag indicating whether P25 TSBK verbosity is enabled or not.
             * @returns bool Flag indicating whether TSBK verbosity is enabled.
             */
            bool getTSBKVerbose() const { return m_dumpTSBK; };
            /**
             * @brief Helper to change the TSBK verbose state.
             * @param verbose Flag indicating whether TSBK verbosity is enabled.
             */
            void setTSBKVerbose(bool verbose);

        protected:
            friend class ::HostTestHooks;
            friend class packet::Voice;
            friend class packet::Data;
            friend class p25::Control;
            friend class lookups::P25AffiliationLookup;
            friend class p25::UnitCallControl;
            friend class p25::GroupCallControl;
            friend class p25::SuppDataControl;
            friend class p25::RoamingUnitControl;
            friend class p25::RoamingGroupControl;

            /**
             * @brief Manufacturer identity retained for an asynchronous control transaction.
             */
            struct MFIdTransaction {
                uint32_t srcId;                //!< Transaction source RID.
                uint32_t dstId;                //!< Transaction destination RID.
                uint8_t lco;                   //!< LCO which originated the transaction.
                uint8_t mfId;                  //!< Manufacturer identity from the originating message.
                Timer lifetime;                //!< Maximum lifetime of the retained identity.

                MFIdTransaction(uint32_t src, uint32_t dst, uint8_t opcode, uint8_t manufacturer,
                    uint32_t timeoutSeconds) :
                    srcId(src),
                    dstId(dst),
                    lco(opcode),
                    mfId(manufacturer),
                    lifetime(1000U, timeoutSeconds)
                {
                    lifetime.start();
                }
            };

            /**
             * @brief Pending group-affiliation query transaction.
             * @ingroup host_p25
             */
            struct GroupAffQueryTransaction {
                uint8_t retries;                //!< Number of retransmissions already sent.
                Timer responseTimer;            //!< TACK response timer.

                /**
                 * @brief Initializes a pending group-affiliation query transaction.
                 * @param timeoutSeconds Response timeout in seconds.
                 */
                explicit GroupAffQueryTransaction(uint32_t timeoutSeconds) :
                    retries(0U),
                    responseTimer(1000U, timeoutSeconds)
                {
                    responseTimer.start();
                }
            };

            Control* m_p25;

            uint32_t m_patchSuperGroup;
            uint32_t m_announcementGroup;

            bool m_verifyAff;
            bool m_verifyReg;
            bool m_requireLLAForReg;

            uint8_t* m_rfMBF;
            uint8_t m_mbfCnt;

            uint8_t m_mbfIdenCnt;
            uint8_t m_mbfAdjSSCnt;
            uint8_t m_mbfSCCBCnt;
            uint8_t m_mbfGrpGrntCnt;

            std::unordered_map<uint8_t, SiteData> m_adjSiteTable;
            std::unordered_map<uint8_t, uint8_t> m_adjSiteUpdateCnt;

            std::unordered_map<uint16_t, SiteData> m_sccbTable;
            std::unordered_map<uint16_t, uint8_t> m_sccbUpdateCnt;

            std::unordered_map<uint32_t, ulong64_t> m_llaDemandTable;
            std::vector<uint32_t> m_llaDeferredAuthList;

            uint8_t m_lastMFID;

            bool m_noStatusAck;
            bool m_noMessageAck;
            bool m_unitToUnitAvailCheck;
            bool m_telephoneInterconnect;
            std::unordered_set<uint32_t> m_telIntGrants;
            std::unordered_map<uint32_t, GroupAffQueryTransaction> m_groupAffQueryTransactions;
            std::unordered_map<uint64_t, MFIdTransaction> m_mfIdTransactions;

            uint8_t m_convFallbackPacketDelay;
            bool m_convFallback;

            Timer m_adjSiteUpdateTimer;
            uint32_t m_adjSiteUpdateInterval;

            uint16_t m_microslotCount;

            bool m_ctrlTimeDateAnn;

            bool m_ctrlTSDUMBF;

            bool m_disableGrantSrcIdCheck;
            bool m_redundantImmediate;
            bool m_redundantGrant;

            bool m_inbound;

            bool m_dumpTSBK;

            bool m_verbose;
            bool m_debug;

            /**
             * @brief Initializes a new instance of the ControlSignaling class.
             * @param p25 Instance of the Control class.
             * @param dumpTSBKData Flag indicating whether TSBK data is dumped to the log.
             * @param debug Flag indicating whether P25 debug is enabled.
             * @param verbose Flag indicating whether P25 verbose logging is enabled.
             */
            ControlSignaling(Control* p25, bool dumpTSBKData, bool debug, bool verbose);
            /**
             * @brief Finalizes a instance of the ControlSignaling class.
             */
            virtual ~ControlSignaling();

            /**
             * @brief Updates and expires pending group-affiliation query transactions and retained MFID state.
             * @param ms Elapsed milliseconds.
             */
            void clock(uint32_t ms);

            /**
             * @brief Clears all pending group-affiliation query transactions.
             */
            void resetGroupAffQueryTransactions();

            /**
             * @brief Write data processed from RF to the network.
             * @param tsbk TSBK to write to network.
             * @param data Buffer containing encoded TSBK.
             * @param autoReset After writing TSBK to network, reset P25 network state.
             * @param inbound Flag indicating the TSBK originated on the inbound RF path.
             */
            void writeNetworkRF(lc::TSBK* tsbk, const uint8_t* data, bool autoReset, bool inbound = true);
            /**
             * @brief Write data processed from RF to the network.
             * @param tduLc TDULC to write to network.
             * @param data Buffer containing encoded TDULC.
             * @param autoReset After writing TSBK to network, reset P25 network state.
             */
            void writeNetworkRF(lc::TDULC* tduLc, const uint8_t* data, bool autoReset);

            /*
            ** Modem Frame Queuing
            */

            /**
             * @brief Helper to write a P25 TDU w/ link control packet.
             * @param lc TDULC to write to the modem.
             * @param noNetwork Flag indicating not to write the TDULC to the network.
             */
            void writeRF_TDULC(lc::TDULC* lc, bool noNetwork);
            /**
             * @brief Helper to write a network P25 TDU w/ link control packet.
             * @param lc TDULC to write to the modem.
             */
            void writeNet_TDULC(lc::TDULC* lc);

            /**
             * @brief Helper to write a immediate single-block P25 TSDU packet.
             * @param tsbk TSBK to write to the modem.
             * @param noNetwork Flag indicating not to write the TSBK to the network.
             */
            void writeRF_TSDU_SBF_Imm(lc::TSBK *tsbk, bool noNetwork) { writeRF_TSDU_SBF(tsbk, noNetwork, false, true); }
            /**
             * @brief Helper to write a single-block P25 TSDU packet.
             * @param tsbk TSBK to write to the modem.
             * @param noNetwork Flag indicating not to write the TSBK to the network.
             * @param forceSingle Force TSBK to be written as a single block TSDU and not bundled into a multiblock TSDU.
             * @param imm Flag indicating the TSBK should be written to the immediate queue.
             */
            void writeRF_TSDU_SBF(lc::TSBK* tsbk, bool noNetwork, bool forceSingle = false, bool imm = false);
            /**
             * @brief Helper to write a network single-block P25 TSDU packet.
             * @param tsbk TSBK to write to the network.
             */
            void writeNet_TSDU(lc::TSBK* tsbk);
            /**
             * @brief Helper to write a multi-block (3-block) P25 TSDU packet.
             * @param tsbk TSBK to write to the multi-block queue.
             */
            void writeRF_TSDU_MBF(lc::TSBK* tsbk);
            /**
             * @brief Helper to write a alternate multi-block PDU packet.
             * @param tsbk AMBT to write to the modem.
             * @param imm Flag indicating the AMBT should be written to the immediate queue.
             */
            void writeRF_TSDU_AMBT(lc::AMBT* ambt, bool imm = false);

            /*
            ** Control Signalling Logic
            */

            /**
             * @brief Helper to write a P25 TDU w/ link control channel release packet.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             */
            void writeRF_TDULC_ChanRelease(bool grp, uint32_t srcId, uint32_t dstId);

            /**
             * @brief Helper to write control channel packet data.
             * @param frameCnt Frame counter.
             * @param n 
             * @param adjSS Flag indicating whether or not adjacent site status should be broadcast.
             */
            void writeRF_ControlData(uint8_t frameCnt, uint8_t n, bool adjSS);

            /**
             * @brief Helper to generate the given control TSBK into the TSDU frame queue.
             * @param lco TSBK LCO to queue into the frame queue.
             */
            void queueRF_TSBK_Ctrl(uint8_t lco);

            /**
             * @brief Helper to write a grant packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param serviceOptions Service Options for the grant.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param net Flag indicating this grant is coming from network traffic.
             * @param skip Flag indicating normal grant checking is skipped.
             * @param chNo Channel Number.
             * @param telInt Flag indicating this grant is for a telephone interconnect call to the unit in dstId.
             * @param u2uConfirmedUnitId Participant whose presence was confirmed by a correlated U2U answer, or zero.
             * @param srcParty Source of a unit-to-unit grant with its home identity, or nullptr for an own unit named
             *  by srcId.
             * @param dstParty Destination of a unit-to-unit grant with its home identity, or nullptr for an own unit
             *  named by dstId. A party with address 0 (a foreign SU with no address here) is named on air by the
             *  extended grant.
             * @returns True, if granted, otherwise false.
             */
            bool writeRF_TSDU_Grant(uint32_t srcId, uint32_t dstId, uint8_t serviceOptions, bool grp, bool net = false,
                bool skip = false, uint32_t chNo = 0U, bool telInt = false, uint32_t u2uConfirmedUnitId = 0U,
                const UnitParty* srcParty = nullptr, const UnitParty* dstParty = nullptr);
            /**
             * @brief Helper to write a grant update packet.
             */
            void writeRF_TSDU_Grant_Update();
            /**
             * @brief Helper to write a SNDCP grant packet.
             * @param srcId Source Radio ID.
             * @param skip Flag indicating normal grant checking is skipped.
             * @param chNo Channel Number.
             * @param dataServiceOptions Data Service Options of the request being answered, echoed in the grant.
             * @returns True, if granted, otherwise false.
             */
            bool writeRF_TSDU_SNDCP_Grant(uint32_t srcId, bool skip = false, uint32_t chNo = 0U, uint8_t dataServiceOptions = 0U);
            /**
             * @brief Helper to write a unit to unit answer request packet.
             *  The request is aired when the called unit has an address here, in the extended form naming the calling
             *  unit by its full identity unless both units are own units named by their addresses (TIA-102.AABC-E
             *  4.2.4); only a request between two own units named by their addresses, for a call not set up
             *  by unit call control, goes to the network.
             * @param caller Calling unit.
             * @param called Called unit.
             * @param serviceOptions Service Options of the request, carried when either unit is not an own unit
             *  named by its address.
             * @param noNetwork Flag indicating the request belongs to a call set up by unit call control and must not
             *  be forwarded to the network even between two own units named by their addresses.
             */
            void writeRF_TSDU_UU_Ans_Req(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions, bool noNetwork);
            /**
             * @brief Helper to write a acknowledge packet. Without a SUID, a WUID held by a roaming SU here is
             *  acknowledged in the extended form naming the SU by its home identity, and is not sent to the network.
             * @param dstId Target Radio ID (WUID, or the SUID Unit ID when a SUID is given).
             * @param service Service being acknowledged.
             * @param extended Flag indicating this is an extended acknowledgement.
             * @param noNetwork Flag indicating the acknowledgement must not be forwarded to the network.
             * @param refreshRegistration Flag indicating the acknowledgement confirms a valid WUID transaction.
             * @param suidNetId Target SU SUID WACN ID for an extended acknowledgement; SUID_SITE_DEFAULT uses the site WACN ID.
             * @param suidSysId Target SU SUID System ID for an extended acknowledgement; SUID_SITE_DEFAULT uses the site System ID.
             */
            void writeRF_TSDU_ACK_FNE(uint32_t dstId, uint32_t service, bool extended, bool noNetwork,
                bool refreshRegistration = true, uint32_t suidNetId = defines::SUID_SITE_DEFAULT, uint32_t suidSysId = defines::SUID_SITE_DEFAULT);
            /**
             * @brief Helper to write an extended acknowledge packet to the SU holding a WUID at this site.
             *  The extended form names the SU by its SUID, so a roaming SU is named by the home identity its WUID
             *  was assigned to; any other SU is named by the site WACN ID and System ID and its WUID.
             * @param srcId WUID of the SU being acknowledged.
             * @param service Service being acknowledged.
             * @param noNetwork Flag indicating the acknowledgement must not be forwarded to the network.
             */
            void writeRF_TSDU_ACK_FNE_WUID(uint32_t srcId, uint32_t service, bool noNetwork);
            /**
             * @brief Helper to write an extended function command in the extended format, which names the system of
             *  the source whose Source ID the argument carries. The command uses the standard MFID and is not
             *  forwarded to the network.
             * @param func Extended Function Operation.
             * @param arg Function Argument (the Source ID for the radio check, inhibit and uninhibit commands).
             * @param srcNetId WACN ID of the source's home system.
             * @param srcSysId System ID of the source's home system.
             * @param dstId Target Address (the target SU's address at this site).
             */
            void writeRF_TSDU_Ext_Func_Extended(uint32_t func, uint32_t arg, uint32_t srcNetId, uint32_t srcSysId, uint32_t dstId);
            /**
             * @brief Helper to write a call alert in the extended format from a source of this system, which it names
             *  by this system's WACN ID and System ID and its address. The alert uses the standard MFID and is not
             *  forwarded to the network.
             * @param srcId Source Address and Source ID (an address of this system, such as the FNE's).
             * @param dstId Target Address (the target SU's address at this site).
             * @param dstNetId WACN ID of the target SU's home system.
             * @param dstSysId System ID of the target SU's home system.
             * @param dstUnitId Target ID (the target SU's home Unit ID).
             */
            void writeRF_TSDU_Call_Alrt_Extended(uint32_t srcId, uint32_t dstId, uint32_t dstNetId, uint32_t dstSysId, uint32_t dstUnitId);

            /**
             * @brief Emits a group-affiliation query without changing transaction state.
             * @param dstId Destination Radio ID.
             */
            void writeRF_TSDU_Grp_Aff_Q_Once(uint32_t dstId);
            /**
             * @brief Helper to write a deny packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param reason Denial Reason.
             * @param service Service being denied.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param aiv 
             * @param noNet Flag indicating the deny response must not be mirrored to the network.
             * @param standardMFId Flag indicating the deny always uses the standard MFID and does not read the last RF MFID.
             */
            void writeRF_TSDU_Deny(uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool grp = false, bool aiv = false, bool noNet = false,
                bool standardMFId = false);
            /**
             * @brief Helper to write a group affiliation response packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID (the working talkgroup at this site).
             * @param grpNetId Home WACN ID of a group homed in another system (0 for a group of this system).
             *  A group homed elsewhere is answered in the extended format, naming the group by its home identity.
             * @param grpSysId Home System ID of a group homed in another system.
             * @param groupId Group ID within the group's home system.
             * @param[in] groupProfile Group service profile of a group homed elsewhere whose registration the FNE holds
             *  (not owned); nullptr when not registered, in which case such a group is reported to the FNE and answered
             *  when the FNE gives its status.
             * @param standardMFId Flag indicating the response, and any deny it draws, always use the standard MFID and
             *  do not read the last RF MFID; set for an answer sent off the RF thread, where the last RF MFID belongs
             *  to whichever unit transmitted last.
             * @returns uint8_t Grant response code, or GRP_AFF_RSP_PENDING when the answer waits for the FNE.
             */
            uint8_t writeRF_TSDU_Grp_Aff_Rsp(uint32_t srcId, uint32_t dstId, uint32_t grpNetId = 0U, uint32_t grpSysId = 0U,
                uint32_t groupId = 0U, const network::roaming::GroupServiceProfile* groupProfile = nullptr, bool standardMFId = false);
            /**
             * @brief Helper to write an extended format group affiliation response for a group homed in another system.
             * @param srcId Source Radio ID.
             * @param dstId Working talkgroup assigned at this site (0 when the affiliation is not accepted).
             * @param grpNetId Home WACN ID of the group.
             * @param grpSysId Home System ID of the group.
             * @param groupId Group ID within the group's home system.
             * @param response Affiliation response (ResponseCode).
             * @param[in] groupProfile Group service profile of the registered group (not owned); an accepted affiliation
             *  with one announces the group's own announcement group, any other response this site's.
             */
            void writeRF_TSDU_Grp_Aff_Rsp_Ext(uint32_t srcId, uint32_t dstId, uint32_t grpNetId, uint32_t grpSysId,
                uint32_t groupId, uint8_t response, const network::roaming::GroupServiceProfile* groupProfile = nullptr);
            /**
             * @brief Helper to write a unit registration response packet.
             * @param srcId Source radio ID.
             * @param sysId System ID from the unit registration request.
             */
            void writeRF_TSDU_U_Reg_Rsp(uint32_t srcId, uint32_t sysId);
            /**
             * @brief Helper to write an extended format unit registration denial (REG_DENY, no WUID assigned) to an
             *  SU of another WACN (TIA-102.AABC-D 6.2.21.2).
             * @param suid SUID (WACN ID, System ID, Unit ID) from the unit registration request.
             */
            void writeRF_TSDU_U_Reg_Rsp_Foreign_WACN(const lookups::P25WuidLookup::SUID& suid);
            /**
             * @brief Helper to write a unit registration refusal (REG_REFUSED) to a home SU whose Unit ID lies inside
             *  the roaming WUID pool, where it would collide with roaming WUIDs.
             * @param unitId SUID Unit ID from the unit registration request.
             */
            void writeRF_TSDU_U_Reg_Rsp_Pool_Conflict(uint32_t unitId);
            /**
             * @brief Writes an abbreviated U_REG_RSP for a roaming SU (TIA-102.AABC-D 6.2.21.1).
             * @param suid Roaming SUID.
             * @param response Response code (ResponseCode::ACCEPT, FAIL or DENY).
             * @param wuid Source Address: the assigned WUID, or 0 ("No one") when none.
             * @param reason Denial reason for the log, or nullptr.
             * @param mfId Manufacturer ID; MFG_STANDARD for every answer driven by a home outcome.
             */
            void writeRF_TSDU_U_Reg_Rsp_Roaming(const lookups::P25WuidLookup::SUID& suid, uint8_t response, uint32_t wuid, const char* reason,
                uint8_t mfId);
            /**
             * @brief Helper to write a unit de-registration acknowledge packet.
             * @param srcId Source Radio ID.
             */
            void writeRF_TSDU_U_Dereg_Ack(uint32_t srcId);
            /**
             * @brief Helper to write a queue packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param reason Queue Reason.
             * @param service Service being queued.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param aiv Flag indicating the additional information field is valid.
             * @param noNet Flag indicating the queue response must not be mirrored to the network.
             */
            void writeRF_TSDU_Queue(uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool grp = false, bool aiv = false,
                bool noNet = false);
            /**
             * @brief Helper to write a location registration response packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param standardMFId Flag indicating the response, and any U_REG_CMD it draws, carry the standard MFID instead
             *  of the last RF MFID (a response written off the RF thread).
             * @returns bool True if the location registration was accepted; otherwise, false.
             */
            bool writeRF_TSDU_Loc_Reg_Rsp(uint32_t srcId, uint32_t dstId, bool grp, bool standardMFId = false);

            /**
             * @brief Helper to write a LLA demand.
             * @param srcId Source Radio ID.
             */
            void writeRF_TSDU_Auth_Dmd(uint32_t srcId);

            /**
             * @brief Helper to write a call termination packet.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             */
            bool writeNet_TSDU_Call_Term(uint32_t srcId, uint32_t dstId);

            /**
             * @brief Helper to write a network TSDU from the RF data queue.
             * @param tsbk TSBK to write to network.
             * @param data Buffer containing encoded TSBK.
             */
            void writeNet_TSDU_From_RF(lc::TSBK* tsbk, uint8_t* data);

            /**
             * @brief Helper to automatically inhibit a source ID on a denial. A roaming SU (a pool WUID, or an
             *  address this site knows as a roaming SU's) is never inhibited automatically.
             * @param srcId Source Radio ID.
             */
            void denialInhibit(uint32_t srcId);

            /**
             * @brief Produces the ordered key for retained transaction MFID state.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param lco LCO which originated the transaction.
             * @returns uint64_t Ordered 48-bit transaction key.
             */
            static uint64_t mfIdTransactionKey(uint32_t srcId, uint32_t dstId, uint8_t lco);
            /**
             * @brief Stores retained MFID state for a control transaction.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param lco LCO which originated the transaction.
             * @param mfId MFID to remember.
             * @param timeoutSeconds Timeout for the retained state.
             */
            void storeMFId(uint32_t srcId, uint32_t dstId, uint8_t lco, uint8_t mfId, uint32_t timeoutSeconds);
            /**
             * @brief Returns retained transaction MFID, or the supplied compatibility fallback.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param lco LCO which originated the transaction.
             * @param fallback Compatibility fallback MFID.
             * @returns uint8_t Retained MFID or the fallback.
             */
            uint8_t transactionMFId(uint32_t srcId, uint32_t dstId, uint8_t lco, uint8_t fallback) const;
            /**
             * @brief Tests whether retained MFID state exists for a control transaction.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param lco LCO which originated the transaction.
             * @returns bool True if retained MFID state exists, false otherwise.
             */
            bool hasMFIdTransaction(uint32_t srcId, uint32_t dstId, uint8_t lco) const;
            /**
             * @brief Clears retained MFID state for one control transaction.
             * @param srcId Source Radio ID.
             * @param dstId Destination Radio ID.
             * @param lco LCO which originated the transaction.
             */
            void clearMFId(uint32_t srcId, uint32_t dstId, uint8_t lco);
            /**
             * @brief Clears retained MFID state for an LCO, optionally limited to a subscriber.
             * @param lco LCO which originated the transactions.
             * @param subscriberId Subscriber ID to limit the clearing, or 0 for all.
             */
            void clearMFIds(uint8_t lco, uint32_t subscriberId = 0U);
        };
    } // namespace packet
} // namespace p25

#endif // __P25_PACKET_CONTROL_SIGNALING_H__
