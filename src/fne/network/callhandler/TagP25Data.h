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
/**
 * @file TagP25Data.h
 * @ingroup fne_callhandler
 * @file TagP25Data.cpp
 * @ingroup fne_callhandler
 * @file TagP25Data.GroupCall.cpp
 * @ingroup fne_callhandler
 */
#if !defined(__CALLHANDLER__TAG_P25_DATA_H__)
#define __CALLHANDLER__TAG_P25_DATA_H__

#include "fne/Defines.h"
#include "common/Clock.h"
#include "common/concurrent/deque.h"
#include "common/concurrent/unordered_map.h"
#include "common/p25/P25Defines.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/data/LowSpeedData.h"
#include "common/p25/dfsi/DFSIDefines.h"
#include "common/p25/dfsi/LC.h"
#include "common/p25/lc/LC.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/TDULC.h"
#include "network/TrafficNetwork.h"
#include "network/callhandler/OrderedFrameQueue.h"
#include "network/callhandler/packetdata/P25PacketData.h"

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

#if defined(CATCH2_TEST_COMPILATION)
class FNETestHooks;
#endif

namespace network
{
    namespace callhandler
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements the P25 call handler and data networking logic.
         * @ingroup fne_callhandler
         */
        class HOST_SW_API TagP25Data {
        public:
            /**
             * @brief Initializes a new instance of the TagP25Data class.
             * @param network Instance of the TrafficNetwork class.
             * @param debug Flag indicating whether network debug is enabled.
             */
            TagP25Data(TrafficNetwork* network, bool debug);
            /**
             * @brief Finalizes a instance of the TagP25Data class.
             */
            ~TagP25Data();

            /**
             * @brief Copies and enqueues a P25 Phase 1 frame in arrival order for its stream.
             * @param data Network data buffer copied before this method returns.
             * @param len Length of data in bytes.
             * @param peerId Peer ID identifying the packet origin.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Call stream ID.
             * @param fromUpstream Flag indicating traffic is from an upstream master.
             * @returns bool True if the frame was queued, otherwise false.
             */
            bool enqueueFrame(const uint8_t* data, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq, uint32_t streamId, bool fromUpstream = false);

            /**
             * @brief Process a data frame from the network.
             * @param data Network data buffer.
             * @param len Length of data.
             * @param peerId Peer ID.
             * @param ssrc RTP Synchronization Source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param fromUpstream Flag indicating traffic is from a upstream master.
             * @returns bool True, if frame is processed, otherwise false.
             */
            bool processFrame(const uint8_t* data, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq, uint32_t streamId, bool fromUpstream = false);

            /**
             * @brief Process a grant request frame from the network.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param unitToUnit Flag indicating whether or not this grant is for unit-to-unit traffic.
             * @param serviceOptions P25 service-options octet.
             * @param peerId Peer ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param netId Home WACN ID of the party or parties named by home identity (0 when both belong to this system).
             * @param sysId Home System ID of the party or parties named by home identity (0 when both belong to this system).
             * @param roamFlags GRANT_REQ party flags (roaming::ROAM_GRANT_REQ_DST, roaming::ROAM_GRANT_REQ_SRC_OWN); zero
             *  with a home system names the source only. On a group request the destination flag names a group of the
             *  home system, whose call roaming group call control sets up.
             * @param talker Optional source named in full by the talker SUID field of the request (a unit of a third system
             *  on that group), already taken only from a host that carries the field; nullptr when the request has none.
             * @returns bool True, if the grant was processed (or, for a group of another system, the floor request was
             *  taken), otherwise false.
             */
            bool processGrantReq(uint32_t srcId, uint32_t dstId, bool unitToUnit, uint8_t serviceOptions,
                uint32_t peerId, uint16_t pktSeq, uint32_t streamId, uint32_t netId = 0U, uint32_t sysId = 0U,
                uint8_t roamFlags = 0U, const roaming::SUID* talker = nullptr);

            /**
             * @brief Helper to trigger a call takeover from a In-Call control event.
             */
            void triggerCallTakeover(uint32_t dstId);

            /**
             * @brief Helper to playback a parrot frame to the network.
             */
            void playbackParrot();
            /**
             * @brief Helper to determine if there are stored parrot frames.
             * @returns True, if there are queued parrot frames to playback, otherwise false.
             */
            bool hasParrotFrames() const { return m_parrotFramesReady && !m_parrotFrames.empty(); }

            /**
             * @brief Helper to determine if the parrot is playing back frames.
             * @returns True, if parrot playback was started, otherwise false.
             */
            bool isParrotPlayback() const { return m_parrotPlayback; }
            /**
             * @brief Helper to clear the parrot playback flag.
             */
            void clearParrotPlayback()
            {
                m_parrotPlayback = false;
                m_lastParrotPeerId = 0U;
                m_lastParrotSrcId = 0U;
                m_lastParrotDstId = 0U;
            }

            /**
             * @brief Returns the last processed peer ID for a parrot frame.
             * @return uint32_t Peer ID.
             */
            uint32_t lastParrotPeerId() const { return m_lastParrotPeerId; }
            /**
             * @brief Returns the last processed source ID for a parrot frame.
             * @return uint32_t Source ID.
             */
            uint32_t lastParrotSrcId() const { return m_lastParrotSrcId; }
            /**
             * @brief Returns the last processed destination ID for a parrot frame.
             * @return uint32_t Destination ID.
             */
            uint32_t lastParrotDstId() const { return m_lastParrotDstId; }

            /**
             * @brief Helper to write a call alert packet.
             * @param peerId Peer ID.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             */
            void write_TSDU_Call_Alrt(uint32_t peerId, uint32_t srcId, uint32_t dstId);
            /**
             * @brief Helper to write a radio monitor packet.
             * @param peerId Peer ID.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param txMult Tx Multiplier.
             */
            void write_TSDU_Radio_Mon(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t txMult);
            /**
             * @brief Helper to write a extended function packet.
             * @param peerId Peer ID.
             * @param func Extended Function Operation.
             * @param arg Function Argument.
             * @param dstId Destination Radio ID.
             */
            void write_TSDU_Ext_Func(uint32_t peerId, uint32_t func, uint32_t arg, uint32_t dstId);
            /**
             * @brief Helper to write a status query.
             * @param[in] peerId Peer ID.
             * @param[in] dstId Destination Radio ID.
             */
            void write_TSDU_Status_Query(uint32_t peerId, uint32_t dstId);
            /**
             * @brief Helper to close a received status query response.
             * @param[in] peerId Peer ID.
             * @param[in] srcId Reporting Radio ID.
             * @param[in] status Reported status value.
             */
            void write_TSDU_Status_Update(uint32_t peerId, uint32_t srcId, uint16_t status);
            /**
             * @brief Helper to write a coded message update.
             * @param[in] peerId Peer ID.
             * @param[in] dstId Destination Radio ID.
             * @param[in] message Coded message value.
             */
            void write_TSDU_Message_Update(uint32_t peerId, uint32_t dstId, uint16_t message);
            /**
             * @brief Helper to write a group affiliation query packet.
             * @param peerId Peer ID.
             * @param dstId Destination Radio ID.
             */
            void write_TSDU_Grp_Aff_Q(uint32_t peerId, uint32_t dstId);
            /**
             * @brief Helper to write a unit registration command packet.
             * @param peerId Peer ID.
             * @param dstId Destination Radio ID.
             */
            void write_TSDU_U_Reg_Cmd(uint32_t peerId, uint32_t dstId);
            /**
             * @brief Helper to tell a host that its talker may not transmit on a group under roaming group call control,
             *  by a grant denial (TDU with the grant demand and grant denial control flags) naming the group and talker. A
             *  denial on a group homed in another system also goes to the host's voice channels.
             * @param peerId Host peer ID (a control channel host).
             * @param sgid Group.
             * @param talker Talker.
             * @param reason Group home's deny reason (GroupPttDeny::E), or 0 when the denial has none; carried in the
             *  reserved message header byte 13 on a group homed in another system only.
             */
            void writeGroupFloorDenied(uint32_t peerId, const network::roaming::SGID& sgid, const network::roaming::SUID& talker,
                uint8_t reason);
            /**
             * @brief Helper to answer a host's grant request on a group homed in another system with a group voice grant.
             * @param peerId Host peer ID (a control channel host).
             * @param sgid Group homed in another system.
             * @param talker Talker.
             * @param serviceOptions Service options of the talk spurt.
             */
            void writeGroupFloorGranted(uint32_t peerId, const network::roaming::SGID& sgid, const network::roaming::SUID& talker,
                uint8_t serviceOptions);
            /**
             * @brief Helper to give this system's sites holding a group homed here the group voice grant for a talker
             *  of another system that the group home granted the floor, as processGrantReq() gives them for a grant
             *  request at one of this system's sites. Links to another system are skipped.
             * @param sgid Group homed in this system.
             * @param talker Talker.
             * @param serviceOptions Service options of the talk spurt.
             */
            void writeGroupHomeFloorGranted(const network::roaming::SGID& sgid, const network::roaming::SUID& talker,
                uint8_t serviceOptions);
            /**
             * @brief Helper to grant a grant request of one of this system's sites on a group homed here that roaming
             *  group call control held for a confirmed call: the grant is taken and every peer is given the group voice
             *  grant, as processGrantReq() does for a request granted at once.
             * @param peerId Host peer ID of the site (its control channel host).
             * @param sgid Group homed in this system.
             * @param talker Talker; a roamer is named by its home identity.
             * @param serviceOptions Service options of the request.
             */
            void writeGroupHomeRequestGranted(uint32_t peerId, const network::roaming::SGID& sgid, const network::roaming::SUID& talker,
                uint8_t serviceOptions);
            /**
             * @brief Helper to show an emergency alarm or its cancellation from another system to this FNE's own peers as
             *  the inbound emergency alarm trunking block of a local alarm: to the host peers holding the group and to
             *  every console and SysView peer, once each. A group emergency cancellation is shown to the console and
             *  SysView peers only, as a cancel service request for group voice with the emergency bit set (TIA-102.AABD-B
             *  11.3.4.1); a site does not act on it. The parties are named as group voice names them toward a site.
             * @param msg Group-addressed EMERG_ALARM, EMERG_ALARM_CANCEL or GROUP_EMERG_CANCEL request.
             * @param hostPeers Host peers holding the group here.
             */
            void writeGroupEmergency(const network::roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers);

            /**
             * @brief Gets instance of the P25PacketData class.
             * @returns P25PacketData* Instance of the P25PacketData class.
             */
            packetdata::P25PacketData* packetData() { return m_packetData; }

            /**
             * @brief Sets the debug flag.
             * @param debug Debug flag.
             */
            void setDebug(bool debug);

        private:
#if defined(CATCH2_TEST_COMPILATION)
            friend class ::FNETestHooks;
#endif
            TrafficNetwork* m_network;
            OrderedFrameQueue m_orderedFrames;

            /**
             * @brief Represents a stored parrot frame.
             */
            class ParrotFrame {
            public:
                uint8_t* buffer;
                uint32_t bufferLen;

                /**
                 * @brief RTP Packet Sequence.
                 */
                uint16_t pktSeq;
                /**
                 * @brief Call Stream ID.
                 */
                uint32_t streamId;
                /**
                 * @brief Peer ID.
                 */
                uint32_t peerId;

                /**
                 * @brief Source ID.
                 */
                uint32_t srcId;
                /**
                 * @brief Destination ID.
                 */
                uint32_t dstId;
            };
            concurrent::deque<ParrotFrame> m_parrotFrames;
            bool m_parrotFramesReady;
            bool m_parrotFirstFrame;
            bool m_parrotPlayback;
            uint32_t m_lastParrotPeerId;
            uint32_t m_lastParrotSrcId;
            uint32_t m_lastParrotDstId;

            /**
             * @brief Represents the receive status of a call.
             */
            class RxStatus {
            public:
                system_clock::hrc::hrc_t callStartTime;
                system_clock::hrc::hrc_t lastPacket;
                /**
                 * @brief Source ID.
                 */
                uint32_t srcId;
                /**
                 * @brief Destination ID.
                 */
                uint32_t dstId;
                /**
                 * @brief Call Stream ID.
                 */
                uint32_t streamId;
                /**
                 * @brief Peer ID.
                 */
                uint32_t peerId;
                /**
                 * @brief Synchronization Source.
                 */
                uint32_t ssrc;
                /**
                 * @brief Destination Peer ID.
                 */
                uint32_t dstPeerId;
                /**
                 * @brief Flag indicating this call is active with traffic currently in progress.
                 */
                bool activeCall;
                /**
                 * @brief Flag indicating the metadata for the call on the next frame will be overwritten.
                 */
                bool callTakeover;

                /**
                 * @brief Helper to reset call status.
                 */
                void reset() 
                {
                    srcId = 0U;
                    dstId = 0U;
                    streamId = 0U;
                    peerId = 0U;
                    ssrc = 0U;
                    activeCall = false;
                    callTakeover = false;
                }
            };
            // call state is keyed by destination: a talkgroup or own unit by its ID, and a unit named by its home
            //  identity by its packed SUID (always above 24 bits), so it never shares a key with an own unit
            typedef std::pair<const uint64_t, RxStatus> StatusMapPair;
            concurrent::unordered_map<uint64_t, RxStatus> m_status;
            concurrent::unordered_map<uint64_t, RxStatus> m_statusPVCall;
            concurrent::unordered_map<uint64_t, std::vector<uint32_t>> m_rejectedCallStreams;

            friend class packetdata::P25PacketData;
            packetdata::P25PacketData* m_packetData;

            bool m_debug;

            /**
             * @brief Helper to route rewrite the network data buffer.
             * @param buffer Frame buffer.
             * @param peerId Peer ID.
             * @param duid DUID.
             * @param dstId Destination ID.
             * @param outbound Flag indicating whether or not this is outbound traffic.
             */
            void routeRewrite(uint8_t* buffer, uint32_t peerId, uint8_t duid, uint32_t dstId, bool outbound = true);
            /**
             * @brief Helper to route rewrite destination ID.
             * @param peerId Peer ID.
             * @param dstId Destination ID.
             * @param outbound Flag indicating whether or not this is outbound traffic.
             * @returns bool True, if rewritten successfully, otherwise false.
             */
            bool peerRewrite(uint32_t peerId, uint32_t& dstId, bool outbound = true);

            /**
             * @brief Helper to process TSDUs being passed from a peer.
             * @param buffer Frame buffer.
             * @param peerId Peer ID.
             * @param duid DUID.
             * @returns bool True, if allowed to pass, otherwise false.
             */
            bool processTSDUFrom(uint8_t* buffer, uint32_t peerId, uint8_t duid);
            /**
             * @brief Helper to process TSDUs being passed to a peer.
             * @param buffer Frame buffer.
             * @param peerId Peer ID.
             * @param duid DUID.
             * @returns bool True, if allowed to pass, otherwise false.
             */
            bool processTSDUTo(uint8_t* buffer, uint32_t peerId, uint8_t duid);
            /**
             * @brief Helper to process TSDUs being passed to a neighbor FNE peer.
             * @param buffer Frame buffer.
             * @param srcPeerId Source Peer ID.
             * @param dstPeerID Destination Peer ID.
             * @param duid DUID.
             * @returns bool True, if allowed to pass, otherwise false.
             */
            bool processTSDUToNeighbor(uint8_t* buffer, uint32_t srcPeerId, uint32_t dstPeerId, uint8_t duid);

            /**
             * @brief Helper to determine if a peer may present traffic naming a party (source or unit destination) by
             *  its home identity. Only a site that negotiated P25 roaming, a voice channel announced by such a site, or
             *  an FNE link to another system that negotiated P25 roaming may do so, and never for a unit of this system.
             * @param peerId Peer ID.
             * @param netId Home WACN ID of the party.
             * @param sysId Home System ID of the party.
             * @param unitId Home Unit ID of the party.
             * @param fromUpstream Flag indicating traffic is from a upstream master.
             * @returns bool True, if the party is accepted from the peer, otherwise false.
             */
            bool isRoamingSourcePermitted(uint32_t peerId, uint32_t netId, uint32_t sysId, uint32_t unitId, bool fromUpstream) const;
            /**
             * @brief Helper to determine if a roaming SU is registered through this FNE behind the downstream link a
             *  message arrived on: its home accepted a Serving Registration this FNE relayed from that link. A voice
             *  channel peer is resolved to the control channel peer of its site.
             * @param peerId Peer ID the message arrived from.
             * @param netId Home WACN ID of the SU.
             * @param sysId Home System ID of the SU.
             * @param unitId Home Unit ID of the SU.
             * @returns bool True, if the SU is served behind the link, otherwise false.
             */
            bool isRoamerRegisteredBehind(uint32_t peerId, uint32_t netId, uint32_t sysId, uint32_t unitId) const;
            /**
             * @brief Helper to determine if a talker of this system named by its home identity on a message from another
             *  system's FNE link is a unit the home record says is served through that link. A talker of the link's own
             *  system, a talker of a third system and a message that names no talker by home identity need no check.
             * @param buffer P25 network message, as received.
             * @param peerId Peer ID the message arrived from.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @returns bool True, if the message may continue, otherwise false.
             */
            bool isOwnTalkerServedViaLink(const uint8_t* buffer, uint32_t peerId, bool fromUpstream) const;
            /**
             * @brief Helper to determine if a link reaches another P25 system over an FNE link that negotiated P25 roaming.
             * @param peerId Peer ID of the link.
             * @param upstream Flag indicating the link is an upstream master.
             * @param[out] netId WACN ID of the other system.
             * @param[out] sysId System ID of the other system.
             * @returns bool True, if the link reaches another system, otherwise false.
             */
            bool isForeignSystemLink(uint32_t peerId, bool upstream, uint32_t& netId, uint32_t& sysId) const;
            /**
             * @brief Helper to determine if a trunking block commands a radio under the roaming inhibit policy: radio
             *  inhibit and uninhibit (standard and Harris), radio detach, individual regroup, its cancel, selector lock
             *  and unlock, and radio unit monitor. Radio check and acknowledgements are not commands.
             * @param[in] tsbk Instance of p25::lc::TSBK (may be nullptr).
             * @returns bool True, if the block commands a radio, otherwise false.
             */
            static bool isRadioCommandTSBK(const p25::lc::TSBK* tsbk);
            /**
             * @brief Helper to determine if a trunking block commanding a radio (isRadioCommandTSBK()) is accepted from
             *  a link. From a link to another system that negotiated P25 roaming, one naming a unit of this system is
             *  accepted only when the requesting system (the source's home, or the link's system for a source that is
             *  a system address) is listed in system.p25RoamingInhibitSystems and the block arrived on the link toward
             *  it; one naming a roamer of another system is accepted only from the link toward the roamer's home. From
             *  any other link the block is accepted as before.
             * @param peerId Peer ID the block arrived from.
             * @param fromUpstream Flag indicating the block is from an upstream master.
             * @param roamingSrc Flag indicating the source is named by its home identity (after naming from the link).
             * @param roamingDst Flag indicating the destination is named by its home identity (after naming from the link).
             * @param netId Header WACN ID (home system of the party named by home identity).
             * @param sysId Header System ID (home system of the party named by home identity).
             * @param srcId Source ID.
             * @returns bool True, if the block is accepted, otherwise false.
             */
            bool isRadioCommandFromLinkAccepted(uint32_t peerId, bool fromUpstream, bool roamingSrc, bool roamingDst, uint32_t netId,
                uint32_t sysId, uint32_t srcId) const;
            /**
             * @brief Helper to name the parties of a message arriving from a link as this system sees them. An
             *  unflagged unit party is a unit of the sending system and is flagged with it unless that is this system;
             *  a party flagged with this system's identity is one of our own units and is unflagged.
             * @param[in,out] buffer P25 network message (at least 24 octets); header octets 11-12, 14 and 16-18 are
             *  rewritten.
             * @param unitDst Flag indicating the destination is a unit rather than a talkgroup or system address.
             * @param fromNetId WACN ID of the sending system.
             * @param fromSysId System ID of the sending system.
             * @returns bool True, if the parties can be named with one home system, otherwise false (buffer unchanged).
             */
            bool namePartiesFromLink(uint8_t* buffer, bool unitDst, uint32_t fromNetId, uint32_t fromSysId) const;
            /**
             * @brief Helper to name the parties of traffic leaving for another system by their home identity. When no
             *  party is named by home identity, units of this system are flagged with this system's identity;
             *  otherwise units of this system stay unflagged (units of the sending system) beside the flagged party.
             * @param[in,out] buffer P25 network message (at least 24 octets); header octets 11-12, 14 and 16-18 are
             *  rewritten for a link to another system.
             * @param peerId Peer ID of the destination link.
             * @param upstream Flag indicating the destination link is an upstream master.
             * @param unitDst Flag indicating the destination is a unit rather than a talkgroup or system address.
             * @returns bool True, if the message may cross the link, otherwise false: a unit of this system beside a
             *  unit of a third system would need two different systems at the far end.
             */
            bool namePartiesForLink(uint8_t* buffer, uint32_t peerId, bool upstream, bool unitDst) const;
            /**
             * @brief Helper to name the talker of group voice for a bridge or patch application peer, which reads every
             *  party as an ID of this system. A talker named by home identity (NET_CTRL_SRC_SUID) becomes the FNE
             *  address (WUID_FNE): the flag is cleared, the header WACN ID and System ID become this system's, and the
             *  source address of an LDU1 link control (with its RS (24,12,13) parity) follows the header. Any other
             *  message is left unchanged.
             * @param[in,out] buffer P25 network message (at least 24 octets); header octets 5-7, 11-12, 14 and 16-18
             *  and LDU1 voice frames 5 - 8 are rewritten.
             * @param len Length of the message in bytes.
             * @param duid DUID.
             * @returns bool True, if the talker was renamed, otherwise false (buffer unchanged).
             */
            bool nameTalkerForLocalPeer(uint8_t* buffer, uint32_t len, P25DEF::DUID::E duid) const;
            /**
             * @brief Helper to determine if the destination of a P25 network message is a unit. Voice and terminators
             *  use the unit-to-unit control flag; a trunking block uses its opcode.
             * @param[in] buffer P25 network message.
             * @param len Length of the message in bytes.
             * @param duid DUID.
             * @returns bool True, if the destination is a unit, otherwise false.
             */
            bool isUnitAddressed(const uint8_t* buffer, uint32_t len, P25DEF::DUID::E duid) const;
            /**
             * @brief Helper to determine if a trunking block addresses a unit as its destination.
             * @param[in] tsbk Instance of p25::lc::TSBK (may be nullptr).
             * @returns bool True, if the block is a standard unit-addressed block, otherwise false.
             */
            static bool isUnitAddressedTSBK(const p25::lc::TSBK* tsbk);
            /**
             * @brief Helper to determine if a trunking block carries a supplementary data service (call alert, message,
             *  status, radio unit monitor, extended function, emergency alarm and its cancellation, or their
             *  acknowledgements).
             * @param[in] tsbk Instance of p25::lc::TSBK (may be nullptr).
             * @returns bool True, if the block is a standard supplementary data block, otherwise false.
             */
            static bool isSuppDataTSBK(const p25::lc::TSBK* tsbk);
            /**
             * @brief Helper to determine if a destination Unit ID names a unit of this system registered in another system.
             * @param dstId Destination Unit ID.
             * @returns bool True, if this system holds a home location record for the unit, otherwise false.
             */
            bool isOwnUnitAway(uint32_t dstId) const;
            /**
             * @brief Helper to determine if a host reported a unit of this system there as affiliated to a group homed in
             *  another system (its trunking blocks then name the talkgroup the host serves that group on).
             * @param peerId Host peer ID.
             * @param unitId Unit ID of this system.
             * @returns bool True, if the host holds a group affiliation report for the unit, otherwise false.
             */
            bool isOwnUnitOnForeignGroup(uint32_t peerId, uint32_t unitId) const;
            /**
             * @brief Helper to find the next hop toward a unit named by its home identity: its SUID route, otherwise
             *  the link toward its home system.
             * @param netId Home WACN ID of the unit.
             * @param sysId Home System ID of the unit.
             * @param unitId Home Unit ID of the unit.
             * @param[out] link Next-hop link; written only on success.
             * @returns bool True, if a next hop exists, otherwise false.
             */
            bool findForeignUnitLink(uint32_t netId, uint32_t sysId, uint32_t unitId, P25RoamingLink& link) const;
            /**
             * @brief Helper to compute the call state key of a destination.
             * @param control Instance of p25::lc::LC; for a destination named by home identity its WACN ID and
             *  System ID carry the home system.
             * @param roamingDst Flag indicating the destination is a unit named by its home identity.
             * @returns uint64_t Destination ID, or the packed SUID of a destination named by its home identity.
             */
            uint64_t callKey(const p25::lc::LC& control, bool roamingDst) const;
            /**
             * @brief Helper to deliver traffic for a unit named by its home identity to its next hop only; such a
             *  destination is never flooded.
             * @param[in] buffer P25 network message.
             * @param len Length of the message in bytes.
             * @param peerId Peer ID the message arrived from.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param duid DUID.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @param callStarted Flag indicating the message started a call (for call metrics).
             * @returns bool True, if the message was delivered or needs no delivery, otherwise false.
             */
            bool routeToForeignUnit(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
                uint32_t streamId, P25DEF::DUID::E duid, bool fromUpstream, bool callStarted);
            /**
             * @brief Helper to get the link roaming call control knows a message's ingress by: a voice channel carries the
             *  calls of its site, which call control knows by the control channel host.
             * @param peerId Peer ID the message arrived from.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @returns P25RoamingLink Link.
             */
            P25RoamingLink roamingCallIngress(uint32_t peerId, bool fromUpstream) const;
            /**
             * @brief Helper to get whether a terminator without the unit-to-unit flag ends an established roaming call. A
             *  unit-to-unit TDU or TDU with link control carries no unit-to-unit flag in its header, so only the call
             *  record tells it from the terminator of a group call.
             * @param[in] buffer P25 network message, as received.
             * @param peerId Peer ID the message arrived from.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @param duid DUID.
             * @returns bool True if the message is a terminator that an established roaming call maps; otherwise, false.
             */
            bool isRoamingCallTerminator(const uint8_t* buffer, uint32_t peerId, bool fromUpstream, P25DEF::DUID::E duid) const;
            /**
             * @brief Helper to hand unit-to-unit voice to roaming call control: voice of an established roaming call goes
             *  to the call's other hop only, and voice with a party away from home that maps to no call is dropped.
             * @param[in] buffer P25 network message, as received.
             * @param len Length of the message in bytes.
             * @param peerId Peer ID the message arrived from.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @param[out] result Value processFrame returns when the frame was handled here.
             * @returns bool True, if call control handled (forwarded or dropped) the frame, otherwise false (the
             *  existing private call path applies).
             */
            bool routeRoamingCallVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
                uint32_t streamId, bool fromUpstream, bool& result);
            /**
             * @brief Helper to write a voice frame of an established roaming call to its next hop, naming the talker and
             *  listener by home identity as seen from the far end of that hop.
             * @param[in] buffer P25 network message.
             * @param len Length of the message in bytes.
             * @param peerId Peer ID the message arrived from.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param hop Next hop and parties of the call.
             * @returns bool True, if the frame was written, otherwise false.
             */
            bool writeRoamingCallVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
                uint32_t streamId, const CallVoiceHop& hop);
            /**
             * @brief Helper to hand group voice to roaming group call control. A frame of a group this FNE homes and
             *  arbitrates continues on the talkgroup path with its header naming the talker as this system sees it.
             * @param[in,out] buffer P25 network message; rewritten when the talkgroup path continues.
             * @param len Length of the message in bytes.
             * @param peerId Peer ID the message arrived from.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param streamId Stream ID.
             * @param fromUpstream Flag indicating the message arrived from an upstream master.
             * @param duid Data unit ID of the frame.
             * @param[out] result Value processFrame returns when the frame was handled here.
             * @param[out] localPath Flag indicating the talkgroup path continues for this system's own sites only.
             * @returns bool True, if group call control handled (forwarded or dropped) the frame, otherwise false.
             */
            bool routeRoamingGroupVoice(uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
                uint32_t streamId, bool fromUpstream, P25DEF::DUID::E duid, bool& result, bool& localPath);
            /**
             * @brief Helper to write a group voice frame on one hop of a roaming group call, naming the group and talker
             *  as the far end of that hop sees them.
             * @param[in] buffer P25 network message.
             * @param len Length of the message in bytes.
             * @param peerId Peer ID the message arrived from.
             * @param ssrc RTP synchronization source ID.
             * @param pktSeq RTP packet sequence.
             * @param hop Hop.
             * @param decision Group and talker of the talk spurt.
             */
            void writeRoamingGroupVoice(const uint8_t* buffer, uint32_t len, uint32_t peerId, uint32_t ssrc, uint16_t pktSeq,
                const GroupVoiceHop& hop, const GroupVoiceDecision& decision);

            /**
             * @brief Helper to determine if the peer is permitted for traffic.
             * @param peerId Peer ID.
             * @param control Instance of p25::lc::LC.
             * @param duid DUID.
             * @param streamId Stream ID.
             * @param fromUpstream Flag indicating traffic is from a upstream master.
             * @returns bool True, if permitted, otherwise false.
             */
            bool isPeerPermitted(uint32_t peerId, p25::lc::LC& control, P25DEF::DUID::E duid, uint32_t streamId, bool fromUpstream = false);
            /**
             * @brief Helper to validate the P25 call stream.
             * @param peerId Peer ID.
             * @param control Instance of p25::lc::LC.
             * @param duid DUID.
             * @param[in] tsbk Instance of p25::lc::TSBK.
             * @param frameType Frame Type.
             * @param streamId Stream ID.
             * @param roamingSrc Flag indicating the source is a roaming SU named by its home identity; its home
             *  system authorizes it, so the RID ACL of this system does not apply.
             * @param roamingDst Flag indicating the unit destination is named by its home identity (WACN ID and
             *  System ID in the LC); it is routed by its SUID and the RID ACL of this system does not apply.
             * @returns bool True, if valid, otherwise false.
             */
            bool validate(uint32_t peerId, p25::lc::LC& control, P25DEF::DUID::E duid, const p25::lc::TSBK* tsbk, uint8_t frameType, uint32_t streamId,
                bool roamingSrc = false, bool roamingDst = false);

            /**
             * @brief Helper to determine if the P25 traffic is telephone interconnect traffic.
             * @param control Instance of p25::lc::LC.
             * @param duid DUID.
             * @param[in] tsbk Instance of p25::lc::TSBK.
             * @returns bool True, if telephone interconnect traffic, otherwise false.
             */
            bool isTelIntTraffic(p25::lc::LC& control, P25DEF::DUID::E duid, const p25::lc::TSBK* tsbk);
            /**
             * @brief Helper to determine if the peer is a telephone interconnect gateway.
             * @param peerId Peer ID.
             * @returns bool True, if the peer is a telephone interconnect gateway, otherwise false.
             */
            bool isTelIntGateway(uint32_t peerId);
            /**
             * @brief Helper to determine if telephone interconnect traffic may be repeated to a peer. Traffic from a
             *  site is only repeated to gateway peers, and traffic from a gateway is only repeated to the peer the
             *  subscriber unit is registered to and its voice channel peers (or every site, if the registration is
             *  unknown).
             * @param srcPeerId Originating Peer ID.
             * @param dstPeerId Destination Peer ID.
             * @param dstConn Instance of the FNEPeerConnection for the destination peer.
             * @param dstId Subscriber unit radio ID.
             * @returns bool True, if permitted, otherwise false.
             */
            bool isTelIntPeerPermitted(uint32_t srcPeerId, uint32_t dstPeerId, const TrafficNetwork::PeerConnectionPtr& dstConn, uint32_t dstId);

            /**
             * @brief Helper to write a grant packet.
             * @param peerId Peer ID.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param serviceOptions Service Options.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param requestingPeer Flag indicating routing checks were already satisfied by the grant request.
             * @param netId Home WACN ID of the parties named by home identity (ignored when partyFlags is zero).
             * @param sysId Home System ID of the parties named by home identity (ignored when partyFlags is zero).
             * @param partyFlags NET_CTRL_SRC_SUID and NET_CTRL_DST_SUID flags naming the parties that are units of
             *  the home system; the block carries their home Unit IDs.
             * @param talker Optional talker of a third system named in the talker SUID field toward a peer that carries it
             *  (see write_TSDU()); nullptr names none.
             * @returns True, if granted, otherwise false.
             */
            bool write_TSDU_Grant(uint32_t peerId, uint32_t srcId, uint32_t dstId,
                uint8_t serviceOptions, bool grp, bool requestingPeer = false, uint32_t netId = 0U, uint32_t sysId = 0U,
                uint8_t partyFlags = 0U, const roaming::SUID* talker = nullptr);
            /**
             * @brief Helper to write a deny packet.
             * @param peerId Peer ID.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param reason Denial Reason.
             * @param service Service being denied.
             * @param group Flag indicating the destination ID is a talkgroup.
             * @param aiv 
             */
            void write_TSDU_Deny(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool group = false, bool aiv = false);
            /**
             * @brief Helper to write a queue packet.
             * @param peerId Peer ID.
             * @param srcId Source Radio ID.
             * @param dstId Destination ID.
             * @param reason Queue Reason.
             * @param service Service being denied.
             * @param grp Flag indicating the destination ID is a talkgroup.
             * @param aiv 
             */
            void write_TSDU_Queue(uint32_t peerId, uint32_t srcId, uint32_t dstId, uint8_t reason, uint8_t service, bool group = false, bool aiv = false);

            /**
             * @brief Helper to write a network TSDU.
             * @param peerId Peer ID.
             * @param tsbk Instance of p25::lc::TSBK.
             * @param netId Home WACN ID of the parties named by home identity (ignored when partyFlags is zero).
             * @param sysId Home System ID of the parties named by home identity (ignored when partyFlags is zero).
             * @param partyFlags NET_CTRL_SRC_SUID and NET_CTRL_DST_SUID flags naming the parties that are units of
             *  the home system.
             * @param inbound Flag indicating the block is an inbound request (NET_CTRL_ISP), which a host never airs.
             * @param talker Optional talker of a third system named in the talker SUID field of a block written to one
             *  peer (peerId nonzero) that carries the field; nullptr, or any other peer, leaves the packet pad zero.
             */
            void write_TSDU(uint32_t peerId, p25::lc::TSBK* tsbk, uint32_t netId = 0U, uint32_t sysId = 0U,
                uint8_t partyFlags = 0U, bool inbound = false, const roaming::SUID* talker = nullptr);
        };
    } // namespace callhandler
} // namespace network

#endif // __CALLHANDLER__TAG_P25_DATA_H__
