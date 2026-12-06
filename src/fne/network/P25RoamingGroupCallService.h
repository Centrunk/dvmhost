// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Converged FNE Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingGroupCallService.h
 * @ingroup fne_network
 * @file P25RoamingGroupCallService.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_GROUP_CALL_SERVICE_H__)
#define __FNE_P25_ROAMING_GROUP_CALL_SERVICE_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "fne/network/P25RoamingService.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <tuple>
#include <utility>
#include <vector>

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

#if defined(CATCH2_TEST_COMPILATION)
class FNETestHooks;
#endif

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @brief Result of mapping a group voice frame to roaming group call control.
     * @ingroup fne_network
     */
    namespace GroupVoiceRoute {
        /** @brief Routes */
        enum E : uint8_t {
            NOT_CONTROLLED = 0U,                        //!< No group call control applies; ordinary talkgroup routing
            FORWARD = 1U,                               //!< Forward on the decision's hops (and the local path if asked)
            DROP = 2U                                   //!< Group call control owns the frame and nothing may carry it
        };
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One group voice frame as group call control sees it.
     * @ingroup fne_network
     */
    struct HOST_SW_API GroupVoiceFrame {
        P25RoamingLink ingress;                         //!< Link the frame arrived on (a voice channel host normalized to its
                                                        //!<  control channel host).
        bool ingressFne = false;                        //!< Flag indicating the far end of the ingress link is an FNE.
        uint32_t streamId = 0U;                         //!< RTP stream ID of the frame.
        roaming::SGID sgid;                             //!< Group the frame names, by its fully qualified identity.
        roaming::SUID talker;                           //!< Talker as the frame header names it (host frames only).
        uint8_t serviceOptions = 0U;                    //!< Service options of the talk spurt (ROAM_GRP_SVC_*).
        bool terminator = false;                        //!< Flag indicating the frame ends the talk spurt (TDU or TDULC).
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One link a group voice frame must be written to.
     * @ingroup fne_network
     */
    struct HOST_SW_API GroupVoiceHop {
        P25RoamingLink link;                            //!< Destination link.
        bool linkIsFne = false;                         //!< Flag indicating the far end of the link is an FNE.
        uint32_t streamId = 0U;                         //!< Stream ID to write the frame with.
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Where a group voice frame goes under group call control.
     * @ingroup fne_network
     */
    struct HOST_SW_API GroupVoiceDecision {
        bool deliverLocal = false;                      //!< Flag indicating the group home also delivers the frame to its own
                                                        //!<  sites on the ordinary talkgroup path, never across another
                                                        //!<  system's link.
        roaming::SGID sgid;                             //!< Group of the call.
        roaming::SUID talker;                           //!< Talker of the talk spurt; all zero when unknown.
        std::vector<GroupVoiceHop> hops;                //!< Links that carry the frame besides the local path.
        ActionList afterFrame;                          //!< Group call messages a terminator causes (the end of the talk
                                                        //!<  spurt toward the other segments); the caller runs them with
                                                        //!<  runActions() once the frame is written on every hop, so the
                                                        //!<  terminator reaches a link before the message that ends the
                                                        //!<  talk spurt there.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Interface through which group call control answers a host's floor request.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingGroupCallHost {
    public:
        /**
         * @brief Finalizes a instance of the P25RoamingGroupCallHost class.
         */
        virtual ~P25RoamingGroupCallHost() = default;

        /**
         * @brief Tells a host that its talker may not transmit (or must stop) on a group.
         * @param peerId Host peer ID.
         * @param sgid Group.
         * @param talker Talker.
         * @param reason Group home's deny reason (GroupPttDeny::E), or 0 when the denial has none.
         */
        virtual void groupFloorDenied(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t reason) = 0;
        /**
         * @brief Tells a host that the grant request of its talker on a group was granted.
         * @param peerId Host peer ID.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options of the talk spurt.
         */
        virtual void groupFloorGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions) = 0;
        /**
         * @brief Tells the group home's own sites that the floor of a group homed here was granted to a talker at a
         *  serving RFSS in another system, so that their control channels grant the group as for a call started at
         *  another site of this system.
         * @param sgid Group homed in this system.
         * @param talker Talker.
         * @param serviceOptions Service options of the talk spurt (ROAM_GRP_SVC_*).
         */
        virtual void groupHomeFloorGranted(const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions) = 0;
        /**
         * @brief Tells the group home that it granted a grant request of one of its own sites it had held for a confirmed
         *  call, so that the request is now granted as a grant request of a group of this system is granted at once.
         *  The default does nothing (an adapter that never holds a grant request).
         * @param peerId Host peer ID of the site (its control channel host).
         * @param sgid Group homed in this system.
         * @param talker Talker.
         * @param serviceOptions Service options of the request (ROAM_GRP_SVC_*).
         */
        virtual void groupHomeRequestGranted(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions)
        {
            (void)peerId; (void)sgid; (void)talker; (void)serviceOptions;
        }
        /**
         * @brief Gets the host peers of the group home's own sites that hold at least one affiliation to a group homed
         *  here; the sites a confirmed call waits for besides the other systems' segments. The default knows no site.
         * @param groupId Group ID of a group homed in this system.
         * @returns std::vector<uint32_t> Host peer IDs.
         */
        virtual std::vector<uint32_t> groupHomeSites(uint32_t groupId)
        {
            (void)groupId;
            return std::vector<uint32_t>();
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Runs P25 group calls for groups that cross systems, with the group home as the hub (TIA-102.BACA-B 6.6, 7).
     *  The group home keeps one call per group and one segment per registered serving RFSS, arbitrates the floor and
     *  fans the granted talk spurt out to every other segment and its own sites. A serving FNE sets up its segment,
     *  asks the group home for the floor for its hosts' talkers and delivers the announced talk spurts to its hosts that
     *  hold the group. A transit FNE relays control and the granted voice. Group voice for a group homed elsewhere
     *  travels only on established segments, identified by the stream ID a PTT message announced.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingGroupCallService {
#if defined(CATCH2_TEST_COMPILATION)
        friend class ::FNETestHooks;
#endif
    public:
        /**
         * @brief Initializes a new instance of the P25RoamingGroupCallService class.
         * @param roaming Mobility service (not owned; must outlive this service).
         * @param host Network and lookup adapter (not owned; must outlive this service).
         * @param callHost Host floor answer adapter (not owned; must outlive this service).
         */
        P25RoamingGroupCallService(P25RoamingService* roaming, P25RoamingServiceHost* host, P25RoamingGroupCallHost* callHost);
        /**
         * @brief Copy construction is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         */
        P25RoamingGroupCallService(const P25RoamingGroupCallService& other) = delete;
        /**
         * @brief Copy assignment is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         * @returns P25RoamingGroupCallService& This instance.
         */
        P25RoamingGroupCallService& operator=(const P25RoamingGroupCallService& other) = delete;

        /**
         * @brief Processes one group call message received on a link.
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @param nowMs Current time in milliseconds.
         */
        void process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs);
        /**
         * @brief Ends every segment that used a link that went down.
         * @param link Link.
         */
        void linkDown(const P25RoamingLink& link);
        /**
         * @brief Sets the time without voice or call control after which a serving or transit FNE drops a segment
         *  (system.p25RoamingCallIdleTimeout). The group home decides the call's end with Tgchhangtime (BACA 6.6.7);
         *  this timer is the other roles' safety net for a release that never arrives.
         * @param ms Idle time in milliseconds; a value below ROAM_GRP_CALL_IDLE_TIMEOUT_MS is raised to it.
         */
        void setIdleTimeout(uint32_t ms);
        /**
         * @brief Runs the timers: request repetition and timeout, setup timeout, hang time, talk spurt loss, segment
         *  idle time, late entry invitations and segment teardown when a serving RFSS deregisters or loses interest.
         * @param nowMs Current time in milliseconds.
         */
        void clock(uint64_t nowMs);
        /**
         * @brief Maps one group voice frame to group call control.
         * @param frame Frame.
         * @param nowMs Current time in milliseconds.
         * @param[out] decision Hops and local delivery for a FORWARD result; for a terminator it also holds the group
         *  call messages the caller runs after it has written the frame on every hop.
         * @returns GroupVoiceRoute::E Route.
         */
        GroupVoiceRoute::E routeVoice(const GroupVoiceFrame& frame, uint64_t nowMs, GroupVoiceDecision& decision);
        /**
         * @brief Gets whether group call control applies to a group's voice: always for a group homed elsewhere, and
         *  for a group homed here while a serving RFSS elsewhere is registered for it or a call is held.
         * @param sgid Group.
         * @returns bool True if routeVoice() must see the group's voice; otherwise, false.
         */
        bool controls(const roaming::SGID& sgid) const;
        /**
         * @brief Asks for the floor of a group homed elsewhere for a host's grant request; the answer arrives through
         *  P25RoamingGroupCallHost.
         * @param peerId Host peer ID (a control channel host).
         * @param sgid Group homed in another system.
         * @param talker Talker as the host names it.
         * @param serviceOptions Service options of the request (ROAM_GRP_SVC_*).
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the request was taken; false if it was denied at once (the host is told as well).
         */
        bool grantRequest(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions, uint64_t nowMs);
        /**
         * @brief Takes a grant request of one of the group home's own sites on a confirmed group homed here whose call
         *  has not started (BACA 6.6.1.1, 6.6.1.3.1): sets the call up, then holds the request until RF resources are
         *  sufficient or Tgchstartconfirmed expires, answering through P25RoamingGroupCallHost (groupHomeRequestGranted()
         *  or groupFloorDenied()). Any other request is left to the caller.
         * @param peerId Host peer ID of the site (its control channel host).
         * @param sgid Group homed in this system.
         * @param talker Talker by full SUID.
         * @param serviceOptions Service options of the request (ROAM_GRP_SVC_*).
         * @param nowMs Current time in milliseconds.
         * @returns bool True if group call control answers the request later (held or denied); false if the caller
         *  grants it now as before (no confirmed call to start, or RF resources sufficient at once).
         */
        bool homeGrantRequest(uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker, uint8_t serviceOptions, uint64_t nowMs);
        /**
         * @brief Gets the number of calls this FNE holds as group home.
         * @returns size_t Calls.
         */
        size_t homeCallCount() const;
        /**
         * @brief Gets the number of established segments of a call held here as group home.
         * @param sgid Group.
         * @returns size_t Established segments.
         */
        size_t homeSegmentCount(const roaming::SGID& sgid) const;
        /**
         * @brief Gets the number of segments this FNE holds as serving FNE.
         * @returns size_t Segments.
         */
        size_t servingSegmentCount() const;

    private:
        /**
         * @brief State of a segment.
         */
        enum SegmentState : uint8_t {
            SETTING_UP = 0U,                            //!< GRP_CALL_SETUP sent; no result yet.
            ESTABLISHED = 1U                            //!< Segment carries the call.
        };

        /**
         * @brief Talk spurt known at this FNE.
         * @ingroup fne_network
         */
        struct Spurt {
            roaming::SUID talker;                       //!< Talker; all zero when unknown.
            uint32_t streamId = 0U;                     //!< Stream ID the talk spurt's voice carries.
            uint8_t serviceOptions = 0U;                //!< Service options (ROAM_GRP_SVC_*).
            uint64_t lastVoiceMs = 0U;                  //!< Time of the last voice frame (or the grant) in milliseconds.
            bool voiceSeen = false;                     //!< Flag indicating a voice frame arrived since the grant.
            uint32_t voiceStreamId = 0U;                //!< RTP stream ID of a talker's host voice at one of the group home's
                                                        //!<  own sites; 0 until its first voice frame when its grant request
                                                        //!<  started the talk spurt (streamId is then allocated here).
        };

        /**
         * @brief Group home view of one segment toward a serving RFSS.
         * @ingroup fne_network
         */
        struct HomeSegment {
            roaming::RfssIdentity serving;              //!< Serving RFSS at the far end.
            P25RoamingLink link;                        //!< Link toward the serving RFSS.
            uint32_t segmentId = 0U;                    //!< Segment ID.
            uint32_t callId = 0U;                       //!< Call ID the segment's setup carried.
            roaming::RfssIdentity origin;               //!< Originating RFSS the segment's setup carried.
            uint8_t state = SETTING_UP;                 //!< State (SegmentState).
            bool invited = false;                       //!< Flag indicating the group home sent the setup.
            uint8_t setupServiceOptions = 0U;           //!< Service options of the setup (collision precedence).
            uint64_t deadlineMs = 0U;                   //!< Setup timeout (SETTING_UP) in milliseconds.
            std::vector<uint8_t> setup;                 //!< Invitation as encoded (invited segments).
            roaming::RetransmitTimer resend;            //!< Retransmission of the invitation until it is answered.
            bool confirmedCapable = false;              //!< Flag indicating the serving RFSS runs the confirmed call
                                                        //!<  procedures for the segment (negotiated link, and the confirmed
                                                        //!<  flag in its setup or result).
            bool rfAvailable = false;                   //!< RF resource state the serving RFSS last reported (c-resavail).
            bool modifySeen = false;                    //!< Flag indicating a GRP_CALL_MODIFY was applied.
            uint16_t modifySequence = 0U;               //!< Sequence number of the last GRP_CALL_MODIFY applied.
        };

        /**
         * @brief Floor request a confirmed group call holds at the group home until enough RF resources are available or
         *  Tgchstartconfirmed expires (BACA 6.6.1.3.1).
         * @ingroup fne_network
         */
        struct ConfirmWaiter {
            bool local = false;                         //!< Flag indicating the requester is at one of the group home's own
                                                        //!<  sites.
            uint32_t peerId = 0U;                       //!< Host peer of a local requester (its control channel host).
            bool grantRequest = false;                  //!< Flag indicating a local requester's grant request, rather than its
                                                        //!<  voice, started the request.
            uint64_t serving = 0U;                      //!< Packed serving RFSS identity of a remote requester.
            Spurt request;                              //!< Requested talk spurt.
        };

        /**
         * @brief Group call held at the group home.
         * @ingroup fne_network
         */
        struct HomeCall {
            roaming::SGID sgid;                         //!< Group.
            uint32_t callId = 0U;                       //!< Call ID.
            roaming::RfssIdentity origin;               //!< Originating RFSS.
            uint8_t serviceOptions = 0U;                //!< Service options of the setup or talk spurt that created the call.
            uint64_t hangDeadlineMs = 0U;               //!< Tgchhangtime expiry in milliseconds.
            std::map<uint64_t, HomeSegment> segments;   //!< Segments keyed by packed serving RFSS identity.
            std::map<uint64_t, uint64_t> retryAtMs;     //!< Packed serving RFSS identity -> earliest re-invitation time
                                                        //!<  after a failed invitation.
            bool floorBusy = false;                     //!< Flag indicating a talker holds the floor.
            Spurt floor;                                //!< Talk spurt that holds the floor.
            bool floorLocal = false;                    //!< Flag indicating the floor holder is at one of the home's sites.
            uint32_t floorPeerId = 0U;                  //!< Host peer of a local floor holder.
            uint64_t floorServing = 0U;                 //!< Packed serving RFSS identity of a remote floor holder.
            bool started = false;                       //!< Flag indicating a talk spurt of the call was granted; later
                                                        //!<  requests are arbitrated without the RF check (BACA
                                                        //!<  6.6.1.3.1(4)).
            bool confirmed = false;                     //!< Flag indicating the call runs the confirmed procedures: the group
                                                        //!<  has a g-ccsetupT and the call was not set up unconfirmed for an
                                                        //!<  emergency talk spurt (BACA-B-1 6.6.1.1, 3.8.5.6).
            bool confirmWaiting = false;                //!< Flag indicating Tgchstartconfirmed runs.
            uint64_t confirmDeadlineMs = 0U;            //!< Tgchstartconfirmed expiry in milliseconds, or 0 when infinite.
            std::vector<ConfirmWaiter> waiters;         //!< Requests held while Tgchstartconfirmed runs, in arrival order.
        };

        /**
         * @brief Local talker's floor request at a serving FNE.
         * @ingroup fne_network
         */
        struct LocalRequest {
            bool active = false;                        //!< Flag indicating a request or granted talk spurt exists.
            uint32_t peerId = 0U;                       //!< Host peer of the talker.
            roaming::SUID talker;                       //!< Talker by full SUID.
            uint32_t streamId = 0U;                     //!< Stream ID announced in the PTT_REQUEST.
            uint32_t voiceStreamId = 0U;                //!< RTP stream ID of the host voice that started the request, or 0.
            uint8_t serviceOptions = 0U;                //!< Service options.
            bool grantRequest = false;                  //!< Flag indicating a grant request rather than voice started it.
            bool sent = false;                          //!< Flag indicating a PTT_REQUEST was sent.
            bool granted = false;                       //!< Flag indicating the group home granted the floor.
            bool voiceSeen = false;                     //!< Flag indicating a voice frame arrived since the grant.
            uint64_t nextTxMs = 0U;                     //!< Time of the next PTT_REQUEST repetition in milliseconds.
            uint64_t timeoutMs = 0U;                    //!< RequestTimeout or setup timeout in milliseconds.
            uint64_t lastVoiceMs = 0U;                  //!< Time of the last voice frame (or the grant) in milliseconds.
            bool waiting = false;                       //!< Flag indicating the group home answered GRP_PTT_WAIT.
            uint64_t waitTimeoutMs = 0U;                //!< WaitTimeout expiry in milliseconds (waiting only).
        };

        /**
         * @brief Serving FNE view of its segment toward a group home.
         * @ingroup fne_network
         */
        struct ServingSegment {
            roaming::SGID sgid;                         //!< Group homed elsewhere.
            P25RoamingLink link;                        //!< Link toward the group home.
            uint32_t segmentId = 0U;                    //!< Segment ID; 0 while waiting for the group home's invitation
                                                        //!<  after a lost collision.
            uint32_t callId = 0U;                       //!< Call ID.
            roaming::RfssIdentity origin;               //!< Originating RFSS.
            uint8_t state = SETTING_UP;                 //!< State (SegmentState).
            uint8_t setupServiceOptions = 0U;           //!< Service options of the setup this FNE sent (collision precedence).
            uint64_t deadlineMs = 0U;                   //!< Setup timeout (SETTING_UP) in milliseconds.
            uint64_t lastActivityMs = 0U;               //!< Time of the last voice or call control in milliseconds.
            std::vector<uint8_t> setup;                 //!< Setup this FNE sent, as encoded (empty for an invitation).
            roaming::RetransmitTimer resend;            //!< Retransmission of the setup until it is answered.
            LocalRequest request;                       //!< Local talker's request.
            bool remoteActive = false;                  //!< Flag indicating the group home announced a talk spurt.
            Spurt remote;                               //!< Announced talk spurt.
            bool confirmed = false;                     //!< Flag indicating this FNE runs the confirmed call procedures for
                                                        //!<  the segment: it reports its real RF resource state and takes
                                                        //!<  GRP_PTT_WAIT.
            bool rfReported = true;                     //!< RF resource state last reported to the group home (confirmed).
            uint16_t modifySequence = 0U;               //!< Sequence number of the last GRP_CALL_MODIFY sent.
        };

        /**
         * @brief Transit FNE view of a relayed segment.
         * @ingroup fne_network
         */
        struct TransitSegment {
            roaming::SGID sgid;                         //!< Group.
            roaming::RfssIdentity serving;              //!< Serving RFSS of the segment.
            uint32_t segmentId = 0U;                    //!< Segment ID.
            uint32_t callId = 0U;                       //!< Call ID of the relayed setup.
            roaming::RfssIdentity origin;               //!< Originating RFSS of the relayed setup.
            P25RoamingLink towardHome;                  //!< Link toward the group home.
            P25RoamingLink towardServing;               //!< Link toward the serving RFSS.
            bool invited = false;                       //!< Flag indicating the relayed setup came from the group home.
            uint32_t upStream = 0U;                     //!< Stream ID of a granted talk spurt toward the group home, or 0.
            uint32_t downStream = 0U;                   //!< Stream ID of an announced talk spurt toward the serving RFSS, or 0.
            uint64_t lastActivityMs = 0U;               //!< Time of the last voice or call control in milliseconds.
            std::vector<uint8_t> setup;                 //!< Relayed setup as received.
        };

        /** @brief Transit segment key: (packed SGID, packed serving RFSS identity, segment ID). */
        typedef std::tuple<uint64_t, uint64_t, uint32_t> TransitKey;

        P25RoamingService* m_roaming;                      //!< Mobility service (not owned).
        P25RoamingServiceHost* m_host;                     //!< Network and lookup adapter (not owned).
        P25RoamingGroupCallHost* m_callHost;               //!< Host floor answer adapter (not owned).

        mutable std::mutex m_mutex;                     //!< Guards all call state.
        std::map<uint64_t, HomeCall> m_homeCalls;       //!< Calls held as group home, keyed by packed SGID.
        std::map<uint64_t, ServingSegment> m_serving;   //!< Segments held as serving FNE, keyed by packed SGID.
        std::map<TransitKey, TransitSegment> m_transit; //!< Segments relayed as transit FNE.
        uint32_t m_nextId;                              //!< Last allocated segment, call or stream ID.
        std::map<std::pair<uint64_t, uint32_t>, uint64_t> m_voiceWarned;   //!< (link key, stream ID) -> time of the drop
                                                                            //!<  warning.
        std::map<std::pair<uint64_t, uint32_t>, uint64_t> m_denied;        //!< (host peer ID, RTP stream ID) -> time the
                                                                            //!<  host was denied.
        roaming::P25RoamingAnswerCache m_answers;       //!< Answers to setups (also failures relayed as transit FNE),
                                                        //!<  and the acknowledgements of releases and modifications handled.
        roaming::P25RoamingAckList m_acks;              //!< Releases and modifications this FNE sent (relayed ones
                                                        //!<  included), retransmitted on their link until acknowledged.
        std::map<uint32_t, bool> m_hostRf;              //!< Host peer ID -> RF resource state the site host last reported
                                                        //!<  (GRP_HOST_RF_STATUS); a host that never reported counts as
                                                        //!<  available.
        std::vector<uint8_t> m_received;                //!< Message being handled, as received (empty otherwise).
        uint8_t m_receivedSubFunc;                      //!< Sub-function of m_received.
        uint64_t m_nowMs;                               //!< Time of the message or clock being handled, in milliseconds.
        uint32_t m_idleTimeoutMs;                       //!< Idle time of a serving or transit segment, in milliseconds.

        /**
         * @brief Compares the precedence of two talk spurts or setups: emergency above any priority, then the priority
         *  level (BACA 7.9.1, 6.6.3).
         * @param a Service options of the first.
         * @param b Service options of the second.
         * @returns int Positive if a ranks higher, negative if b ranks higher, 0 when equal.
         */
        static int precedence(uint8_t a, uint8_t b);
        /**
         * @brief Checks the protected state of a talk spurt against g-sec (BACA 6.6.1.2.2, 7.9.1).
         * @param serviceOptions Service options.
         * @param security g-sec (ROAM_GSP_SEC_*).
         * @returns bool True if allowed; otherwise, false.
         */
        static bool protectionAllowed(uint8_t serviceOptions, uint8_t security);
        /**
         * @brief Checks a host floor request against the serving record and the group service profile (g-access,
         *  g-ecap, g-sec).
         * @param hasReg Flag indicating this FNE holds a serving record for the group.
         * @param reg Group serving record.
         * @param talkerOk Flag indicating the talker is known behind the host as named.
         * @param serviceOptions Service options of the request.
         * @returns const char* Refusal reason, or nullptr when the request may go to the group home.
         */
        static const char* admissionRefusal(bool hasReg, const P25RoamingService::GroupServingRecord& reg, bool talkerOk, uint8_t serviceOptions);
        /**
         * @brief Checks that a link negotiated call control between FNEs and logs a message dropped on one that did
         *  not. Called before the service lock is taken and again under it, as the link may go down in between (the
         *  P25RoamingService mutex is taken after m_mutex, never the reverse).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @returns bool True if the link negotiated call control and its far end is an FNE; otherwise, false.
         */
        bool ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc) const;
        /**
         * @brief Allocates a nonzero identifier (segment ID, call ID or stream ID).
         * @returns uint32_t Identifier.
         */
        uint32_t allocateId();
        /**
         * @brief Logs a dropped voice frame once per link and stream.
         * @param frame Frame.
         * @param nowMs Current time in milliseconds.
         * @param reason Reason text.
         */
        void warnVoice(const GroupVoiceFrame& frame, uint64_t nowMs, const char* reason);
        /**
         * @brief Queues an encoded group call message on a link.
         * @param actions Deferred actions.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const P25RoamingLink& link, const roaming::GroupCallMessage& msg) const;
        /**
         * @brief Encodes a group call message in the version negotiated on a link.
         * @param link Destination link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encodeGroup(const P25RoamingLink& link, const roaming::GroupCallMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Queues a setup this FNE originates and starts its retransmission until it is answered (caller holds
         *  m_mutex).
         * @param actions Deferred actions.
         * @param link Destination link.
         * @param msg Setup.
         * @param[out] bytes Setup as encoded, kept by the segment.
         * @param[out] resend Retransmission schedule of the segment.
         */
        void queueSetup(ActionList& actions, const P25RoamingLink& link, const roaming::GroupCallMessage& msg, std::vector<uint8_t>& bytes,
            roaming::RetransmitTimer& resend);
        /**
         * @brief Queues a GRP_CALL_RELEASE this FNE sends (or relays as transit FNE) and retransmits it until its
         *  GRP_CALL_RELEASE_ACK arrives (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param link Destination link.
         * @param msg Release.
         */
        void queueRelease(ActionList& actions, const P25RoamingLink& link, const roaming::GroupCallMessage& msg);
        /**
         * @brief Queues a GRP_CALL_MODIFY this FNE sends (or relays as transit FNE) and retransmits it until its
         *  GRP_CALL_MODIFY_ACK arrives (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param link Destination link.
         * @param msg Modification.
         */
        void queueModify(ActionList& actions, const P25RoamingLink& link, const roaming::GroupCallMessage& msg);
        /**
         * @brief Answers a retransmitted setup with the answer the first copy got, and a retransmitted release or
         *  modification with its acknowledgement (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @returns bool True if the message was a retransmission and is handled; otherwise, false.
         */
        bool answeredBefore(ActionList& actions, const P25RoamingLink& ingress, uint8_t subFunc);
        /**
         * @brief Acknowledges the GRP_CALL_RELEASE or GRP_CALL_MODIFY being handled (m_received) with a
         *  GRP_CALL_RELEASE_ACK or GRP_CALL_MODIFY_ACK repeating its octets, and keeps the acknowledgement for its
         *  retransmissions; does nothing for any other message (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param ingress Link the message arrived on.
         */
        void acknowledgeHop(ActionList& actions, const P25RoamingLink& ingress);
        /**
         * @brief Handles a message between a site host and this FNE (GRP_HOST_RF_STATUS); such a message is taken only
         *  from a host link that negotiated the confirmed group call procedures.
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         */
        void processHost(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Gets the RF resource state of this FNE for a group homed elsewhere: available unless a site host
         *  holding the group last reported that it cannot grant a voice channel (caller holds m_mutex).
         * @param reg Group serving record.
         * @returns bool True if RF resources are available; otherwise, false.
         */
        bool servingRfAvailable(const P25RoamingService::GroupServingRecord& reg) const;
        /**
         * @brief Gets the result flags a serving segment answers a setup with: its real RF resource state and the
         *  confirmed flag for a confirmed segment, RF always available otherwise; plus the protected flag.
         * @param seg Segment.
         * @param serviceOptions Service options of the setup answered.
         * @returns uint8_t Result flags (ROAM_GRP_CALL_FLAG_*).
         */
        static uint8_t servingResultFlags(const ServingSegment& seg, uint8_t serviceOptions);
        /**
         * @brief Checks a floor request against g-sec, g-access and g-ecap at the group home (BACA 7.9.1(11)).
         * @param request Requested talk spurt.
         * @param profile Group service profile of the group.
         * @returns uint8_t 0 when the request may be arbitrated; otherwise, the deny reason (GroupPttDeny::E).
         */
        static uint8_t homeAdmission(const Spurt& request, const roaming::GroupServiceProfile& profile);
        /**
         * @brief Gets whether RF resources are sufficient for a confirmed call: every segment established, every segment
         *  whose serving RFSS runs the confirmed call procedures reporting RF available (one that does not counts as
         *  ready once established), and every own site of the group home that holds a member of the group not
         *  reporting that it cannot grant a voice channel (caller holds m_mutex).
         * @param call Call.
         * @param homeSites Host peers of the group home's own sites holding a member of the group.
         * @returns bool True if the call may start; otherwise, false.
         */
        bool homeReady(const HomeCall& call, const std::vector<uint32_t>& homeSites) const;
        /**
         * @brief Finds the held request a new copy of a request repeats: a remote request by its serving RFSS and
         *  stream ID, a local one by its host peer and talker.
         * @param call Call.
         * @param waiter Request.
         * @returns ConfirmWaiter* Held request, or nullptr when there is none.
         */
        static ConfirmWaiter* findWaiter(HomeCall& call, const ConfirmWaiter& waiter);
        /**
         * @brief Tells a held requester that the decision is deferred: GRP_PTT_WAIT toward a serving RFSS, and
         *  GRP_HOST_FLOOR_WAIT to an own site's host whose grant request is held when the host negotiated the confirmed
         *  procedures; a talk spurt an own site's voice started has nobody to tell (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param call Call.
         * @param waiter Held request.
         */
        void homeWaitAnswer(ActionList& actions, const HomeCall& call, const ConfirmWaiter& waiter) const;
        /**
         * @brief Handles a floor request of a confirmed call that has not started: holds it and starts
         *  Tgchstartconfirmed while RF resources are insufficient (BACA 6.6.1.1, 6.6.1.3.1(3), 7.9.1(4)).
         * @param actions Deferred actions.
         * @param call Call.
         * @param waiter Request, local or remote.
         * @param confirmedRequester Flag indicating the requester runs the confirmed procedures (a remote requester's
         *  segment negotiated them and was set up confirmed; an own site always).
         * @param profile Group service profile of the group.
         * @param homeSites Host peers of the group home's own sites holding a member of the group.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the request is held (or was held before and is answered with a wait again); false if it
         *  is to be arbitrated now.
         */
        bool homeConfirmHold(ActionList& actions, HomeCall& call, const ConfirmWaiter& waiter, bool confirmedRequester,
            const roaming::GroupServiceProfile& profile, const std::vector<uint32_t>& homeSites, uint64_t nowMs);
        /**
         * @brief Starts a confirmed call whose held requests may now be decided: when RF resources are sufficient, when
         *  Tgchstartconfirmed expires, or when a talk spurt was granted otherwise; one held request is arbitrated by
         *  precedence, then arrival, and the others are denied busy (BACA 6.6.1.3.1(3a, 3b), 7.9.1).
         * @param actions Deferred actions.
         * @param call Call.
         * @param profile Group service profile of the group.
         * @param homeSites Host peers of the group home's own sites holding a member of the group.
         * @param nowMs Current time in milliseconds.
         */
        void homeConfirmCheck(ActionList& actions, HomeCall& call, const roaming::GroupServiceProfile& profile,
            const std::vector<uint32_t>& homeSites, uint64_t nowMs);
        /**
         * @brief Drops held requests and stops Tgchstartconfirmed once no request is held.
         * @param call Call.
         * @param match Predicate selecting the held requests to drop.
         */
        static void homeDropWaiters(HomeCall& call, const std::function<bool(const ConfirmWaiter&)>& match);
        /**
         * @brief Queues a GRP_CALL_RESULT answering a setup, and keeps it for a retransmission of the setup being handled
         *  (caller holds m_mutex).
         * @param actions Deferred actions.
         * @param link Destination link.
         * @param setup Setup being answered.
         * @param result Result (GroupCallResult::E).
         * @param flags Result flags (ROAM_GRP_CALL_FLAG_*; success only).
         */
        void queueResult(ActionList& actions, const P25RoamingLink& link, const roaming::GroupCallMessage& setup, uint8_t result,
            uint8_t flags);
        /**
         * @brief Queues a host floor denial.
         * @param actions Deferred actions.
         * @param peerId Host peer ID.
         * @param sgid Group.
         * @param talker Talker.
         * @param reason Group home's deny reason (GroupPttDeny::E), or 0 when the denial has none.
         */
        void queueDenied(ActionList& actions, uint32_t peerId, const roaming::SGID& sgid, const roaming::SUID& talker,
            uint8_t reason = 0U) const;
        /**
         * @brief Builds a message naming a home segment.
         * @param call Call.
         * @param seg Segment.
         * @param subFunc Sub-function.
         * @returns roaming::GroupCallMessage Message.
         */
        static roaming::GroupCallMessage buildHome(const HomeCall& call, const HomeSegment& seg, uint8_t subFunc);
        /**
         * @brief Builds a message naming a serving segment.
         * @param seg Segment.
         * @param serving This FNE's serving RFSS identity.
         * @param subFunc Sub-function.
         * @returns roaming::GroupCallMessage Message.
         */
        static roaming::GroupCallMessage buildServing(const ServingSegment& seg, const roaming::RfssIdentity& serving, uint8_t subFunc);
        /**
         * @brief Handles a message for a group homed here.
         * @param actions Deferred actions.
         * @param ingress Ingress link.
         * @param msg Message.
         * @param known Flag indicating the group is homed here.
         * @param profile Group service profile of the group.
         * @param registered Serving RFSSs registered for the group.
         * @param homeSites Host peers of the group home's own sites holding a member of the group.
         * @param nowMs Current time in milliseconds.
         */
        void handleHome(ActionList& actions, const P25RoamingLink& ingress, const roaming::GroupCallMessage& msg, bool known,
            const roaming::GroupServiceProfile& profile, const std::vector<P25RoamingService::GroupHomeRecord>& registered,
            const std::vector<uint32_t>& homeSites, uint64_t nowMs);
        /**
         * @brief Handles a serving RFSS's setup at the group home (BACA 6.6.1.2.2, 6.6.3).
         * @param actions Deferred actions.
         * @param ingress Ingress link.
         * @param msg Setup.
         * @param profile Group service profile of the group.
         * @param registered Serving RFSSs registered for the group.
         * @param nowMs Current time in milliseconds.
         */
        void handleHomeSetup(ActionList& actions, const P25RoamingLink& ingress, const roaming::GroupCallMessage& msg,
            const roaming::GroupServiceProfile& profile, const std::vector<P25RoamingService::GroupHomeRecord>& registered, uint64_t nowMs);
        /**
         * @brief Creates a call at the group home.
         * @param sgid Group.
         * @param callId Call ID.
         * @param origin Originating RFSS.
         * @param serviceOptions Service options.
         * @param nowMs Current time in milliseconds.
         * @returns HomeCall& Call.
         */
        HomeCall& homeCreate(const roaming::SGID& sgid, uint32_t callId, const roaming::RfssIdentity& origin, uint8_t serviceOptions,
            uint64_t nowMs);
        /**
         * @brief Invites every registered serving RFSS that has no segment and is not held off (BACA 6.6.1.2.2,
         *  6.6.1.3.1).
         * @param actions Deferred actions.
         * @param call Call.
         * @param registered Serving RFSSs registered for the group.
         * @param nowMs Current time in milliseconds.
         */
        void homeInvite(ActionList& actions, HomeCall& call, const std::vector<P25RoamingService::GroupHomeRecord>& registered, uint64_t nowMs);
        /**
         * @brief Arbitrates a floor request at the group home (BACA 7.9.1).
         * @param actions Deferred actions.
         * @param call Call.
         * @param request Requested talk spurt.
         * @param local Flag indicating the requester is at one of the home's sites.
         * @param peerId Host peer of a local requester.
         * @param serving Packed serving RFSS identity of a remote requester.
         * @param profile Group service profile of the group.
         * @param nowMs Current time in milliseconds.
         * @returns uint8_t 0 when granted; otherwise, the deny reason (GroupPttDeny::E).
         */
        uint8_t homeArbitrate(ActionList& actions, HomeCall& call, const Spurt& request, bool local, uint32_t peerId, uint64_t serving,
            const roaming::GroupServiceProfile& profile, uint64_t nowMs);
        /**
         * @brief Ends the floor at the group home and tells the other segments (BACA 7.9.7).
         * @param actions Deferred actions.
         * @param call Call.
         */
        void homeEndFloor(ActionList& actions, HomeCall& call);
        /**
         * @brief Removes a segment from a call at the group home.
         * @param actions Deferred actions.
         * @param call Call.
         * @param servingKey Packed serving RFSS identity.
         * @param release Flag indicating a GRP_CALL_RELEASE is sent toward the serving RFSS.
         * @param reason Release reason (GroupReleaseReason::E).
         */
        void homeDropSegment(ActionList& actions, HomeCall& call, uint64_t servingKey, bool release, uint8_t reason);
        /**
         * @brief Releases every segment of a call and removes it (BACA 6.6.7).
         * @param actions Deferred actions.
         * @param key Packed SGID of the call.
         * @param reason Release reason (GroupReleaseReason::E).
         */
        void homeRelease(ActionList& actions, uint64_t key, uint8_t reason);
        /**
         * @brief Handles a message at the serving FNE.
         * @param actions Deferred actions.
         * @param ingress Ingress link.
         * @param msg Message.
         * @param interest Flag indicating this FNE holds interest in the group.
         * @param reg Group serving record (valid with interest).
         * @param nowMs Current time in milliseconds.
         */
        void handleServing(ActionList& actions, const P25RoamingLink& ingress, const roaming::GroupCallMessage& msg, bool interest,
            const P25RoamingService::GroupServingRecord& reg, uint64_t nowMs);
        /**
         * @brief Sends the pending local request on an established segment.
         * @param actions Deferred actions.
         * @param seg Segment.
         * @param serving This FNE's serving RFSS identity.
         * @param nowMs Current time in milliseconds.
         */
        void servingSendRequest(ActionList& actions, ServingSegment& seg, const roaming::RfssIdentity& serving, uint64_t nowMs);
        /**
         * @brief Ends a local request, telling the host when asked.
         * @param actions Deferred actions.
         * @param seg Segment.
         * @param deny Flag indicating the host is told it may not transmit.
         * @param nowMs Current time in milliseconds.
         * @param reason Group home's deny reason (GroupPttDeny::E) told to the host, or 0 when the denial has none.
         */
        void servingEndRequest(ActionList& actions, ServingSegment& seg, bool deny, uint64_t nowMs, uint8_t reason = 0U);
        /**
         * @brief Starts a local floor request at the serving FNE, setting up the segment first when none exists.
         * @param actions Deferred actions.
         * @param sgid Group homed elsewhere.
         * @param reg Group serving record.
         * @param request Request.
         * @param serving This FNE's serving RFSS identity.
         * @param hasHomeLink Flag indicating homeLink is valid.
         * @param homeLink Link toward the group home.
         * @param nowMs Current time in milliseconds.
         * @returns bool True if the request was taken; false if denied at once.
         */
        bool servingStart(ActionList& actions, const roaming::SGID& sgid, const P25RoamingService::GroupServingRecord& reg,
            const LocalRequest& request, const roaming::RfssIdentity& serving, bool hasHomeLink, const P25RoamingLink& homeLink, uint64_t nowMs);
        /**
         * @brief Relays a message as transit FNE.
         * @param actions Deferred actions.
         * @param ingress Ingress link.
         * @param msg Message.
         * @param homeLink Link toward the group home, if any.
         * @param hasHomeLink Flag indicating homeLink is valid.
         * @param servingLink Link toward the serving RFSS from the relayed registration, if any.
         * @param hasServingLink Flag indicating servingLink is valid.
         * @param nowMs Current time in milliseconds.
         */
        void handleTransit(ActionList& actions, const P25RoamingLink& ingress, const roaming::GroupCallMessage& msg, const P25RoamingLink& homeLink,
            bool hasHomeLink, const P25RoamingLink& servingLink, bool hasServingLink, uint64_t nowMs);
        /**
         * @brief Handles a general response rejecting one of this FNE's group call requests.
         * @param actions Deferred actions.
         * @param ingress Ingress link.
         * @param segmentId Segment ID of the rejected request.
         * @param rejectedSubFunc Rejected sub-function.
         * @param nowMs Current time in milliseconds.
         */
        void handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc, uint64_t nowMs);
        /**
         * @brief Maps a voice frame of a group homed here.
         * @param frame Frame.
         * @param profile Group service profile of the group.
         * @param registered Serving RFSSs registered for the group.
         * @param homeSites Host peers of the group home's own sites holding a member of the group.
         * @param own This FNE's RFSS identity.
         * @param nowMs Current time in milliseconds.
         * @param[out] decision Decision.
         * @param actions Deferred actions.
         * @returns GroupVoiceRoute::E Route.
         */
        GroupVoiceRoute::E homeVoice(const GroupVoiceFrame& frame, const roaming::GroupServiceProfile& profile,
            const std::vector<P25RoamingService::GroupHomeRecord>& registered, const std::vector<uint32_t>& homeSites,
            const roaming::RfssIdentity& own, uint64_t nowMs, GroupVoiceDecision& decision, ActionList& actions);
        /**
         * @brief Maps a voice frame of a group homed elsewhere.
         * @param frame Frame.
         * @param hasReg Flag indicating this FNE holds a serving record for the group.
         * @param reg Group serving record.
         * @param talkerOk Flag indicating a host talker is known to this FNE as named.
         * @param serving This FNE's serving RFSS identity.
         * @param hasHomeLink Flag indicating homeLink is valid.
         * @param homeLink Link toward the group home.
         * @param nowMs Current time in milliseconds.
         * @param[out] decision Decision.
         * @param actions Deferred actions.
         * @returns GroupVoiceRoute::E Route.
         */
        GroupVoiceRoute::E foreignVoice(const GroupVoiceFrame& frame, bool hasReg, const P25RoamingService::GroupServingRecord& reg,
            bool talkerOk, const roaming::RfssIdentity& serving, bool hasHomeLink, const P25RoamingLink& homeLink, uint64_t nowMs,
            GroupVoiceDecision& decision, ActionList& actions);
        /**
         * @brief Adds a hop for every host peer holding the group at this FNE, except one.
         * @param reg Group serving record.
         * @param exceptPeerId Host peer to leave out (0 for none).
         * @param streamId Stream ID to write with.
         * @param[out] decision Decision.
         */
        static void addMemberHops(const P25RoamingService::GroupServingRecord& reg, uint32_t exceptPeerId, uint32_t streamId,
            GroupVoiceDecision& decision);
        /**
         * @brief Gets the number of segments this FNE relays as transit FNE.
         * @returns size_t Segments.
         */
        size_t transitSegmentCount() const;
    };
} // namespace network

#endif // __FNE_P25_ROAMING_GROUP_CALL_SERVICE_H__
