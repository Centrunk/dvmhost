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
 * @file RoamingCallService.h
 * @ingroup fne_network
 * @file RoamingCallService.cpp
 * @ingroup fne_network
 */
#if !defined(__ROAMING_CALL_SERVICE_H__)
#define __ROAMING_CALL_SERVICE_H__

#include "fne/Defines.h"
#include "common/network/P25Roaming.h"
#include "common/network/P25RoamingCall.h"
#include "fne/network/RoamingService.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

namespace network
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @brief Result of mapping a unit-to-unit voice frame to a roaming call.
     * @ingroup fne_network
     */
    namespace CallVoiceRoute {
        /** @brief Voice Route */
        enum E : uint8_t {
            NOT_CALL_CONTROLLED = 0U,                   //!< No party is away from home; the existing private call path applies
            FORWARD = 1U,                               //!< The frame belongs to an established call; send it to the given hop only
            DROP = 2U                                   //!< A party is away from home and the frame maps to no established call
        };
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Next hop of a unit-to-unit voice frame that belongs to an established roaming call.
     * @ingroup fne_network
     */
    struct HOST_SW_API CallVoiceHop {
        RoamingLink link;                               //!< Link the frame is sent on.
        bool linkIsFne = false;                         //!< Flag indicating the far end of the link is an FNE.
        roaming::SUID talker;                           //!< Talking party, by home identity.
        roaming::SUID listener;                         //!< Listening party, by home identity.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements SU-to-SU call control for roaming units at the FNE (the four TIA-102.BACA-B unit call control
     *  roles, carried over DVM ROAMING CALL_* messages instead of SIP).
     *
     *  The call runs Calling Serving -> Calling Home -> Called Home -> Called Serving. Each FNE takes the roles its
     *  identity and its registrations give it, collapses adjacent local roles, and forwards transit hops along
     *  RoamingService::systemLink(). Each hop of the chain is a segment; the sender of a segment's CALL_SETUP chooses
     *  its segment ID (carried in the header transaction ID field), and every later message on that segment carries it.
     *
     *  Host contract (host <-> its FNE, links that negotiated unit call control):
     *  - Calling side: the host sends CALL_SETUP with target role CALLING_SERVING, its own segment ID, a call ID it
     *    chooses, origin = its own RFSS identity, both parties by home identity, and the request options. The FNE answers
     *    CALL_PROGRESS (ringing / no RF at the called site) and one CALL_RESULT. After a successful result the host waits
     *    for its own RF, grants, and sends CALL_CONFIRM with the RF available flag; or sends CALL_RELEASE.
     *  - Called side: the FNE sends CALL_SETUP with target role CALLED_SERVING and an FNE-chosen segment ID. The host
     *    answers CALL_PROGRESS and one CALL_RESULT: success (with the RF available flag) only when it can grant RF, or
     *    VCE_CALLED_SU_BUSY, VCE_CALLED_SU_REFUSE_CALL, VCE_SU_NOT_REG_BY_CALLED_SERV or VCE_NO_RF. CALL_CONFIRM from
     *    the FNE means grant now.
     *  - Either side may send CALL_RELEASE at any time (direction TOWARD_CALLED from the calling side, TOWARD_CALLING
     *    from the called side); a release during setup is a cancel.
     *  - Voice is ordinary P25 unit-to-unit traffic naming home Unit IDs; the FNE maps it by the call record and
     *    delivers it to the call's other hop only, which may be the same host when both parties are at one site.
     * @ingroup fne_network
     */
    class HOST_SW_API RoamingCallService {
    public:
        /**
         * @brief Initializes a new instance of the RoamingCallService class.
         * @param roaming Unit mobility service whose links and registrations locate the parties (not owned).
         * @param host Network and lookup adapter (not owned; must outlive the service).
         */
        RoamingCallService(RoamingService* roaming, RoamingServiceHost* host);
        /**
         * @brief Copy construction is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         */
        RoamingCallService(const RoamingCallService& other) = delete;
        /**
         * @brief Copy assignment is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         * @returns RoamingCallService& This instance.
         */
        RoamingCallService& operator=(const RoamingCallService& other) = delete;

        /**
         * @brief Processes one call control message (a CALL_* sub-function, or a general response rejecting one).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @param nowMs Current time in milliseconds.
         */
        void process(const RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs);
        /**
         * @brief Releases every call using a link that went down, toward the call's other hop.
         * @param link Link.
         */
        void linkDown(const RoamingLink& link);
        /**
         * @brief Runs the setup, confirm, hang and idle timers, and releases calls whose party left the serving RFSS.
         * @param nowMs Current time in milliseconds.
         */
        void clock(uint64_t nowMs);
        /**
         * @brief Maps a unit-to-unit voice frame to an established call.
         * @param ingress Link the frame arrived on (a voice channel already normalized to its control channel host).
         * @param srcId Source Unit ID from the frame header.
         * @param dstId Destination Unit ID from the frame header.
         * @param srcSuid Flag indicating the header names the source by home identity.
         * @param dstSuid Flag indicating the header names the destination by home identity.
         * @param netId WACN ID from the frame header.
         * @param sysId System ID from the frame header.
         * @param streamId Stream ID (one drop warning per stream).
         * @param nowMs Current time in milliseconds.
         * @param[out] hop Next hop; written only for CallVoiceRoute::FORWARD.
         * @returns CallVoiceRoute::E Route decision.
         */
        CallVoiceRoute::E routeVoice(const RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool srcSuid, bool dstSuid,
            uint32_t netId, uint32_t sysId, uint32_t streamId, uint64_t nowMs, CallVoiceHop& hop);
        /**
         * @brief Gets the number of call records at this FNE (one per segment pair it handles).
         * @returns size_t Call record count.
         */
        size_t callCount() const;
        /**
         * @brief Gets the number of established call records at this FNE.
         * @returns size_t Established call record count.
         */
        size_t connectedCount() const;

    private:
        /**
         * @brief State of a call record.
         * @ingroup fne_network
         */
        enum CallState : uint8_t {
            SETUP = 0U,                                 //!< CALL_SETUP forwarded; waiting for CALL_RESULT
            AWAIT_CONFIRM = 1U,                         //!< Successful CALL_RESULT relayed; waiting for CALL_CONFIRM
            CONNECTED = 2U                              //!< CALL_CONFIRM relayed; the call is established
        };

        /**
         * @brief Kind of party location captured when a role is taken.
         * @ingroup fne_network
         */
        enum LocationKind : uint8_t {
            LOC_NONE = 0U,                              //!< The party is not registered anywhere this FNE knows
            LOC_LOCAL_PEER = 1U,                        //!< An own unit P25-registered at one of this FNE's hosts
            LOC_HOME_RECORD = 2U,                       //!< An own unit served elsewhere (home location record)
            LOC_SERVING_RECORD = 3U                     //!< A roamer registered behind this FNE (served-roamer record)
        };

        /**
         * @brief Where a party was registered when this FNE took a role for it.
         * @ingroup fne_network
         */
        struct Location {
            uint8_t kind = LOC_NONE;                    //!< Location kind (LocationKind).
            uint64_t linkKey = 0U;                      //!< RoamingLink::key() of the host or link holding the registration.
            roaming::RfssIdentity serving;              //!< Serving RFSS identity of a home or served-roamer record.

            /**
             * @brief Compares two locations.
             * @param other Location to compare.
             * @returns bool True if kind, link and serving identity are equal; otherwise, false.
             */
            bool operator==(const Location& other) const;
        };

        /**
         * @brief Host-side lookups for one party, made before the service lock is taken.
         * @ingroup fne_network
         */
        struct PartyView {
            bool own = false;                           //!< Flag indicating the party is a unit of this system.
            bool authorized = false;                    //!< Home RID ACL result (own parties only).
            uint32_t localPeer = 0U;                    //!< Host peer holding the party's P25 registration (own parties only).
            roaming::UnitProfile profile;               //!< Unit service profile this home states (own parties only).
        };

        /**
         * @brief One end of a call record: a link and the segment ID used on it.
         * @ingroup fne_network
         */
        struct Hop {
            RoamingLink link;                           //!< Link.
            uint32_t segmentId = 0U;                    //!< Segment ID on the link.
        };

        /**
         * @brief Call record for one pass of a call through this FNE.
         * @ingroup fne_network
         */
        struct Call {
            uint32_t callId = 0U;                       //!< Call ID chosen by the calling serving RFSS.
            roaming::RfssIdentity origin;               //!< Calling serving RFSS identity.
            roaming::SUID calling;                      //!< Calling SU.
            roaming::SUID called;                       //!< Called SU.
            uint8_t roles = 0U;                         //!< Roles taken here (bit 1 << CallRole::E); 0 for a transit hop.
            Hop prev;                                   //!< Hop toward the calling side.
            Hop next;                                   //!< Hop toward the called side.
            uint8_t state = SETUP;                      //!< Record state (CallState).
            uint8_t flags = 0U;                         //!< Current request flags (ROAM_CALL_FLAG_*).
            uint8_t priority = 0U;                      //!< Unit-to-unit priority 1 - 10, 0 not stated.
            uint8_t serviceOptions = 0U;                //!< P25 service options.
            uint8_t initialTx = 0U;                     //!< Initial transmitter (CallInitialTx::E).
            uint64_t deadlineMs = 0U;                   //!< Time the state timer expires, in milliseconds.
            bool watchCalling = false;                  //!< Flag indicating the calling SU location is watched.
            Location callingAt;                         //!< Calling SU location when the role was taken.
            bool watchCalled = false;                   //!< Flag indicating the called SU location is watched.
            Location calledAt;                          //!< Called SU location when the role was taken.
        };

        /** @brief Deferred send or other action run after the lock is released. */
        typedef std::vector<std::function<void()>> ActionList;
        /** @brief Segment key: (RoamingLink::key(), segment ID). */
        typedef std::pair<uint64_t, uint32_t> SegmentKey;

        RoamingService* m_roaming;
        RoamingServiceHost* m_host;

        mutable std::mutex m_mutex;
        std::map<uint64_t, Call> m_calls;
        std::map<SegmentKey, uint64_t> m_byPrev;
        std::map<SegmentKey, uint64_t> m_byNext;
        uint64_t m_nextRecordId;
        uint32_t m_nextSegmentId;
        std::map<SegmentKey, uint64_t> m_voiceWarned;
        uint64_t m_lastWatchMs;

        /**
         * @brief Gets a printable link kind.
         * @param link Link.
         * @returns const char* "UPSTREAM" or "PEER".
         */
        static const char* linkName(const RoamingLink& link);
        /**
         * @brief Makes the role bit of a role.
         * @param role Role (CallRole::E).
         * @returns uint8_t Role bit.
         */
        static uint8_t roleBit(uint8_t role) { return (uint8_t)(1U << role); }
        /**
         * @brief Compares two colliding setups (higher priority wins, emergency above any priority; at equal priority
         *  the greater fully qualified calling SUID wins).
         * @param flagsA Flags of call A.
         * @param priorityA Priority of call A.
         * @param callingA Calling SU of call A.
         * @param flagsB Flags of call B.
         * @param priorityB Priority of call B.
         * @param callingB Calling SU of call B.
         * @returns bool True if call A wins; otherwise, false.
         */
        static bool collisionWins(uint8_t flagsA, uint8_t priorityA, const roaming::SUID& callingA, uint8_t flagsB, uint8_t priorityB,
            const roaming::SUID& callingB);
        /**
         * @brief Runs deferred actions.
         * @param actions Deferred action list.
         */
        static void runActions(ActionList& actions);
        /**
         * @brief Builds a message naming a call (call ID, origin and parties) with the default hop count.
         * @param call Call record.
         * @param subFunc ROAMING sub-function.
         * @returns roaming::CallMessage Message.
         */
        static roaming::CallMessage messageFor(const Call& call, uint8_t subFunc);

        /**
         * @brief Makes the host-side lookups for a party (called without the service lock).
         * @param suid Party.
         * @param netId This system's WACN ID.
         * @param sysId This system's System ID.
         * @returns PartyView Lookups.
         */
        PartyView viewParty(const roaming::SUID& suid, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Finds where a party is registered (RoamingService lookups only; safe under m_mutex).
         * @param suid Party.
         * @param view Host-side lookups for the party.
         * @returns Location Location.
         */
        Location locate(const roaming::SUID& suid, const PartyView& view) const;
        /**
         * @brief Allocates a segment ID not in use as a next hop on a link (caller holds m_mutex).
         * @param link Link.
         * @returns uint32_t Segment ID (never 0).
         */
        uint32_t allocateSegment(const RoamingLink& link);
        /**
         * @brief Stores a call record and indexes its hops (caller holds m_mutex).
         * @param call Call record.
         */
        void storeCall(const Call& call);
        /**
         * @brief Removes a call record and its segment index entries (caller holds m_mutex).
         * @param id Record ID.
         */
        void eraseCall(uint64_t id);
        /**
         * @brief Queues a call control message for sending after the lock is released.
         * @param actions Deferred action list.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const RoamingLink& link, const roaming::CallMessage& msg) const;
        /**
         * @brief Queues a CALL_RESULT failure toward the calling side of a segment.
         * @param actions Deferred action list.
         * @param link Link toward the calling side.
         * @param segmentId Segment ID on that link.
         * @param request Message naming the call.
         * @param result Failure code (CallResult::E).
         */
        void queueFailure(ActionList& actions, const RoamingLink& link, uint32_t segmentId, const roaming::CallMessage& request,
            uint8_t result) const;
        /**
         * @brief Queues a CALL_RELEASE on a hop of a call.
         * @param actions Deferred action list.
         * @param call Call record.
         * @param hop Hop to release.
         * @param direction Release direction (CallReleaseDir::E).
         * @param reason Release reason (CallReleaseReason::E).
         */
        void queueRelease(ActionList& actions, const Call& call, const Hop& hop, uint8_t direction, uint8_t reason) const;
        /**
         * @brief Releases a call record toward both of its hops and removes it (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         * @param reason Release reason (CallReleaseReason::E).
         */
        void releaseBoth(ActionList& actions, uint64_t id, uint8_t reason);
        /**
         * @brief Fails a call record during setup: CALL_RESULT toward the calling side, cancel toward the called side,
         *  and removes it (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         * @param result Failure code (CallResult::E).
         */
        void failCall(ActionList& actions, uint64_t id, uint8_t result);
        /**
         * @brief Handles a CALL_SETUP (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param ingressFne Flag indicating the far end of the ingress link is an FNE.
         * @param msg Message.
         * @param calling Host-side lookups for the calling SU.
         * @param called Host-side lookups for the called SU.
         * @param nowMs Current time in milliseconds.
         */
        void handleSetup(ActionList& actions, const RoamingLink& ingress, bool ingressFne, const roaming::CallMessage& msg,
            const PartyView& calling, const PartyView& called, uint64_t nowMs);
        /**
         * @brief Applies the collision rule to an arriving CALL_SETUP (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @returns bool True if the arriving setup may proceed; false if it lost and was answered VCE_COLLIDING_CALL.
         */
        bool resolveCollision(ActionList& actions, const RoamingLink& ingress, const roaming::CallMessage& msg);
        /**
         * @brief Sends a call's CALL_SETUP on a link, records the next hop and stores the record (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param call Call record (not yet stored).
         * @param egress Link toward the target role.
         * @param targetRole Role asked of the receiver (CallRole::E).
         * @param hopCount Hop count to send.
         * @param nowMs Current time in milliseconds.
         */
        void forwardSetup(ActionList& actions, Call& call, const RoamingLink& egress, uint8_t targetRole, uint8_t hopCount,
            uint64_t nowMs);
        /**
         * @brief Handles a CALL_PROGRESS (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleProgress(ActionList& actions, const RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_RESULT (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleResult(ActionList& actions, const RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_CONFIRM (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleConfirm(ActionList& actions, const RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_RELEASE (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         */
        void handleRelease(ActionList& actions, const RoamingLink& ingress, const roaming::CallMessage& msg);
        /**
         * @brief Handles a general response rejecting a CALL_SETUP this FNE sent (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param segmentId Segment ID (header transaction ID).
         * @param rejectedSubFunc Rejected sub-function.
         */
        void handleRejected(ActionList& actions, const RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc);
        /**
         * @brief Finds a record by segment and checks the message names the same call (caller holds m_mutex).
         * @param index Segment index (m_byPrev or m_byNext).
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param[out] id Record ID; written only on success.
         * @returns bool True if a matching record exists; otherwise, false.
         */
        bool findCall(const std::map<SegmentKey, uint64_t>& index, const RoamingLink& ingress, const roaming::CallMessage& msg,
            uint64_t& id) const;
    };
} // namespace network

#endif // __ROAMING_CALL_SERVICE_H__
