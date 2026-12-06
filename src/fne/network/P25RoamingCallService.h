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
 * @file P25RoamingCallService.h
 * @ingroup fne_network
 * @file P25RoamingCallService.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_CALL_SERVICE_H__)
#define __FNE_P25_ROAMING_CALL_SERVICE_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "fne/network/P25RoamingService.h"

#include <cstdint>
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
            DROP = 2U                                   //!< A party is away from home and the frame maps to no established
                                                        //!<  call, or to one whose party is leaving the serving RFSS it used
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
        P25RoamingLink link;                            //!< Link the frame is sent on.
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
     *  P25RoamingService::systemLink(). Each hop of the chain is a segment; the sender of a segment's CALL_SETUP chooses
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
     *
     *  In-call roaming (BACA 6.5.3, 6.5.4): when a party of an established call registers at a new serving RFSS, the
     *  party's home sets up a new segment toward it with ROAM_CALL_FLAG_IN_CALL_ROAMING, bridges it once it is up and
     *  then tears down the segment toward the previous serving RFSS. The other party's side sees nothing.
     *  - Previous serving host: receives CALL_RELEASE with reason ROAMED (TOWARD_CALLED at a called host,
     *    TOWARD_CALLING at a calling host) and ends the call on air. A party that moves before the call is
     *    established ends the call: both hosts receive CALL_RELEASE with reason ROAMED.
     *  - New serving host of a called SU: receives CALL_SETUP with target role CALLED_SERVING, the in-call roaming
     *    flag, the original call ID, origin and parties, the call's duplex and protection, and the initial
     *    transmitter. It runs no availability check and sends no CALL_PROGRESS; it answers one CALL_RESULT: success
     *    with the RF available flag once it can grant, VCE_NO_RF when its local timer expires first, or
     *    VCE_SU_NOT_REG_BY_CALLED_SERV. CALL_CONFIRM from the FNE means grant now, telling the SU whether it talks
     *    first. Afterwards it is the called side of the call.
     *  - New serving host of a calling SU: receives CALL_SETUP with target role CALLING_SERVING and the in-call
     *    roaming flag on an FNE-chosen segment (the origin still names the RFSS that first set up the call) and answers
     *    exactly as above; CALL_CONFIRM means grant now. Afterwards it is the calling side of the call: it releases
     *    with direction TOWARD_CALLED.
     *  - A failed or unanswered new segment ends the call: the parties' hosts receive CALL_RELEASE (reason ROAMED, or
     *    NO_RESPONSE when the new serving RFSS never answered).
     *  The host end (p25::UnitCallControl) takes in-call roaming segments in both serving roles: it skips the
     *  answer request and CALL_PROGRESS, does not count the moving call itself as busy, reserves a channel and answers
     *  as above, and grants on CALL_CONFIRM with the talker the initial transmitter names. In the calling serving role
     *  it keeps the record on the FNE-chosen segment ID apart from the segment IDs it chooses itself, releases with
     *  TOWARD_CALLED and accepts CALL_RELEASE TOWARD_CALLING on that segment. It answers GEN_PROC_UNSUPPORTED when unit
     *  call control is not negotiated and VCE_CALLED_SU_BUSY when a party is in another call, grant or availability
     *  check there. As the previous serving host it handles CALL_RELEASE reason ROAMED as any release (end an
     *  established call; deny $27 during setup).
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingCallService {
    public:
        /**
         * @brief Initializes a new instance of the P25RoamingCallService class.
         * @param roaming Unit mobility service whose links and registrations locate the parties (not owned).
         * @param host Network and lookup adapter (not owned; must outlive the service).
         */
        P25RoamingCallService(P25RoamingService* roaming, P25RoamingServiceHost* host);
        /**
         * @brief Copy construction is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         */
        P25RoamingCallService(const P25RoamingCallService& other) = delete;
        /**
         * @brief Copy assignment is disabled; the service owns a mutex and live call state.
         * @param other Service that would be copied.
         * @returns P25RoamingCallService& This instance.
         */
        P25RoamingCallService& operator=(const P25RoamingCallService& other) = delete;

        /**
         * @brief Processes one call control message (a CALL_* sub-function, or a general response rejecting one).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @param nowMs Current time in milliseconds.
         */
        void process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs);
        /**
         * @brief Releases every call using a link that went down, toward the call's other hop.
         * @param link Link.
         */
        void linkDown(const P25RoamingLink& link);
        /**
         * @brief Sets the time without voice after which a role other than the called home releases an established
         *  call (system.p25RoamingCallIdleTimeout). The called home decides the call's end with Tu2uhangtime (BACA
         *  6.5.2.3(16), 6.5.7); this timer is the other roles' safety net for a release that never arrives.
         * @param ms Idle time in milliseconds; a value below ROAM_CALL_IDLE_TIMEOUT_MS is raised to it.
         */
        void setIdleTimeout(uint32_t ms);
        /**
         * @brief Runs the setup, confirm, hang and idle timers and the in-call roaming setup timer, and checks where the
         *  parties of each call are: a home sets up an in-call roaming segment for a party that moved, and fails or
         *  releases a call whose party it finds radio inhibited; another role releases a call whose party left it.
         * @param nowMs Current time in milliseconds.
         */
        void clock(uint64_t nowMs);
        /**
         * @brief Maps a unit-to-unit voice frame to an established call. While a party moves to a new serving RFSS its
         *  voice is not taken from, and nothing is sent toward, the previous serving RFSS; the new segment carries
         *  voice once it is up.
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
        CallVoiceRoute::E routeVoice(const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool srcSuid, bool dstSuid,
            uint32_t netId, uint32_t sysId, uint32_t streamId, uint64_t nowMs, CallVoiceHop& hop);
        /**
         * @brief Gets whether an established call carries voice between two Unit IDs that arrives on a link. A
         *  unit-to-unit terminator carries no unit-to-unit flag in its header, so the call record is the only way to
         *  tell it from the terminator of a group call.
         * @param ingress Link the frame arrived on (a voice channel already normalized to its control channel host).
         * @param srcId Source Unit ID from the frame header.
         * @param dstId Destination Unit ID from the frame header.
         * @returns bool True if an established call maps voice from srcId to dstId arriving on the link; otherwise, false.
         */
        bool carries(const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId) const;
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
            uint64_t linkKey = 0U;                      //!< P25RoamingLink::key() of the host or link holding the registration.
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
            bool known = false;                         //!< Flag indicating the home RID ACL lists the party, enabled or
                                                        //!<  not (own parties only).
            bool inhibited = false;                     //!< Flag indicating the home records the party radio inhibited
                                                        //!<  after an inhibit command (own parties only).
            uint32_t localPeer = 0U;                    //!< Host peer holding the party's P25 registration (own parties only).
            roaming::UnitProfile profile;               //!< Unit service profile this home states (own parties only).
        };

        /**
         * @brief Position of a hop within a call record.
         * @ingroup fne_network
         */
        enum HopPosition : uint8_t {
            HOP_PREV = 0U,                              //!< The hop toward the calling side
            HOP_NEXT = 1U,                              //!< The hop toward the called side
            HOP_ROAM = 2U                               //!< The home's in-call roaming segment still being set up
        };

        /**
         * @brief One end of a call record: a link and the segment ID used on it.
         * @ingroup fne_network
         */
        struct Hop {
            P25RoamingLink link;                        //!< Link.
            uint32_t segmentId = 0U;                    //!< Segment ID on the link.
            bool sent = false;                          //!< Flag indicating this FNE sent the segment's CALL_SETUP and so
                                                        //!<  chose its segment ID; otherwise the far end did.
            std::vector<uint8_t> setup;                 //!< CALL_SETUP received on the hop, or sent on it, as encoded; a
                                                        //!<  received copy equal to it is a retransmission.
            uint8_t answerSubFunc = 0U;                 //!< Sub-function of answer (0 when none was sent).
            std::vector<uint8_t> answer;                //!< Received hop: the last CALL_PROGRESS or the successful
                                                        //!<  CALL_RESULT sent back on it; sent hop: the CALL_CONFIRM sent on
                                                        //!<  it. Sent again for a retransmitted CALL_SETUP or CALL_RESULT.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule of a CALL_SETUP this FNE originated on
                                                        //!<  the hop (an in-call roaming segment) until it is answered.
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
            Location callingAt;                         //!< Calling SU location when the role was taken, or the new
                                                        //!<  serving location an in-call roaming segment was set up to.
            bool watchCalled = false;                   //!< Flag indicating the called SU location is watched.
            Location calledAt;                          //!< Called SU location when the role was taken, or the new
                                                        //!<  serving location an in-call roaming segment was set up to.
            Hop roam;                                   //!< In-call roaming segment the home is setting up toward the
                                                        //!<  party's new serving RFSS; no link when none is pending.
            bool roamCalling = false;                   //!< Flag indicating the pending segment serves the calling SU.
            uint64_t roamDeadlineMs = 0U;               //!< Time the pending segment's setup timer expires, in
                                                        //!<  milliseconds.
        };

        /** @brief Segment key: (P25RoamingLink::key(), segment ID). */
        typedef std::pair<uint64_t, uint32_t> SegmentKey;

        P25RoamingService* m_roaming;
        P25RoamingServiceHost* m_host;

        mutable std::mutex m_mutex;
        std::map<uint64_t, Call> m_calls;
        std::map<SegmentKey, uint64_t> m_byIn;          // segments whose CALL_SETUP this FNE received
        std::map<SegmentKey, uint64_t> m_byOut;         // segments whose CALL_SETUP this FNE sent
        uint64_t m_nextRecordId;
        uint32_t m_nextSegmentId;
        std::map<SegmentKey, uint64_t> m_voiceWarned;
        uint64_t m_lastWatchMs;
        uint32_t m_idleTimeoutMs;                       //!< Idle time of an established call at a role other than the
                                                        //!<  called home, in milliseconds.
        roaming::P25RoamingAnswerCache m_answers;       //!< Answers to CALL_SETUPs whose record is gone (empty when the
                                                        //!<  call ended without one), and the CALL_RELEASE_ACKs of
                                                        //!<  CALL_RELEASEs handled.
        roaming::P25RoamingAckList m_acks;              //!< CALL_RELEASEs, and failures sent after a provisional answer,
                                                        //!<  retransmitted on their hop until acknowledged.
        std::vector<uint8_t> m_request;                 //!< CALL_SETUP being handled, as received (empty otherwise).
        P25RoamingLink m_requestLink;                   //!< Link m_request arrived on.
        uint32_t m_requestSegment;                      //!< Segment ID of m_request.
        uint64_t m_nowMs;                               //!< Time of the message or clock being handled, in milliseconds.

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
         * @brief Builds a message naming a call (call ID, origin and parties) with the default hop count.
         * @param call Call record.
         * @param subFunc ROAMING sub-function.
         * @returns roaming::CallMessage Message.
         */
        static roaming::CallMessage messageFor(const Call& call, uint8_t subFunc);
        /**
         * @brief Rebuilds a link from its map key.
         * @param key P25RoamingLink::key() value.
         * @returns P25RoamingLink Link.
         */
        static P25RoamingLink linkOfKey(uint64_t key);
        /**
         * @brief Checks that a message names a call record's call (call ID, origin and parties).
         * @param call Call record.
         * @param msg Message.
         * @returns bool True if the message names the call; otherwise, false.
         */
        static bool sameCall(const Call& call, const roaming::CallMessage& msg);
        /**
         * @brief Checks whether a frame comes from one party of an established call, on the link that party's side of the
         *  call uses.
         * @param call Call record.
         * @param ingress Link the frame arrived on.
         * @param srcId Source Unit ID from the frame header.
         * @param dstId Destination Unit ID from the frame header.
         * @param[out] toCalled Set to true when the frame comes from the calling side (toward the called party); false
         *  when it comes from the called side. Written only when the function returns true.
         * @returns bool True if the frame belongs to the call; otherwise, false.
         */
        static bool fromParty(const Call& call, const P25RoamingLink& ingress, uint32_t srcId, uint32_t dstId, bool& toCalled);
        /**
         * @brief Checks whether a hop is a link and segment.
         * @param hop Hop.
         * @param link Link.
         * @param segmentId Segment ID.
         * @returns bool True if the hop uses that link and segment ID; otherwise, false.
         */
        static bool isHop(const Hop& hop, const P25RoamingLink& link, uint32_t segmentId);
        /**
         * @brief Gets the hop a record's CALL_SETUP arrived on (the far end chose its segment ID).
         * @param call Call record that has not sent CALL_SETUP on both hops.
         * @returns const Hop& The previous hop for a setup that came from the calling side; otherwise, the next hop.
         */
        static const Hop& inHop(const Call& call);
        /**
         * @brief Gets the hop a record's CALL_SETUP was sent on (this FNE chose its segment ID).
         * @param call Call record that has not sent CALL_SETUP on both hops.
         * @returns const Hop& The next hop for a setup that came from the calling side; otherwise, the previous hop.
         */
        static const Hop& outHop(const Call& call);

        /**
         * @brief Checks that a link negotiated unit call control and logs a message dropped on one that did not. Called
         *  before the service lock is taken and again under it, as the link may go down in between (the
         *  P25RoamingService mutex is taken after m_mutex, never the reverse).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @param[out] ingressFne Flag indicating the far end of the link is an FNE.
         * @returns bool True if the link negotiated unit call control; otherwise, false.
         */
        bool ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc, bool& ingressFne) const;
        /**
         * @brief Makes the host-side lookups for a party (called without the service lock).
         * @param suid Party.
         * @param netId This system's WACN ID.
         * @param sysId This system's System ID.
         * @returns PartyView Lookups.
         */
        PartyView viewParty(const roaming::SUID& suid, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Finds where a party is registered (P25RoamingService lookups only; safe under m_mutex).
         * @param suid Party.
         * @param view Host-side lookups for the party.
         * @returns Location Location.
         */
        Location locate(const roaming::SUID& suid, const PartyView& view) const;
        /**
         * @brief Allocates a segment ID this FNE does not already use for a segment it set up on a link (caller holds
         *  m_mutex).
         * @param link Link.
         * @returns uint32_t Segment ID (never 0).
         */
        uint32_t allocateSegment(const P25RoamingLink& link);
        /**
         * @brief Stores a call record and indexes its hops (caller holds m_mutex).
         * @param call Call record.
         * @returns uint64_t Record ID.
         */
        uint64_t storeCall(const Call& call);
        /**
         * @brief Removes a call record and its segment index entries (caller holds m_mutex).
         * @param id Record ID.
         */
        void eraseCall(uint64_t id);
        /**
         * @brief Adds a hop to the segment index its sent flag selects (caller holds m_mutex).
         * @param id Record ID.
         * @param hop Hop; ignored without a link.
         */
        void indexHop(uint64_t id, const Hop& hop);
        /**
         * @brief Removes a hop's segment index entry when it belongs to the record (caller holds m_mutex).
         * @param id Record ID.
         * @param hop Hop; ignored without a link.
         */
        void unindexHop(uint64_t id, const Hop& hop);
        /**
         * @brief Removes a hop from a record without sending on it (caller holds m_mutex).
         * @param id Record ID.
         * @param[in,out] hop Hop of the record; left without a link.
         */
        void detachHop(uint64_t id, Hop& hop);
        /**
         * @brief Checks whether one party of a call has left the serving RFSS the call uses at this FNE: a pending or
         *  detached segment on its side, or, where this FNE is the party's home, a home location that no longer
         *  matches (P25RoamingService lookups only; caller holds m_mutex).
         * @param call Call record.
         * @param calling Flag selecting the calling SU; otherwise, the called SU.
         * @returns bool True if the party's side carries no voice; otherwise, false.
         */
        bool sideMoved(const Call& call, bool calling) const;
        /**
         * @brief Acts as the party's home on finding it at a new location: ends a call still in setup, sets up the
         *  in-call roaming segment toward the new serving RFSS of an established call, or ends the call where that
         *  cannot be done (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         * @param calling Flag selecting the calling SU; otherwise, the called SU.
         * @param loc Party's new location.
         * @param nowMs Current time in milliseconds.
         */
        void partyMoved(ActionList& actions, uint64_t id, bool calling, const Location& loc, uint64_t nowMs);
        /**
         * @brief Handles the new serving RFSS's CALL_RESULT on the home's in-call roaming segment (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         * @param msg Message.
         */
        void handleRoamResult(ActionList& actions, uint64_t id, const roaming::CallMessage& msg);
        /**
         * @brief Completes in-call roaming at the home: confirms the new segment, tears down the previous one and puts
         *  the new segment in its place (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         */
        void roamComplete(ActionList& actions, uint64_t id);
        /**
         * @brief Queues a call control message for sending after the lock is released.
         * @param actions Deferred action list.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const P25RoamingLink& link, const roaming::CallMessage& msg) const;
        /**
         * @brief Encodes a call control message in the version negotiated on a link.
         * @param link Destination link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encodeCall(const P25RoamingLink& link, const roaming::CallMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Queues a CALL_RESULT failure toward the calling side of a segment (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param link Link toward the calling side.
         * @param segmentId Segment ID on that link.
         * @param request Message naming the call.
         * @param result Failure code (CallResult::E).
         */
        void queueFailure(ActionList& actions, const P25RoamingLink& link, uint32_t segmentId, const roaming::CallMessage& request,
            uint8_t result);
        /**
         * @brief Sends a failed CALL_RESULT back on the hop a CALL_SETUP arrived on, keeps it for a retransmission of that
         *  setup, and retransmits it until a CALL_CONFIRM acknowledges it when a provisional answer went back first
         *  (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param in Hop the setup arrived on.
         * @param rsp Failure.
         */
        void answerFailure(ActionList& actions, const Hop& in, const roaming::CallMessage& rsp);
        /**
         * @brief Sends an answer back on the hop a CALL_SETUP arrived on and keeps the last provisional or the successful
         *  answer there for a retransmission of the setup (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param[in,out] in Hop the setup arrived on.
         * @param msg CALL_PROGRESS or successful CALL_RESULT.
         */
        void answerHop(ActionList& actions, Hop& in, const roaming::CallMessage& msg);
        /**
         * @brief Queues a CALL_RELEASE on a hop of a call and retransmits it until its CALL_RELEASE_ACK arrives (caller
         *  holds m_mutex).
         * @param actions Deferred action list.
         * @param call Call record.
         * @param hop Hop to release.
         * @param direction Release direction (CallReleaseDir::E).
         * @param reason Release reason (CallReleaseReason::E).
         */
        void queueRelease(ActionList& actions, const Call& call, const Hop& hop, uint8_t direction, uint8_t reason);
        /**
         * @brief Answers a retransmitted CALL_SETUP on a segment this FNE holds: with the answer it last sent back, or
         *  by forwarding the setup again along the same route while no answer has come (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param id Record ID.
         * @param msg Message.
         */
        void repeatedSetup(ActionList& actions, const P25RoamingLink& ingress, uint64_t id, const roaming::CallMessage& msg);
        /**
         * @brief Answers a retransmitted successful CALL_RESULT on a segment this FNE sent the setup on: with the
         *  CALL_CONFIRM it sent there, or by relaying the result again while no confirmation has come (caller holds
         *  m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param id Record ID.
         * @param msg Message.
         */
        void repeatedResult(ActionList& actions, const P25RoamingLink& ingress, uint64_t id, const roaming::CallMessage& msg);
        /**
         * @brief Releases a call record toward both of its hops, cancels a pending in-call roaming segment, and removes
         *  the record (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param id Record ID.
         * @param reason Release reason (CallReleaseReason::E).
         */
        void releaseBoth(ActionList& actions, uint64_t id, uint8_t reason);
        /**
         * @brief Fails a call record during setup: CALL_RESULT toward the hop the setup came from, cancel toward the hop
         *  it was sent on, and removes it (caller holds m_mutex).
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
        void handleSetup(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne, const roaming::CallMessage& msg,
            const PartyView& calling, const PartyView& called, uint64_t nowMs);
        /**
         * @brief Applies the collision rule to an arriving CALL_SETUP (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @returns bool True if the arriving setup may proceed; false if it lost and was answered VCE_COLLIDING_CALL.
         */
        bool resolveCollision(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg);
        /**
         * @brief Handles an in-call roaming CALL_SETUP asking for the calling serving role, which arrives from the
         *  called side (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on (toward the calling home).
         * @param msg Message.
         * @param calling Host-side lookups for the calling SU.
         * @param hops Hop count left for forwarding.
         * @param nowMs Current time in milliseconds.
         */
        void handleRoamingCallingSetup(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg,
            const PartyView& calling, uint8_t hops, uint64_t nowMs);
        /**
         * @brief Sends a call's CALL_SETUP on a link, records the hop it was sent on and stores the record (caller holds
         *  m_mutex).
         * @param actions Deferred action list.
         * @param call Call record (not yet stored).
         * @param egress Link toward the target role.
         * @param targetRole Role asked of the receiver (CallRole::E).
         * @param hopCount Hop count to send.
         * @param towardCalling Flag indicating the setup travels toward the calling side (an in-call roaming segment
         *  for the calling SU); otherwise, toward the called side.
         * @param nowMs Current time in milliseconds.
         */
        void forwardSetup(ActionList& actions, Call& call, const P25RoamingLink& egress, uint8_t targetRole, uint8_t hopCount,
            bool towardCalling, uint64_t nowMs);
        /**
         * @brief Handles a CALL_PROGRESS (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleProgress(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_RESULT (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleResult(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_CONFIRM (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param nowMs Current time in milliseconds.
         */
        void handleConfirm(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles a CALL_RELEASE (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param calling Host-side lookups for the calling SU.
         * @param called Host-side lookups for the called SU.
         * @param nowMs Current time in milliseconds.
         */
        void handleRelease(ActionList& actions, const P25RoamingLink& ingress, const roaming::CallMessage& msg, const PartyView& calling,
            const PartyView& called, uint64_t nowMs);
        /**
         * @brief Finds the record and hop a CALL_RELEASE arrived on: the previous hop for TOWARD_CALLED, the next hop for
         *  TOWARD_CALLING, or the home's pending in-call roaming segment (caller holds m_mutex).
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param[out] id Record ID; written only on success.
         * @param[out] position Hop position (HopPosition); written only on success.
         * @returns bool True if a matching record exists; otherwise, false.
         */
        bool findReleased(const P25RoamingLink& ingress, const roaming::CallMessage& msg, uint64_t& id, uint8_t& position) const;
        /**
         * @brief Handles a general response rejecting a CALL_SETUP this FNE sent (caller holds m_mutex).
         * @param actions Deferred action list.
         * @param ingress Link the message arrived on.
         * @param segmentId Segment ID (header transaction ID).
         * @param rejectedSubFunc Rejected sub-function.
         */
        void handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t segmentId, uint8_t rejectedSubFunc);
        /**
         * @brief Finds a record by segment and checks the message names the same call (caller holds m_mutex).
         * @param index Segment index (m_byIn or m_byOut).
         * @param ingress Link the message arrived on.
         * @param msg Message.
         * @param[out] id Record ID; written only on success.
         * @returns bool True if a matching record exists; otherwise, false.
         */
        bool findCall(const std::map<SegmentKey, uint64_t>& index, const P25RoamingLink& ingress, const roaming::CallMessage& msg,
            uint64_t& id) const;
    };
} // namespace network

#endif // __FNE_P25_ROAMING_CALL_SERVICE_H__
