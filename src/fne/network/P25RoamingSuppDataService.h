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
 * @file P25RoamingSuppDataService.h
 * @ingroup fne_network
 * @file P25RoamingSuppDataService.cpp
 * @ingroup fne_network
 */
#if !defined(__FNE_P25_ROAMING_SUPP_DATA_SERVICE_H__)
#define __FNE_P25_ROAMING_SUPP_DATA_SERVICE_H__

#include "fne/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/P25RoamingService.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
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
     * @brief State of this FNE's Group SD interest registration for a group homed in another system (TIA-102.BACA-B
     *  mobility object class 4).
     * @ingroup fne_network
     */
    namespace SdInterestState {
        /** @brief Interest Registration State */
        enum E : uint8_t {
            REGISTERING = 0U,                           //!< Registration sent; no answer yet
            REGISTERED = 1U,                            //!< The group home accepted; refreshed before expiry
            UNREACHABLE = 2U,                           //!< Timeout or no link toward the group home; retried after RetryTime
            UNKNOWN = 3U,                               //!< MME_OBJECT_UNKNOWN; no further attempt while the trigger lasts
            STOPPED = 4U                                //!< MME_OBJECT_REG_DISALLOWED or GEN_PROC_UNSUPPORTED; no retry until a
                                                        //!<  new trigger
        };
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Interface through which supplementary data reads this FNE's local group affiliations.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingSuppDataHost {
    public:
        /**
         * @brief Finalizes a instance of the P25RoamingSuppDataHost class.
         */
        virtual ~P25RoamingSuppDataHost() = default;

        /**
         * @brief Gets the local talkgroup a unit at a host is affiliated to.
         * @param peerId Host peer ID.
         * @param suid Unit, by home identity.
         * @param own Flag indicating the unit is homed in this system (its affiliation is held by Unit ID; a roamer's by
         *  its SUID registration).
         * @returns uint32_t Talkgroup of this system, or 0 when the unit is not affiliated there.
         */
        virtual uint32_t localGroupAffiliation(uint32_t peerId, const roaming::SUID& suid, bool own) = 0;
        /**
         * @brief Gets the host peers holding at least one affiliation to a talkgroup of this system.
         * @param groupId Talkgroup of this system.
         * @returns std::vector<uint32_t> Host peer IDs.
         */
        virtual std::vector<uint32_t> localGroupPeers(uint32_t groupId) = 0;
        /**
         * @brief Shows an emergency alarm or its cancellation from another system to this FNE's own peers as the
         *  emergency alarm trunking block of a local alarm, and a group emergency cancellation to this FNE's consoles
         *  as the group voice cancel service trunking block.
         * @param msg Group-addressed EMERG_ALARM, EMERG_ALARM_CANCEL or GROUP_EMERG_CANCEL request.
         * @param hostPeers Host peers holding the group here.
         */
        virtual void groupEmergency(const roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) = 0;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements supplementary data services between systems at the FNE (the TIA-102.BACD-B SD Distribution
     *  procedures, carried over DVM ROAMING SD_* messages instead of SIP), and the Group SD interest registration
     *  (TIA-102.BACA-B mobility object class 4) that tells a group home which serving RFSSs want group data.
     *
     *  A request runs Calling Serving -> Calling Home -> Destination Home -> Destination Serving. Each FNE takes the
     *  roles its identity and registrations give it, collapses adjacent local roles, and relays transit hops along
     *  P25RoamingService::systemLink(). The sender of each hop's request chooses its transaction ID; the response and any
     *  secondary response on that hop carry it. The destination home fans a group request out to every serving RFSS with
     *  a Group SD interest registration and to its own sites; the first success is returned, and every other serving
     *  RFSS still waiting is sent a secondary response.
     *
     *  Host contract (host <-> its FNE, roaming capable links):
     *  - Calling side: for a request whose source is a roamer, or whose destination unit is foreign or away, or whose
     *    destination group is foreign, the host sends SD_REQ with target role CALLING_SERVING, a transaction ID of its
     *    own, the tag (its own RFSS identity and a sequence number it increments), source and destination by full
     *    identity, the function and its parameter octets. It may leave the affiliated group zero; the FNE fills it from
     *    the host's group report or the unit's local affiliation. The FNE answers exactly one SD_RSP: SUCCESS (with the
     *    response parameters of s-qry or i-rgrp), or an SDE_* code.
     *  - Called side: the FNE sends SD_REQ with target role CALLED_SERVING and an FNE-chosen transaction ID for delivery
     *    to an SU at the host's site (or to a group at the site). The host delivers it on air and answers one SD_RSP
     *    within ROAM_SD_LOCAL_TIMEOUT_MS: SUCCESS when the SU acknowledges (with response parameters for s-qry and
     *    i-rgrp; for a group request once it has been sent), SDE_SU_NR_AT_SERVING when the SU is not at the site, or
     *    SDE_UNSUCCESSFUL_FWD when the SU did not answer.
     *  - An SD_SRSP from the FNE gives the final outcome after another serving RFSS answered first, or after this host's
     *    error answer; the host stops any retry of the delivery.
     *  - A host may receive a group request that it originated; it recognizes its own tag and does not repeat it on air.
     *  - Until hosts send SD_REQ, a supplementary data trunking block with a roaming party reaches this FNE's own sites
     *    only (TagP25Data), never another system.
     *
     *  On-air mapping of a result for the requesting SU (* = closest available reason, no exact AABC code):
     *  SUCCESS -> ACK_RSP_FNE or the forwarded response; SDE_CALLING_NR -> DENY_REQ_UNIT_NOT_REG_HOME;
     *  SDE_CALLING_UNKNOWN -> DENY_REQ_UNIT_NOT_VALID; SDE_CALLING_INHIBITED -> DENY_REQ_UNIT_NOT_VALID*;
     *  SDE_CALLING_NOT_AUTH -> DENY_REQ_UNIT_NOT_AUTH*; SDE_CALLED_NR -> DENY_TGT_UNIT_NOT_REG_HOME;
     *  SDE_CALLED_UNKNOWN (and obsolete 0x73) -> DENY_TGT_UNIT_NOT_VALID; SDE_CALLED_INHIBITED -> DENY_TGT_UNIT_NOT_VALID*;
     *  SDE_CALLED_NOT_AUTH -> DENY_TGT_UNIT_NOT_AUTH*; SDE_HOME_RFSS_UNKNOWN -> DENY_TGT_HOME_UNKNOWN (unit) or
     *  DENY_TGT_GROUP_NOT_VALID* (group); SDE_GROUP_UNKNOWN (and obsolete 0x72) -> DENY_TGT_GROUP_NOT_VALID;
     *  SDE_NULL_TARGET -> DENY_TGT_GROUP_NOT_VALID*; SDE_SU_NR_AT_SERVING and SDE_UNSUCCESSFUL_FWD ->
     *  DENY_TGT_UNIT_UNAVAILABLE*; SDE_RESPONSE_TIMEOUT -> DENY_CALL_TIMEOUT*; SDE_TRANSPORT_FAILURE and
     *  SDE_DOWNSTREAM_TIMEOUT -> DENY_NO_NET_RSRC_AVAIL*; SDE_REQUEST_UNKNOWN and obsolete 0x71 -> DENY_SYS_UNSUPPORTED_SVC*.
     *  Radio inhibit and uninhibit (local policy): as the destination home of one of this system's units, the FNE
     *  refuses r-inh and r-uinh with SDE_CALLED_NOT_AUTH unless the requester is a unit of this system that passed the
     *  calling home checks here, or a unit of another system listed in system.p25RoamingInhibitSystems whose request
     *  arrived on the link toward that system. As the destination serving FNE of a roamer, it delivers r-inh and r-uinh
     *  only when they arrive on the link toward the roamer's home (ServingRecord::homeLink), and otherwise answers
     *  SDE_SU_NR_AT_SERVING. A refused request is sent nowhere else, and the unit's inhibit state is not changed.
     *  Operator requests (local policy): an operator, an administrator in BACD's terms (2.1.1.11, 2.1.1.12), names
     *  this system's General FNE address as the source of a radio inhibit or uninhibit it starts at a site host. As
     *  calling serving and calling home, the FNE takes a request with that source only from a host link of this system
     *  whose peer ID system.p25RoamingOperatorPeers lists, and only for r-inh and r-uinh, and holds the source known,
     *  registered and authorized for it (BACD 5.4.2(2)); any other request with that source in those roles is refused
     *  SDE_CALLING_NOT_AUTH before any record changes or anything is sent on. The destination home then applies its own
     *  rules above, as for any requester of this system.
     *  Link rule (local policy, P25RoamingService::admitLinkClaim): an SD_REQ from another FNE speaks for one system,
     *  the calling serving RFSS (tag) for the calling home role, the source's home for the called home role, and the
     *  destination's home (unit or group) for the called serving role; a Group SD interest registration or
     *  deregistration speaks for the serving RFSS it names. At every FNE it reaches, home or transit, it is accepted only
     *  from the link of that system or a link system.p25RoamingPeerSystems lists the system behind, and is otherwise
     *  refused before any record changes or anything is sent on: SDE_CALLING_NR, SDE_CALLED_NOT_AUTH,
     *  SDE_SU_NR_AT_SERVING (unit) or SDE_GROUP_UNKNOWN (group) by role, MME_OBJECT_REG_DISALLOWED for an interest
     *  registration and MME_OBJ_NOT_REG_AT_SERV for an interest deregistration. Responses, secondary responses and
     *  general responses are matched to the link of the transaction leg they answer and are not checked again.
     * @ingroup fne_network
     */
    class HOST_SW_API P25RoamingSuppDataService {
#if defined(CATCH2_TEST_COMPILATION)
        friend class ::FNETestHooks;
#endif
    public:
        /**
         * @brief Initializes a new instance of the P25RoamingSuppDataService class.
         * @param roaming Unit and group mobility service whose links and registrations locate the parties (not owned).
         * @param host Network and lookup adapter (not owned; must outlive the service).
         * @param sdHost Local affiliation adapter (not owned; must outlive the service).
         */
        P25RoamingSuppDataService(P25RoamingService* roaming, P25RoamingServiceHost* host, P25RoamingSuppDataHost* sdHost);
        /**
         * @brief Copy construction is disabled; the service owns a mutex and live transaction state.
         * @param other Service that would be copied.
         */
        P25RoamingSuppDataService(const P25RoamingSuppDataService& other) = delete;
        /**
         * @brief Copy assignment is disabled; the service owns a mutex and live transaction state.
         * @param other Service that would be copied.
         * @returns P25RoamingSuppDataService& This instance.
         */
        P25RoamingSuppDataService& operator=(const P25RoamingSuppDataService& other) = delete;

        /**
         * @brief Processes one supplementary data message (an SD_* sub-function, or a general response rejecting one).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         * @param nowMs Current time in milliseconds.
         */
        void process(const P25RoamingLink& ingress, uint8_t subFunc, const uint8_t* data, uint32_t length, uint64_t nowMs);
        /**
         * @brief Fails every request leg using a link that went down, and drops the interest registrations it carried.
         * @param link Link.
         */
        void linkDown(const P25RoamingLink& link);
        /**
         * @brief Runs the transaction timers and the Group SD interest registrations.
         * @param nowMs Current time in milliseconds.
         */
        void clock(uint64_t nowMs);
        /**
         * @brief Sets the other systems whose requests to inhibit or uninhibit this system's units are accepted
         *  (system.p25RoamingInhibitSystems), replacing the previous list. An entry naming this system has no effect;
         *  an empty list accepts no other system.
         * @param systems Accepted requesting systems.
         */
        void setInhibitSystems(const std::vector<P25RoamingInhibitSystem>& systems);
        /**
         * @brief Sets this system's site hosts allowed to originate an operator's radio inhibit or uninhibit with this
         *  system's General FNE address as the source (system.p25RoamingOperatorPeers), replacing the previous list. An
         *  empty list allows no host.
         * @param peers Allowed host peer IDs.
         */
        void setOperatorPeers(const std::vector<uint32_t>& peers);

    private:
        /**
         * @brief State of one leg of a transaction.
         * @ingroup fne_network
         */
        enum LegState : uint8_t {
            LEG_PENDING = 0U,                           //!< Request sent; no answer yet
            LEG_SUCCESS = 1U,                           //!< Answered with success
            LEG_ERROR = 2U,                             //!< Answered with an unsuccessful SD response; waits for a secondary
            LEG_REJECTED = 3U,                          //!< Answered with a hop-level rejection
            LEG_FAILED = 4U                             //!< Link down, link without supplementary data, or send failure
        };

        /**
         * @brief One downstream hop of a transaction.
         * @ingroup fne_network
         */
        struct Leg {
            P25RoamingLink link;                        //!< Link the request was sent on.
            uint32_t txnId = 0U;                        //!< Transaction ID this FNE chose for the hop.
            bool host = false;                          //!< Flag indicating the far end is a site host.
            uint8_t state = LEG_PENDING;                //!< Leg state (LegState).
            uint8_t result = 0U;                        //!< Result the leg answered (SuppDataResult::E).
            uint64_t deadlineMs = 0U;                   //!< Local timeout of a host leg in milliseconds, or 0.
            std::vector<uint8_t> bytes;                 //!< Request sent on the leg as encoded; sent again, unchanged,
                                                        //!<  when the request is retransmitted to this FNE.
        };

        /**
         * @brief Timer a transaction runs until it answers.
         * @ingroup fne_network
         */
        enum TxnTimer : uint8_t {
            TIMER_GUARD = 0U,                           //!< Relay without a timer of its own (ROAM_SD_GUARD_MS)
            TIMER_END2END = 1U,                         //!< SD_End2End_Timeout at the calling serving FNE
            TIMER_CALLED_HOME = 2U                      //!< SD_CalledHome_Timeout at the destination home
        };

        /**
         * @brief Role bits a transaction holds.
         * @ingroup fne_network
         */
        enum RoleBit : uint8_t {
            ROLE_CALLING_SERVING = 0x01U,               //!< Calling serving role (request from a host)
            ROLE_CALLING_HOME = 0x02U,                  //!< Calling home role
            ROLE_DEST_HOME = 0x04U,                     //!< Destination home role (fans out, sends secondaries)
            ROLE_DEST_SERVING = 0x08U                   //!< Destination serving role (delivers to hosts)
        };

        /**
         * @brief One supplementary data transaction at this FNE.
         * @ingroup fne_network
         */
        struct Txn {
            roaming::SuppDataMessage req;               //!< Request as received (affiliated group filled at the calling serving).
            P25RoamingLink prev;                        //!< Link the request arrived on.
            uint32_t prevTxnId = 0U;                    //!< Transaction ID of the arriving hop.
            uint8_t roles = 0U;                         //!< Roles held (RoleBit).
            std::vector<Leg> legs;                      //!< Downstream hops.
            uint8_t timer = TIMER_GUARD;                //!< Timer run until the answer (TxnTimer).
            uint64_t deadlineMs = 0U;                   //!< Expiry of the timer in milliseconds.
            bool answered = false;                      //!< Flag indicating the final response has been sent.
            roaming::SuppDataMessage answer;            //!< Final response sent (re-sent on a repeated request).
            bool secondaryRelayed = false;              //!< Flag indicating a secondary response has been relayed downstream.
            uint64_t lingerUntilMs = 0U;                //!< Time the answered transaction is discarded in milliseconds.
            std::vector<uint8_t> received;              //!< Request as received (keys the kept answer).
            bool origin = false;                        //!< Flag indicating this FNE originated the request (a pending
                                                        //!<  Radio Uninhibit started again); it has no upstream hop.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule of the legs of a request this FNE
                                                        //!<  originated, which no upstream hop retransmits.
        };

        /**
         * @brief This FNE's Group SD interest registration for a group homed in another system.
         * @ingroup fne_network
         */
        struct InterestServing {
            roaming::SGID sgid;                         //!< Group homed in another system.
            uint8_t state = SdInterestState::REGISTERING; //!< Registration state (SdInterestState::E).
            P25RoamingLink link;                        //!< Link toward the group home used by the last request.
            P25RoamingLink homeLink;                    //!< Link the group home's last successful answer arrived on (invalid
                                                        //!<  until one does); its group deliveries arrive only on it.
            uint32_t txnId = 0U;                        //!< Transaction ID of the open registration, or 0.
            uint64_t sentMs = 0U;                       //!< Time the open registration was sent in milliseconds.
            uint64_t refreshAtMs = 0U;                  //!< Time of the next refresh in milliseconds (REGISTERED).
            uint64_t expiresAtMs = 0U;                  //!< Expiry of the registration in milliseconds (REGISTERED).
            uint64_t retryAtMs = 0U;                    //!< Earliest retry in milliseconds (UNREACHABLE).
            std::vector<uint8_t> bytes;                 //!< Open registration as sent, retransmitted unchanged.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule of the open registration.
            uint32_t resyncsSeen = 0U;                  //!< Count of the group's Serving Registration sent again after a
                                                        //!<  link came up (P25RoamingService::groupResyncs) last acted on.
        };

        /**
         * @brief Group SD interest registration of a serving RFSS: held by the group home, and by a transit FNE that
         *  relayed it (to route group requests back toward that serving RFSS).
         * @ingroup fne_network
         */
        struct InterestRecord {
            roaming::SGID sgid;                         //!< Group.
            roaming::RfssIdentity serving;              //!< Registered serving RFSS.
            P25RoamingLink link;                        //!< Link toward the serving RFSS.
            uint64_t expiresAtMs = 0U;                  //!< Expiry in milliseconds.
            uint32_t resyncsSeen = 0U;                  //!< Transit only: count of the relayed group Serving Registration
                                                        //!<  sent again after a link came up last acted on.
        };

        /**
         * @brief Interest registration or deregistration this FNE relays toward a group home.
         * @ingroup fne_network
         */
        struct InterestRelay {
            P25RoamingLink ingress;                     //!< Link the request arrived on.
            uint32_t ingressTxnId = 0U;                 //!< Transaction ID of the arriving request.
            uint8_t subFunc = 0U;                       //!< Relayed request sub-function.
            roaming::SGID sgid;                         //!< Group.
            roaming::RfssIdentity serving;              //!< Serving RFSS.
            uint64_t sentMs = 0U;                       //!< Time relayed in milliseconds.
            std::vector<uint8_t> received;              //!< Request as received; a copy that matches it from the same link
                                                        //!<  is a retransmission, sent on again with the bytes below.
            P25RoamingLink egress;                      //!< Link it was relayed on toward the group home.
            std::vector<uint8_t> bytes;                 //!< Request as relayed (renumbered) toward the group home.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule of a registration this FNE sent again on
                                                        //!<  behalf of the serving RFSS (invalid ingress) after a link came up.
        };

        /**
         * @brief Group SD interest deregistration this FNE sent, waiting for its answer.
         * @ingroup fne_network
         */
        struct InterestDereg {
            P25RoamingLink link;                        //!< Link it was sent on.
            std::vector<uint8_t> bytes;                 //!< Request as sent, retransmitted unchanged.
            roaming::RetransmitTimer resend;            //!< Retransmission schedule.
            uint64_t sentMs = 0U;                       //!< Time sent in milliseconds.
        };

        /**
         * @brief Host-side lookups made before the transaction lock is taken.
         * @ingroup fne_network
         */
        struct View {
            bool srcOwn = false;                        //!< Flag indicating the source is homed in this system.
            bool srcAuthorized = false;                 //!< Flag indicating the source is enabled in the RID ACL (own source).
            bool srcKnown = false;                      //!< Flag indicating the RID ACL lists the source, enabled or not
                                                        //!<  (own source).
            bool srcInhibited = false;                  //!< Flag indicating the home records the source radio inhibited
                                                        //!<  (own source).
            uint32_t srcPeer = 0U;                      //!< Host peer holding the source's home registration, or 0.
            bool dstOwn = false;                        //!< Flag indicating the destination is homed in this system.
            bool dstAuthorized = false;                 //!< Flag indicating the destination unit is enabled in the RID ACL.
            bool dstKnown = false;                      //!< Flag indicating the RID ACL lists the destination unit, enabled
                                                        //!<  or not.
            bool dstInhibited = false;                  //!< Flag indicating the home records the destination unit radio
                                                        //!<  inhibited.
            uint32_t dstPeer = 0U;                      //!< Host peer holding the destination unit's home registration, or 0.
            bool groupHomed = false;                    //!< Flag indicating the destination group is an active group here.
            std::vector<uint32_t> groupPeers;           //!< Host peers affiliated to the destination group (own group).
        };

        typedef std::pair<uint64_t, uint32_t> HopKey;
        typedef std::tuple<uint64_t, uint32_t, uint8_t, uint64_t> TagKey;

        P25RoamingService* m_roaming;
        P25RoamingServiceHost* m_host;
        P25RoamingSuppDataHost* m_sdHost;

        mutable std::mutex m_mutex;
        std::map<uint64_t, Txn> m_txns;
        std::map<HopKey, uint64_t> m_byPrev;
        std::map<HopKey, uint64_t> m_byNext;
        std::map<TagKey, uint64_t> m_byTag;
        uint64_t m_nextRecordId;
        uint32_t m_nextTxnId;
        uint32_t m_nextTagSeq;                          //!< Last SD tag sequence number of a request this FNE originated.
        uint64_t m_lastNowMs;

        std::map<uint64_t, InterestServing> m_interestServing;
        std::map<std::pair<uint64_t, uint64_t>, InterestRecord> m_interestHome;
        std::map<std::pair<uint64_t, uint64_t>, InterestRecord> m_interestTransit;
        std::map<HopKey, InterestRelay> m_interestRelay;
        std::map<uint32_t, InterestDereg> m_interestDeregs;     //!< Open interest deregistrations, by transaction ID.
        mutable roaming::P25RoamingAnswerCache m_interestAnswers;   //!< Answers kept for retransmitted interest requests.
        roaming::P25RoamingAnswerCache m_requestAnswers;    //!< Final SD responses kept for retransmitted SD requests
                                                            //!<  after their transaction is discarded.
        std::vector<uint8_t> m_received;                //!< SD request being handled, as received (empty otherwise).

        std::set<uint32_t> m_inhibitSystems;            //!< Systems (SUID::systemKey) whose r-inh and r-uinh are accepted.
        std::set<uint32_t> m_operatorPeers;             //!< Host peers allowed to originate operator r-inh and r-uinh.

        /**
         * @brief Makes the host-side lookups for a request.
         * @param msg Request.
         * @param netId This system's WACN ID.
         * @param sysId This system's System ID.
         * @returns View Lookups.
         */
        View viewRequest(const roaming::SuppDataMessage& msg, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Gets the group a source unit is affiliated to at the host that sent its request.
         * @param peerId Host peer ID.
         * @param source Source unit.
         * @param own Flag indicating the source is homed in this system.
         * @param netId This system's WACN ID.
         * @param sysId This system's System ID.
         * @returns roaming::SGID Affiliated group, or all zero.
         */
        roaming::SGID affiliatedGroup(uint32_t peerId, const roaming::SUID& source, bool own, uint32_t netId, uint32_t sysId) const;
        /**
         * @brief Checks that a link negotiated P25 roaming and logs a message dropped on one that did not. Called before
         *  the service lock is taken and again under it, as the link may go down in between (the P25RoamingService
         *  mutex is taken after m_mutex, never the reverse).
         * @param ingress Link the message arrived on.
         * @param subFunc ROAMING sub-function of the message.
         * @returns bool True if the link negotiated P25 roaming; otherwise, false.
         */
        bool ingressCapable(const P25RoamingLink& ingress, uint8_t subFunc) const;
        /**
         * @brief Gets whether the far end of a link is a foreign FNE (rather than a site host).
         * @param link Link.
         * @returns bool True for an FNE link; otherwise, false.
         */
        bool isFneLink(const P25RoamingLink& link) const;
        /**
         * @brief Handles an SD_REQ.
         * @param actions Deferred sends.
         * @param ingress Arrival link.
         * @param ingressFne Flag indicating the arrival link is an FNE link.
         * @param msg Request.
         * @param view Host-side lookups.
         * @param nowMs Current time in milliseconds.
         */
        void handleRequest(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne, const roaming::SuppDataMessage& msg,
            const View& view, uint64_t nowMs);
        /**
         * @brief Handles an SD_RSP from a leg.
         * @param actions Deferred sends.
         * @param ingress Arrival link.
         * @param msg Response.
         * @param nowMs Current time in milliseconds.
         */
        void handleResponse(ActionList& actions, const P25RoamingLink& ingress, const roaming::SuppDataMessage& msg, uint64_t nowMs);
        /**
         * @brief Handles an SD_SRSP from the upstream hop of a transaction.
         * @param actions Deferred sends.
         * @param ingress Arrival link.
         * @param msg Secondary response.
         */
        void handleSecondary(ActionList& actions, const P25RoamingLink& ingress, const roaming::SuppDataMessage& msg);
        /**
         * @brief Handles a ROAM_GEN_RSP rejecting a supplementary data request this FNE sent.
         * @param actions Deferred sends.
         * @param ingress Arrival link.
         * @param txnId Transaction ID of the rejected request.
         * @param rejectedSubFunc Rejected sub-function.
         * @param nowMs Current time in milliseconds.
         */
        void handleRejected(ActionList& actions, const P25RoamingLink& ingress, uint32_t txnId, uint8_t rejectedSubFunc, uint64_t nowMs);
        /**
         * @brief Handles a Group SD interest registration message.
         * @param actions Deferred sends.
         * @param ingress Arrival link.
         * @param ingressFne Flag indicating the arrival link is an FNE link.
         * @param msg Message.
         * @param groupHomed Flag indicating the group is an active group of this system (host-side lookup).
         * @param request Message as received.
         * @param nowMs Current time in milliseconds.
         */
        void handleInterest(ActionList& actions, const P25RoamingLink& ingress, bool ingressFne, const roaming::SuppDataInterestMessage& msg,
            bool groupHomed, const std::vector<uint8_t>& request, uint64_t nowMs);
        /**
         * @brief Encodes a Group SD interest registration message in the version negotiated on a link.
         * @param link Destination link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encodeInterest(const P25RoamingLink& link, const roaming::SuppDataInterestMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Sends a Group SD interest answer, keeping it for a retransmission of the request.
         * @param actions Deferred sends.
         * @param ingress Link the request arrived on.
         * @param request Request as received.
         * @param requestSubFunc Request sub-function.
         * @param rsp Answer.
         * @param nowMs Current time in milliseconds.
         */
        void answerInterest(ActionList& actions, const P25RoamingLink& ingress, const std::vector<uint8_t>& request, uint8_t requestSubFunc,
            const roaming::SuppDataInterestMessage& rsp, uint64_t nowMs);
        /**
         * @brief Sends again the Group SD interest registrations whose group Serving Registration was sent again after a
         *  link came up and accepted, up to ROAM_RESYNC_PER_TICK per call: this FNE's own, and those it relayed for a
         *  serving RFSS behind another link (sent on its behalf).
         * @param actions Deferred sends.
         * @param serving This FNE's serving RFSS identity.
         * @param nowMs Current time in milliseconds.
         */
        void interestResync(ActionList& actions, const roaming::RfssIdentity& serving, uint64_t nowMs);
        /**
         * @brief Allocates a transaction ID not in use as a leg on a link.
         * @param link Link.
         * @returns uint32_t Transaction ID.
         */
        uint32_t allocateTxnId(const P25RoamingLink& link);
        /**
         * @brief Stores a new transaction and indexes its upstream hop and tag.
         * @param txn Transaction.
         * @param tag Tag index key.
         * @returns uint64_t Record ID.
         */
        uint64_t storeTxn(const Txn& txn, const TagKey& tag);
        /**
         * @brief Removes a transaction and its index entries.
         * @param id Record ID.
         */
        void eraseTxn(uint64_t id);
        /**
         * @brief Adds a leg to a transaction and queues its request.
         * @param actions Deferred sends.
         * @param id Record ID.
         * @param link Leg link.
         * @param host Flag indicating the far end is a site host.
         * @param targetRole Role asked of the leg (SuppDataRole::E).
         * @param hopCount Hop count to send.
         * @param serving Destination serving RFSS named in a group request to a serving FNE (else all zero).
         * @param nowMs Current time in milliseconds.
         */
        void addLeg(ActionList& actions, uint64_t id, const P25RoamingLink& link, bool host, uint8_t targetRole, uint8_t hopCount,
            const roaming::RfssIdentity& serving, uint64_t nowMs);
        /**
         * @brief Sends the final response of a transaction upstream and starts its linger time.
         * @param actions Deferred sends.
         * @param txn Transaction.
         * @param result Result (SuppDataResult::E).
         * @param from Successful response whose parameters are returned, or nullptr.
         * @param nowMs Current time in milliseconds.
         */
        void answer(ActionList& actions, Txn& txn, uint8_t result, const roaming::SuppDataMessage* from, uint64_t nowMs);
        /**
         * @brief Encodes an SD_REQ, SD_RSP or SD_SRSP in the version negotiated on a link.
         * @param link Destination link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encodeMessage(const P25RoamingLink& link, const roaming::SuppDataMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Sends a secondary response to every leg of a transaction still waiting (pending, or answered with an
         *  unsuccessful SD response).
         * @param actions Deferred sends.
         * @param txn Transaction.
         * @param result Result carried (SuppDataResult::E).
         * @param from Successful response whose parameters are carried, or nullptr.
         */
        void sendSecondaries(ActionList& actions, Txn& txn, uint8_t result, const roaming::SuppDataMessage* from);
        /**
         * @brief Answers a transaction once every leg has answered or failed, by the destination home and serving rules.
         * @param actions Deferred sends.
         * @param txn Transaction.
         * @param nowMs Current time in milliseconds.
         */
        void evaluate(ActionList& actions, Txn& txn, uint64_t nowMs);
        /**
         * @brief Starts a pending Radio Uninhibit of an own unit again toward the serving RFSS of its home registration
         *  (TIA-102.AABD-B 13.4.1), as an r-uinh request this FNE originates as destination home from the system's
         *  General FNE address (BACD 2.1.1 item 3; an administrator is a console with an SUID, BACD 2.1.1.12). Nothing is
         *  sent while an uninhibit of the unit is open here, or when it is no longer pending or registered nowhere.
         * @param actions Deferred sends.
         * @param unit Unit of this system.
         * @param nowMs Current time in milliseconds.
         */
        void originateUninhibit(ActionList& actions, const roaming::SUID& unit, uint64_t nowMs);
        /**
         * @brief Queues a hop-level rejection of a request back on its arrival link.
         * @param actions Deferred sends.
         * @param link Arrival link.
         * @param request Request.
         * @param result Result (SuppDataResult::E).
         */
        void queueReject(ActionList& actions, const P25RoamingLink& link, const roaming::SuppDataMessage& request, uint8_t result) const;
        /**
         * @brief Queues an encoded SD_REQ, SD_RSP or SD_SRSP for sending after the lock is released.
         * @param actions Deferred sends.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const P25RoamingLink& link, const roaming::SuppDataMessage& msg) const;
        /**
         * @brief Queues an encoded Group SD interest registration message for sending after the lock is released.
         * @param actions Deferred sends.
         * @param link Destination link.
         * @param msg Message.
         */
        void queueInterest(ActionList& actions, const P25RoamingLink& link, const roaming::SuppDataInterestMessage& msg) const;
        /**
         * @brief Queues showing an emergency alarm or its cancellation that another system raised to this FNE's own peers
         *  (an alarm raised at one of this system's sites already reached them as a trunking block), and a group
         *  emergency cancellation wherever it was raised (it has no trunking block between a site and its FNE).
         * @param actions Deferred sends.
         * @param msg Group-addressed request.
         * @param hostPeers Host peers holding the group here.
         */
        void queueEmergency(ActionList& actions, const roaming::SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) const;
        /**
         * @brief Checks whether a function is still delivered to a radio inhibited unit (BACD 5.4.3(2)(e)).
         * @param function Function (SuppDataFunction::E).
         * @returns bool True for RADIO_UNINHIBIT, RADIO_CHECK and RADIO_DETACH; otherwise, false.
         */
        static bool reachesInhibited(uint8_t function);
        /**
         * @brief Checks whether a function is radio inhibit or radio uninhibit.
         * @param function Function (SuppDataFunction::E).
         * @returns bool True for RADIO_INHIBIT and RADIO_UNINHIBIT; otherwise, false.
         */
        static bool isInhibitFunction(uint8_t function);
        /**
         * @brief Checks whether a function is one a unit of another system may request of this system's units only
         *  when its system is listed in system.p25RoamingInhibitSystems.
         * @param function Function (SuppDataFunction::E).
         * @returns bool True for RADIO_INHIBIT, RADIO_UNINHIBIT, RADIO_DETACH, INDIV_REGROUP, INDIV_REGROUP_CANCEL and
         *  RADIO_UNIT_MONITOR; otherwise, false (RADIO_CHECK and the functions that need no such permission).
         */
        static bool isGatedFunction(uint8_t function);
        /**
         * @brief Checks, at the destination home of one of this system's units, whether a request for a gated function
         *  (isGatedFunction()) is accepted: from a unit of this system only after the calling home role was taken here,
         *  and from a unit of another system only when that system is listed in system.p25RoamingInhibitSystems and the
         *  request arrived on the link toward it.
         * @param ingress Link the request arrived on.
         * @param ingressFne Flag indicating the arrival link is an FNE link.
         * @param msg Request.
         * @param view Host-side lookups.
         * @param roles Roles already taken by this transaction (RoleBit).
         * @returns bool True if the request is accepted; otherwise, false.
         */
        bool inhibitRequestAccepted(const P25RoamingLink& ingress, bool ingressFne, const roaming::SuppDataMessage& msg, const View& view,
            uint8_t roles) const;
        /**
         * @brief Queues the warning for a refused request for a gated function, rate limited per arrival link with
         *  the FNE's other P25 roaming ingress refusals and logged after the lock is released.
         * @param actions Deferred sends.
         * @param ingress Link the request arrived on.
         * @param msg Request.
         * @param result Result the request is refused with (SuppDataResult::E).
         */
        void queueInhibitRefusal(ActionList& actions, const P25RoamingLink& ingress, const roaming::SuppDataMessage& msg, uint8_t result) const;
        /**
         * @brief Checks whether a request names this system's General FNE address as its source, as an operator's
         *  request does (BACD 2.1.1 item 3).
         * @param source Source SUID of the request.
         * @param netId This system's WACN ID.
         * @param sysId This system's System ID.
         * @returns bool True if the source is this system's General FNE address; otherwise, false.
         */
        static bool isOperatorSource(const roaming::SUID& source, uint32_t netId, uint32_t sysId);
        /**
         * @brief Checks, as calling serving, whether a request with this system's General FNE address as its source is
         *  an operator's request this FNE takes: from a host link of this system (not an FNE link, not an upstream
         *  link) whose peer ID system.p25RoamingOperatorPeers lists, for r-inh or r-uinh of a unit.
         * @param ingress Link the request arrived on.
         * @param ingressFne Flag indicating the arrival link is an FNE link.
         * @param msg Request.
         * @returns bool True if the request is accepted; otherwise, false.
         */
        bool operatorRequestAccepted(const P25RoamingLink& ingress, bool ingressFne, const roaming::SuppDataMessage& msg) const;
        /**
         * @brief Polls the triggers of this FNE's Group SD interest registrations and runs their timers.
         * @param actions Deferred sends.
         * @param nowMs Current time in milliseconds.
         */
        void interestClock(ActionList& actions, uint64_t nowMs);
        /**
         * @brief Sends this FNE's Group SD interest registration for a group.
         * @param actions Deferred sends.
         * @param rec Registration entry.
         * @param serving This FNE's serving RFSS identity.
         * @param nowMs Current time in milliseconds.
         */
        void interestSend(ActionList& actions, InterestServing& rec, const roaming::RfssIdentity& serving, uint64_t nowMs);
        /**
         * @brief Gets this FNE's serving RFSS identity (the identity its group Serving Registrations name).
         * @returns roaming::RfssIdentity Serving RFSS identity, or all zero without a system identity.
         */
        roaming::RfssIdentity ownServing() const;
        /**
         * @brief Gets the number of open or lingering transactions.
         * @returns size_t Transaction count.
         */
        size_t transactionCount() const;
        /**
         * @brief Gets this FNE's Group SD interest registration state for a group homed in another system.
         * @param sgid Group.
         * @param[out] state Registration state (SdInterestState::E); written only when an entry exists.
         * @returns bool True if an entry exists; otherwise, false.
         */
        bool interestState(const roaming::SGID& sgid, uint8_t& state) const;
        /**
         * @brief Checks whether a serving RFSS holds a Group SD interest registration for a group homed here.
         * @param sgid Group homed in this system.
         * @param serving Serving RFSS.
         * @returns bool True if registered; otherwise, false.
         */
        bool interestRegistered(const roaming::SGID& sgid, const roaming::RfssIdentity& serving) const;
    };
} // namespace network

#endif // __FNE_P25_ROAMING_SUPP_DATA_SERVICE_H__
