// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Modem Host Software
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file RoamingClient.h
 * @ingroup host_p25
 * @file RoamingClient.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_ROAMING_CLIENT_H__)
#define __P25_ROAMING_CLIENT_H__

#include "Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "p25/DeferredActions.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <vector>

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /**
     * @addtogroup host_p25
     * @{
     */

    /** @brief Most answers to Home Deregistration and Query requests a serving host keeps for retransmissions of them. */
    const uint32_t ROAM_HOST_ANSWER_CACHE_MAX = 1024U;
    /** @brief Radio Check transmissions of the presence check a Confirmed query starts: the first and Nretry repeats,
     *  Nretry being Nmax - 1 with Nmax at its default of 5 (TIA-102.AABD-B 13.2.1, Table 17-1). */
    const uint32_t ROAM_PRESENCE_CHECK_SENDS = 5U;
    /** @brief Time a serving host waits for an SU to answer the presence check of a Confirmed query, in milliseconds:
     *  the default host transaction time, whatever roamingHomeTimeout is, so the final answer reaches the home inside
     *  the FNE transaction time (network::roaming::ROAM_FNE_PENDING_TIMEOUT_MS). */
    const uint32_t ROAM_PRESENCE_CHECK_MS = network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS;
    /** @brief Interval between the Radio Check transmissions of a presence check, in milliseconds. */
    const uint32_t ROAM_PRESENCE_CHECK_INTERVAL_MS = ROAM_PRESENCE_CHECK_MS / ROAM_PRESENCE_CHECK_SENDS;

    /** @} */

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the serving-side P25 roaming state of a dvmhost site: Serving Registration
     *  transactions toward the home system, the RetryTime hold-off, refresh at 80 % of expires, Forced-query
     *  timers, Confirmed-query presence checks, link resynchronisation, and the WUID binding queries a site whose FNE assigns its roaming WUIDs
     *  sends for a location registration from a WUID it does not hold. It owns no sockets; Control supplies the
     *  callbacks.
     * @ingroup host_p25
     */
    class HOST_SW_API RoamingClient {
    public:
        /**
         * @brief Result of a Serving Registration request.
         */
        enum class RequestResult : uint8_t {
            SENT,                                   //!< ROAM_SERVING_REG was sent toward the home.
            PENDING,                                //!< A request for the SUID is pending; nothing was sent.
            HELD_OFF,                               //!< A FAILED outcome is inside RetryTime; nothing was sent.
            NOT_CAPABLE                             //!< The FNE link did not negotiate P25 roaming, or the SUID or serving identity is out of range; nothing was sent.
        };

        /**
         * @brief Outcome of a Serving Registration.
         */
        enum class Outcome : uint8_t {
            SUCCESS,                                //!< The home answered success (see Profile::access).
            REJECTED,                               //!< The home answered a known failure code.
            FAILED,                                 //!< Timeout, link loss or unknown result (local outcome, BACA 2.1.4.1.1).
            RETRY_LATER                             //!< The FNE answered the DVM-local RoamResult::DVM_RETRY_LATER to a
                                                    //!<  registration the SU caused: nothing is answered on air and no
                                                    //!<  RetryTime hold-off starts, so the SU's own retry is sent again.
        };

        /**
         * @brief Service profile the home returned (BACA 3.8.2.1, 3.8.2.4, 3.8.2.15).
         * @ingroup host_p25
         */
        struct Profile {
            uint8_t result = 0U;                    //!< Result code (network::roaming::RoamResult::E).
            uint8_t access = 0U;                    //!< Access (network::roaming::RoamAccess::E).
            bool inhibited = false;                 //!< Radio inhibited.
            uint8_t groupCall = network::roaming::RoamGroupCall::BOTH; //!< u-gcall (network::roaming::RoamGroupCall::E);
                                                    //!<  both when the home did not state it.
            uint32_t expires = 0U;                  //!< Home registration lifetime in seconds.
            bool hasUnitProfile = false;            //!< Flag indicating the home returned a unit service profile.
            network::roaming::UnitProfile unitProfile; //!< Unit service profile (valid when hasUnitProfile is set).
            bool hasWuid = false;                   //!< Flag indicating the FNE assigned the system WUID with the success.
            uint32_t wuid = 0U;                     //!< System WUID the FNE assigned (with hasWuid; 0 when none was free).
        };

        /**
         * @brief Initializes a new instance of the RoamingClient class.
         * @param homeTimeoutMs Time to wait for the home's Serving Registration response, in milliseconds.
         */
        explicit RoamingClient(uint32_t homeTimeoutMs = network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
        /**
         * @brief Copy construction is disabled; the client owns a mutex and transaction state.
         * @param other Instance that would be copied.
         */
        RoamingClient(const RoamingClient& other) = delete;
        /**
         * @brief Copy assignment is disabled; the client owns a mutex and transaction state.
         * @param other Instance that would be copied.
         * @returns RoamingClient& Not applicable; the operator is deleted.
         */
        RoamingClient& operator=(const RoamingClient& other) = delete;

        /**
         * @brief Sets roamingHomeTimeout.
         * @param ms Timeout in milliseconds; 0 selects the default.
         */
        void setHomeTimeout(uint32_t ms);
        /**
         * @brief Gets roamingHomeTimeout.
         * @returns uint32_t Timeout in milliseconds.
         */
        uint32_t homeTimeout() const;

        /**
         * @brief Sets the callback that fills the serving RFSS identity and reports link capability.
         * @param provider Returns true when the FNE link negotiated P25 roaming.
         */
        void setContextProvider(std::function<bool(network::roaming::RfssIdentity&)>&& provider);
        /**
         * @brief Sets the callback that sends an encoded ROAMING message to the FNE.
         * @param sender Receives the sub-function, message and length.
         */
        void setSender(std::function<bool(uint8_t, const uint8_t*, uint32_t)>&& sender);
        /**
         * @brief Sets the callback that gets the ROAMING protocol version negotiated with the FNE at login.
         * @param provider Returns the version every message is encoded with; a version this build does not implement,
         *  or no provider, selects network::roaming::ROAM_VERSION.
         */
        void setVersionProvider(std::function<uint8_t()>&& provider);
        /**
         * @brief Sets the callback that tells whether the FNE assigns this site's roaming WUIDs and, when it does, gets
         *  the WUID a Serving Registration offers for the SU: the one the site holds for it, otherwise the one the site
         *  would take.
         * @param provider Returns true when the FNE assigns the WUIDs (the Serving Registration then carries the WUID
         *  field), writing the offered WUID (0 for none) to its second argument; no provider never carries the field.
         */
        void setWuidProvider(std::function<bool(const network::roaming::SUID&, uint32_t&)>&& provider);
        /**
         * @brief Sets the callback that applies a Serving Registration outcome on air.
         * @param callback Receives the SUID, outcome, profile and on-air flag; returns true if the SU is admitted.
         */
        void setOutcomeCallback(std::function<bool(const network::roaming::SUID&, Outcome, const Profile&, bool)>&& callback);
        /**
         * @brief Sets the callback that releases an SU on Home Deregistration.
         * @param callback Receives the SUID and qualifier; returns true if the host held the SU.
         */
        void setHomeDeregCallback(std::function<bool(const network::roaming::SUID&, uint8_t)>&& callback);
        /**
         * @brief Sets the callback that sends U_REG_CMD to an SU's WUID (Forced query).
         * @param callback Receives the SUID; returns true if the SU has a WUID.
         */
        void setRegCmdCallback(std::function<bool(const network::roaming::SUID&)>&& callback);
        /**
         * @brief Sets the callback that releases an SU that did not answer a Forced query or the presence check of a
         *  Confirmed query.
         * @param callback Receives the SUID.
         */
        void setForcedExpiryCallback(std::function<void(const network::roaming::SUID&)>&& callback);
        /**
         * @brief Sets the callback that airs one Radio Check to a roamer's WUID for the presence check of a Confirmed
         *  query (TIA-102.AABD-B 13.2.1).
         * @param callback Receives the SUID; returns true if the Radio Check was aired.
         */
        void setPresenceCheckCallback(std::function<bool(const network::roaming::SUID&)>&& callback);
        /**
         * @brief Sets the callback that receives the answer to a WUID binding query.
         * @param callback Receives the WUID, whether the FNE binds it to an SU, the SU it names and the group homed in
         *  another system the SU is affiliated to at the site serving it (Group ID 0 for none). A refusal, a general
         *  response from an FNE without the query, a timeout and the loss of the link are reported as not bound.
         */
        void setWuidBindingCallback(std::function<void(uint32_t, bool, const network::roaming::SUID&,
            const network::roaming::SGID&)>&& callback);

        /**
         * @brief Requests Serving Registration for a roaming SU.
         * @param suid Roaming SUID.
         * @param confirmed True when triggered by a U_REG_REQ on air (presence Confirmed). A Confirmed request for an SU
         *  whose Not Confirmed refresh or resync is pending supersedes it with a new transaction.
         * @returns RequestResult What was done.
         */
        RequestResult requestRegistration(const network::roaming::SUID& suid, bool confirmed);
        /**
         * @brief Ends a home-registered roamer's registration here and tells the home.
         * @param suid Roaming SUID.
         * @returns bool True if ROAM_SERVING_DEREG was sent; false if the SU was not a roamer or the link is down.
         */
        bool servingDeregistration(const network::roaming::SUID& suid);
        /**
         * @brief Forgets a roamer without any network message.
         * @param suid Roaming SUID.
         */
        void forget(const network::roaming::SUID& suid);
        /**
         * @brief Gets whether an SU is registered here through its home.
         * @param suid Roaming SUID.
         * @returns bool True if held as a roamer; otherwise, false.
         */
        bool isRoamer(const network::roaming::SUID& suid) const;
        /**
         * @brief Gets whether a Serving Registration is pending.
         * @param suid Roaming SUID.
         * @returns bool True if pending; otherwise, false.
         */
        bool isPending(const network::roaming::SUID& suid) const;
        /**
         * @brief Gets the service profile the home returned for a roamer registered here.
         * @param suid Roaming SUID.
         * @param[out] profile Stored service profile when the SU is held.
         * @returns bool True if held as a roamer; otherwise, false.
         */
        bool roamerProfile(const network::roaming::SUID& suid, Profile& profile) const;
        /**
         * @brief Records the radio inhibited condition of a roamer registered here after this site sent it a Radio
         *  Inhibit (set) or received its Radio Uninhibit acknowledgement (cleared) (TIA-102.AABD-B 13.3.1, 13.4.1); its
         *  next registration answer from its home replaces it.
         * @param suid Roaming SUID.
         * @param inhibited Flag indicating the roamer is radio inhibited.
         * @returns bool True if held as a roamer; otherwise, false.
         */
        bool setRoamerInhibited(const network::roaming::SUID& suid, bool inhibited);
        /**
         * @brief Gets every roamer registered here through its home.
         * @returns std::vector<network::roaming::SUID> Roamer SUIDs.
         */
        std::vector<network::roaming::SUID> roamers() const;
        /**
         * @brief Asks the FNE which SU a system WUID is bound to (ROAM_HOST_WUID_QUERY), retransmitting the query
         *  unchanged until it is answered or the home timeout passes. Only a site whose roaming WUIDs the FNE assigns
         *  asks; the answer is delivered to the WUID binding callback.
         * @param wuid System WUID (1 - network::roaming::ROAM_MAX_WUID).
         * @returns bool True if a query for the WUID was sent or is already pending; false if the FNE link does not
         *  carry roaming or the WUID is out of range (nothing was sent and no answer follows).
         */
        bool queryWuid(uint32_t wuid);
        /**
         * @brief Ends the presence check of a Confirmed query because the SU answered on air: its Radio Check
         *  acknowledgement, or any other request from it, which an SU sends in place of the acknowledgement when it
         *  has a service to request (TIA-102.AABD-B 13.2.2). Every query waiting on the check is answered success.
         * @param suid Roaming SUID.
         * @returns bool True if a presence check of the SU was running; otherwise, false.
         */
        bool presenceConfirmed(const network::roaming::SUID& suid);
        /**
         * @brief Gets whether the presence check of a Confirmed query is running for an SU.
         * @param suid Roaming SUID.
         * @returns bool True if a presence check is running; otherwise, false.
         */
        bool isPresenceCheck(const network::roaming::SUID& suid) const;

        /**
         * @brief Processes a ROAMING message from the FNE.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         */
        void processMessage(uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Updates timers by the passed number of milliseconds.
         * @param ms Elapsed time in milliseconds.
         */
        void clock(uint32_t ms);

    private:
        /**
         * @brief Pending Serving Registration.
         * @ingroup host_p25
         */
        struct Pending {
            network::roaming::SUID suid;            //!< Roaming SUID.
            uint32_t txnId = 0U;                    //!< Transaction ID.
            uint32_t elapsedMs = 0U;                //!< Time waited so far.
            bool onAir = false;                     //!< An SU request waits for an on-air answer.
            std::vector<uint8_t> bytes;             //!< Request as sent, retransmitted unchanged.
            network::roaming::RetransmitTimer resend;   //!< Retransmission schedule.
        };

        /**
         * @brief Serving Deregistration waiting for its answer.
         * @ingroup host_p25
         */
        struct DeregPending {
            network::roaming::SUID suid;            //!< Roaming SUID.
            uint32_t elapsedMs = 0U;                //!< Time waited so far.
            std::vector<uint8_t> bytes;             //!< Request as sent, retransmitted unchanged.
            network::roaming::RetransmitTimer resend;   //!< Retransmission schedule.
        };

        /**
         * @brief Roamer registered here through its home.
         * @ingroup host_p25
         */
        struct Roamer {
            network::roaming::SUID suid;            //!< Roaming SUID.
            Profile profile;                        //!< Service profile.
            uint32_t refreshMs = 0U;                //!< Time until the next timer refresh.
            uint32_t forcedMs = 0U;                 //!< Time left to answer a Forced query (0 = none).
        };

        /**
         * @brief RetryTime hold-off after a FAILED outcome, or the late-success marker left by a deregistration
         *  while the first registration was pending.
         * @ingroup host_p25
         */
        struct HoldOff {
            uint32_t remainingMs = 0U;              //!< Time left.
            uint32_t txnId = 0U;                    //!< Transaction that failed or was abandoned.
            bool denied = false;                    //!< The SU is not served here; a late success sends one Serving Deregistration.
            bool deregistered = false;              //!< Armed by a deregistration (never holds off a new request).
        };

        /**
         * @brief WUID binding query waiting for its answer.
         * @ingroup host_p25
         */
        struct WuidQuery {
            uint32_t wuid = 0U;                     //!< System WUID asked about.
            uint32_t txnId = 0U;                    //!< Transaction ID.
            uint32_t elapsedMs = 0U;                //!< Time waited so far.
            std::vector<uint8_t> bytes;             //!< Query as sent, retransmitted unchanged.
            network::roaming::RetransmitTimer resend;   //!< Retransmission schedule.
        };

        /**
         * @brief Confirmed query waiting for the presence check of its SU.
         * @ingroup host_p25
         */
        struct PresenceWaiter {
            uint32_t txnId = 0U;                    //!< Transaction ID of the query.
            std::vector<uint8_t> request;           //!< Query as received, the key of its kept answer.
        };

        /**
         * @brief Presence check a Confirmed query started for a roamer (TIA-102.BACA-B 5.5.3(2)(b)(ii)).
         * @ingroup host_p25
         */
        struct PresenceCheck {
            network::roaming::SUID suid;            //!< Roaming SUID.
            uint32_t elapsedMs = 0U;                //!< Time since the first Radio Check.
            uint32_t sends = 0U;                    //!< Radio Check transmissions so far.
            std::vector<PresenceWaiter> waiters;    //!< Queries answered when the check ends.
        };

        mutable std::mutex m_mutex;
        uint32_t m_homeTimeoutMs;
        bool m_linkDown;                            //!< The link was seen not roaming capable; resync when it returns.
        std::map<uint64_t, Pending> m_pending;
        std::map<uint64_t, Roamer> m_roamers;
        std::map<uint64_t, HoldOff> m_holdOff;
        std::map<uint32_t, DeregPending> m_deregs;  //!< Serving Deregistrations waiting for an answer, by transaction ID.
        std::map<uint32_t, WuidQuery> m_wuidQueries;    //!< WUID binding queries waiting for an answer, by WUID.
        std::map<uint64_t, PresenceCheck> m_presence;   //!< Presence checks of Confirmed queries, by packed SUID.
        uint64_t m_nowMs;                           //!< Time accumulated by clock() in milliseconds.
        network::roaming::P25RoamingAnswerCache m_answers;  //!< Answers kept for retransmitted Home Deregistrations and Queries.
        std::mt19937 m_random;
        std::function<bool(network::roaming::RfssIdentity&)> m_provider;
        std::function<bool(uint8_t, const uint8_t*, uint32_t)> m_sender;
        std::function<uint8_t()> m_versionProvider;
        std::function<bool(const network::roaming::SUID&, uint32_t&)> m_wuidProvider;
        std::function<bool(const network::roaming::SUID&, Outcome, const Profile&, bool)> m_outcome;
        std::function<bool(const network::roaming::SUID&, uint8_t)> m_homeDereg;
        std::function<bool(const network::roaming::SUID&)> m_regCmd;
        std::function<void(const network::roaming::SUID&)> m_forcedExpiry;
        std::function<bool(const network::roaming::SUID&)> m_presenceCheck;
        std::function<void(uint32_t, bool, const network::roaming::SUID&, const network::roaming::SGID&)> m_wuidBinding;

        /**
         * @brief Fills the serving identity and reports link capability.
         * @param[out] serving Serving RFSS identity.
         * @returns bool True if the link negotiated roaming; otherwise, false.
         */
        bool context(network::roaming::RfssIdentity& serving) const;
        /**
         * @brief Generates a transaction ID (caller holds m_mutex).
         * @returns uint32_t Transaction ID.
         */
        uint32_t nextTxnId();
        /**
         * @brief Gets the refresh period for a lifetime (80 % of expires).
         * @param expires Lifetime in seconds.
         * @returns uint32_t Period in milliseconds.
         */
        static uint32_t refreshPeriodMs(uint32_t expires);
        /**
         * @brief Encodes a message in the version negotiated on the link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encode(const network::roaming::RoamingMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Queues the send of an encoded message.
         * @param actions Action list.
         * @param subFunc Sub-function.
         * @param bytes Encoded message.
         */
        void queueBytes(ActionList& actions, uint8_t subFunc, const std::vector<uint8_t>& bytes) const;
        /**
         * @brief Encodes a message and queues its send.
         * @param actions Action list.
         * @param msg Message.
         */
        void queueSend(ActionList& actions, const network::roaming::RoamingMessage& msg) const;
        /**
         * @brief Encodes a Serving Registration into its transaction, starts its retransmission schedule and queues its
         *  send (caller holds m_mutex).
         * @param actions Action list.
         * @param msg Request.
         * @param[in,out] entry Transaction; receives the encoded request and the schedule.
         */
        void queueRequest(ActionList& actions, const network::roaming::RoamingMessage& msg, Pending& entry);
        /**
         * @brief Encodes the answer to a request from the home, keeps it for a retransmission of the request and queues
         *  its send.
         * @param actions Action list.
         * @param request Request as received.
         * @param requestSubFunc Request sub-function.
         * @param rsp Answer.
         */
        void queueAnswer(ActionList& actions, const std::vector<uint8_t>& request, uint8_t requestSubFunc,
            const network::roaming::RoamingMessage& rsp);
        /**
         * @brief Starts a Not Confirmed refresh for a roamer (caller holds m_mutex).
         * @param actions Action list.
         * @param roamer Roamer.
         * @param serving Serving RFSS identity.
         */
        void startRefresh(ActionList& actions, Roamer& roamer, const network::roaming::RfssIdentity& serving);
        /**
         * @brief Sends ROAM_SERVING_DEREG without changing roamer state.
         * @param suid Roaming SUID.
         * @returns bool True if sent; otherwise, false.
         */
        bool sendServingDereg(const network::roaming::SUID& suid);
        /**
         * @brief Delivers an outcome and updates roamer and hold-off state (no lock held).
         * @param suid Roaming SUID.
         * @param txnId Transaction ID.
         * @param outcome Outcome.
         * @param profile Service profile.
         * @param onAir An SU request waits for an on-air answer.
         */
        void completeOutcome(const network::roaming::SUID& suid, uint32_t txnId, Outcome outcome, const Profile& profile, bool onAir);
        /**
         * @brief Handles ROAM_SERVING_REG_RSP or a ROAM_GEN_RSP rejecting ROAM_SERVING_REG.
         * @param msg Decoded response.
         * @param general True for ROAM_GEN_RSP.
         */
        void handleRegResponse(const network::roaming::RoamingMessage& msg, bool general);
        /**
         * @brief Handles ROAM_HOME_DEREG.
         * @param msg Decoded request.
         * @param request Request as received.
         */
        void handleHomeDereg(const network::roaming::RoamingMessage& msg, const std::vector<uint8_t>& request);
        /**
         * @brief Handles ROAM_QUERY.
         * @param msg Decoded request.
         * @param request Request as received.
         */
        void handleQuery(const network::roaming::RoamingMessage& msg, const std::vector<uint8_t>& request);
        /**
         * @brief Answers every Confirmed query waiting on a presence check (no lock held).
         * @param suid Roaming SUID.
         * @param waiters Queries waiting on the check.
         * @param present Flag indicating the SU answered on air (success); otherwise MME_SU_UNKNOWN.
         */
        void answerPresence(const network::roaming::SUID& suid, const std::vector<PresenceWaiter>& waiters, bool present);
        /**
         * @brief Handles ROAM_HOST_WUID_QUERY_RSP or a ROAM_GEN_RSP rejecting ROAM_HOST_WUID_QUERY.
         * @param msg Decoded response.
         */
        void handleWuidResponse(const network::roaming::RoamingMessage& msg);
    };
} // namespace p25

#endif // __P25_ROAMING_CLIENT_H__
