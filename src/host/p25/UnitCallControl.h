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
 * @file UnitCallControl.h
 * @ingroup host_p25
 * @file UnitCallControl.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_UNIT_CALL_CONTROL_H__)
#define __P25_UNIT_CALL_CONTROL_H__

#include "Defines.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "common/p25/lc/TSBK.h"
#include "common/Timer.h"
#include "p25/DeferredActions.h"
#include "p25/UnitParty.h"

#include <cstdint>
#include <mutex>
#include <vector>

// ---------------------------------------------------------------------------
//  Class Prototypes
// ---------------------------------------------------------------------------

class HostTestHooks;

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API Control;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Implements the calling serving and called serving ends of unit-to-unit call control at a control
     *  channel host. A unit-to-unit call that involves a roaming SU registered here or an SU of another system is
     *  set up with the site's FNE by CALL_SETUP, CALL_PROGRESS, CALL_RESULT, CALL_CONFIRM and CALL_RELEASE instead
     *  of a grant request; the host grants the voice channel itself once the call is confirmed, and every grant
     *  it makes this way stays off the network. Calls between two own units named by their addresses keep the
     *  existing unit-to-unit path. When a party of an established call registers here, its home moves the call
     *  to this host by an in-call roaming CALL_SETUP on an FNE-chosen segment, in either serving role; the host
     *  answers it with RF in hand and no progress, and grants on CALL_CONFIRM with the talker the setup names.
     *
     *  Threading: processRequest(), processAnswer(), pendingCaller() and processCancel() run on the modem RF frame
     *  thread; processNetwork(), clock() and reset() run on the host main loop (the network callback and
     *  clocking); grantReleased() runs on whichever thread releases a unit-to-unit grant (the RF thread, the main
     *  loop on grant expiry, or this class itself once its mutex is released). One mutex guards the call records
     *  and the identifier counters and is taken by every public method. RF and network writes, grant releases
     *  (whose callback re-enters grantReleased()) and grants on air (which make a blocking permit request and look
     *  up GroupCallControl) are collected as deferred actions and run after it is released; the outcome of a grant
     *  on air is applied by taking the mutex again and finding the record by its serial number. Only lookups of,
     *  and channel reservations in, the affiliation table and lookups of the roaming client are made under it;
     *  neither calls into this class while holding its own lock. Lock order: this mutex is outermost and is never
     *  held together with the GroupCallControl or SuppDataControl mutex. processVoiceRequest(), requestParties()
     *  and answerParties() also run on the modem RF frame thread, but take no mutex themselves: they choose the
     *  parties of a request or answer and route it to the methods above and below, which take what they need.
     *  grantParties() is a static, stateless choice of the grant table key and the parties of a grant, asked by
     *  ControlSignaling on whichever thread writes the grant.
     *
     *  The class also holds the availability transactions of unit-to-unit calls between two own units named by
     *  their addresses (the existing unit-to-unit path). They are not guarded by the mutex, exactly as when they
     *  were held by ControlSignaling: processAvailabilityRequest(), processAvailabilityAnswer() for an answer from
     *  RF and cancelU2UAvailabilityTransactions() run on the modem RF frame thread; processAvailabilityAnswer() for
     *  an answer from the network and clockU2UAvailabilityTransactions() run on the host main loop;
     *  startU2UAvailabilityTransaction() runs on the modem RF frame thread when called from
     *  processAvailabilityRequest() and on the host main loop for a request from the network;
     *  resetU2UAvailabilityTransactions() runs wherever Control::reset() runs (the main loop or
     *  the modem thread). handleSetup() and busyOutsideCall() read them under the mutex, which does not guard them.
     *  None of these methods holds the mutex while it writes, so their air and network writes and grants run
     *  without it; processAvailabilityRequest() first takes and releases it to find a call held for the pair.
     * @ingroup host_p25
     */
    class HOST_SW_API UnitCallControl {
    public:
        /**
         * @brief Outcomes of an answer response applied to the availability transactions of own units.
         */
        enum class AvailabilityAnswer : uint8_t {
            NO_TRANSACTION,                     //!< No pending transaction between the units.
            EXPIRED,                            //!< The pending transaction had expired and was removed.
            INVALID_RESPONSE,                   //!< The response code is not an answer; the transaction is kept.
            HANDLED                             //!< The response was applied to the transaction.
        };

        /**
         * @brief Initializes a new instance of the UnitCallControl class.
         * @param p25 Instance of the Control class.
         */
        explicit UnitCallControl(Control* p25);
        /**
         * @brief Copy construction is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         */
        UnitCallControl(const UnitCallControl& other) = delete;
        /**
         * @brief Copy assignment is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         * @returns UnitCallControl& Not applicable; the operator is deleted.
         */
        UnitCallControl& operator=(const UnitCallControl& other) = delete;

        /**
         * @brief Routes a unit-to-unit voice service request from RF: a call with a roaming SU or an SU of another
         *  system is set up with the FNE (processRequest()); a call between own units named by their addresses keeps
         *  the existing unit-to-unit path (processAvailabilityRequest()).
         * @param caller Requesting unit (its address is the RF source).
         * @param called Target unit.
         * @param serviceOptions Service options of the request (emergency $80, protected $40, priority $07).
         * @param mfId Manufacturer ID of the request.
         */
        void processVoiceRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions, uint8_t mfId);
        /**
         * @brief Processes a unit-to-unit voice service request from RF whose parties run call control
         *  (calling serving role).
         * @param caller Requesting unit (its address is the RF source).
         * @param called Target unit.
         * @param serviceOptions Service options of the request (emergency $80, protected $40, priority $07).
         */
        void processRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions);
        /**
         * @brief Processes a unit-to-unit answer response from RF (called serving role).
         * @param answerer Answering unit (its address is the RF source).
         * @param caller Calling unit the response names.
         * @param response Answer response code (ResponseCode::ANS_*).
         * @returns bool True if the response belonged to a call this class set up; otherwise, false.
         */
        bool processAnswer(const UnitParty& answerer, const UnitParty& caller, uint8_t response);
        /**
         * @brief Finds the calling unit of an availability check aired to a unit when the calling unit has no
         *  address here (an abbreviated answer response then names the calling unit as 0).
         * @param calledAddress Address of the called unit here.
         * @param[out] caller Calling unit.
         * @returns bool True if such a check is pending; otherwise, false.
         */
        bool pendingCaller(uint32_t calledAddress, UnitParty& caller) const;
        /**
         * @brief Finds both parties of a granted call from the addresses its unit-to-unit voice names them by on air,
         *  as a voice channel finds them in its permit; a party with no address here is named by 0 or by its home
         *  Unit ID. A host carrying its own control channel names the voice of its own grants this way.
         * @param srcId Source address of the voice.
         * @param dstId Destination address of the voice.
         * @param[out] talker Party named by the source address.
         * @param[out] listener Party named by the destination address.
         * @returns bool True if a granted call has those parties; otherwise, false.
         */
        bool grantedParties(uint32_t srcId, uint32_t dstId, UnitParty& talker, UnitParty& listener) const;
        /**
         * @brief Tests whether a call holds the grant or reservation kept under an address here.
         * @param grantOwner Address the grant is held under.
         * @returns bool True if a call holds the grant; otherwise, false.
         */
        bool holdsGrant(uint32_t grantOwner) const;
        /**
         * @brief Finds the listener of a granted call from the bare home Unit ID the FNE names a listener of another
         *  system by when the talker is named by its home identity; the listener is a roaming SU with an address here.
         * @param talker Home identity of the talker.
         * @param unitId Bare home Unit ID naming the listener.
         * @param[out] listener Listening party.
         * @returns bool True if a granted call has those parties; otherwise, false.
         */
        bool grantedListener(const network::roaming::SUID& talker, uint32_t unitId, UnitParty& listener) const;
        /**
         * @brief Finds both parties of a unit-to-unit voice service request from RF. The requesting unit is named by
         *  its address here; an abbreviated request names the target by its address here, and an extended request
         *  by its full identity, which is a roaming SU's WUID here when that SU is registered at this site.
         * @param tsbk Request; its WACN ID and System ID complete the target identity of an extended request.
         * @param srcId Source address of the request.
         * @param dstId Target of the request (its address here, or its Unit ID in an extended request).
         * @param extended Flag indicating the request is in the extended format.
         * @param[out] caller Requesting unit.
         * @param[out] called Target unit; its address is set whenever the target is known here.
         * @returns bool True if both units are known; otherwise, false.
         */
        bool requestParties(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extended, UnitParty& caller,
            UnitParty& called) const;
        /**
         * @brief Finds both parties of a unit-to-unit answer response from RF. The answering unit is named by its
         *  address here; an abbreviated response names the calling unit by its address here (0 for the unit of a
         *  pending availability check that has no address here), and an extended response by its full identity.
         * @param tsbk Response; its WACN ID and System ID complete the calling unit identity of an extended response.
         * @param srcId Source address of the response (the answering unit).
         * @param dstId Calling unit named by the response (its address here, or its Unit ID in an extended response).
         * @param extended Flag indicating the response is in the extended format.
         * @param[out] answerer Answering unit.
         * @param[out] caller Calling unit.
         * @returns bool True if both units are known; otherwise, false.
         */
        bool answerParties(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId, bool extended, UnitParty& answerer,
            UnitParty& caller) const;
        /**
         * @brief Chooses the grant table key and the parties of a voice channel grant. A unit-to-unit grant with a
         *  roaming or foreign unit is made only by this class; a foreign unit with no address here takes part as 0,
         *  and the grant is then held under the other unit's address. Every other grant is held under its
         *  destination and source as given.
         * @param srcId Source address of the grant.
         * @param dstId Destination address of the grant.
         * @param grp Flag indicating a group grant.
         * @param telInt Flag indicating a telephone interconnect grant.
         * @param srcParty Source party of a unit-to-unit grant made by this class, or nullptr.
         * @param dstParty Destination party of a unit-to-unit grant made by this class, or nullptr.
         * @param[out] grantSrcId Source the grant is held with.
         * @param[out] grantDstId Address the grant is held under.
         * @param[out] remoteParty Set to true when a party of such a grant has no address here, so the grant on air
         *  must name it by its home identity; otherwise, false.
         * @returns bool True if the grant is a unit-to-unit grant with a roaming or foreign unit; otherwise, false.
         */
        static bool grantParties(uint32_t srcId, uint32_t dstId, bool grp, bool telInt, const UnitParty* srcParty,
            const UnitParty* dstParty, uint32_t& grantSrcId, uint32_t& grantDstId, bool& remoteParty);
        /**
         * @brief Processes a cancel service request for unit-to-unit service from RF.
         * @param srcId Address of the cancelling unit.
         * @returns bool True if a call this class set up was released; otherwise, false.
         */
        bool processCancel(uint32_t srcId);
        /**
         * @brief Processes a call control message received from the FNE.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Message length in bytes.
         */
        void processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Notifies the class that a unit-to-unit grant or channel reservation was released.
         * @param dstId Grant owner (the address the grant is held under).
         */
        void grantReleased(uint32_t dstId);
        /**
         * @brief Updates the call timers by the passed number of milliseconds.
         * @param ms Number of milliseconds.
         */
        void clock(uint32_t ms);
        /**
         * @brief Forgets every call without signaling (the network link is gone).
         */
        void reset();

        /**
         * @brief Gets the number of calls held.
         * @returns size_t Number of call records.
         */
        size_t callCount() const;

        /**
         * @brief Processes a unit-to-unit voice service request from RF between two own units named by their
         *  addresses: a request between the parties of a call set up by unit call control (a roamer of this system
         *  and one of its units) is that call's and stays off the network; otherwise it continues an active
         *  unit-to-unit call, or starts the availability transaction and either airs the answer request or requests
         *  the grant at once.
         * @param caller Requesting unit (its address is the RF source).
         * @param called Target unit.
         * @param serviceOptions Service options of the request (emergency $80, protected $40, priority $07).
         * @param mfId Manufacturer ID of the request.
         */
        void processAvailabilityRequest(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions, uint8_t mfId);
        /**
         * @brief Applies a unit-to-unit answer response to the pending availability transaction between the units:
         *  a proceed requests the grant, a deny airs a deny and a wait airs a queue response.
         * @param answerer Answering unit.
         * @param caller Calling unit the response names.
         * @param response Answer response code (ResponseCode::ANS_*).
         * @param noNet Flag indicating the deny or queue response must not be mirrored to the network.
         * @param grantRecordedCaller Flag indicating the grant is addressed to the calling unit as recorded when the
         *  transaction started (an answer from the network) rather than the calling unit the response names (an
         *  answer from RF).
         * @returns AvailabilityAnswer Outcome, for the caller's log and forwarding.
         */
        AvailabilityAnswer processAvailabilityAnswer(const UnitParty& answerer, const UnitParty& caller, uint8_t response, bool noNet,
            bool grantRecordedCaller);
        /**
         * @brief Starts or replaces a pending U2U availability transaction.
         * @param caller Original calling unit.
         * @param called Original called unit.
         * @param serviceOptions Requested Service Options.
         * @param originatingSite Flag indicating this site received the original request.
         * @param answerRequired Flag indicating an answer response is required to complete call setup.
         * @param mfId Manufacturer ID of the original request.
         */
        void startU2UAvailabilityTransaction(const UnitParty& caller, const UnitParty& called, uint8_t serviceOptions,
            bool originatingSite, bool answerRequired, uint8_t mfId);
        /**
         * @brief Removes every pending U2U availability transaction in which a unit takes part (a cancel service
         *  request from that unit).
         * @param srcId Address of the cancelling unit.
         */
        void cancelU2UAvailabilityTransactions(uint32_t srcId);
        /**
         * @brief Updates and expires pending unit-to-unit availability transactions.
         * @param ms Elapsed milliseconds.
         */
        void clockU2UAvailabilityTransactions(uint32_t ms);
        /**
         * @brief Clears all pending unit-to-unit availability transactions.
         */
        void resetU2UAvailabilityTransactions();

    private:
        friend class ::HostTestHooks;

        /**
         * @brief Call record states.
         */
        enum class State : uint8_t {
            SETUP_SENT,                         //!< Calling serving: CALL_SETUP sent, waiting for CALL_RESULT.
            AWAIT_ANSWER,                       //!< Called serving: availability check aired, waiting for the answer.
            WAIT_RF,                            //!< Either role: waiting for a voice channel at this site.
            AWAIT_CONFIRM,                      //!< Called serving: success answered with a channel reserved.
            CONNECTED                           //!< Either role: voice channel granted on air.
        };

        /**
         * @brief One unit-to-unit call this host takes a role in.
         * @ingroup host_p25
         */
        struct Call {
            network::roaming::CallRole::E role; //!< Role this host takes (CALLING_SERVING or CALLED_SERVING).
            State state;                        //!< Current state.
            uint32_t segmentId;                 //!< Segment ID of the host-FNE segment.
            uint32_t callId;                    //!< Call ID chosen by the calling serving RFSS.
            network::roaming::RfssIdentity origin; //!< Calling serving RFSS identity.
            UnitParty caller;                   //!< Calling unit, with its address here (0 when it has none here).
            UnitParty called;                   //!< Called unit, with its address here (0 when it has none here).
            uint8_t flags;                      //!< Call flags (ROAM_CALL_FLAG_*) as last stated.
            uint8_t priority;                   //!< Unit-to-unit priority 1 - 10, 0 not stated.
            uint8_t serviceOptions;             //!< P25 service options of the grant (protection as answered).
            uint8_t initialTx;                  //!< Initial transmitter (CallInitialTx::E).
            bool rfWaitSent;                    //!< Flag indicating the wait for a voice channel was signaled.
            bool inCallRoaming;                 //!< Flag indicating the record serves an in-call roaming segment
                                                //!<  (segment ID chosen by the FNE in either role; answered
                                                //!<  without progress, granted on CALL_CONFIRM).
            uint32_t grantOwner;                //!< Address the grant or reservation is held under; 0 for none.
            Timer timer;                        //!< State timer.
            uint32_t serial;                    //!< Serial number naming the record while the mutex is released
                                                //!<  (never on the network).
            std::vector<uint8_t> setup;         //!< CALL_SETUP this host sent (calling serving of its own setup) or
                                                //!<  received (a record that answers a setup), as encoded.
            uint8_t answerSubFunc;              //!< Sub-function of answer (0 when none was sent).
            std::vector<uint8_t> answer;        //!< A record that answers a setup: the last CALL_PROGRESS or the
                                                //!<  successful CALL_RESULT sent; the calling serving record of this
                                                //!<  host's own setup: the CALL_CONFIRM sent. Sent again for a
                                                //!<  retransmitted CALL_SETUP or CALL_RESULT.
            network::roaming::RetransmitTimer resend;   //!< Retransmission of the setup until it is answered (calling
                                                //!<  serving), or of the success until it is confirmed (a record that
                                                //!<  answers a setup).

            /**
             * @brief Initializes a call record.
             */
            Call();
        };

        /** @brief Owning P25 control instance. */
        Control* m_p25;
        /** @brief Unit calls held, in any role and state. */
        std::vector<Call> m_calls;
        /** @brief Last segment or call ID allocated (never zero). */
        uint32_t m_nextId;
        /** @brief Next record serial number. */
        uint32_t m_nextSerial;
        /** @brief Guards m_calls and the counters; never held across an RF or network write, a grant on air or a
         *  grant release. */
        mutable std::mutex m_mutex;
        /** @brief Time accumulated by clock() in milliseconds (retransmission schedules). */
        uint64_t m_nowMs;
        /** @brief Answers to CALL_SETUPs whose record is gone (empty when the call ended without one), and the
         *  CALL_RELEASE_ACKs of CALL_RELEASEs handled. */
        network::roaming::P25RoamingAnswerCache m_answers;
        /** @brief CALL_RELEASEs, and failures sent after a provisional answer, retransmitted to the FNE until
         *  acknowledged. */
        network::roaming::P25RoamingAckList m_acks;
        /** @brief CALL_SETUP being handled from the FNE, as received (empty otherwise). */
        std::vector<uint8_t> m_request;

        /**
         * @brief State of a pending unit-to-unit availability transaction.
         */
        enum class U2UAvailabilityState : uint8_t {
            AWAITING,                           //!< Waiting for the called unit's initial response.
            WAITING                             //!< Called unit responded WAIT; a later final response is allowed.
        };

        /**
         * @brief Pending unit-to-unit availability-check transaction.
         * @ingroup host_p25
         */
        struct U2UAvailabilityTransaction {
            uint32_t callerId;                  //!< Original calling unit's address at this site (0 when it has none here).
            uint32_t calledId;                  //!< Original called unit's address at this site (0 when it has none here).
            UnitParty caller;                   //!< Original calling unit, with its home identity.
            UnitParty called;                   //!< Original called unit, with its home identity.
            uint8_t serviceOptions;             //!< Service Options from the original UU VCH request.
            U2UAvailabilityState state;         //!< Current answer-processing state.
            bool originatingSite;               //!< True when this site received the original UU VCH request.
            bool answerRequired;                //!< True when the FNE explicitly transmitted a UU ANS REQ.
            Timer responseTimer;                //!< Response lifetime timer.

            /**
             * @brief Initializes a pending availability-check transaction.
             * @param callerParty Original calling unit.
             * @param calledParty Original called unit.
             * @param options Service Options from the request.
             * @param originating Flag indicating this site owns the originating transaction.
             * @param required Flag indicating an answer response is required to complete call setup.
             * @param timeoutSeconds Response lifetime in seconds.
             */
            U2UAvailabilityTransaction(const UnitParty& callerParty, const UnitParty& calledParty, uint8_t options,
                bool originating, bool required, uint32_t timeoutSeconds) :
                callerId(callerParty.address),
                calledId(calledParty.address),
                caller(callerParty),
                called(calledParty),
                serviceOptions(options),
                state(U2UAvailabilityState::AWAITING),
                originatingSite(originating),
                answerRequired(required),
                responseTimer(1000U, timeoutSeconds)
            {
                responseTimer.start();
            }
        };

        /** @brief Pending availability transactions of unit-to-unit calls between own units; not guarded by m_mutex
         *  (see the class threading notes). */
        std::vector<U2UAvailabilityTransaction> m_u2uAvailabilityTransactions;

        /**
         * @brief Tests whether unit call control is negotiated with the FNE.
         * @returns bool True if roaming and unit call control are active on the master link; otherwise, false.
         */
        bool negotiated() const;
        /**
         * @brief Answers a unit-to-unit request between the parties of a call already held, in either direction: a
         *  request during an established call reuses its voice channel with the requesting unit talking, a repeat of
         *  this host's own setup is acknowledged again, and any other request is denied as in use. Nothing it airs
         *  goes to the network.
         * @param caller Requesting unit (its address is the RF source).
         * @param called Target unit.
         * @returns bool True if a call between the units is held and the request was answered; otherwise, false.
         */
        bool processHeldRequest(const UnitParty& caller, const UnitParty& called);
        /**
         * @brief Allocates a nonzero segment or call ID.
         * @returns uint32_t Identifier.
         */
        uint32_t allocateId();
        /**
         * @brief Finds the record a received message belongs to.
         * @param role Role the record must have.
         * @param fneSegment Flag indicating the record's segment ID must be one the FNE chose (a called serving
         *  record or an in-call roaming record) rather than one this host chose.
         * @param msg Received message.
         * @returns std::vector<Call>::iterator Record, or end().
         */
        std::vector<Call>::iterator findCall(network::roaming::CallRole::E role, bool fneSegment, const network::roaming::CallMessage& msg);
        /**
         * @brief Finds a record by its serial number.
         * @param serial Record serial number.
         * @returns std::vector<Call>::iterator Record, or end().
         */
        std::vector<Call>::iterator findBySerial(uint32_t serial);
        /**
         * @brief Finds a record in which a unit takes part by its address here.
         * @param address Address of the unit here.
         * @returns std::vector<Call>::iterator Record, or end().
         */
        std::vector<Call>::iterator findByAddress(uint32_t address);
        /**
         * @brief Builds a message naming a record's call.
         * @param call Call record.
         * @param subFunc ROAMING sub-function.
         * @returns network::roaming::CallMessage Message.
         */
        static network::roaming::CallMessage messageFor(const Call& call, uint8_t subFunc);
        /**
         * @brief Encodes and sends a call control message to the FNE (caller holds no mutex).
         * @param msg Message.
         * @returns bool True if the message was handed to the network; otherwise, false.
         */
        bool send(const network::roaming::CallMessage& msg);
        /**
         * @brief Queues a call control message to be sent once the mutex is released.
         * @param[in,out] actions Deferred actions.
         * @param msg Message (copied).
         */
        void queueSend(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Encodes a call control message in the version negotiated on the link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encode(const network::roaming::CallMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Sends an encoded call control message to the FNE (caller holds no mutex).
         * @param subFunc ROAMING sub-function.
         * @param bytes Encoded message.
         * @returns bool True if the message was handed to the network; otherwise, false.
         */
        bool sendBytes(uint8_t subFunc, const std::vector<uint8_t>& bytes);
        /**
         * @brief Queues an encoded call control message to be sent once the mutex is released.
         * @param[in,out] actions Deferred actions.
         * @param subFunc ROAMING sub-function.
         * @param bytes Encoded message (copied).
         */
        void queueBytes(ActionList& actions, uint8_t subFunc, const std::vector<uint8_t>& bytes);
        /**
         * @brief Queues the answer of a record that answers a setup and keeps the last provisional or the successful
         *  answer for a retransmitted setup; a success is retransmitted until it is confirmed.
         * @param[in,out] actions Deferred actions.
         * @param[in,out] call Call record.
         * @param msg CALL_PROGRESS or CALL_RESULT.
         */
        void answerSetup(ActionList& actions, Call& call, const network::roaming::CallMessage& msg);
        /**
         * @brief Queues CALL_RESULT for a record that answers a setup (called serving or in-call roaming); a failure is
         *  kept for a retransmitted setup and, when a provisional answer went first, retransmitted until a CALL_CONFIRM
         *  acknowledges it.
         * @param[in,out] actions Deferred actions.
         * @param[in,out] call Call record.
         * @param result Result code (CallResult::E).
         */
        void sendResult(ActionList& actions, Call& call, uint8_t result);
        /**
         * @brief Queues CALL_RELEASE for a record in the direction its role releases toward, and retransmits it until
         *  its CALL_RELEASE_ACK arrives.
         * @param[in,out] actions Deferred actions.
         * @param call Call record.
         * @param reason Release reason (CallReleaseReason::E).
         */
        void sendRelease(ActionList& actions, const Call& call, uint8_t reason);
        /**
         * @brief Answers a retransmitted CALL_SETUP for a record already held with the answer last sent, and otherwise
         *  ignores it.
         * @param[in,out] actions Deferred actions.
         * @param it Record.
         */
        void repeatedSetup(ActionList& actions, std::vector<Call>::iterator it);
        /**
         * @brief Queues a deny response to the calling unit of a calling serving record.
         * @param[in,out] actions Deferred actions.
         * @param callerId Address of the calling unit.
         * @param reason Deny reason (ReasonCode::DENY_*).
         */
        void denyCaller(ActionList& actions, uint32_t callerId, uint8_t reason);
        /**
         * @brief Gets the talking and listening parties of a call by its initial transmitter.
         * @param call Call record.
         * @param[out] talker Party that transmits first (grant source).
         * @param[out] listener Other party (grant target).
         */
        static void grantOrder(const Call& call, const UnitParty*& talker, const UnitParty*& listener);
        /**
         * @brief Reserves a voice channel for a call, or finds the one already held for it (the reservation is
         *  made under the mutex; it calls nothing back).
         * @param call Call record; its grantOwner is set on success.
         * @param timeoutSeconds Reservation lifetime in seconds.
         * @returns bool True if a channel is held for the call; otherwise, false.
         */
        bool reserve(Call& call, uint32_t timeoutSeconds);
        /**
         * @brief Queues the grant of the reserved voice channel on air; once aired, the outcome is applied to the
         *  record by grantAired().
         * @param[in,out] actions Deferred actions.
         * @param call Call record.
         */
        void queueGrant(ActionList& actions, const Call& call);
        /**
         * @brief Applies the outcome of a grant on air to its record: a calling serving record of this host's own
         *  setup confirms the call, any other record (granted on CALL_CONFIRM) is established; a failed grant
         *  ends the call.
         * @param[in,out] actions Deferred actions.
         * @param it Record.
         * @param aired Flag indicating the grant was aired.
         */
        void grantAired(ActionList& actions, std::vector<Call>::iterator it, bool aired);
        /**
         * @brief Queues the release of a record's grant or reservation, if no other record holds it.
         * @param[in,out] actions Deferred actions.
         * @param call Call record (already removed from the record list).
         */
        void releaseChannel(ActionList& actions, const Call& call);
        /**
         * @brief Erases a record and queues the release of its channel.
         * @param[in,out] actions Deferred actions.
         * @param it Record.
         */
        void erase(ActionList& actions, std::vector<Call>::iterator it);
        /**
         * @brief Handles the voice channel step of a record: grant or answer once a channel is held, else wait.
         * @param[in,out] actions Deferred actions.
         * @param it Record.
         */
        void advanceRf(ActionList& actions, std::vector<Call>::iterator it);
        /**
         * @brief Handles CALL_SETUP from the FNE: the called serving role, or an in-call roaming segment.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleSetup(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Handles an in-call roaming CALL_SETUP asking this host for the called or calling serving role of
         *  an established call whose party registered here.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleInCallSetup(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Tests whether a party of an in-call roaming setup takes part in anything else at this host: a
         *  record of another call, a grant no record of this call holds, or a local availability check.
         * @param msg Received in-call roaming setup.
         * @param party Party, with its address here (0 when it has none here, which is never busy).
         * @returns bool True if the party is busy with something other than the moving call; otherwise, false.
         */
        bool busyOutsideCall(const network::roaming::CallMessage& msg, const UnitParty& party) const;
        /**
         * @brief Handles CALL_PROGRESS for a calling serving record.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleProgress(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Handles CALL_RESULT for a calling serving record.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleResult(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Handles CALL_CONFIRM for a called serving record or an in-call roaming calling serving record.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleConfirm(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Handles CALL_RELEASE for either role.
         * @param[in,out] actions Deferred actions.
         * @param msg Received message.
         */
        void handleRelease(ActionList& actions, const network::roaming::CallMessage& msg);
        /**
         * @brief Handles a general response rejecting a call control message this host sent.
         * @param[in,out] actions Deferred actions.
         * @param segmentId Segment ID the response names.
         * @param rejectedSubFunc Rejected sub-function.
         */
        void handleRejected(ActionList& actions, uint32_t segmentId, uint8_t rejectedSubFunc);
        /**
         * @brief Finds the pending U2U availability transaction between two units, by their home identities.
         * @param caller Calling unit.
         * @param called Called unit.
         * @returns std::vector<U2UAvailabilityTransaction>::iterator Matching transaction, or the end iterator.
         */
        std::vector<U2UAvailabilityTransaction>::iterator findU2UTransaction(const UnitParty& caller,
            const UnitParty& called);
        /**
         * @brief Requests a unit-to-unit voice channel for two own units: grants locally when this site owns grant
         *  decisions, otherwise asks the network by the units' addresses.
         * @param src Source unit (first to talk).
         * @param dst Destination unit.
         * @param serviceOptions Service Options for the grant.
         * @param confirmedUnitId Participant whose presence was confirmed by a correlated answer, or zero.
         * @returns bool True if the grant was made or requested; otherwise, false.
         */
        bool requestU2UGrant(const UnitParty& src, const UnitParty& dst, uint8_t serviceOptions,
            uint32_t confirmedUnitId);

        /**
         * @brief Maps a call result to the deny reason aired to the calling unit.
         * @param result Call result (CallResult::E).
         * @returns uint8_t Deny reason (ReasonCode::DENY_*).
         */
        static uint8_t denyReasonFor(uint8_t result);
        /**
         * @brief Maps a release reason received during setup to the deny reason aired to the calling unit.
         * @param reason Release reason (CallReleaseReason::E).
         * @returns uint8_t Deny reason (ReasonCode::DENY_*).
         */
        static uint8_t denyReasonForRelease(uint8_t reason);
        /**
         * @brief Gives the flags a call record keeps from a received setup or result: the host carries a unit-to-unit
         *  call half duplex only (one SU transmits on the voice channel at a time), so the full duplex flag is never
         *  kept, and a message that carried it is logged. A calling serving never asks for full duplex, so a result
         *  stating it breaks the called home's choice (BACA 6.5.2.3(4)); a called serving told full duplex cannot
         *  handle the call that way (BACA 6.5.2.4(5)), and carries it half duplex rather than claim what the site
         *  cannot do.
         * @param msg Received CALL_SETUP or CALL_RESULT.
         * @param what Message named in the log.
         * @returns uint8_t Message flags without ROAM_CALL_FLAG_FULL_DUPLEX.
         */
        static uint8_t halfDuplex(const network::roaming::CallMessage& msg, const char* what);
    };
} // namespace p25

#endif // __P25_UNIT_CALL_CONTROL_H__
