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
#if !defined(__P25_PACKET_UNIT_CALL_CONTROL_H__)
#define __P25_PACKET_UNIT_CALL_CONTROL_H__

#include "Defines.h"
#include "common/network/P25RoamingCall.h"
#include "common/Timer.h"
#include "p25/UnitParty.h"

#include <cstdint>
#include <vector>

class HostTestHooks;

namespace p25
{
    // ---------------------------------------------------------------------------
    //  Class Prototypes
    // ---------------------------------------------------------------------------

    class HOST_SW_API Control;

    namespace packet
    {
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
         *  (Runs on the host main loop thread: RF processing, the network callback and the clock share it.)
         * @ingroup host_p25
         */
        class HOST_SW_API UnitCallControl {
        public:
            /**
             * @brief Initializes a new instance of the UnitCallControl class.
             * @param p25 Instance of the Control class.
             */
            explicit UnitCallControl(Control* p25);

            /**
             * @brief Tests whether a unit-to-unit call between two parties runs call control.
             * @param caller Calling unit.
             * @param called Called unit.
             * @returns bool True if either party is a roaming SU or an SU of another system; otherwise, false.
             */
            static bool isCallControlled(const UnitParty& caller, const UnitParty& called);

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
            size_t callCount() const { return m_calls.size(); }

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

                /**
                 * @brief Initializes a call record.
                 */
                Call();
            };

            Control* m_p25;
            std::vector<Call> m_calls;
            uint32_t m_nextId;

            /**
             * @brief Tests whether unit call control is negotiated with the FNE.
             * @returns bool True if roaming and unit call control are active on the master link; otherwise, false.
             */
            bool negotiated() const;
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
             * @brief Encodes and sends a call control message to the FNE.
             * @param msg Message.
             * @returns bool True if the message was handed to the network; otherwise, false.
             */
            bool send(const network::roaming::CallMessage& msg);
            /**
             * @brief Sends CALL_RESULT for a record that answers a setup (called serving or in-call roaming).
             * @param call Call record.
             * @param result Result code (CallResult::E).
             */
            void sendResult(const Call& call, uint8_t result);
            /**
             * @brief Sends CALL_RELEASE for a record in the direction its role releases toward.
             * @param call Call record.
             * @param reason Release reason (CallReleaseReason::E).
             */
            void sendRelease(const Call& call, uint8_t reason);
            /**
             * @brief Writes a deny response to the calling unit of a calling serving record.
             * @param callerId Address of the calling unit.
             * @param reason Deny reason (ReasonCode::DENY_*).
             */
            void denyCaller(uint32_t callerId, uint8_t reason);
            /**
             * @brief Gets the talking and listening parties of a call by its initial transmitter.
             * @param call Call record.
             * @param[out] talker Party that transmits first (grant source).
             * @param[out] listener Other party (grant target).
             */
            static void grantOrder(const Call& call, const UnitParty*& talker, const UnitParty*& listener);
            /**
             * @brief Reserves a voice channel for a call, or finds the one already held for it.
             * @param call Call record; its grantOwner is set on success.
             * @param timeoutSeconds Reservation lifetime in seconds.
             * @returns bool True if a channel is held for the call; otherwise, false.
             */
            bool reserve(Call& call, uint32_t timeoutSeconds);
            /**
             * @brief Grants the reserved voice channel on air.
             * @param call Call record.
             * @returns bool True if the grant was aired; otherwise, false.
             */
            bool grant(Call& call);
            /**
             * @brief Releases a record's grant or reservation, if no other record holds it.
             * @param call Call record (already removed from the record list).
             */
            void releaseChannel(const Call& call);
            /**
             * @brief Erases a record and releases its channel.
             * @param it Record.
             */
            void erase(std::vector<Call>::iterator it);
            /**
             * @brief Handles the voice channel step of a record: grant or answer once a channel is held, else wait.
             * @param it Record.
             */
            void advanceRf(std::vector<Call>::iterator it);
            /**
             * @brief Handles CALL_SETUP from the FNE: the called serving role, or an in-call roaming segment.
             * @param msg Received message.
             */
            void handleSetup(const network::roaming::CallMessage& msg);
            /**
             * @brief Handles an in-call roaming CALL_SETUP asking this host for the called or calling serving role of
             *  an established call whose party registered here.
             * @param msg Received message.
             */
            void handleInCallSetup(const network::roaming::CallMessage& msg);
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
             * @param msg Received message.
             */
            void handleProgress(const network::roaming::CallMessage& msg);
            /**
             * @brief Handles CALL_RESULT for a calling serving record.
             * @param msg Received message.
             */
            void handleResult(const network::roaming::CallMessage& msg);
            /**
             * @brief Handles CALL_CONFIRM for a called serving record or an in-call roaming calling serving record.
             * @param msg Received message.
             */
            void handleConfirm(const network::roaming::CallMessage& msg);
            /**
             * @brief Handles CALL_RELEASE for either role.
             * @param msg Received message.
             */
            void handleRelease(const network::roaming::CallMessage& msg);
            /**
             * @brief Handles a general response rejecting a call control message this host sent.
             * @param segmentId Segment ID the response names.
             * @param rejectedSubFunc Rejected sub-function.
             */
            void handleRejected(uint32_t segmentId, uint8_t rejectedSubFunc);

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
        };
    } // namespace packet
} // namespace p25

#endif // __P25_PACKET_UNIT_CALL_CONTROL_H__
