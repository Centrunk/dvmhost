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
 * @file SuppDataControl.h
 * @ingroup host_p25
 * @file SuppDataControl.cpp
 * @ingroup host_p25
 */
#if !defined(__P25_SUPP_DATA_CONTROL_H__)
#define __P25_SUPP_DATA_CONTROL_H__

#include "Defines.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/roaming/P25RoamingTransaction.h"
#include "common/p25/lc/TSBK.h"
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
     * @brief Implements the calling serving and destination serving ends of supplementary data between systems at
     *  a host. A supplementary data request from RF whose source is a roaming SU registered here, or whose
     *  destination is a roaming SU registered here, a unit of another system or a group homed in another system,
     *  is sent to the site's FNE as SD_REQ; the FNE's single SD_RSP is aired to the requesting SU. An SD_REQ the
     *  FNE delivers for a unit registered here is aired to that unit, and its acknowledgement is answered as
     *  SD_RSP; a group delivery is answered without airing anything. Supplementary data between own units keeps the
     *  existing path (an own unit's group emergency cancellation is in addition sent to the FNE, the group home).
     *
     *  Threading: processRF() runs on the modem RF frame thread; processNetwork(), clock() and reset() run on the
     *  host main loop (the network callback and clocking). One mutex guards the request, delivery and own tag
     *  tables and the identifier counters, and is taken by every public method. It is never held across an RF or
     *  network write or a call into Control that acts: those are collected as deferred actions, or made with a
     *  copy of the record, after it is released. Only side-effect-free lookups that take no lock of a class
     *  calling into this one are made under it. Lock order: this mutex is outermost and is never held together
     *  with the UnitCallControl or GroupCallControl mutex.
     * @ingroup host_p25
     */
    class HOST_SW_API SuppDataControl {
    public:
        /**
         * @brief Initializes a new instance of the SuppDataControl class.
         * @param p25 Instance of the Control class (not owned).
         */
        explicit SuppDataControl(Control* p25);
        /**
         * @brief Copy construction is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         */
        SuppDataControl(const SuppDataControl& other) = delete;
        /**
         * @brief Copy assignment is disabled; the instance owns a mutex and the state it guards.
         * @param other Instance that would be copied.
         * @returns SuppDataControl& Not applicable; the operator is deleted.
         */
        SuppDataControl& operator=(const SuppDataControl& other) = delete;

        /**
         * @brief Processes an inbound TSBK from RF before the local service path: a supplementary data request
         *  that runs between systems, or the acknowledgement of a delivery this class aired.
         * @param tsbk Decoded inbound TSBK or AMBT.
         * @param srcId Source address from the TSBK.
         * @param dstId Destination address from the TSBK.
         * @returns bool True if the TSBK was handled here (sent to the FNE, answered, or denied on air); false if
         *  the local service path must handle it.
         */
        bool processRF(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId);
        /**
         * @brief Processes an SD_REQ, SD_RSP, SD_SRSP, or a general response rejecting an SD_REQ, received from the
         *  FNE.
         * @param subFunc ROAMING sub-function.
         * @param[in] data Message bytes.
         * @param length Available length in bytes.
         */
        void processNetwork(uint8_t subFunc, const uint8_t* data, uint32_t length);
        /**
         * @brief Updates the request and delivery timers by the passed number of milliseconds.
         * @param ms Elapsed time in milliseconds.
         */
        void clock(uint32_t ms);
        /**
         * @brief Forgets every request and delivery without signaling (the network link is gone). A pending Radio
         *  Uninhibit is a condition of the radio and is kept.
         */
        void reset();
        /**
         * @brief Starts a pending Radio Uninhibit again when a roamer registered here makes its presence known by a
         *  group affiliation or a location registration at this site (TIA-102.AABD-B 13.4.1): the uninhibit this host
         *  aired before without an acknowledgement is aired again on the delivery repeat schedule, after the answer to
         *  the request. Nothing is aired when nothing is pending or an uninhibit of the unit is already on air. Its
         *  registration is not handled here: that reaches the unit's home, which starts the uninhibit again itself.
         * @param suid Home identity of the roamer.
         */
        void restartUninhibit(const network::roaming::SUID& suid);
        /**
         * @brief Records that this host aired a Radio Inhibit or Radio Uninhibit to one of its own units (an operator's
         *  command from REST, an FNE command aired from the network, or an automatic inhibit): a Radio Uninhibit stays
         *  pending until the unit acknowledges it, so that it is aired again when the unit next makes its presence
         *  known (TIA-102.AABD-B 13.4.1), and a Radio Inhibit ends a pending uninhibit of the unit. Only a control
         *  channel host records, as only it sees its units register and affiliate.
         * @param uninhibit Flag indicating a Radio Uninhibit; otherwise, a Radio Inhibit.
         * @param address Unit ID of the own unit (its address on air).
         */
        void ownInhibitAired(bool uninhibit, uint32_t address);
        /**
         * @brief Ends the pending Radio Uninhibit of an own unit because the unit acknowledged it, here or at another
         *  site of this system (TIA-102.AABD-B 13.4.1).
         * @param address Unit ID of the own unit.
         */
        void ownUninhibitAcknowledged(uint32_t address);
        /**
         * @brief Airs a pending Radio Uninhibit of an own unit again when the unit makes its presence known by a unit
         *  registration, a group affiliation or a location registration the site has just accepted (TIA-102.AABD-B
         *  13.4.1). The uninhibit stays pending until the unit acknowledges it; nothing is aired when none is pending
         *  or the unit is not registered here.
         * @param address Unit ID of the own unit.
         */
        void restartOwnUninhibit(uint32_t address);
        /**
         * @brief Sends an operator's Radio Inhibit or Radio Uninhibit of a roamer registered here to the FNE as SD_REQ
         *  with role calling serving, the source this system's General FNE address (an administrator, BACD 2.1.1.11,
         *  2.1.1.12), so that it reaches the roamer's home (BACD 5.4.1 - 5.4.3). The request is retransmitted until
         *  the FNE answers; nothing is aired for the request itself, and its outcome is only logged. The command
         *  reaches the roamer as the home's delivery to this site, which airs, repeats and records it as any r-inh or
         *  r-uinh delivered from the FNE. The same request still waiting for the FNE's answer is not sent again. Nothing
         *  is aired here on its own.
         * @param function Radio Inhibit or Radio Uninhibit (network::roaming::SuppDataFunction::E).
         * @param target The roamer, with its WUID here.
         * @returns bool True if the request was sent or is already waiting for the FNE's answer; false if the function
         *  is not inhibit or uninhibit, the target is not a roamer registered here, roaming is not negotiated with the
         *  FNE, or the request could not be handed to the network.
         */
        bool startOperatorInhibit(uint8_t function, const UnitParty& target);

        /**
         * @brief Gets the number of requests waiting for the FNE's response.
         * @returns size_t Number of pending requests.
         */
        size_t requestCount() const;

    private:
        friend class ::HostTestHooks;

        /**
         * @brief One request this host sent as calling serving.
         * @ingroup host_p25
         */
        struct Request {
            uint32_t txnId;                     //!< Transaction ID of the SD_REQ.
            uint32_t tagSeq;                    //!< SD tag sequence number.
            uint8_t function;                   //!< Function (network::roaming::SuppDataFunction::E).
            uint8_t lco;                        //!< Service type (TSBK opcode) acknowledged or denied on air.
            bool group;                         //!< Flag indicating the destination is a group.
            uint32_t groupId;                   //!< Talkgroup of a group request here (0 for a unit request).
            UnitParty source;                   //!< Requesting SU, with its address here.
            UnitParty dest;                     //!< Destination SU (unit requests), with its address here or 0.
            uint32_t elapsedMs;                 //!< Time since the request was sent, in milliseconds.
            std::vector<uint8_t> bytes;         //!< SD_REQ as encoded, retransmitted unchanged until answered.
            network::roaming::RetransmitTimer resend;   //!< Retransmission schedule, on the elapsedMs time base.
            bool operatorRequest;               //!< Flag indicating an operator at this host started the request; no
                                                //!<  unit requested it on air, so its outcome is only logged.

            /**
             * @brief Initializes a request record.
             */
            Request();
        };

        /**
         * @brief One delivery the FNE asked this host to make as destination serving.
         * @ingroup host_p25
         */
        struct Delivery {
            network::roaming::SuppDataMessage req; //!< SD_REQ as received.
            uint32_t srcAddress;                //!< Address the source is named by on air (WUID_FNE for a
                                                //!<  system-directed extended function in the abbreviated format;
                                                //!<  0, "No unit", for a source with no address here).
            uint32_t dstAddress;                //!< Address of the destination SU here.
            bool extended;                      //!< Flag indicating the OSP takes the extended format, which names
                                                //!<  both parties by their full identities: either party is a unit
                                                //!<  of another system or roams here.
            network::roaming::SUID srcIdentity; //!< Home identity of the source (this system for an own unit).
            network::roaming::SUID dstIdentity; //!< Home identity of the destination SU.
            bool answered;                      //!< Flag indicating SD_RSP was sent.
            network::roaming::SuppDataMessage answer; //!< SD_RSP sent (repeated for a repeated request).
            uint32_t elapsedMs;                 //!< Time since the request arrived (or since the answer, once
                                                //!<  answered), in milliseconds.
            uint32_t repeatMs;                  //!< Time since the OSP was last aired, in milliseconds.
            bool local;                         //!< Flag indicating this host airs the delivery again on its own for a
                                                //!<  pending Radio Uninhibit (TIA-102.AABD-B 13.4.1); no SD_RSP answers
                                                //!<  it and no repeated request matches it.

            /**
             * @brief Initializes a delivery record.
             */
            Delivery();
        };

        /**
         * @brief Group request tag sequence this host sent, kept to recognize its own request coming back.
         * @ingroup host_p25
         */
        struct OwnTag {
            uint32_t tagSeq;                    //!< SD tag sequence number.
            uint32_t elapsedMs;                 //!< Time since the request was sent, in milliseconds.
        };

        /** @brief Owning P25 control instance. */
        Control* m_p25;
        /** @brief Requests from units here waiting for the FNE's answer. */
        std::vector<Request> m_requests;
        /** @brief Deliveries from the FNE aired, answered or lingering. */
        std::vector<Delivery> m_deliveries;
        /** @brief Radio Uninhibit deliveries a roamer still registered here did not acknowledge, one per roamer, kept to
         *  air again at its next affiliation or location registration here (TIA-102.AABD-B 13.4.1). */
        std::vector<Delivery> m_pendingUninhibits;
        /** @brief Unit IDs of own units whose Radio Uninhibit this host aired without an acknowledgement, kept to air it
         *  again at the unit's next unit registration, group affiliation or location registration (TIA-102.AABD-B
         *  13.4.1); it is aired once for each, and kept until the unit acknowledges it or a Radio Inhibit replaces it. */
        std::vector<uint32_t> m_pendingOwnUninhibits;
        /** @brief Group request tag sequences this host sent, kept to recognize its own requests coming back. */
        std::vector<OwnTag> m_ownTags;
        /** @brief Last transaction ID allocated. */
        uint32_t m_nextTxnId;
        /** @brief Last SD tag sequence number allocated. */
        uint32_t m_nextTagSeq;
        /** @brief Guards the request, delivery and own tag tables and the counters; never held across an
         *  out-of-class call that acts. */
        mutable std::mutex m_mutex;

        /**
         * @brief Tests whether the FNE link negotiated P25 roaming, over which supplementary data runs.
         * @returns bool True if roaming is active on the master link; otherwise, false.
         */
        bool negotiated() const;
        /**
         * @brief Allocates a nonzero identifier from a counter.
         * @param[in,out] counter Counter.
         * @returns uint32_t Identifier.
         */
        static uint32_t allocate(uint32_t& counter);
        /**
         * @brief Encodes and sends an SD_REQ or SD_RSP to the FNE (caller holds no mutex).
         * @param msg Message.
         * @returns bool True if the message was handed to the network; otherwise, false.
         */
        bool send(const network::roaming::SuppDataMessage& msg);
        /**
         * @brief Encodes an SD_REQ or SD_RSP in the version negotiated on the link.
         * @param msg Message.
         * @param[out] bytes Encoded message.
         * @returns bool True if encoded; otherwise, false.
         */
        bool encode(const network::roaming::SuppDataMessage& msg, std::vector<uint8_t>& bytes) const;
        /**
         * @brief Sends an encoded message to the FNE (caller holds no mutex).
         * @param subFunc ROAMING sub-function.
         * @param bytes Encoded message.
         * @returns bool True if the message was handed to the network; otherwise, false.
         */
        bool sendBytes(uint8_t subFunc, const std::vector<uint8_t>& bytes);
        /**
         * @brief Queues an SD_REQ or SD_RSP to be sent once the mutex is released (caller holds m_mutex).
         * @param[in,out] actions Deferred actions.
         * @param msg Message (copied).
         */
        void queueSend(ActionList& actions, const network::roaming::SuppDataMessage& msg);

        /**
         * @brief Handles a unit-addressed supplementary data request from RF (calling serving).
         * @param tsbk Decoded inbound TSBK or AMBT.
         * @param srcId Source address.
         * @param dstId Target address (Unit ID within the named system for an extended request).
         * @returns bool True if handled here; false for the local service path.
         */
        bool processUnitRequest(lc::TSBK* tsbk, uint32_t srcId, uint32_t dstId);
        /**
         * @brief Handles a group-addressed supplementary data request from RF (emergency alarm, its cancellation and
         *  group emergency cancellation; calling serving). An own unit's group emergency cancellation on an own
         *  talkgroup is also sent to the FNE, with the local path still answering the SU.
         * @param tsbk Decoded inbound TSBK.
         * @param srcId Source address.
         * @param groupId Local talkgroup the request names.
         * @param function Function (network::roaming::SuppDataFunction::E).
         * @returns bool True if handled here; false for the local service path.
         */
        bool processGroupRequest(lc::TSBK* tsbk, uint32_t srcId, uint32_t groupId, uint8_t function);
        /**
         * @brief Checks a roaming source against its home registration and service profile before a request is
         *  sent, and denies it on air when it fails.
         * @param source Requesting SU.
         * @param lco Service type denied on air.
         * @param emergency Flag indicating an emergency function (served whatever the profile's access).
         * @param groupId Talkgroup of a group request, named in the deny response (0 for a unit request).
         * @returns bool True if the request may be sent; otherwise, false (denied).
         */
        bool checkSource(const UnitParty& source, uint8_t lco, bool emergency, uint32_t groupId);
        /**
         * @brief Writes a deny response to a requesting SU; it never reaches the network (caller holds no mutex).
         * @param address Address of the requesting SU here.
         * @param groupId Talkgroup of a group request (0 for a unit request, whose target is not named).
         * @param reason Deny reason (ReasonCode::DENY_*).
         * @param lco Service type denied.
         */
        void deny(uint32_t address, uint32_t groupId, uint8_t reason, uint8_t lco);
        /**
         * @brief Gets the group an SU is affiliated to here, by its home identity.
         * @param address Address of the SU here.
         * @returns network::roaming::SGID Affiliated group; all zero when the SU is not affiliated.
         */
        network::roaming::SGID affiliatedGroup(uint32_t address) const;
        /**
         * @brief Builds an SD_REQ with role calling serving for a request from RF, records it and sends it; a
         *  unit request the SU repeats while it is pending is acknowledged again instead (caller holds no mutex).
         * @param msg Request with the parties, function and parameters filled.
         * @param lco Service type acknowledged or denied on air.
         * @param source Requesting SU.
         * @param dest Destination SU (unit requests).
         * @param groupId Talkgroup of a group request (0 for a unit request).
         * @param air Flag indicating the request is acknowledged, or its send failure denied, on air; false when the
         *  local path has answered the SU itself, or no unit requested it.
         * @param operatorRequest Flag indicating an operator at this host started the request (no requester on air; its
         *  outcome is only logged).
         * @returns bool True if the request was sent or is already pending; otherwise, false (denied on air with air).
         */
        bool sendRequest(network::roaming::SuppDataMessage& msg, uint8_t lco, const UnitParty& source, const UnitParty& dest,
            uint32_t groupId, bool air = true, bool operatorRequest = false);
        /**
         * @brief Airs the outcome of a request to the requesting SU, or logs it for an operator's request (caller holds
         *  no mutex).
         * @param req Request record.
         * @param result Result code (network::roaming::SuppDataResult::E).
         */
        void airResult(const Request& req, uint8_t result);

        /**
         * @brief Handles an SD_REQ asking this host for the destination serving role (caller holds no mutex).
         * @param msg Decoded SD_REQ.
         */
        void handleDelivery(const network::roaming::SuppDataMessage& msg);
        /**
         * @brief Airs the OSP of a delivery to the destination SU (caller holds no mutex).
         * @param delivery Delivery record.
         * @returns bool True if the function has an OSP this host airs; otherwise, false.
         */
        bool airDelivery(const Delivery& delivery);
        /**
         * @brief Answers a delivery with SD_RSP and keeps it to answer a repeated request (caller holds m_mutex;
         *  the SD_RSP is sent once it is released).
         * @param[in,out] actions Deferred actions.
         * @param delivery Delivery record.
         * @param result Result code (network::roaming::SuppDataResult::E).
         * @param params Response parameter octets (nullptr for none).
         * @param paramLen Number of response parameter octets.
         */
        void answerDelivery(ActionList& actions, Delivery& delivery, uint8_t result, const uint8_t* params = nullptr,
            uint8_t paramLen = 0U);
        /**
         * @brief Matches an inbound response TSBK to a delivery waiting for the destination SU's acknowledgement
         *  (caller holds m_mutex).
         * @param[in,out] actions Deferred actions.
         * @param tsbk Decoded inbound TSBK.
         * @returns bool True if the TSBK acknowledged a delivery; otherwise, false.
         */
        bool processAcknowledgement(ActionList& actions, lc::TSBK* tsbk);
        /**
         * @brief Ends the pending Radio Uninhibit of a roamer, or of an own unit named by this system's identity, after
         *  its acknowledgement or a new Radio Inhibit (caller holds m_mutex).
         * @param suid Home identity of the unit.
         */
        void endPendingUninhibit(const network::roaming::SUID& suid);
        /**
         * @brief Holds the Radio Uninhibit of an own unit pending (caller holds m_mutex).
         * @param address Unit ID of the own unit.
         */
        void holdOwnUninhibit(uint32_t address);
        /**
         * @brief Handles an SD_RSP for a request this host sent.
         * @param msg Decoded SD_RSP.
         */
        void handleResponse(const network::roaming::SuppDataMessage& msg);
        /**
         * @brief Handles an SD_SRSP for a delivery: it ends any repeat of the delivery.
         * @param msg Decoded SD_SRSP.
         */
        void handleSecondary(const network::roaming::SuppDataMessage& msg);

        /**
         * @brief Gets the on-air acknowledgement a function's destination SU answers with.
         * @param function Function (network::roaming::SuppDataFunction::E).
         * @param[out] lco Opcode of the acknowledgement (IOSP_ACK_RSP, ISP_STS_Q_RSP or IOSP_EXT_FNCT).
         * @param[out] value Service type acknowledged (IOSP_ACK_RSP) or extended function acknowledgement
         *  (IOSP_EXT_FNCT); unused for ISP_STS_Q_RSP.
         * @returns bool True if the function is delivered to a unit on air by this host; otherwise, false.
         */
        static bool expectedAck(uint8_t function, uint8_t& lco, uint32_t& value);
        /**
         * @brief Maps the result of a unit-addressed request to the deny reason aired to the requesting SU (the
         *  group-addressed emergency functions are never denied on a result).
         * @param result Result code (network::roaming::SuppDataResult::E).
         * @returns uint8_t Deny reason (ReasonCode::DENY_*).
         */
        static uint8_t denyReasonFor(uint8_t result);
    };
} // namespace p25

#endif // __P25_SUPP_DATA_CONTROL_H__
