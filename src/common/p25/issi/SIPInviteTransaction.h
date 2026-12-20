// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
/**
 * @file SIPInviteTransaction.h
 * @ingroup p25_issi
 * @file SIPInviteTransaction.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_INVITE_TRANSACTION_H__)
#define  __P25_ISSI__SIP_INVITE_TRANSACTION_H__

#include "common/Defines.h"
#include "common/Timer.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPTimers.h"

#include <functional>
#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements the RFC 3261 17.1.1 INVITE client transaction over UDP, with the RFC 6026 Accepted
         *  state: it sends an INVITE, retransmits it on Timer A until any response, gives up on Timer B, acknowledges
         *  a non-2xx final response itself (RFC 3261 17.1.1.3) and re-acknowledges its retransmissions until
         *  Timer D, and after a 2xx passes every 2xx retransmission up until Timer M so the transaction user can
         *  send its ACK again (TIA-102.BACA-B 6.4.1.5).
         *
         *  The transaction is clocked by its owner and calls no code of the transaction user. The owner passes
         *  each matching response to receive() and hands it to the transaction user only when receive() says so;
         *  after each clock() it checks for TERMINATED and, when getError() is not NONE, reports the failure.
         *  Timer B applies only before the first response: once the peer has answered provisionally, the call
         *  layer decides how long to wait and cancels the INVITE itself.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPInviteClient {
        public:
            /**
             * @brief Sends one datagram to the transaction's peer.
             * @param datagram Encoded SIP message.
             * @returns bool True, if the datagram was handed to the transport; otherwise false.
             */
            using Sender = std::function<bool(const std::string& datagram)>;

            /**
             * @brief Initializes a new instance of the SIPInviteClient class, in the CALLING state and not yet
             *  started.
             * @param timers Base timers.
             * @param sender Sends a datagram to the peer.
             */
            SIPInviteClient(const SIPTimers& timers, Sender sender);

            /**
             * @brief Sends the INVITE and starts Timers A and B.
             * @param[in] request INVITE whose top Via carries a transaction branch and whose CSeq method is INVITE.
             * @returns bool True, if the INVITE was sent; otherwise false. A request that is refused leaves the
             *  transaction unstarted; a send that fails terminates it with TransactionError::TRANSPORT.
             */
            bool start(const SIPMessage& request);
            /**
             * @brief Processes a response matched to this transaction (RFC 3261 17.1.3).
             * @param[in] response Response.
             * @returns bool True, if the transaction user is to receive the response: a provisional response
             *  before the final one, the first final response, or any 2xx in the ACCEPTED state; otherwise false,
             *  for a retransmitted non-2xx final response (acknowledged again here), a response before start() or
             *  after termination, a non-2xx final response without a To header to acknowledge it with, or a
             *  message that is not a response.
             */
            bool receive(const SIPMessage& response);
            /**
             * @brief Advances the transaction's timers, retransmitting, timing out or terminating as they expire.
             * @param ms Milliseconds since the last call.
             */
            void clock(uint32_t ms);

            /**
             * @brief Tests whether the transaction has terminated and is to be destroyed.
             * @returns bool True, if the state is TERMINATED; otherwise false.
             */
            bool isTerminated() const { return m_state == defines::TransactionState::TERMINATED; }

        public:
            /**
             * @brief Current state.
             */
            DECLARE_RO_PROPERTY(defines::TransactionState::E, state, State);
            /**
             * @brief Why the transaction terminated without a final response; NONE otherwise.
             */
            DECLARE_RO_PROPERTY(defines::TransactionError::E, error, Error);
            /**
             * @brief Number of times the INVITE has been retransmitted.
             */
            DECLARE_RO_PROPERTY(uint32_t, retransmissions, Retransmissions);

        private:
            SIPTimers m_timers;                         //!< Base timers
            Sender m_sender;                            //!< Sends a datagram to the peer

            SIPMessage m_request;                       //!< INVITE sent, from which the ACK is built
            std::string m_datagram;                     //!< Encoded INVITE, kept for retransmission
            std::string m_ack;                          //!< Encoded ACK for the non-2xx final response
            bool m_started;                             //!< True once start() has sent the INVITE

            uint32_t m_interval;                        //!< Current Timer A interval, in milliseconds
            Timer m_timerA;                             //!< Timer A: INVITE retransmission
            Timer m_timerB;                             //!< Timer B: transaction timeout before any response
            Timer m_timerD;                             //!< Timer D: absorbs retransmitted non-2xx final responses
            Timer m_timerM;                             //!< Timer M: passes 2xx retransmissions up (RFC 6026)

            /**
             * @brief Builds the encoded ACK for a non-2xx final response (RFC 3261 17.1.1.3).
             * @param[in] response Non-2xx final response.
             * @param[out] ack Encoded ACK.
             * @returns bool True, if the response has a To header and the ACK could be encoded; otherwise false.
             */
            bool buildAck(const SIPMessage& response, std::string& ack) const;
            /**
             * @brief Sends a datagram, terminating the transaction when the send fails.
             * @param datagram Encoded SIP message.
             * @returns bool True, if the datagram was sent; otherwise false.
             */
            bool send(const std::string& datagram);
            /**
             * @brief Terminates the transaction, stopping every timer.
             * @param error Reason, or NONE.
             */
            void terminate(defines::TransactionError::E error);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements the RFC 3261 17.2.1 INVITE server transaction over UDP, with the RFC 6026 Accepted
         *  state. It sends the transaction user's responses and answers a retransmitted INVITE with the last
         *  provisional response. A non-2xx final response is retransmitted on Timer G until its ACK, which moves
         *  the transaction to CONFIRMED until Timer I, or until Timer H. A 2xx is retransmitted from T1 up to T2
         *  until its ACK, as RFC 3261 13.3.1.4 has the UAS core do (TIA-102.BACA-B 6.4.1.5), and the transaction
         *  absorbs retransmitted INVITEs until Timer L. Without an ACK the transaction ends with
         *  TransactionError::NO_ACK, after which the transaction user sends BYE for a 2xx (TIA-102.BACA-B 6.4.1.5).
         *
         *  The transaction starts in PROCEEDING when its owner receives a new INVITE and hands it to the
         *  transaction user. It sends no 100 (Trying) of its own; TIA-102.BACA-B 6.4.1.2 makes that response
         *  optional. Every INVITE must be answered by the transaction user: a call may ring for longer than any
         *  transaction timer, so the call layer bounds it.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPInviteServer {
        public:
            /**
             * @brief Sends one datagram to the transaction's peer.
             * @param datagram Encoded SIP message.
             * @returns bool True, if the datagram was handed to the transport; otherwise false.
             */
            using Sender = std::function<bool(const std::string& datagram)>;

            /**
             * @brief Initializes a new instance of the SIPInviteServer class, in the PROCEEDING state.
             * @param timers Base timers.
             * @param sender Sends a datagram to the peer, the source address of the INVITE.
             */
            SIPInviteServer(const SIPTimers& timers, Sender sender);

            /**
             * @brief Sends a response of the transaction user.
             * @param[in] response Provisional or final response.
             * @returns bool True, if the response was sent; otherwise false, for a response after the final one
             *  (discarded), a message that is not a response or cannot be encoded, or a send that fails, which
             *  terminates the transaction with TransactionError::TRANSPORT.
             */
            bool respond(const SIPMessage& response);
            /**
             * @brief Processes a retransmission of the INVITE (RFC 3261 17.2.3): answered with the last provisional
             *  response while proceeding or the non-2xx final response once completed, and absorbed after a 2xx.
             */
            void receiveRetransmission();
            /**
             * @brief Processes an ACK for the final response: one matched to this transaction for a non-2xx final
             *  response (RFC 3261 17.2.3), or the ACK for a 2xx that the owner matched through the dialog.
             * @returns bool True, if the ACK is the first for the final response; otherwise false, for a
             *  retransmitted ACK or one with no final response to acknowledge.
             */
            bool receiveAck();
            /**
             * @brief Advances the transaction's timers, retransmitting the final response and terminating as they
             *  expire.
             * @param ms Milliseconds since the last call.
             */
            void clock(uint32_t ms);

            /**
             * @brief Tests whether the transaction has terminated and is to be destroyed.
             * @returns bool True, if the state is TERMINATED; otherwise false.
             */
            bool isTerminated() const { return m_state == defines::TransactionState::TERMINATED; }

        public:
            /**
             * @brief Current state.
             */
            DECLARE_RO_PROPERTY(defines::TransactionState::E, state, State);
            /**
             * @brief Why the transaction terminated without completing; NONE otherwise.
             */
            DECLARE_RO_PROPERTY(defines::TransactionError::E, error, Error);
            /**
             * @brief Status code of the last response sent; 0 before the first.
             */
            DECLARE_RO_PROPERTY(uint16_t, lastStatus, LastStatus);
            /**
             * @brief Number of times the final response has been retransmitted on a timer.
             */
            DECLARE_RO_PROPERTY(uint32_t, retransmissions, Retransmissions);

        private:
            SIPTimers m_timers;                         //!< Base timers
            Sender m_sender;                            //!< Sends a datagram to the peer

            std::string m_datagram;                     //!< Encoded last response, kept for retransmission
            bool m_acknowledged;                        //!< True once an ACK for the final response has arrived

            uint32_t m_interval;                        //!< Current final response retransmission interval, in ms
            Timer m_timerG;                             //!< Timer G, or the RFC 3261 13.3.1.4 timer for a 2xx
            Timer m_timerH;                             //!< Timer H, or Timer L for a 2xx: wait for the ACK
            Timer m_timerI;                             //!< Timer I: absorbs retransmitted ACKs

            /**
             * @brief Sends the stored response, terminating the transaction when the send fails.
             * @returns bool True, if the response was sent; otherwise false.
             */
            bool send();
            /**
             * @brief Terminates the transaction, stopping every timer.
             * @param error Reason, or NONE.
             */
            void terminate(defines::TransactionError::E error);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_INVITE_TRANSACTION_H__
