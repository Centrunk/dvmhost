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
 * @file SIPNonInviteTransaction.h
 * @ingroup p25_issi
 * @file SIPNonInviteTransaction.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_NON_INVITE_TRANSACTION_H__)
#define  __P25_ISSI__SIP_NON_INVITE_TRANSACTION_H__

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
         * @brief Implements the RFC 3261 17.1.2 non-INVITE client transaction over UDP: it sends a request,
         *  retransmits it on Timer E, gives up on Timer F, and absorbs retransmitted final responses until Timer K.
         *
         *  The transaction is clocked by its owner and calls no code of the transaction user. The owner passes
         *  each matching response to receive() and hands it to the transaction user only when receive() says so;
         *  after each clock() it checks for TERMINATED and, when getError() is not NONE, reports the failure.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPNonInviteClient {
        public:
            /**
             * @brief Sends one datagram to the transaction's peer.
             * @param datagram Encoded SIP message.
             * @returns bool True, if the datagram was handed to the transport; otherwise false.
             */
            using Sender = std::function<bool(const std::string& datagram)>;

            /**
             * @brief Initializes a new instance of the SIPNonInviteClient class, in the TRYING state and not yet
             *  started.
             * @param timers Base timers.
             * @param sender Sends a datagram to the peer.
             * @param timeout Timer F, in milliseconds; 0 for 64*T1. TIA-102.BACA-B 8.3 lets an OPTIONS poll use T1.
             */
            SIPNonInviteClient(const SIPTimers& timers, Sender sender, uint32_t timeout = 0U);

            /**
             * @brief Sends the request and starts Timers E and F.
             * @param[in] request Request other than INVITE or ACK, whose top Via carries a transaction branch and
             *  whose CSeq method is the request method.
             * @returns bool True, if the request was sent; otherwise false. A request that is refused leaves the
             *  transaction unstarted; a send that fails terminates it with TransactionError::TRANSPORT.
             */
            bool start(const SIPMessage& request);
            /**
             * @brief Processes a response matched to this transaction (RFC 3261 17.1.3).
             * @param[in] response Response.
             * @returns bool True, if the transaction user is to receive the response: a provisional response
             *  before the final one, or the first final response; otherwise false, for a retransmitted final
             *  response, a response before start() or after termination, or a message that is not a response.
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
             * @brief Number of times the request has been retransmitted.
             */
            DECLARE_RO_PROPERTY(uint32_t, retransmissions, Retransmissions);

        private:
            SIPTimers m_timers;                         //!< Base timers
            Sender m_sender;                            //!< Sends a datagram to the peer
            uint32_t m_timeout;                         //!< Timer F, in milliseconds

            std::string m_datagram;                     //!< Encoded request, kept for retransmission
            bool m_started;                             //!< True once start() has sent the request

            uint32_t m_interval;                        //!< Current Timer E interval, in milliseconds
            Timer m_timerE;                             //!< Timer E: request retransmission
            Timer m_timerF;                             //!< Timer F: transaction timeout
            Timer m_timerK;                             //!< Timer K: absorbs retransmitted final responses

            /**
             * @brief Sends the stored request, terminating the transaction when the send fails.
             * @returns bool True, if the request was sent; otherwise false.
             */
            bool send();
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
         * @brief Implements the RFC 3261 17.2.2 non-INVITE server transaction over UDP: it sends the transaction
         *  user's responses, answers a retransmitted request with the last response sent, and absorbs
         *  retransmissions until Timer J after the final response.
         *
         *  The transaction starts in TRYING when its owner receives a new request other than INVITE or ACK and
         *  hands that request to the transaction user. A transaction the user never answers is terminated with
         *  TransactionError::UNANSWERED after 64*T1, the time the client keeps retransmitting (Timer F); this
         *  bound is not part of RFC 3261.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPNonInviteServer {
        public:
            /**
             * @brief Sends one datagram to the transaction's peer.
             * @param datagram Encoded SIP message.
             * @returns bool True, if the datagram was handed to the transport; otherwise false.
             */
            using Sender = std::function<bool(const std::string& datagram)>;

            /**
             * @brief Initializes a new instance of the SIPNonInviteServer class, in the TRYING state.
             * @param timers Base timers.
             * @param sender Sends a datagram to the peer, the source address of the request.
             */
            SIPNonInviteServer(const SIPTimers& timers, Sender sender);

            /**
             * @brief Sends a response of the transaction user.
             * @param[in] response Provisional or final response.
             * @returns bool True, if the response was sent; otherwise false, for a response after the final one
             *  (discarded, RFC 3261 17.2.2), a message that is not a response or cannot be encoded, or a send that
             *  fails, which terminates the transaction with TransactionError::TRANSPORT.
             */
            bool respond(const SIPMessage& response);
            /**
             * @brief Processes a retransmission of the request (RFC 3261 17.2.3), answering it with the last
             *  response sent, if any.
             */
            void receiveRetransmission();
            /**
             * @brief Advances the transaction's timers, terminating it as they expire.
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

        private:
            SIPTimers m_timers;                         //!< Base timers
            Sender m_sender;                            //!< Sends a datagram to the peer

            std::string m_datagram;                     //!< Encoded last response, kept for retransmission

            Timer m_timerJ;                             //!< Timer J: absorbs retransmitted requests
            Timer m_unanswered;                         //!< Ends a transaction the user never answers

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

#endif // __P25_ISSI__SIP_NON_INVITE_TRANSACTION_H__
