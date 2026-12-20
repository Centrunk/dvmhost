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
 * @file SIPTransactionLayer.h
 * @ingroup p25_issi
 * @file SIPTransactionLayer.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_TRANSACTION_LAYER_H__)
#define  __P25_ISSI__SIP_TRANSACTION_LAYER_H__

#include "common/Defines.h"
#include "common/network/udp/Socket.h"
#include "common/p25/issi/ISSIDefines.h"
#include "common/p25/issi/SIPInviteTransaction.h"
#include "common/p25/issi/SIPMessage.h"
#include "common/p25/issi/SIPNonInviteTransaction.h"
#include "common/p25/issi/SIPTimers.h"
#include "common/p25/issi/SIPTransactionKey.h"

#include <functional>
#include <map>
#include <memory>
#include <random>
#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Interface through which the SIPTransactionLayer reaches its transaction user (RFC 3261 17): the
         *  requests and responses it delivers and the transactions that fail. Each call happens after the layer
         *  has finished updating its own state, so the transaction user may call back into the layer from it.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPTransactionUser {
        public:
            /**
             * @brief Finalizes a instance of the SIPTransactionUser class.
             */
            virtual ~SIPTransactionUser() = default;

            /**
             * @brief Delivers a new request. An INVITE or a request other than ACK or CANCEL is answered through
             *  SIPTransactionLayer::respond() with its key. An ACK for a 2xx has no transaction and an empty key;
             *  the dialog it belongs to passes it on with SIPTransactionLayer::acknowledge(). A CANCEL arrives
             *  already answered, with the key of the INVITE it cancels, which is still to be answered (487).
             * @param[in] request Request.
             * @param[in] address Source address of the datagram; responses outside a transaction go here.
             * @param addrLen Length of the source address.
             * @param[in] key Server transaction key to respond with; for a CANCEL, the key of the INVITE.
             */
            virtual void requestReceived(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen,
                const SIPTransactionKey& key) = 0;
            /**
             * @brief Delivers a response to a request sent through SIPTransactionLayer::sendRequest(): each
             *  provisional response, the final response, and for an INVITE each retransmitted 2xx, to be
             *  acknowledged again.
             * @param[in] response Response.
             * @param[in] key Client transaction key the request was sent with.
             */
            virtual void responseReceived(const SIPMessage& response, const SIPTransactionKey& key) = 0;
            /**
             * @brief Reports a transaction that ended without completing: a client that timed out or could not
             *  send, or a server that could not send, was never answered, or never received its ACK. A server
             *  INVITE ending with TransactionError::NO_ACK after a 2xx is to be followed by BYE (TIA-102.BACA-B
             *  6.4.1.5).
             * @param[in] key Transaction key.
             * @param client True for a client transaction, false for a server transaction.
             * @param error Reason the transaction failed.
             */
            virtual void transactionFailed(const SIPTransactionKey& key, bool client,
                defines::TransactionError::E error) = 0;
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Implements the RFC 3261 17 transaction layer of the ISSI over UDP. It decodes datagrams, matches
         *  them to client and server transactions (RFC 3261 17.1.3 and 17.2.3), starts a server transaction for
         *  each new request, and delivers to its transaction user only what RFC 3261 passes up. Responses go back
         *  to the source address of the request, since an ISSI Via names an RFSS and carries no address
         *  (TIA-102.BACA-B 3.5.17).
         *
         *  The layer answers by itself only where no transaction user decision is involved: 400 to a request
         *  missing the headers every request carries (RFC 3261 8.2), 481 to a CANCEL with nothing to cancel and
         *  200 to any other CANCEL (RFC 3261 9.2). It owns no socket and no thread: datagrams arrive through
         *  receive(), leave through the transport function, and time advances through clock().
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPTransactionLayer {
        public:
            /**
             * @brief Sends one datagram.
             * @param datagram Encoded SIP message.
             * @param[in] address Destination address.
             * @param addrLen Length of the destination address.
             * @returns bool True, if the datagram was handed to the network; otherwise false.
             */
            using Transport = std::function<bool(const std::string& datagram, const sockaddr_storage& address,
                uint32_t addrLen)>;
            /**
             * @brief Decides, before a datagram is decoded, whether its source may be heard at all.
             * @param[in] address Source address.
             * @param addrLen Length of the source address.
             * @returns bool True, if the datagram is to be processed; otherwise false.
             */
            using SourceFilter = std::function<bool(const sockaddr_storage& address, uint32_t addrLen)>;

            /**
             * @brief Initializes a new instance of the SIPTransactionLayer class.
             * @param timers Base timers of every transaction.
             * @param transport Sends a datagram.
             * @param user Transaction user; not owned, and outlives the layer.
             */
            SIPTransactionLayer(const SIPTimers& timers, Transport transport, SIPTransactionUser* user);

            /**
             * @brief Sets the filter applied to every received datagram; with none set, every source is heard.
             * @param filter Source filter.
             */
            void setSourceFilter(SourceFilter filter);

            /**
             * @brief Processes one received datagram.
             * @param[in] data Datagram payload.
             * @param length Payload length in bytes.
             * @param[in] address Source address.
             * @param addrLen Length of the source address.
             */
            void receive(const uint8_t* data, uint32_t length, const sockaddr_storage& address, uint32_t addrLen);
            /**
             * @brief Advances every transaction, removes those that terminated and reports those that failed.
             * @param ms Milliseconds since the last call.
             */
            void clock(uint32_t ms);

            /**
             * @brief Sends a request in a new client transaction: an INVITE transaction for an INVITE, a non-INVITE
             *  transaction for any other request but ACK.
             * @param[in] request Request whose top Via carries a branch from newBranch().
             * @param[in] address Destination address.
             * @param addrLen Length of the destination address.
             * @param[out] key Client transaction key; responses and failures are reported with it.
             * @param timeout Timer F of a non-INVITE request, in milliseconds; 0 for 64*T1.
             * @returns bool True, if the request was sent; otherwise false, for an ACK, a key already in use, a
             *  request the transaction refuses, or a send that failed.
             */
            bool sendRequest(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen,
                SIPTransactionKey& key, uint32_t timeout = 0U);
            /**
             * @brief Sends a request outside any transaction: the ACK for a 2xx (RFC 3261 13.2.2.4).
             * @param[in] request ACK.
             * @param[in] address Destination address.
             * @param addrLen Length of the destination address.
             * @returns bool True, if the ACK was encoded and sent; otherwise false.
             */
            bool sendAck(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen);
            /**
             * @brief Sends a response in a server transaction.
             * @param[in] key Server transaction key, as delivered with the request.
             * @param[in] response Response.
             * @returns bool True, if the response was sent; otherwise false, for an unknown or finished
             *  transaction, or a response the transaction refuses.
             */
            bool respond(const SIPTransactionKey& key, const SIPMessage& response);
            /**
             * @brief Passes the ACK for a 2xx, matched to its dialog by the transaction user, to the INVITE server
             *  transaction that sent the 2xx, so it stops retransmitting it.
             * @param[in] key Server transaction key of the INVITE.
             * @returns bool True, if the ACK is the first for that INVITE's final response; otherwise false.
             */
            bool acknowledge(const SIPTransactionKey& key);

            /**
             * @brief Makes a new Via branch: the RFC 3261 magic cookie followed by 64 random bits in hexadecimal.
             * @returns std::string Branch.
             */
            std::string newBranch();
            /**
             * @brief Makes a new tag for the From of a request or the To of a response: 64 random bits in
             *  hexadecimal, more than the 32 RFC 3261 19.3 asks for.
             * @returns std::string Tag.
             */
            std::string newTag();
            /**
             * @brief Makes a new Call-ID: 128 random bits in hexadecimal at "p25dr". TIA-102.BACA-B 3.5.3 leaves
             *  its construction to the manufacturer.
             * @returns std::string Call-ID.
             */
            std::string newCallId();
            /**
             * @brief Makes a response to a request with the headers RFC 3261 8.2.6.2 copies from it: Via, From,
             *  To, Call-ID and CSeq, adding a tag to the To when it has none and one is given.
             * @param[in] request Request.
             * @param status Status code.
             * @param reason Reason phrase.
             * @param toTag Tag to add to a To without one; empty for none.
             * @returns SIPMessage Response, with no body.
             */
            static SIPMessage makeResponse(const SIPMessage& request, uint16_t status, const std::string& reason,
                const std::string& toTag = std::string());

            /**
             * @brief Gets the number of live client transactions.
             * @returns uint32_t Client transactions.
             */
            uint32_t clientCount() const { return (uint32_t)(m_inviteClients.size() + m_clients.size()); }
            /**
             * @brief Gets the number of live server transactions.
             * @returns uint32_t Server transactions.
             */
            uint32_t serverCount() const { return (uint32_t)(m_inviteServers.size() + m_servers.size()); }

        private:
            SIPTimers m_timers;                         //!< Base timers of every transaction
            Transport m_transport;                      //!< Sends a datagram
            SIPTransactionUser* m_user;                 //!< Transaction user, not owned
            SourceFilter m_filter;                      //!< Decides which sources are heard

            std::map<SIPTransactionKey, std::unique_ptr<SIPInviteClient>> m_inviteClients;    //!< INVITE clients
            std::map<SIPTransactionKey, std::unique_ptr<SIPNonInviteClient>> m_clients;       //!< Non-INVITE clients
            std::map<SIPTransactionKey, std::unique_ptr<SIPInviteServer>> m_inviteServers;    //!< INVITE servers
            std::map<SIPTransactionKey, std::unique_ptr<SIPNonInviteServer>> m_servers;       //!< Non-INVITE servers

            std::mt19937_64 m_random;                   //!< Source of branch, tag and Call-ID values

            /**
             * @brief Processes a received response.
             * @param[in] response Response.
             * @param[in] address Source address.
             */
            void receiveResponse(const SIPMessage& response, const sockaddr_storage& address);
            /**
             * @brief Processes a received request.
             * @param[in] request Request.
             * @param[in] address Source address.
             * @param addrLen Length of the source address.
             */
            void receiveRequest(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen);
            /**
             * @brief Processes a received CANCEL that starts a new transaction (RFC 3261 9.2).
             * @param[in] request CANCEL.
             * @param[in] address Source address.
             * @param addrLen Length of the source address.
             * @param[in] key Server transaction key of the CANCEL.
             */
            void receiveCancel(const SIPMessage& request, const sockaddr_storage& address, uint32_t addrLen,
                const SIPTransactionKey& key);
            /**
             * @brief Makes a sender bound to one address, for a transaction.
             * @param[in] address Destination address.
             * @param addrLen Length of the destination address.
             * @returns std::function<bool(const std::string&)> Sender.
             */
            std::function<bool(const std::string&)> senderTo(const sockaddr_storage& address, uint32_t addrLen);
            /**
             * @brief Tests whether a server transaction may be added, under the bound on live server transactions.
             * @param[in] address Source address of the request, for the log.
             * @returns bool True, if there is room; otherwise false.
             */
            bool hasServerRoom(const sockaddr_storage& address) const;
            /**
             * @brief Tests whether a request carries the headers every request has (RFC 3261 8.1.1) with a CSeq
             *  that names the request's own method.
             * @param[in] request Request.
             * @returns bool True, if the request is well formed; otherwise false.
             */
            static bool isWellFormed(const SIPMessage& request);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_TRANSACTION_LAYER_H__
