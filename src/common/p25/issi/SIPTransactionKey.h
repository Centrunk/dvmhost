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
 * @file SIPTransactionKey.h
 * @ingroup p25_issi
 * @file SIPTransactionKey.cpp
 * @ingroup p25_issi
 */
#if !defined(__P25_ISSI__SIP_TRANSACTION_KEY_H__)
#define  __P25_ISSI__SIP_TRANSACTION_KEY_H__

#include "common/Defines.h"
#include "common/p25/issi/SIPMessage.h"

#include <string>

namespace p25
{
    namespace issi
    {
        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Identifies a SIP transaction by the RFC 3261 17.1.3 and 17.2.3 matching rules: the top Via
         *  branch and the method, plus the top Via sent-by for a server transaction. A key is only made from a
         *  branch that begins with the RFC 3261 magic cookie and carries something after it; a bare cookie
         *  identifies nothing. The branch is compared case-insensitively (RFC 3261 7.3.1), the method
         *  case-sensitively, and the sent-by as the ISSI domain it names.
         * @ingroup p25_issi
         */
        class DVM_COMMON_API SIPTransactionKey {
        public:
            /**
             * @brief Initializes a new instance of the SIPTransactionKey class, an empty key that matches no
             *  transaction made from a message.
             */
            SIPTransactionKey();

            /**
             * @brief Makes the client transaction key of a request being sent, or of a response received for it
             *  (RFC 3261 17.1.3): the top Via branch and the CSeq method.
             * @param[in] message Request or response.
             * @param[out] key Client transaction key.
             * @returns bool True, if the message has a decodable top Via with a transaction branch and a decodable
             *  CSeq; otherwise false, and key is left unchanged.
             */
            static bool forClient(const SIPMessage& message, SIPTransactionKey& key);
            /**
             * @brief Makes the server transaction key of a received request (RFC 3261 17.2.3): the top Via branch,
             *  the top Via sent-by and the request method, with an ACK keyed to the INVITE it acknowledges.
             * @param[in] request Received request.
             * @param[out] key Server transaction key.
             * @returns bool True, if the message is a request with a decodable top Via carrying a transaction
             *  branch; otherwise false, and key is left unchanged.
             */
            static bool forServer(const SIPMessage& request, SIPTransactionKey& key);
            /**
             * @brief Makes the server transaction key of the INVITE a received CANCEL targets (RFC 3261 9.2): the
             *  CANCEL's server key with the method INVITE.
             * @param[in] cancel Received CANCEL request.
             * @param[out] key Server transaction key of the INVITE.
             * @returns bool True, if the message is a CANCEL with a decodable top Via carrying a transaction
             *  branch; otherwise false, and key is left unchanged.
             */
            static bool forCancelTarget(const SIPMessage& cancel, SIPTransactionKey& key);

            /**
             * @brief Tests whether two keys identify the same transaction.
             * @param[in] key Key to compare with.
             * @returns bool True, if branch, sent-by and method are equal; otherwise false.
             */
            bool operator==(const SIPTransactionKey& key) const;
            /**
             * @brief Tests whether two keys identify different transactions.
             * @param[in] key Key to compare with.
             * @returns bool True, if branch, sent-by or method differ; otherwise false.
             */
            bool operator!=(const SIPTransactionKey& key) const;
            /**
             * @brief Orders keys, by branch, then sent-by, then method, so they can index an ordered container.
             * @param[in] key Key to compare with.
             * @returns bool True, if this key orders before the other; otherwise false.
             */
            bool operator<(const SIPTransactionKey& key) const;

        public:
            /**
             * @brief Top Via branch, lower-cased; empty in an empty key.
             */
            DECLARE_RO_PROPERTY(std::string, branch, Branch);
            /**
             * @brief Top Via sent-by as its encoded ISSI domain; empty in a client key.
             */
            DECLARE_RO_PROPERTY(std::string, sentBy, SentBy);
            /**
             * @brief Method of the transaction: the CSeq method of a client key, the request method of a server
             *  key, with INVITE for an ACK or a CANCEL target.
             */
            DECLARE_RO_PROPERTY(std::string, method, Method);

        private:
            /**
             * @brief Makes a server transaction key with a given method.
             * @param[in] request Received request.
             * @param method Method the key carries.
             * @param[out] key Server transaction key.
             * @returns bool True, if the request has a decodable top Via carrying a transaction branch; otherwise
             *  false, and key is left unchanged.
             */
            static bool makeServer(const SIPMessage& request, const std::string& method, SIPTransactionKey& key);
        };
    } // namespace issi
} // namespace p25

#endif // __P25_ISSI__SIP_TRANSACTION_KEY_H__
