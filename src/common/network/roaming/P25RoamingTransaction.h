// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Common Library
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
/**
 * @file P25RoamingTransaction.h
 * @ingroup network_core
 * @file P25RoamingTransaction.cpp
 * @ingroup network_core
 */
#if !defined(__P25_ROAMING_TRANSACTION_H__)
#define __P25_ROAMING_TRANSACTION_H__

#include "common/Defines.h"

#include <cstdint>
#include <deque>
#include <map>
#include <tuple>
#include <vector>

namespace network
{
    namespace roaming
    {
        // ---------------------------------------------------------------------------
        //  Constants
        // ---------------------------------------------------------------------------

        /**
         * @addtogroup network_core
         * @{
         */

        /** @brief First retransmission interval of an unanswered ROAMING request, in milliseconds: the T1 default of
         *  TIA-102.BACA-B Table 58, which BACA-B-2 5.5 Gen Req 1 applies to the mobility requests. The interval doubles
         *  after each retransmission up to ROAM_RETRANSMIT_T2_MS, as the non-INVITE rule BACA invokes does. */
        const uint32_t ROAM_RETRANSMIT_T1_MS = 500U;
        /** @brief Longest retransmission interval of an unanswered ROAMING request, in milliseconds (the T2 default of
         *  BACA Table 58). */
        const uint32_t ROAM_RETRANSMIT_T2_MS = 4000U;
        /** @brief Time a receiver keeps its answer to a ROAMING request, in milliseconds, so that a retransmission of the
         *  request is answered again with the same answer and changes nothing (64 times ROAM_RETRANSMIT_T1_MS, the
         *  longest a sender may retransmit under the rule BACA invokes). */
        const uint32_t ROAM_ANSWER_HOLD_MS = 32000U;
        /** @brief Number of transactions a Home Deregistration is attempted in: each is retransmitted until answered or
         *  timed out, and the next starts no sooner than RetryTime after the timeout (BACA-B-2 5.5 Gen Req 11). */
        const uint32_t ROAM_HOME_DEREG_ATTEMPTS = 3U;
        /** @brief First octet compared when matching an acknowledgement to the message it answers: the Segment ID
         *  (common header transaction ID field); the version and the hop count are not compared. */
        const uint32_t ROAM_ACK_MATCH_FIRST = 2U;

        /** @} */

        // ---------------------------------------------------------------------------
        //  Structure Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Retransmission schedule of one unanswered ROAMING request: first after ROAM_RETRANSMIT_T1_MS, then at
         *  intervals doubling up to ROAM_RETRANSMIT_T2_MS, until the request is answered or its transaction times out.
         *  A call setup's schedule doubles without the ROAM_RETRANSMIT_T2_MS limit, as the INVITE rule (timer A) BACA
         *  invokes for call control does. A retransmission repeats the encoded request exactly, transaction or segment
         *  ID included.
         * @ingroup network_core
         */
        struct DVM_COMMON_API RetransmitTimer {
            uint64_t nextMs = 0U;                       //!< Time of the next retransmission in milliseconds (0 when stopped).
            uint32_t intervalMs = 0U;                   //!< Interval that led to nextMs, in milliseconds.
            bool capped = true;                         //!< Flag indicating the interval stops doubling at
                                                        //!<  ROAM_RETRANSMIT_T2_MS (false for a call setup).

            /**
             * @brief Starts the schedule for a request sent now.
             * @param nowMs Current time in milliseconds.
             * @param capT2 Flag indicating the interval stops doubling at ROAM_RETRANSMIT_T2_MS; false for a call setup.
             */
            void start(uint64_t nowMs, bool capT2 = true);
            /**
             * @brief Stops the schedule.
             */
            void stop();
            /**
             * @brief Gets whether the schedule runs.
             * @returns bool True if a retransmission is scheduled; otherwise, false.
             */
            bool running() const { return intervalMs != 0U; }
            /**
             * @brief Checks whether a retransmission is due and, when it is, schedules the next one.
             * @param nowMs Current time in milliseconds.
             * @returns bool True if the request is to be retransmitted now; otherwise, false.
             */
            bool due(uint64_t nowMs);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Keeps the answers a receiver gave to ROAMING requests for ROAM_ANSWER_HOLD_MS, so that a retransmission
         *  of an answered request (the same request bytes from the same link) is answered again with the same answer
         *  and is not processed a second time. Not thread safe; the owner serializes access.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25RoamingAnswerCache {
        public:
            /**
             * @brief Initializes a new instance of the P25RoamingAnswerCache class.
             * @param maxEntries Most answers held; the oldest is dropped to make room for a new one.
             */
            explicit P25RoamingAnswerCache(uint32_t maxEntries);

            /**
             * @brief Finds the answer given to an earlier copy of a request.
             * @param linkKey Key of the link the request arrived on (0 where there is one link).
             * @param subFunc Request sub-function.
             * @param[in] request Request bytes as received.
             * @param length Request length in bytes.
             * @param nowMs Current time in milliseconds.
             * @param[out] rspSubFunc Sub-function of the answer; written only on success.
             * @param[out] rsp Encoded answer; written only on success.
             * @returns bool True if the same request was answered within ROAM_ANSWER_HOLD_MS; otherwise, false. An empty
             *  rsp means the request was handled without an answer, and its retransmission is dropped.
             */
            bool find(uint64_t linkKey, uint8_t subFunc, const uint8_t* request, uint32_t length, uint64_t nowMs, uint8_t& rspSubFunc,
                std::vector<uint8_t>& rsp) const;
            /**
             * @brief Records the answer to a request; a later answer to the same request replaces it.
             * @param linkKey Key of the link the request arrived on (0 where there is one link).
             * @param subFunc Request sub-function.
             * @param request Request bytes as received (at least the common header).
             * @param rspSubFunc Sub-function of the answer.
             * @param[in] rsp Encoded answer; nullptr with rspLength 0 records a request handled without an answer.
             * @param rspLength Answer length in bytes.
             * @param nowMs Current time in milliseconds.
             */
            void store(uint64_t linkKey, uint8_t subFunc, const std::vector<uint8_t>& request, uint8_t rspSubFunc, const uint8_t* rsp,
                uint32_t rspLength, uint64_t nowMs);
            /**
             * @brief Drops answers older than ROAM_ANSWER_HOLD_MS.
             * @param nowMs Current time in milliseconds.
             */
            void expire(uint64_t nowMs);
            /**
             * @brief Drops every answer given on a link.
             * @param linkKey Link key.
             */
            void eraseLink(uint64_t linkKey);
            /**
             * @brief Gets the number of answers held.
             * @returns size_t Answer count.
             */
            size_t size() const { return m_entries.size(); }

        private:
            /** @brief Answer key: (link key, request sub-function, transaction ID). */
            typedef std::tuple<uint64_t, uint8_t, uint32_t> Key;

            /**
             * @brief One recorded answer.
             * @ingroup network_core
             */
            struct Entry {
                std::vector<uint8_t> request;           //!< Request bytes the answer belongs to.
                uint8_t rspSubFunc = 0U;                //!< Answer sub-function.
                std::vector<uint8_t> rsp;               //!< Encoded answer.
                uint64_t storedMs = 0U;                 //!< Time the answer was recorded in milliseconds.
            };

            uint32_t m_maxEntries;
            std::map<Key, Entry> m_entries;
            std::deque<std::pair<Key, uint64_t>> m_order;   //!< Keys in recording order, with the time each was recorded.

            /**
             * @brief Reads the transaction ID from the common header of a request.
             * @param[in] request Request bytes.
             * @param length Request length in bytes.
             * @param[out] txnId Transaction ID.
             * @returns bool True if the header is present; otherwise, false.
             */
            static bool readTxnId(const uint8_t* request, uint32_t length, uint32_t& txnId);
        };

        // ---------------------------------------------------------------------------
        //  Class Declaration
        // ---------------------------------------------------------------------------

        /**
         * @brief Retransmits ROAMING messages that only an acknowledgement answers (a call release, answered by its
         *  release acknowledgement, or a failed call setup result sent after a provisional answer, answered by a call
         *  confirm) on the RetransmitTimer schedule until the acknowledgement arrives on the link the message was sent
         *  on or a fixed window ends, as a request is retransmitted until its final response arrives. Not thread safe;
         *  the owner serializes access.
         * @ingroup network_core
         */
        class DVM_COMMON_API P25RoamingAckList {
        public:
            /**
             * @brief One retransmission that is due.
             * @ingroup network_core
             */
            struct Repeat {
                uint64_t linkKey = 0U;                  //!< Key of the link the message is sent on (0 where there is one link).
                uint8_t subFunc = 0U;                   //!< Sub-function.
                std::vector<uint8_t> bytes;             //!< Encoded message, retransmitted unchanged.
            };

            /**
             * @brief Initializes a new instance of the P25RoamingAckList class.
             * @param maxEntries Most messages held; the oldest is dropped to make room for a new one.
             */
            explicit P25RoamingAckList(uint32_t maxEntries);

            /**
             * @brief Adds a message sent now to be retransmitted until acknowledged.
             * @param linkKey Key of the link the message was sent on (0 where there is one link).
             * @param subFunc Sub-function.
             * @param[in] bytes Encoded message.
             * @param length Message length in bytes.
             * @param nowMs Current time in milliseconds.
             * @param windowMs Time the message is retransmitted for at most, in milliseconds.
             */
            void add(uint64_t linkKey, uint8_t subFunc, const uint8_t* bytes, uint32_t length, uint64_t nowMs, uint32_t windowMs);
            /**
             * @brief Collects the retransmissions due now and drops the messages whose window has ended.
             * @param nowMs Current time in milliseconds.
             * @returns std::vector<Repeat> Retransmissions to send now, in the order the messages were added.
             */
            std::vector<Repeat> due(uint64_t nowMs);
            /**
             * @brief Stops the retransmission of the messages an acknowledgement answers: those sent on the link it
             *  arrived on, with the sub-function it acknowledges, whose octets first to last - 1 equal its own.
             * @param linkKey Key of the link the acknowledgement arrived on (0 where there is one link).
             * @param subFunc Sub-function of the message acknowledged.
             * @param[in] ack Acknowledgement bytes as received.
             * @param length Acknowledgement length in bytes.
             * @param first First octet compared.
             * @param last Octet after the last one compared; both the message and the acknowledgement must be at least
             *  this long.
             * @returns bool True if a message was acknowledged; otherwise, false.
             */
            bool acknowledge(uint64_t linkKey, uint8_t subFunc, const uint8_t* ack, uint32_t length, uint32_t first, uint32_t last);
            /**
             * @brief Drops every message retransmitted on a link.
             * @param linkKey Link key.
             */
            void eraseLink(uint64_t linkKey);
            /**
             * @brief Gets the number of messages held.
             * @returns size_t Message count.
             */
            size_t size() const { return m_entries.size(); }

        private:
            /**
             * @brief One message awaiting its acknowledgement.
             * @ingroup network_core
             */
            struct Entry {
                Repeat repeat;                          //!< Message and link.
                RetransmitTimer resend;                 //!< Retransmission schedule.
                uint64_t untilMs = 0U;                  //!< End of the window in milliseconds.
            };

            uint32_t m_maxEntries;                      //!< Most messages held.
            std::deque<Entry> m_entries;                //!< Messages in the order they were added.
        };
    } // namespace roaming
} // namespace network

#endif // __P25_ROAMING_TRANSACTION_H__
