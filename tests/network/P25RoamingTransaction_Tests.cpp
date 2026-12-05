// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "common/Defines.h"
#include "common/network/roaming/P25RoamingTransaction.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>

using namespace network::roaming;

namespace {
    /**
     * @brief Collects the times a schedule fires within a span, stepping 100 ms.
     * @param timer Schedule, started at 0.
     * @param spanMs Span in milliseconds.
     * @returns std::vector<uint64_t> Firing times in milliseconds.
     */
    std::vector<uint64_t> firings(RetransmitTimer& timer, uint64_t spanMs)
    {
        std::vector<uint64_t> out;
        for (uint64_t now = 100U; now <= spanMs; now += 100U) {
            if (timer.due(now)) {
                out.push_back(now);
            }
        }
        return out;
    }

    /**
     * @brief Builds a request whose common header carries a transaction (or segment) ID.
     * @param txnId Transaction ID.
     * @param body Last octet.
     * @returns std::vector<uint8_t> Request bytes.
     */
    std::vector<uint8_t> request(uint32_t txnId, uint8_t body = 0x00U)
    {
        return { 0x01U, 0x08U, (uint8_t)(txnId >> 24), (uint8_t)(txnId >> 16), (uint8_t)(txnId >> 8), (uint8_t)txnId, body };
    }
} // namespace

TEST_CASE("Roaming retransmission schedules: capped for requests, uncapped for call setups", "[p25][network][roaming][retransmit]")
{
    SECTION("Request_Doubles_To_T2") {
        RetransmitTimer timer;
        timer.start(0U);
        CHECK(firings(timer, 16000U) == std::vector<uint64_t>({ 500U, 1500U, 3500U, 7500U, 11500U, 15500U }));
    }

    SECTION("Call_Setup_Doubles_Without_T2") {
        RetransmitTimer timer;
        timer.start(0U, false);
        CHECK(firings(timer, 32000U) == std::vector<uint64_t>({ 500U, 1500U, 3500U, 7500U, 15500U, 31500U }));
    }

    SECTION("Stopped_Schedule_Never_Fires") {
        RetransmitTimer timer;
        timer.start(0U, false);
        timer.stop();
        CHECK_FALSE(timer.running());
        CHECK(firings(timer, 32000U).empty());
    }
}

TEST_CASE("Roaming answer cache keeps answers and handled-without-answer marks, bounded and expiring", "[p25][network][roaming][retransmit]")
{
    uint8_t rspSubFunc = 0U;
    std::vector<uint8_t> rsp;
    const std::vector<uint8_t> answer = { 0xAAU, 0xBBU };

    SECTION("Answer_Found_For_The_Same_Bytes_And_Link_Only") {
        P25RoamingAnswerCache cache(4U);
        cache.store(1U, 0x40U, request(7U), 0x43U, answer.data(), (uint32_t)answer.size(), 0U);
        REQUIRE(cache.find(1U, 0x40U, request(7U).data(), 7U, 100U, rspSubFunc, rsp));
        CHECK(rspSubFunc == 0x43U);
        CHECK(rsp == answer);
        CHECK_FALSE(cache.find(2U, 0x40U, request(7U).data(), 7U, 100U, rspSubFunc, rsp));
        CHECK_FALSE(cache.find(1U, 0x40U, request(7U, 0x01U).data(), 7U, 100U, rspSubFunc, rsp));
        CHECK_FALSE(cache.find(1U, 0x46U, request(7U).data(), 7U, 100U, rspSubFunc, rsp));
    }

    SECTION("Handled_Without_An_Answer") {
        P25RoamingAnswerCache cache(4U);
        cache.store(1U, 0x46U, request(9U), 0U, nullptr, 0U, 0U);
        rsp = answer;
        REQUIRE(cache.find(1U, 0x46U, request(9U).data(), 7U, 100U, rspSubFunc, rsp));
        CHECK(rsp.empty());

        // a later answer to the same request replaces the mark
        cache.store(1U, 0x46U, request(9U), 0x43U, answer.data(), (uint32_t)answer.size(), 200U);
        REQUIRE(cache.find(1U, 0x46U, request(9U).data(), 7U, 300U, rspSubFunc, rsp));
        CHECK(rsp == answer);
        CHECK(cache.size() == 1U);
    }

    SECTION("Oldest_Dropped_At_The_Bound") {
        P25RoamingAnswerCache cache(2U);
        for (uint32_t id = 1U; id <= 3U; id++) {
            cache.store(1U, 0x40U, request(id), 0x43U, answer.data(), (uint32_t)answer.size(), id);
        }
        CHECK(cache.size() == 2U);
        CHECK_FALSE(cache.find(1U, 0x40U, request(1U).data(), 7U, 10U, rspSubFunc, rsp));
        CHECK(cache.find(1U, 0x40U, request(3U).data(), 7U, 10U, rspSubFunc, rsp));
    }

    SECTION("Expires_After_The_Hold_Time_And_With_Its_Link") {
        P25RoamingAnswerCache cache(4U);
        cache.store(1U, 0x40U, request(5U), 0x43U, answer.data(), (uint32_t)answer.size(), 0U);
        cache.store(2U, 0x40U, request(6U), 0U, nullptr, 0U, 1000U);
        CHECK(cache.find(1U, 0x40U, request(5U).data(), 7U, ROAM_ANSWER_HOLD_MS - 1U, rspSubFunc, rsp));
        CHECK_FALSE(cache.find(1U, 0x40U, request(5U).data(), 7U, ROAM_ANSWER_HOLD_MS, rspSubFunc, rsp));
        cache.expire(ROAM_ANSWER_HOLD_MS);
        CHECK(cache.size() == 1U);
        cache.eraseLink(2U);
        CHECK(cache.size() == 0U);
    }
}

TEST_CASE("Roaming acknowledgement list retransmits until acknowledged on its link or its window ends, bounded", "[p25][network][roaming][retransmit]")
{
    const std::vector<uint8_t> release = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x51U, 0x02U };

    SECTION("Retransmits_On_The_Schedule_Until_The_Window_Ends_When_Never_Acknowledged") {
        P25RoamingAckList list(8U);
        list.add(3U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 5000U);
        std::vector<uint64_t> times;
        for (uint64_t now = 100U; now <= 12000U; now += 100U) {
            for (const P25RoamingAckList::Repeat& repeat : list.due(now)) {
                CHECK(repeat.linkKey == 3U);
                CHECK(repeat.subFunc == 0x46U);
                CHECK(repeat.bytes == release);
                times.push_back(now);
            }
        }
        CHECK(times == std::vector<uint64_t>({ 500U, 1500U, 3500U }));
        CHECK(list.size() == 0U);
    }

    SECTION("Ten_Second_Window") {
        P25RoamingAckList list(8U);
        list.add(3U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 10000U);
        size_t count = 0U;
        for (uint64_t now = 100U; now <= 20000U; now += 100U) {
            count += list.due(now).size();
        }
        CHECK(count == 4U);
    }

    SECTION("Acknowledgement_Stops_The_Retransmission") {
        P25RoamingAckList list(8U);
        list.add(3U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 10000U);
        REQUIRE(list.due(500U).size() == 1U);

        // the version and hop count are not compared; the octets from the segment ID on are
        std::vector<uint8_t> ack = release;
        ack[1U] = 0x05U;
        CHECK(list.acknowledge(3U, 0x46U, ack.data(), (uint32_t)ack.size(), ROAM_ACK_MATCH_FIRST, (uint32_t)ack.size()));
        CHECK(list.size() == 0U);
        size_t count = 0U;
        for (uint64_t now = 600U; now <= 20000U; now += 100U) {
            count += list.due(now).size();
        }
        CHECK(count == 0U);

        // a second copy of the acknowledgement finds nothing left
        CHECK_FALSE(list.acknowledge(3U, 0x46U, ack.data(), (uint32_t)ack.size(), ROAM_ACK_MATCH_FIRST, (uint32_t)ack.size()));
    }

    SECTION("Acknowledgement_From_Another_Link_Or_For_Another_Message_Is_Ignored") {
        P25RoamingAckList list(8U);
        list.add(3U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 10000U);
        std::vector<uint8_t> other = release;
        other[6U] = 0x03U;
        CHECK_FALSE(list.acknowledge(4U, 0x46U, release.data(), (uint32_t)release.size(), ROAM_ACK_MATCH_FIRST, (uint32_t)release.size()));
        CHECK_FALSE(list.acknowledge(3U, 0x43U, release.data(), (uint32_t)release.size(), ROAM_ACK_MATCH_FIRST, (uint32_t)release.size()));
        CHECK_FALSE(list.acknowledge(3U, 0x46U, other.data(), (uint32_t)other.size(), ROAM_ACK_MATCH_FIRST, (uint32_t)other.size()));
        CHECK_FALSE(list.acknowledge(3U, 0x46U, release.data(), 5U, ROAM_ACK_MATCH_FIRST, 7U));
        CHECK_FALSE(list.acknowledge(3U, 0x46U, nullptr, 0U, ROAM_ACK_MATCH_FIRST, 7U));
        CHECK(list.size() == 1U);

        // a prefix match acknowledges a message whose last octets differ (a failure acknowledged by a confirm)
        CHECK(list.acknowledge(3U, 0x46U, other.data(), (uint32_t)other.size(), ROAM_ACK_MATCH_FIRST, 6U));
        CHECK(list.size() == 0U);
    }

    SECTION("Bounded_And_Erased_With_Its_Link") {
        P25RoamingAckList list(2U);
        list.add(1U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 5000U);
        list.add(2U, 0x46U, release.data(), (uint32_t)release.size(), 0U, 5000U);
        list.add(2U, 0x58U, release.data(), (uint32_t)release.size(), 0U, 5000U);
        CHECK(list.size() == 2U);
        const std::vector<P25RoamingAckList::Repeat> due = list.due(500U);
        REQUIRE(due.size() == 2U);
        CHECK(due[0U].linkKey == 2U);
        list.eraseLink(2U);
        CHECK(list.size() == 0U);
        list.add(1U, 0x46U, nullptr, 0U, 0U, 5000U);
        CHECK(list.size() == 0U);
    }
}
