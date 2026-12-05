// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "host/p25/RoamingClient.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"

#include <vector>

using namespace network;
using namespace network::roaming;
using namespace p25;

namespace {
    const SUID ROAMER = { 0xBB800U, 0x002U, 0x001001U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One message the client sent.
     * @ingroup host_p25
     */
    struct Sent {
        uint8_t subFunc = 0U;                           //!< ROAMING sub-function.
        std::vector<uint8_t> bytes;                     //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief A RoamingClient whose sends are recorded and whose FNE link can be taken down.
     * @ingroup host_p25
     */
    class ResyncRig {
    public:
        /**
         * @brief Initializes a new instance of the ResyncRig class.
         */
        ResyncRig() : client(5000U), capable(true), sent(), outcomes(), homeDeregs(0U), regCmds(0U)
        {
            client.setContextProvider([this](RfssIdentity& serving) {
                serving = RfssIdentity{ 0xBB800U, 0x001U, 0x01U };
                return capable;
            });
            client.setSender([this](uint8_t subFunc, const uint8_t* data, uint32_t length) {
                Sent s;
                s.subFunc = subFunc;
                s.bytes.assign(data, data + length);
                sent.push_back(s);
                return true;
            });
            client.setOutcomeCallback([this](const SUID&, RoamingClient::Outcome outcome, const RoamingClient::Profile&, bool) {
                outcomes.push_back(outcome);
                return true;
            });
            client.setHomeDeregCallback([this](const SUID&, uint8_t) {
                ++homeDeregs;
                return true;
            });
            client.setRegCmdCallback([this](const SUID&) {
                ++regCmds;
                return true;
            });
        }
        ResyncRig(const ResyncRig&) = delete;
        ResyncRig& operator=(const ResyncRig&) = delete;

        /**
         * @brief Counts the sends of a sub-function.
         * @param subFunc ROAMING sub-function.
         * @returns size_t Count.
         */
        size_t count(uint8_t subFunc) const
        {
            size_t n = 0U;
            for (const Sent& s : sent) {
                n += (s.subFunc == subFunc) ? 1U : 0U;
            }
            return n;
        }
        /**
         * @brief Gets the sends of a sub-function.
         * @param subFunc ROAMING sub-function.
         * @returns std::vector<Sent> Sends in order.
         */
        std::vector<Sent> of(uint8_t subFunc) const
        {
            std::vector<Sent> out;
            for (const Sent& s : sent) {
                if (s.subFunc == subFunc) {
                    out.push_back(s);
                }
            }
            return out;
        }
        /**
         * @brief Decodes the last send of a sub-function (REQUIREs it exists).
         * @param subFunc ROAMING sub-function.
         * @returns RoamingMessage Message.
         */
        RoamingMessage last(uint8_t subFunc) const
        {
            const std::vector<Sent> list = of(subFunc);
            REQUIRE_FALSE(list.empty());
            RoamingMessage msg;
            REQUIRE(P25Roaming::decode(subFunc, list.back().bytes.data(), (uint32_t)list.back().bytes.size(), msg) == RoamDecode::OK);
            return msg;
        }
        /**
         * @brief Answers the last Serving Registration.
         * @param result Result code.
         * @param expires Lifetime in seconds.
         */
        void answer(uint8_t result, uint32_t expires = 100U)
        {
            const RoamingMessage req = last(NET_SUBFUNC::ROAM_SERVING_REG);
            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
            rsp.txnId = req.txnId;
            rsp.suid = req.suid;
            rsp.result = result;
            rsp.expires = expires;
            deliver(rsp);
        }
        /**
         * @brief Encodes and delivers a message to the client.
         * @param msg Message.
         */
        void deliver(const RoamingMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
            const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(length > 0U);
            client.processMessage(msg.subFunc, buffer, length);
        }

        RoamingClient client;                           //!< Client under test.
        bool capable;                                   //!< Flag indicating the FNE link is roaming capable.
        std::vector<Sent> sent;                         //!< Every send.
        std::vector<RoamingClient::Outcome> outcomes;   //!< Outcomes.
        uint32_t homeDeregs;                            //!< Home Deregistration releases.
        uint32_t regCmds;                               //!< U_REG_CMD sends.
    };

    /**
     * @brief Builds a request from the home.
     * @param subFunc ROAM_HOME_DEREG or ROAM_QUERY.
     * @param txnId Transaction ID.
     * @param value Qualifier or query type.
     * @returns RoamingMessage Message.
     */
    RoamingMessage homeRequest(uint8_t subFunc, uint32_t txnId, uint8_t value)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.suid = ROAMER;
        msg.qualifier = value;
        msg.queryType = value;
        return msg;
    }
} // namespace

TEST_CASE("Roaming client re-registers on link return only after the RetryTime hold-off", "[p25][roaming][client][resync]")
{
    ResyncRig rig;
    REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    rig.answer(RoamResult::SUCCESS, 100U);
    REQUIRE(rig.client.isRoamer(ROAMER));

    // the refresh at 80 s goes unanswered and fails at 85 s: RetryTime holds the next attempt until 95 s
    for (uint32_t i = 0U; i < 850U; ++i) {
        rig.client.clock(100U);
    }
    REQUIRE(rig.outcomes.size() == 2U);
    CHECK(rig.outcomes[1U] == RoamingClient::Outcome::FAILED);
    const size_t regs = rig.count(NET_SUBFUNC::ROAM_SERVING_REG);

    // the link drops and returns inside the hold-off: nothing is sent until it lapses
    rig.capable = false;
    rig.client.clock(100U);
    rig.capable = true;
    rig.client.clock(100U);
    CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == regs);
    for (uint32_t i = 0U; i < 97U; ++i) {
        rig.client.clock(100U);
    }
    CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == regs);
    rig.client.clock(100U);
    CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == regs + 1U);
    CHECK(rig.last(NET_SUBFUNC::ROAM_SERVING_REG).presence == RoamPresence::NOT_CONFIRMED);
}

TEST_CASE("Roaming client re-registers at once on link return when not held off", "[p25][roaming][client][resync]")
{
    ResyncRig rig;
    REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    rig.answer(RoamResult::SUCCESS, 100U);

    rig.capable = false;
    rig.client.clock(100U);
    rig.capable = true;
    rig.client.clock(100U);
    CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
}

TEST_CASE("Roaming client retransmits a Serving Deregistration until answered", "[p25][roaming][client][retransmit]")
{
    ResyncRig rig;
    REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    rig.answer(RoamResult::SUCCESS);
    REQUIRE(rig.client.servingDeregistration(ROAMER));
    REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);

    SECTION("Unanswered_Until_The_Home_Timeout") {
        for (uint32_t i = 0U; i < 100U; ++i) {
            rig.client.clock(100U);
        }
        // at 0.5, 1.5 and 3.5 s; the timeout at 5 s ends it
        const std::vector<Sent> copies = rig.of(NET_SUBFUNC::ROAM_SERVING_DEREG);
        REQUIRE(copies.size() == 4U);
        for (const Sent& s : copies) {
            CHECK(s.bytes == copies.front().bytes);
        }
    }

    SECTION("Answered") {
        rig.client.clock(500U);
        REQUIRE(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 2U);
        const RoamingMessage req = rig.last(NET_SUBFUNC::ROAM_SERVING_DEREG);
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG_RSP;
        rsp.txnId = req.txnId;
        rsp.suid = req.suid;
        rsp.result = RoamResult::SUCCESS;
        rig.deliver(rsp);
        for (uint32_t i = 0U; i < 100U; ++i) {
            rig.client.clock(100U);
        }
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 2U);
    }

    SECTION("Stopped_By_A_New_Registration") {
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        for (uint32_t i = 0U; i < 100U; ++i) {
            rig.client.clock(100U);
        }
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    }

    SECTION("Stopped_By_Link_Loss") {
        rig.capable = false;
        rig.client.clock(100U);
        rig.capable = true;
        for (uint32_t i = 0U; i < 100U; ++i) {
            rig.client.clock(100U);
        }
        CHECK(rig.count(NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    }
}

TEST_CASE("Roaming client answers a retransmitted Home Deregistration or Forced Query the same, once", "[p25][roaming][client][retransmit]")
{
    ResyncRig rig;
    REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    rig.answer(RoamResult::SUCCESS);

    SECTION("Home_Deregistration") {
        const RoamingMessage req = homeRequest(NET_SUBFUNC::ROAM_HOME_DEREG, 0x5001U, RoamQualifier::ROAMED);
        rig.deliver(req);
        rig.deliver(req);
        CHECK(rig.homeDeregs == 1U);
        const std::vector<Sent> rsp = rig.of(NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(rsp[0U].bytes == rsp[1U].bytes);
        CHECK(rig.last(NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);

        // a new transaction after the release is still answered success (BACA 5.5.5)
        rig.deliver(homeRequest(NET_SUBFUNC::ROAM_HOME_DEREG, 0x5002U, RoamQualifier::ROAMED));
        CHECK(rig.last(NET_SUBFUNC::ROAM_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("Forced_Query") {
        const RoamingMessage req = homeRequest(NET_SUBFUNC::ROAM_QUERY, 0x5003U, RoamQueryType::FORCED);
        rig.deliver(req);
        rig.deliver(req);
        CHECK(rig.regCmds == 1U);
        const std::vector<Sent> rsp = rig.of(NET_SUBFUNC::ROAM_QUERY_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(rsp[0U].bytes == rsp[1U].bytes);
    }

    SECTION("Kept_For_The_Answer_Hold_Only") {
        // the SU answers the Forced query by registering; after ROAM_ANSWER_HOLD_MS the same request is a new one
        const RoamingMessage req = homeRequest(NET_SUBFUNC::ROAM_QUERY, 0x5004U, RoamQueryType::FORCED);
        rig.deliver(req);
        REQUIRE(rig.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        rig.answer(RoamResult::SUCCESS);
        for (uint32_t i = 0U; i < (ROAM_ANSWER_HOLD_MS / 100U) - 1U; ++i) {
            rig.client.clock(100U);
        }
        rig.deliver(req);
        CHECK(rig.regCmds == 1U);
        rig.client.clock(100U);
        rig.deliver(req);
        CHECK(rig.regCmds == 2U);
    }
}
