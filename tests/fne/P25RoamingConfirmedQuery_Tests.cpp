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

#include "fne/P25RoamingFabric.h"
#include "common/network/RTPFNEHeader.h"

using namespace network;
using namespace network::roaming;
using namespace p25;
using namespace roamfabric;

namespace {
    const P25RoamingLink S_HOST = { 1001U, false };     //!< S sees its site as host peer 1001.
    const P25RoamingLink S_TO_T = { 2001U, true };      //!< S reaches the transit T on its upstream link.
    const P25RoamingLink T_TO_S = { 2001U, false };     //!< T sees S as downstream FNE peer 2001.
    const P25RoamingLink T_TO_M = { 2002U, false };     //!< T sees the home M as downstream FNE peer 2002.
    const P25RoamingLink M_TO_T = { 2002U, true };      //!< M reaches T on its upstream link.

    const SUID ROAMER = { 0xDEE00U, 0x911U, 0x0F4240U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Serving FNE S ($13B, with a site), transit FNE T ($500) and home FNE M ($911), in a chain, with ROAMER
     *  registered at the site.
     * @ingroup fne_network
     */
    struct QueryChain {
        Fabric fabric;                                  //!< Fabric.
        FabricFne s;                                    //!< Serving FNE $13B.
        FabricFne t;                                    //!< Transit FNE $500.
        FabricFne m;                                    //!< Home FNE $911.
        FabricHost host;                                //!< Site behind S.

        /**
         * @brief Initializes the chain with every link up and registers ROAMER.
         */
        QueryChain() :
            fabric(),
            s(fabric, 0xDEE00U, 0x13BU),
            t(fabric, 0xDEE00U, 0x500U),
            m(fabric, 0xDEE00U, 0x911U),
            host(RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U })
        {
            m.authorized.insert(ROAMER.unitId);

            // the home takes the serving system $13B from the link toward the transit $500
            P25RoamingPeerSystem behindT;
            behindT.peerId = M_TO_T.peerId;
            behindT.netId = 0xDEE00U;
            behindT.sysId = 0x500U;
            behindT.upstream = true;
            behindT.behind = { RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U } };
            m.mobility.setPinnedSystems({ behindT });

            s.mobility.linkUp(S_HOST, true, false, 0xDEE00U, 0x13BU);
            s.mobility.linkUp(S_TO_T, true, true, 0xDEE00U, 0x500U);
            t.mobility.linkUp(T_TO_S, true, true, 0xDEE00U, 0x13BU);
            t.mobility.linkUp(T_TO_M, true, true, 0xDEE00U, 0x911U);
            m.mobility.linkUp(M_TO_T, true, true, 0xDEE00U, 0x500U);

            wire(fabric, s, S_TO_T, t, T_TO_S, "S", "T");
            wire(fabric, t, T_TO_M, m, M_TO_T, "T", "M");
            wireHost(fabric, s, S_HOST, host, "S", "hS");

            fabric.addClock([this](uint64_t now, uint32_t step) {
                s.clock(now);
                t.clock(now);
                m.clock(now);
                host.client.clock(step);
            });

            REQUIRE(host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
            REQUIRE(host.client.isRoamer(ROAMER));
            REQUIRE(s.mobility.servingRecords().size() == 1U);
            REQUIRE(t.mobility.servingRecords().size() == 1U);
        }

        /**
         * @brief Sends a Home Query from the home M toward T, as a home that originates one would (no DVM home
         *  originates a Confirmed query, so the test writes it on the home's link itself).
         * @param bytes Encoded query.
         */
        void homeSends(const std::vector<uint8_t>& bytes) { m.sendRoaming(M_TO_T, NET_SUBFUNC::ROAM_QUERY, bytes.data(), (uint32_t)bytes.size()); }

        /**
         * @brief Decodes the answers that reached the home M.
         * @returns std::vector<RoamingMessage> Answers in arrival order.
         */
        std::vector<RoamingMessage> homeAnswers() const
        {
            std::vector<RoamingMessage> out;
            for (const Datagram& d : fabric.sent("T>M", NET_SUBFUNC::ROAM_QUERY_RSP)) {
                RoamingMessage msg;
                REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, d.bytes.data(), (uint32_t)d.bytes.size(), msg) == RoamDecode::OK);
                out.push_back(msg);
            }
            return out;
        }
    };

    /**
     * @brief Encodes a ROAM_QUERY for ROAMER.
     * @param txnId Transaction ID.
     * @param type Query type.
     * @returns std::vector<uint8_t> Encoded query.
     */
    std::vector<uint8_t> query(uint32_t txnId, uint8_t type)
    {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_QUERY;
        msg.txnId = txnId;
        msg.suid = ROAMER;
        msg.queryType = type;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length == MSG_ROAM_QUERY_LEN);
        return std::vector<uint8_t>(buffer, buffer + length);
    }
} // namespace

TEST_CASE("A Confirmed query for a present roamer is answered processing, then success, along a chain of FNEs",
    "[p25][fne][roaming][query]")
{
    QueryChain c;
    c.homeSends(query(0x51A00001U, RoamQueryType::CONFIRMED));

    // the serving host checks the SU on air and says so at once; S and T relay the provisional answer and keep the
    //  transaction open
    REQUIRE(c.fabric.count("S>hS", NET_SUBFUNC::ROAM_QUERY) == 1U);
    CHECK(c.host.presenceChecks == 1U);
    std::vector<RoamingMessage> answers = c.homeAnswers();
    REQUIRE(answers.size() == 1U);
    CHECK(answers[0U].result == RoamResult::MME_PROCESSING_HOME_QUERY);
    CHECK(answers[0U].interested == 1U);
    CHECK(c.s.mobility.pendingCount() == 1U);
    CHECK(c.t.mobility.pendingCount() == 1U);

    // known answer of the provisional answer as it reaches the home, by hand from the ROAM_QUERY_RSP layout: version
    //  1, hop count 6 (the host sets 8, S and T each take one), transaction ID, SUID $DEE00.$911.$0F4240, result $55,
    //  interested 1
    CHECK(c.fabric.sent("T>M", NET_SUBFUNC::ROAM_QUERY_RSP)[0U].bytes == std::vector<uint8_t>({ 0x01U, 0x06U, 0x51U, 0xA0U, 0x00U, 0x01U,
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0x42U, 0x40U, 0x55U, 0x01U }));

    // the Radio Check is repeated while the SU is silent; its acknowledgement ends the check
    c.fabric.advance(1000U);
    CHECK(c.host.presenceChecks == 2U);
    REQUIRE(c.host.client.presenceConfirmed(ROAMER));

    answers = c.homeAnswers();
    REQUIRE(answers.size() == 2U);
    CHECK(answers[1U].txnId == 0x51A00001U);
    CHECK(answers[1U].result == RoamResult::SUCCESS);
    CHECK(answers[1U].interested == 1U);
    CHECK(c.s.mobility.pendingCount() == 0U);
    CHECK(c.t.mobility.pendingCount() == 0U);

    // the SU stays registered everywhere
    c.fabric.advance(10000U);
    CHECK(c.host.client.isRoamer(ROAMER));
    CHECK(c.s.mobility.servingRecords().size() == 1U);
    CHECK(c.t.mobility.servingRecords().size() == 1U);
    CHECK(c.host.presenceChecks == 2U);
}

TEST_CASE("A Confirmed query for a silent roamer is answered processing, then unknown, and the roamer is dropped",
    "[p25][fne][roaming][query]")
{
    QueryChain c;
    c.homeSends(query(0x51A00002U, RoamQueryType::CONFIRMED));
    REQUIRE(c.homeAnswers().size() == 1U);

    c.fabric.advance(4900U);
    CHECK(c.host.presenceChecks == ROAM_PRESENCE_CHECK_SENDS);
    REQUIRE(c.homeAnswers().size() == 1U);
    CHECK(c.host.client.isRoamer(ROAMER));

    c.fabric.advance(100U);
    const std::vector<RoamingMessage> answers = c.homeAnswers();
    REQUIRE(answers.size() == 2U);
    CHECK(answers[1U].result == RoamResult::MME_SU_UNKNOWN);
    CHECK(answers[1U].interested == 0U);

    // the serving side behaves as if the SU were deregistered: the host, S and T forget it, and the answer itself tells
    //  the home, so no Serving Deregistration follows
    CHECK_FALSE(c.host.client.isRoamer(ROAMER));
    CHECK(c.s.mobility.servingRecords().empty());
    CHECK(c.t.mobility.servingRecords().empty());
    CHECK(c.fabric.count("hS>S", NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
    CHECK(c.s.mobility.pendingCount() == 0U);
    CHECK(c.t.mobility.pendingCount() == 0U);

    c.fabric.advance(10000U);
    CHECK(c.host.presenceChecks == ROAM_PRESENCE_CHECK_SENDS);
}

TEST_CASE("A Confirmed query for a roamer the site no longer holds is answered unknown at once", "[p25][fne][roaming][query]")
{
    QueryChain c;
    c.host.client.forget(ROAMER);

    c.homeSends(query(0x51A00003U, RoamQueryType::CONFIRMED));
    const std::vector<RoamingMessage> answers = c.homeAnswers();
    REQUIRE(answers.size() == 1U);
    CHECK(answers[0U].result == RoamResult::MME_SU_UNKNOWN);
    CHECK(c.host.presenceChecks == 0U);
    CHECK(c.s.mobility.servingRecords().empty());
    CHECK(c.t.mobility.servingRecords().empty());
}

TEST_CASE("Retransmitted Confirmed query starts one presence check", "[p25][fne][roaming][query][retransmit]")
{
    QueryChain c;
    const std::vector<uint8_t> q = query(0x51A00004U, RoamQueryType::CONFIRMED);

    // copies on the home's T1/T2 schedule while the check runs reach the host, which answers each provisional again
    c.homeSends(q);
    c.fabric.advance(500U);
    c.homeSends(q);
    c.fabric.advance(1000U);
    c.homeSends(q);
    c.fabric.advance(2000U);
    c.homeSends(q);
    CHECK(c.fabric.count("S>hS", NET_SUBFUNC::ROAM_QUERY) == 4U);
    CHECK(c.host.presenceChecks == 4U);
    std::vector<RoamingMessage> answers = c.homeAnswers();
    REQUIRE(answers.size() == 4U);
    for (const RoamingMessage& a : answers) {
        CHECK(a.result == RoamResult::MME_PROCESSING_HOME_QUERY);
    }

    // one check: five transmissions and one final answer
    c.fabric.advance(1500U);
    CHECK(c.host.presenceChecks == ROAM_PRESENCE_CHECK_SENDS);
    answers = c.homeAnswers();
    REQUIRE(answers.size() == 5U);
    CHECK(answers[4U].result == RoamResult::MME_SU_UNKNOWN);

    // a copy after the final answer is answered by the transit from its kept answer and goes no further
    c.fabric.advance(2500U);
    c.homeSends(q);
    answers = c.homeAnswers();
    REQUIRE(answers.size() == 6U);
    CHECK(answers[5U].result == RoamResult::MME_SU_UNKNOWN);
    CHECK(c.fabric.sent("T>M", NET_SUBFUNC::ROAM_QUERY_RSP)[5U].bytes == c.fabric.sent("T>M", NET_SUBFUNC::ROAM_QUERY_RSP)[4U].bytes);
    CHECK(c.fabric.count("T>S", NET_SUBFUNC::ROAM_QUERY) == 4U);
    CHECK(c.host.presenceChecks == ROAM_PRESENCE_CHECK_SENDS);
}

TEST_CASE("A Confirmed query or its answers on the wrong link are refused", "[p25][fne][roaming][query][binding]")
{
    QueryChain c;

    SECTION("Query_From_The_Serving_Side_Is_Unknown_Without_An_Air_Check") {
        // T holds the roamer behind S; a query arriving from S did not come from the home that accepted it
        const std::vector<uint8_t> q = query(0x51A00005U, RoamQueryType::CONFIRMED);
        c.s.sendRoaming(S_TO_T, NET_SUBFUNC::ROAM_QUERY, q.data(), (uint32_t)q.size());
        const std::vector<Datagram> rsp = c.fabric.sent("T>S", NET_SUBFUNC::ROAM_QUERY_RSP);
        REQUIRE(rsp.size() == 1U);
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_QUERY_RSP, rsp[0U].bytes.data(), (uint32_t)rsp[0U].bytes.size(), msg) == RoamDecode::OK);
        CHECK(msg.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(c.fabric.count("S>hS", NET_SUBFUNC::ROAM_QUERY) == 0U);
        CHECK(c.host.presenceChecks == 0U);
        CHECK(c.t.mobility.servingRecords().size() == 1U);
        CHECK(c.host.client.isRoamer(ROAMER));
    }

    SECTION("Answers_From_The_Home_Side_Are_Not_Relayed") {
        c.homeSends(query(0x51A00006U, RoamQueryType::CONFIRMED));
        REQUIRE(c.t.mobility.pendingCount() == 1U);

        // answers bearing the open transaction but arriving on the link the query came in on are dropped
        RoamingMessage forged;
        forged.subFunc = NET_SUBFUNC::ROAM_QUERY_RSP;
        forged.txnId = 0x51A00006U;
        forged.suid = ROAMER;
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        for (const uint8_t result : { (uint8_t)RoamResult::MME_PROCESSING_HOME_QUERY, (uint8_t)RoamResult::MME_SU_UNKNOWN }) {
            forged.result = result;
            forged.interested = (result == RoamResult::MME_SU_UNKNOWN) ? 0U : 1U;
            const uint32_t length = P25Roaming::encode(forged, buffer, sizeof(buffer));
            REQUIRE(length == MSG_ROAM_QUERY_RSP_LEN);
            c.m.sendRoaming(M_TO_T, NET_SUBFUNC::ROAM_QUERY_RSP, buffer, length);
        }

        CHECK(c.fabric.count("T>S", NET_SUBFUNC::ROAM_QUERY_RSP) == 0U);
        CHECK(c.homeAnswers().size() == 1U);
        CHECK(c.t.mobility.pendingCount() == 1U);
        CHECK(c.t.mobility.servingRecords().size() == 1U);

        // the real answer still completes the transaction
        REQUIRE(c.host.client.presenceConfirmed(ROAMER));
        REQUIRE(c.homeAnswers().size() == 2U);
        CHECK(c.homeAnswers()[1U].result == RoamResult::SUCCESS);
        CHECK(c.t.mobility.pendingCount() == 0U);
    }
}

TEST_CASE("A home holds its Home Query open on a provisional answer", "[p25][fne][roaming][query]")
{
    QueryChain c;

    // the answer to the home's own Forced query is lost; a provisional answer arrives instead
    c.fabric.drop("T>M", NET_SUBFUNC::ROAM_QUERY_RSP);
    REQUIRE(c.m.mobility.forcedQuery(ROAMER, c.fabric.now));
    REQUIRE(c.m.mobility.pendingCount() == 1U);
    const std::vector<Datagram> sent = c.fabric.sent("M>T", NET_SUBFUNC::ROAM_QUERY);
    REQUIRE(sent.size() == 1U);

    RoamingMessage provisional;
    provisional.subFunc = NET_SUBFUNC::ROAM_QUERY_RSP;
    provisional.txnId = txnOf(sent[0U]);
    provisional.suid = ROAMER;
    provisional.result = RoamResult::MME_PROCESSING_HOME_QUERY;
    provisional.interested = 1U;
    uint8_t buffer[MSG_ROAM_MAX_LEN];
    const uint32_t length = P25Roaming::encode(provisional, buffer, sizeof(buffer));
    REQUIRE(length == MSG_ROAM_QUERY_RSP_LEN);
    c.m.receive(M_TO_T, NET_SUBFUNC::ROAM_QUERY_RSP, buffer, length);
    CHECK(c.m.mobility.pendingCount() == 1U);

    // the retransmission draws the kept final answer from the transit, which completes the query
    c.fabric.advance(500U);
    CHECK(c.fabric.count("M>T", NET_SUBFUNC::ROAM_QUERY) == 2U);
    CHECK(c.m.mobility.pendingCount() == 0U);
    CHECK(c.host.regCmds == 1U);
}

TEST_CASE("Normal and Forced queries are unchanged: one answer, no provisional answer, no presence check", "[p25][fne][roaming][query]")
{
    QueryChain c;

    c.homeSends(query(0x51A00007U, RoamQueryType::NORMAL_HOME));
    std::vector<RoamingMessage> answers = c.homeAnswers();
    REQUIRE(answers.size() == 1U);
    CHECK(answers[0U].result == RoamResult::SUCCESS);

    REQUIRE(c.m.mobility.forcedQuery(ROAMER, c.fabric.now));
    answers = c.homeAnswers();
    REQUIRE(answers.size() == 2U);
    CHECK(answers[1U].result == RoamResult::SUCCESS);
    CHECK(c.host.regCmds == 1U);
    CHECK(c.host.presenceChecks == 0U);
    CHECK(c.m.mobility.pendingCount() == 0U);
}
