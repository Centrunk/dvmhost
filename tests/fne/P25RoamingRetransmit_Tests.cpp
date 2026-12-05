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
#include "common/network/roaming/P25RoamingTransaction.h"

#include <memory>

using namespace network;
using namespace network::roaming;
using namespace p25;
using namespace roamfabric;

namespace {
    const P25RoamingLink A_TO_B = { 2001U, false };     //!< A sees the home B as downstream FNE peer 2001.
    const P25RoamingLink B_TO_A = { 2001U, true };      //!< B reaches A on its upstream link.
    const P25RoamingLink B_TO_C = { 2002U, false };
    const P25RoamingLink C_TO_B = { 2002U, true };
    const P25RoamingLink A_HOST = { 1001U, false };
    const P25RoamingLink C_HOST = { 3001U, false };

    const SUID ROAMER = { 0xDEE00U, 0x911U, 0x0F4240U };
    const SGID SG = { 0xDEE00U, 0x911U, 0x0FA1U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Serving FNE A ($13B, host A), home FNE B ($911) and serving FNE C ($222, host C).
     * @ingroup fne_network
     */
    struct Triangle {
        Fabric fabric;                                  //!< Fabric.
        FabricFne a;                                    //!< Serving FNE $13B.
        FabricFne b;                                    //!< Home FNE $911.
        FabricFne c;                                    //!< Serving FNE $222.
        FabricHost hostA;                               //!< Site behind A.
        FabricHost hostC;                               //!< Site behind C.

        /**
         * @brief Initializes the topology with every link up.
         */
        Triangle() :
            fabric(),
            a(fabric, 0xDEE00U, 0x13BU),
            b(fabric, 0xDEE00U, 0x911U),
            c(fabric, 0xDEE00U, 0x222U),
            hostA(RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U }),
            hostC(RfssIdentity{ 0xDEE00U, 0x222U, 0x01U })
        {
            b.authorized.insert(ROAMER.unitId);
            b.groups[SG.groupId] = GroupServiceProfile();
            P25RoamingGroupSystem allowed;
            allowed.netId = 0xDEE00U;
            allowed.sysId = 0x13BU;
            allowed.talkgroups = { SG.groupId };
            b.mobility.setGroupSystems({ allowed });

            a.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x13BU);
            a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
            b.mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
            b.mobility.linkUp(B_TO_C, true, true, 0xDEE00U, 0x222U);
            c.mobility.linkUp(C_TO_B, true, true, 0xDEE00U, 0x911U);
            c.mobility.linkUp(C_HOST, true, false, 0xDEE00U, 0x222U);

            wire(fabric, a, A_TO_B, b, B_TO_A, "A", "B");
            wire(fabric, b, B_TO_C, c, C_TO_B, "B", "C");
            wireHost(fabric, a, A_HOST, hostA, "A", "hA");
            wireHost(fabric, c, C_HOST, hostC, "C", "hC");

            fabric.addClock([this](uint64_t now, uint32_t step) {
                a.clock(now);
                b.clock(now);
                c.clock(now);
                hostA.client.clock(step);
                hostC.client.clock(step);
            });
        }
    };

    /**
     * @brief Checks that every datagram of a list carries the same bytes as the first.
     * @param list Datagrams.
     * @returns bool True if all are identical.
     */
    bool identical(const std::vector<Datagram>& list)
    {
        for (const Datagram& d : list) {
            if (d.bytes != list.front().bytes) {
                return false;
            }
        }
        return !list.empty();
    }
} // namespace

TEST_CASE("Lost unit Serving Registration is retransmitted with the same bytes and completes", "[p25][fne][roaming][retransmit]")
{
    Triangle t;

    SECTION("Lost_Between_The_FNEs") {
        t.fabric.drop("A>B", NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK(t.hostA.outcomes.empty());

        t.fabric.advance(500U);
        REQUIRE(t.hostA.outcomes.size() == 1U);
        CHECK(t.hostA.outcomes[0U] == RoamingClient::Outcome::SUCCESS);

        // the host retransmitted, and the serving FNE sent the copy on unchanged under the same transaction
        const std::vector<Datagram> up = t.fabric.sent("hA>A", NET_SUBFUNC::ROAM_SERVING_REG);
        const std::vector<Datagram> fwd = t.fabric.sent("A>B", NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(up.size() == 2U);
        REQUIRE(fwd.size() == 2U);
        CHECK(identical(up));
        CHECK(identical(fwd));
        CHECK(txnOf(fwd[0U]) == txnOf(up[0U]));
        REQUIRE(t.b.mobility.homeRecords().size() == 1U);
        CHECK(t.b.mobility.homeRecords()[0U].link == B_TO_A);
        CHECK(t.a.mobility.pendingCount() == 0U);
    }

    SECTION("Lost_Between_Host_And_FNE") {
        t.fabric.drop("hA>A", NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        t.fabric.advance(500U);
        REQUIRE(t.hostA.outcomes.size() == 1U);
        CHECK(t.hostA.outcomes[0U] == RoamingClient::Outcome::SUCCESS);
        CHECK(identical(t.fabric.sent("hA>A", NET_SUBFUNC::ROAM_SERVING_REG)));
        CHECK(t.fabric.count("A>B", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
    }

    SECTION("Retransmitted_At_T1_Doubling_To_T2_Until_The_Host_Timeout") {
        // every copy lost: the host retransmits at 0.5, 1.5 and 3.5 s and completes FAILED at 5 s as before
        t.fabric.drop("A>B", NET_SUBFUNC::ROAM_SERVING_REG, 0xFFFFFFFFU);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        t.fabric.advance(400U);
        CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        t.fabric.advance(100U);
        CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
        t.fabric.advance(1000U);
        CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 3U);
        t.fabric.advance(2000U);
        CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 4U);
        t.fabric.advance(1400U);
        CHECK(t.hostA.outcomes.empty());
        t.fabric.advance(100U);
        REQUIRE(t.hostA.outcomes.size() == 1U);
        CHECK(t.hostA.outcomes[0U] == RoamingClient::Outcome::FAILED);
        CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 4U);
        CHECK(t.fabric.transactions("hA>A", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(identical(t.fabric.sent("A>B", NET_SUBFUNC::ROAM_SERVING_REG)));

        // the RetryTime hold-off follows the timeout, and the serving FNE's transaction ends at its own timeout
        CHECK(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::HELD_OFF);
        t.fabric.advance(5000U);
        CHECK(t.a.mobility.pendingCount() == 0U);
        CHECK(t.b.mobility.homeRecords().empty());
    }
}

TEST_CASE("Lost answer: the retransmission is answered the same and changes nothing", "[p25][fne][roaming][retransmit]")
{
    Triangle t;

    // the roamer is registered at C first
    REQUIRE(t.hostC.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostC.client.isRoamer(ROAMER));
    const uint32_t routesBefore = t.b.routeSets;

    // it moves to A; the home's answer toward A is lost once
    t.fabric.drop("B>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    CHECK(t.hostA.outcomes.empty());
    t.fabric.advance(500U);

    REQUIRE(t.hostA.outcomes.size() == 1U);
    CHECK(t.hostA.outcomes[0U] == RoamingClient::Outcome::SUCCESS);

    // exactly one deregistration of the previous serving RFSS and one location change
    CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
    REQUIRE(t.hostC.homeDeregs.size() == 1U);
    CHECK_FALSE(t.hostC.client.isRoamer(ROAMER));
    CHECK(t.b.routeSets == routesBefore + 1U);

    // the home answered the retransmission with the same bytes
    const std::vector<Datagram> rsp = t.fabric.sent("B>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(rsp.size() == 2U);
    CHECK(rsp[0U].dropped);
    CHECK(identical(rsp));
    REQUIRE(t.b.mobility.homeRecords().size() == 1U);
    CHECK(t.b.mobility.homeRecords()[0U].serving == RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });

    // a duplicate delivered by the network itself is answered the same way
    t.fabric.duplicate("hA>A", NET_SUBFUNC::ROAM_SERVING_DEREG);
    CHECK(t.hostA.client.servingDeregistration(ROAMER));
    const std::vector<Datagram> deregRsp = t.fabric.sent("A>hA", NET_SUBFUNC::ROAM_SERVING_DEREG_RSP);
    REQUIRE(deregRsp.size() == 2U);
    CHECK(identical(deregRsp));
    CHECK(t.fabric.transactions("A>B", NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    CHECK(t.b.mobility.homeRecords().empty());
}

TEST_CASE("Lost Home Deregistration is retransmitted and the previous serving RFSS ends clean", "[p25][fne][roaming][retransmit]")
{
    Triangle t;
    REQUIRE(t.hostC.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostC.client.isRoamer(ROAMER));

    SECTION("Lost_Once") {
        t.fabric.drop("B>C", NET_SUBFUNC::ROAM_HOME_DEREG);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK(t.hostC.client.isRoamer(ROAMER));

        t.fabric.advance(500U);
        CHECK_FALSE(t.hostC.client.isRoamer(ROAMER));
        CHECK(t.hostC.homeDeregs.size() == 1U);
        CHECK(t.c.mobility.servingRecords().empty());
        CHECK(t.b.mobility.pendingCount() == 0U);
        const std::vector<Datagram> dereg = t.fabric.sent("B>C", NET_SUBFUNC::ROAM_HOME_DEREG);
        REQUIRE(dereg.size() == 2U);
        CHECK(identical(dereg));
    }

    SECTION("Answer_Lost_Once") {
        // the previous serving RFSS released the roamer; the retransmission finds nothing and is answered the same
        t.fabric.drop("C>B", NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        t.fabric.advance(500U);
        CHECK(t.hostC.homeDeregs.size() == 1U);
        CHECK(t.fabric.count("C>hC", NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
        const std::vector<Datagram> rsp = t.fabric.sent("C>B", NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(identical(rsp));
        CHECK(t.b.mobility.pendingCount() == 0U);
    }

    SECTION("Unanswered_Attempts_Are_Repeated_After_RetryTime_Then_Given_Up") {
        t.fabric.drop("B>C", NET_SUBFUNC::ROAM_HOME_DEREG, 0xFFFFFFFFU);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);

        // attempt 1 times out at 10 s; attempt 2 waits RetryTime
        t.fabric.advance(10000U);
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
        CHECK(t.fabric.count("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 5U);
        t.fabric.advance(9900U);
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
        t.fabric.advance(100U);
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 2U);

        // the third attempt is the last
        t.fabric.advance(60000U);
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == ROAM_HOME_DEREG_ATTEMPTS);
        CHECK(t.fabric.count("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 5U * ROAM_HOME_DEREG_ATTEMPTS);
        CHECK(t.b.mobility.pendingCount() == 0U);
        CHECK(t.hostC.client.isRoamer(ROAMER));
    }

    SECTION("Second_Attempt_Completes") {
        t.fabric.drop("B>C", NET_SUBFUNC::ROAM_HOME_DEREG, 5U);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        t.fabric.advance(20000U);
        CHECK_FALSE(t.hostC.client.isRoamer(ROAMER));
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 2U);
        t.fabric.advance(60000U);
        CHECK(t.fabric.transactions("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == 2U);
    }

    SECTION("Not_Repeated_Once_The_Unit_Registered_Behind_The_Link_Again") {
        t.fabric.drop("B>C", NET_SUBFUNC::ROAM_HOME_DEREG, 0xFFFFFFFFU);
        REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        t.fabric.advance(1000U);
        const size_t copies = t.fabric.count("B>C", NET_SUBFUNC::ROAM_HOME_DEREG);

        // the roamer returns to C: the deregistration still open toward C stops and is not attempted again
        t.hostC.client.forget(ROAMER);
        t.hostC.registered.clear();
        REQUIRE(t.hostC.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(t.hostC.client.isRoamer(ROAMER));
        t.fabric.advance(60000U);
        CHECK(t.fabric.count("B>C", NET_SUBFUNC::ROAM_HOME_DEREG) == copies);
        CHECK(t.hostC.client.isRoamer(ROAMER));
    }
}

TEST_CASE("Lost Serving Deregistration from a host is retransmitted", "[p25][fne][roaming][retransmit]")
{
    Triangle t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.b.mobility.homeRecords().size() == 1U);

    t.fabric.drop("A>B", NET_SUBFUNC::ROAM_SERVING_DEREG);
    CHECK(t.hostA.client.servingDeregistration(ROAMER));
    CHECK(t.b.mobility.homeRecords().size() == 1U);
    t.fabric.advance(500U);
    CHECK(t.b.mobility.homeRecords().empty());
    CHECK(identical(t.fabric.sent("hA>A", NET_SUBFUNC::ROAM_SERVING_DEREG)));
    CHECK(identical(t.fabric.sent("A>B", NET_SUBFUNC::ROAM_SERVING_DEREG)));

    // answered: no further copies
    t.fabric.advance(10000U);
    CHECK(t.fabric.count("hA>A", NET_SUBFUNC::ROAM_SERVING_DEREG) == 2U);
}

TEST_CASE("Retransmitted Home Deregistration and Forced Query reach a host once", "[p25][fne][roaming][retransmit]")
{
    Triangle t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));

    SECTION("Forced_Query_Answer_Lost") {
        t.fabric.drop("hA>A", NET_SUBFUNC::ROAM_QUERY_RSP);
        REQUIRE(t.b.mobility.forcedQuery(ROAMER, t.fabric.now));
        CHECK(t.hostA.regCmds == 1U);
        t.fabric.advance(500U);
        CHECK(t.hostA.regCmds == 1U);
        const std::vector<Datagram> rsp = t.fabric.sent("hA>A", NET_SUBFUNC::ROAM_QUERY_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(identical(rsp));
        CHECK(t.b.mobility.pendingCount() == 0U);
    }

    SECTION("Home_Deregistration_Answer_Lost") {
        t.fabric.drop("hA>A", NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        t.b.localPeers[ROAMER.unitId] = 7001U;
        t.b.mobility.localRegistration(ROAMER.unitId, t.fabric.now);
        CHECK(t.hostA.homeDeregs.size() == 1U);
        t.fabric.advance(500U);
        CHECK(t.hostA.homeDeregs.size() == 1U);
        const std::vector<Datagram> rsp = t.fabric.sent("hA>A", NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(identical(rsp));
        CHECK(t.b.mobility.pendingCount() == 0U);
    }
}

TEST_CASE("Lost group Serving Registration is retransmitted with the same bytes", "[p25][fne][roaming][retransmit][group]")
{
    Triangle t;

    t.fabric.drop("A>B", NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    REQUIRE(t.a.mobility.groupAffiliation(SG, A_HOST.peerId, 0x001234U, t.fabric.now));
    CHECK(t.b.mobility.groupServingLinks(SG).empty());
    t.fabric.advance(500U);
    REQUIRE(t.b.mobility.groupServingLinks(SG).size() == 1U);
    P25RoamingService::GroupServingRecord rec;
    REQUIRE(t.a.mobility.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::REGISTERED);
    const std::vector<Datagram> reg = t.fabric.sent("A>B", NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    REQUIRE(reg.size() == 2U);
    CHECK(identical(reg));

    SECTION("Answer_Lost_Once") {
        // a later registration whose answer is lost: the group home answers the retransmission the same
        t.fabric.drop("B>A", NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        REQUIRE(t.a.mobility.groupReregister(SG, t.fabric.now));
        t.fabric.advance(500U);
        const std::vector<Datagram> rsp = t.fabric.sent("B>A", NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        REQUIRE(rsp.size() == 3U);
        CHECK(rsp[1U].dropped);
        CHECK(rsp[2U].bytes == rsp[1U].bytes);
        REQUIRE(t.a.mobility.groupRegistration(SG, rec));
        CHECK(rec.state == GroupRegState::REGISTERED);
    }
}

TEST_CASE("Duplicate through a transit FNE is sent on along the same route", "[p25][fne][roaming][retransmit][chain]")
{
    // A ($13B) reaches the home H ($911) through the transit T ($500)
    Fabric fabric;
    FabricFne a(fabric, 0xDEE00U, 0x13BU);
    FabricFne tr(fabric, 0xDEE00U, 0x500U);
    FabricFne h(fabric, 0xDEE00U, 0x911U);
    FabricHost hostA(RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U });
    h.authorized.insert(ROAMER.unitId);

    const P25RoamingLink aToT = { 4001U, true };
    const P25RoamingLink tToA = { 4001U, false };
    const P25RoamingLink tToH = { 4002U, true };
    const P25RoamingLink hToT = { 4002U, false };

    P25RoamingPeerSystem aPin;
    aPin.peerId = aToT.peerId;
    aPin.netId = 0xDEE00U;
    aPin.sysId = 0x500U;
    aPin.upstream = true;
    aPin.behind = { RfssIdentity{ 0xDEE00U, 0x911U, 0x00U } };
    a.mobility.setPinnedSystems({ aPin });
    P25RoamingPeerSystem hPin;
    hPin.peerId = hToT.peerId;
    hPin.netId = 0xDEE00U;
    hPin.sysId = 0x500U;
    hPin.behind = { RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U } };
    h.mobility.setPinnedSystems({ hPin });

    a.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x13BU);
    a.mobility.linkUp(aToT, true, true, 0xDEE00U, 0x500U);
    tr.mobility.linkUp(tToA, true, true, 0xDEE00U, 0x13BU);
    tr.mobility.linkUp(tToH, true, true, 0xDEE00U, 0x911U);
    h.mobility.linkUp(hToT, true, true, 0xDEE00U, 0x500U);
    wire(fabric, a, aToT, tr, tToA, "A", "T");
    wire(fabric, tr, tToH, h, hToT, "T", "H");
    wireHost(fabric, a, A_HOST, hostA, "A", "hA");
    fabric.addClock([&](uint64_t now, uint32_t step) {
        a.clock(now);
        tr.clock(now);
        h.clock(now);
        hostA.client.clock(step);
    });

    SECTION("Request_Lost_Beyond_The_Transit") {
        fabric.drop("T>H", NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        fabric.advance(500U);
        REQUIRE(hostA.outcomes.size() == 1U);
        CHECK(hostA.outcomes[0U] == RoamingClient::Outcome::SUCCESS);
        const std::vector<Datagram> fwd = fabric.sent("T>H", NET_SUBFUNC::ROAM_SERVING_REG);
        REQUIRE(fwd.size() == 2U);
        CHECK(identical(fwd));
        CHECK(tr.mobility.pendingCount() == 0U);
        REQUIRE(h.mobility.homeRecords().size() == 1U);
    }

    SECTION("Answer_Lost_Before_The_Transit") {
        // the transit relayed the answer once; the retransmission arriving after it is answered from the transit
        fabric.drop("T>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        fabric.advance(500U);
        REQUIRE(hostA.outcomes.size() == 1U);
        CHECK(hostA.outcomes[0U] == RoamingClient::Outcome::SUCCESS);
        CHECK(fabric.count("T>H", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        const std::vector<Datagram> rsp = fabric.sent("T>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(rsp.size() == 2U);
        CHECK(identical(rsp));
    }
}
