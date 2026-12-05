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
#include "fne/FNETestHooks.h"
#include "common/network/RTPFNEHeader.h"

#include <memory>

using namespace network;
using namespace network::roaming;
using namespace p25;
using namespace roamfabric;

namespace {
    const P25RoamingLink A_TO_B = { 2001U, false };
    const P25RoamingLink B_TO_A = { 2001U, true };
    const P25RoamingLink B_TO_C = { 2002U, false };
    const P25RoamingLink C_TO_B = { 2002U, true };
    const P25RoamingLink A_HOST = { 1001U, false };
    const P25RoamingLink C_HOST = { 3001U, false };

    const SUID ROAMER = { 0xDEE00U, 0x911U, 0x0F4240U };
    const SGID SG = { 0xDEE00U, 0x911U, 0x0FA1U };
    const RfssIdentity HOST_A_RFSS = { 0xDEE00U, 0x13BU, 0x01U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Serving FNE A ($13B, host A), home FNE B ($911) that can be restarted, and serving FNE C ($222, host C).
     * @ingroup fne_network
     */
    struct Restartable {
        Fabric fabric;                                  //!< Fabric.
        FabricFne a;                                    //!< Serving FNE $13B.
        std::unique_ptr<FabricFne> b;                   //!< Home FNE $911.
        FabricFne c;                                    //!< Serving FNE $222.
        FabricHost hostA;                               //!< Site behind A.
        FabricHost hostC;                               //!< Site behind C.

        /**
         * @brief Initializes the topology with every link up.
         */
        Restartable() :
            fabric(),
            a(fabric, 0xDEE00U, 0x13BU),
            b(),
            c(fabric, 0xDEE00U, 0x222U),
            hostA(HOST_A_RFSS),
            hostC(RfssIdentity{ 0xDEE00U, 0x222U, 0x01U })
        {
            a.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x13BU);
            c.mobility.linkUp(C_HOST, true, false, 0xDEE00U, 0x222U);
            wireHost(fabric, a, A_HOST, hostA, "A", "hA");
            wireHost(fabric, c, C_HOST, hostC, "C", "hC");
            startHome();
            a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
            c.mobility.linkUp(C_TO_B, true, true, 0xDEE00U, 0x911U);

            fabric.addClock([this](uint64_t now, uint32_t step) {
                a.clock(now);
                b->clock(now);
                c.clock(now);
                hostA.client.clock(step);
                hostC.client.clock(step);
            });
        }

        /**
         * @brief Creates the home FNE with empty tables and raises its side of both links.
         */
        void startHome()
        {
            b.reset(new FabricFne(fabric, 0xDEE00U, 0x911U));
            b->authorized.insert(ROAMER.unitId);
            b->groups[SG.groupId] = GroupServiceProfile();
            P25RoamingGroupSystem allowed;
            allowed.netId = 0xDEE00U;
            allowed.sysId = 0x13BU;
            allowed.talkgroups = { SG.groupId };
            b->mobility.setGroupSystems({ allowed });
            b->mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
            b->mobility.linkUp(B_TO_C, true, true, 0xDEE00U, 0x222U);
            wire(fabric, a, A_TO_B, *b, B_TO_A, "A", "B");
            wire(fabric, *b, B_TO_C, c, C_TO_B, "B", "C");
        }

        /**
         * @brief Restarts the home FNE: A sees the link drop, the home comes back with empty tables, and A sees the
         *  link come up again.
         */
        void restartHome()
        {
            a.mobility.linkDown(A_TO_B);
            a.sd.linkDown(A_TO_B);
            c.mobility.linkDown(C_TO_B);
            c.sd.linkDown(C_TO_B);
            startHome();
            a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
            c.mobility.linkUp(C_TO_B, true, true, 0xDEE00U, 0x911U);
        }

        /**
         * @brief Flaps A's link toward the home without restarting it.
         */
        void flapA()
        {
            a.mobility.linkDown(A_TO_B);
            b->mobility.linkDown(B_TO_A);
            b->mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
            a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
        }
    };
} // namespace

TEST_CASE("Home restart: served roamers and groups are registered again on link up with nothing on air", "[p25][fne][roaming][resync]")
{
    Restartable t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));
    REQUIRE(t.a.mobility.groupAffiliation(SG, A_HOST.peerId, 0x001234U, t.fabric.now));
    REQUIRE(t.b->mobility.groupServingLinks(SG).size() == 1U);
    const size_t outcomes = t.hostA.outcomes.size();

    t.restartHome();
    CHECK(t.b->mobility.homeRecords().empty());
    CHECK(t.b->mobility.groupServingLinks(SG).empty());

    t.fabric.advance(100U);
    REQUIRE(t.b->mobility.homeRecords().size() == 1U);
    CHECK(t.b->mobility.homeRecords()[0U].serving == HOST_A_RFSS);
    CHECK(t.b->mobility.homeRecords()[0U].link == B_TO_A);
    REQUIRE(t.b->routes.count(ROAMER.pack()) == 1U);
    CHECK(t.b->routes[ROAMER.pack()] == B_TO_A);
    REQUIRE(t.b->mobility.groupServingLinks(SG).size() == 1U);

    // sent Not Confirmed in the serving host's name, without the host or the SU
    const std::vector<Datagram> reg = t.fabric.sent("A>B", NET_SUBFUNC::ROAM_SERVING_REG);
    RoamingMessage msg;
    REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, reg.back().bytes.data(), (uint32_t)reg.back().bytes.size(), msg) == RoamDecode::OK);
    CHECK(msg.presence == RoamPresence::NOT_CONFIRMED);
    CHECK(msg.serving == HOST_A_RFSS);
    CHECK(t.hostA.outcomes.size() == outcomes);
    CHECK(t.hostA.regCmds == 0U);
    CHECK(t.fabric.count("A>hA", NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);

    // a Home Query from the restarted home now finds the roamer served at host A
    REQUIRE(t.b->mobility.forcedQuery(ROAMER, t.fabric.now));
    CHECK(t.hostA.regCmds == 1U);
}

TEST_CASE("Home restart restores the Group SD interest registration after the group registration", "[p25][fne][roaming][resync][sd]")
{
    Restartable t;
    REQUIRE(t.a.mobility.groupAffiliation(SG, A_HOST.peerId, 0x001234U, t.fabric.now));
    t.fabric.advance(200U);
    const RfssIdentity servingA = ownRfss(0xDEE00U, 0x13BU);
    REQUIRE(FNETestHooks::sdInterestRegistered(t.b->sd, SG, servingA));

    t.restartHome();
    CHECK_FALSE(FNETestHooks::sdInterestRegistered(t.b->sd, SG, servingA));
    t.fabric.advance(300U);
    CHECK(FNETestHooks::sdInterestRegistered(t.b->sd, SG, servingA));

    // the interest followed the group registration, so the group home accepted it on the first attempt
    const std::vector<Datagram> rsp = t.fabric.sent("B>A", NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
    REQUIRE_FALSE(rsp.empty());
    for (const Datagram& d : rsp) {
        SuppDataInterestMessage m;
        REQUIRE(P25RoamingSuppData::decodeInterest(d.subFunc, d.bytes.data(), (uint32_t)d.bytes.size(), m) == RoamDecode::OK);
        CHECK(m.result == SuppDataInterestResult::SUCCESS);
    }
}

TEST_CASE("Lost Group SD interest registration is retransmitted with the same bytes", "[p25][fne][roaming][retransmit][sd]")
{
    Restartable t;
    t.fabric.drop("A>B", NET_SUBFUNC::ROAM_SD_INTEREST_REG);
    REQUIRE(t.a.mobility.groupAffiliation(SG, A_HOST.peerId, 0x001234U, t.fabric.now));
    t.fabric.advance(100U);
    const RfssIdentity servingA = ownRfss(0xDEE00U, 0x13BU);
    CHECK_FALSE(FNETestHooks::sdInterestRegistered(t.b->sd, SG, servingA));
    t.fabric.advance(500U);
    CHECK(FNETestHooks::sdInterestRegistered(t.b->sd, SG, servingA));
    const std::vector<Datagram> reg = t.fabric.sent("A>B", NET_SUBFUNC::ROAM_SD_INTEREST_REG);
    REQUIRE(reg.size() == 2U);
    CHECK(reg[0U].bytes == reg[1U].bytes);

    uint8_t state = 0U;
    REQUIRE(FNETestHooks::sdInterestState(t.a.sd, SG, state));
    CHECK(state == SdInterestState::REGISTERED);
}

TEST_CASE("Lost Group SD interest answer: the group home answers the retransmission the same", "[p25][fne][roaming][retransmit][sd]")
{
    Restartable t;
    t.fabric.drop("B>A", NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
    REQUIRE(t.a.mobility.groupAffiliation(SG, A_HOST.peerId, 0x001234U, t.fabric.now));
    t.fabric.advance(600U);

    uint8_t state = 0U;
    REQUIRE(FNETestHooks::sdInterestState(t.a.sd, SG, state));
    CHECK(state == SdInterestState::REGISTERED);
    CHECK(t.fabric.transactions("A>B", NET_SUBFUNC::ROAM_SD_INTEREST_REG) == 1U);
    const std::vector<Datagram> rsp = t.fabric.sent("B>A", NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
    REQUIRE(rsp.size() == 2U);
    CHECK(rsp[0U].dropped);
    CHECK(rsp[0U].bytes == rsp[1U].bytes);
}

TEST_CASE("A stale served-roamer record is released when the restarted home records the unit elsewhere", "[p25][fne][roaming][resync]")
{
    Restartable t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostA.client.isRoamer(ROAMER));

    // A's link toward the home is down while the roamer moves to C
    t.a.mobility.linkDown(A_TO_B);
    t.b->mobility.linkDown(B_TO_A);
    REQUIRE(t.hostC.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.hostC.client.isRoamer(ROAMER));
    CHECK(t.hostA.client.isRoamer(ROAMER));

    t.b->mobility.linkUp(B_TO_A, true, true, 0xDEE00U, 0x13BU);
    t.a.mobility.linkUp(A_TO_B, true, true, 0xDEE00U, 0x911U);
    t.fabric.advance(100U);

    // the home asked for presence confirmation and kept C; A released the roamer behind host A
    const std::vector<Datagram> rsp = t.fabric.sent("B>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    RoamingMessage msg;
    REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, rsp.back().bytes.data(), (uint32_t)rsp.back().bytes.size(), msg) ==
        RoamDecode::OK);
    CHECK(msg.result == RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
    CHECK_FALSE(t.hostA.client.isRoamer(ROAMER));
    CHECK(t.a.mobility.servingRecords().empty());
    CHECK(t.hostC.client.isRoamer(ROAMER));
    REQUIRE(t.b->mobility.homeRecords().size() == 1U);
    CHECK(t.b->mobility.homeRecords()[0U].link == B_TO_C);
}

TEST_CASE("A roamer registered on a home site again is not taken back by a registration sent after link up", "[p25][fne][roaming][resync]")
{
    Restartable t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);

    t.restartHome();
    t.b->localPeers[ROAMER.unitId] = 7001U;
    t.fabric.advance(100U);
    CHECK(t.b->mobility.homeRecords().empty());
    CHECK(t.b->localPeers.count(ROAMER.unitId) == 1U);
    CHECK_FALSE(t.hostA.client.isRoamer(ROAMER));
}

TEST_CASE("Link flapping sends each registration again at most once per RetryTime", "[p25][fne][roaming][resync]")
{
    Restartable t;
    REQUIRE(t.hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(t.fabric.transactions("A>B", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);

    for (uint32_t i = 0U; i < 10U; ++i) {
        t.flapA();
        t.fabric.advance(100U);
    }

    CHECK(t.fabric.transactions("A>B", NET_SUBFUNC::ROAM_SERVING_REG) == 2U);
    CHECK(t.a.mobility.resyncBacklog() == 0U);

    t.fabric.advance(10000U);
    t.flapA();
    t.fabric.advance(100U);
    CHECK(t.fabric.transactions("A>B", NET_SUBFUNC::ROAM_SERVING_REG) == 3U);
    CHECK(t.hostA.client.isRoamer(ROAMER));
    REQUIRE(t.b->mobility.homeRecords().size() == 1U);
}

TEST_CASE("Registrations sent again after link up are paced", "[p25][fne][roaming][resync]")
{
    Restartable t;
    for (uint32_t i = 0U; i < 20U; ++i) {
        const SUID suid = { 0xDEE00U, 0x911U, 0x0F4240U + i };
        t.b->authorized.insert(suid.unitId);
        REQUIRE(t.hostA.client.requestRegistration(suid, true) == RoamingClient::RequestResult::SENT);
    }
    REQUIRE(t.b->mobility.homeRecords().size() == 20U);

    t.restartHome();
    for (uint32_t i = 0U; i < 20U; ++i) {
        t.b->authorized.insert(0x0F4240U + i);
    }
    CHECK(t.a.mobility.resyncBacklog() == 20U);

    const size_t before = t.fabric.count("A>B", NET_SUBFUNC::ROAM_SERVING_REG);
    t.fabric.advance(100U);
    CHECK(t.fabric.count("A>B", NET_SUBFUNC::ROAM_SERVING_REG) - before == ROAM_RESYNC_PER_TICK);
    t.fabric.advance(100U);
    CHECK(t.fabric.count("A>B", NET_SUBFUNC::ROAM_SERVING_REG) - before == 2U * ROAM_RESYNC_PER_TICK);
    t.fabric.advance(100U);
    CHECK(t.fabric.count("A>B", NET_SUBFUNC::ROAM_SERVING_REG) - before == 20U);
    CHECK(t.b->mobility.homeRecords().size() == 20U);
    CHECK(t.a.mobility.resyncBacklog() == 0U);
}

TEST_CASE("A transit FNE whose link toward the home returns registers the roamers behind it again", "[p25][fne][roaming][resync][chain]")
{
    // A ($13B) reaches the home H ($911) through the transit T ($500); H restarts
    Fabric fabric;
    FabricFne a(fabric, 0xDEE00U, 0x13BU);
    FabricFne tr(fabric, 0xDEE00U, 0x500U);
    std::unique_ptr<FabricFne> h;
    FabricHost hostA(HOST_A_RFSS);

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

    auto startHome = [&]() {
        h.reset(new FabricFne(fabric, 0xDEE00U, 0x911U));
        h->authorized.insert(ROAMER.unitId);
        P25RoamingPeerSystem hPin;
        hPin.peerId = hToT.peerId;
        hPin.netId = 0xDEE00U;
        hPin.sysId = 0x500U;
        hPin.behind = { RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U } };
        h->mobility.setPinnedSystems({ hPin });
        h->mobility.linkUp(hToT, true, true, 0xDEE00U, 0x500U);
        wire(fabric, tr, tToH, *h, hToT, "T", "H");
    };

    a.mobility.linkUp(A_HOST, true, false, 0xDEE00U, 0x13BU);
    a.mobility.linkUp(aToT, true, true, 0xDEE00U, 0x500U);
    tr.mobility.linkUp(tToA, true, true, 0xDEE00U, 0x13BU);
    startHome();
    tr.mobility.linkUp(tToH, true, true, 0xDEE00U, 0x911U);
    wire(fabric, a, aToT, tr, tToA, "A", "T");
    wireHost(fabric, a, A_HOST, hostA, "A", "hA");
    fabric.addClock([&](uint64_t now, uint32_t step) {
        a.clock(now);
        tr.clock(now);
        h->clock(now);
        hostA.client.clock(step);
    });

    REQUIRE(hostA.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(hostA.client.isRoamer(ROAMER));
    REQUIRE(tr.mobility.servingRecords().size() == 1U);

    tr.mobility.linkDown(tToH);
    startHome();
    tr.mobility.linkUp(tToH, true, true, 0xDEE00U, 0x911U);
    CHECK(h->mobility.homeRecords().empty());

    fabric.advance(100U);
    REQUIRE(h->mobility.homeRecords().size() == 1U);
    CHECK(h->mobility.homeRecords()[0U].serving == HOST_A_RFSS);
    CHECK(h->mobility.homeRecords()[0U].link == hToT);
    CHECK(fabric.count("A>T", NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
    CHECK(fabric.count("T>A", NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);
    CHECK(hostA.client.isRoamer(ROAMER));
}
