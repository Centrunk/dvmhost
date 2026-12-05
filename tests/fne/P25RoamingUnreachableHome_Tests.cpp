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
    const SUID ROAMER_2 = { 0xDEE00U, 0x911U, 0x0F4241U };
    const SGID SG = { 0xDEE00U, 0x911U, 0x0FA1U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Serving FNE S ($13B, with a site), transit FNE T ($500) and home FNE M ($911), in a chain.
     * @ingroup fne_network
     */
    struct ChainOfThree {
        Fabric fabric;                                  //!< Fabric.
        FabricFne s;                                    //!< Serving FNE $13B.
        FabricFne t;                                    //!< Transit FNE $500.
        FabricFne m;                                    //!< Home FNE $911.
        FabricHost host;                                //!< Site behind S.

        /**
         * @brief Initializes the chain with every link up.
         */
        ChainOfThree() :
            fabric(),
            s(fabric, 0xDEE00U, 0x13BU),
            t(fabric, 0xDEE00U, 0x500U),
            m(fabric, 0xDEE00U, 0x911U),
            host(RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U })
        {
            m.authorized.insert(ROAMER.unitId);
            m.authorized.insert(ROAMER_2.unitId);
            m.groups[SG.groupId] = GroupServiceProfile();
            P25RoamingGroupSystem allowed;
            allowed.netId = 0xDEE00U;
            allowed.sysId = 0x13BU;
            allowed.talkgroups = { SG.groupId };
            m.mobility.setGroupSystems({ allowed });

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
        }
    };
} // namespace

TEST_CASE("A transit FNE that cannot reach the home leaves a unit registration to time out, never answering it unknown",
    "[p25][fne][roaming][routing][unreachable]")
{
    ChainOfThree c;

    // positive control: the whole chain registers
    REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(c.host.outcomes.size() == 1U);
    REQUIRE(c.host.outcomes[0U] == RoamingClient::Outcome::SUCCESS);

    // the transit's link toward the home goes down
    c.t.mobility.linkDown(T_TO_M);

    SECTION("A_New_SU_Fails_Instead_Of_Being_Rejected") {
        REQUIRE(c.host.client.requestRegistration(ROAMER_2, true) == RoamingClient::RequestResult::SENT);
        c.fabric.advance(6000U);
        REQUIRE(c.host.outcomes.size() == 2U);
        CHECK(c.host.outcomes[1U] == RoamingClient::Outcome::FAILED);
        CHECK(c.fabric.count("T>S", NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);   // the control's answer only
        CHECK(c.fabric.count("S>hS", NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);
        CHECK(c.t.mobility.pendingCount() == 0U);
    }

    SECTION("A_Held_Roamer_Survives_A_Refresh_That_Cannot_Reach_Its_Home") {
        REQUIRE(c.host.client.requestRegistration(ROAMER, false) == RoamingClient::RequestResult::SENT);
        c.fabric.advance(6000U);
        REQUIRE(c.host.outcomes.size() == 2U);
        CHECK(c.host.outcomes[1U] == RoamingClient::Outcome::FAILED);
        RoamingClient::Profile profile;
        CHECK(c.host.client.roamerProfile(ROAMER, profile));
        CHECK(c.s.mobility.servingRecords().size() == 1U);
    }

    SECTION("The_Route_Coming_Back_Restores_Service") {
        c.t.mobility.linkUp(T_TO_M, true, true, 0xDEE00U, 0x911U);
        c.fabric.advance(20000U);
        REQUIRE(c.host.client.requestRegistration(ROAMER_2, true) == RoamingClient::RequestResult::SENT);
        CHECK(c.host.outcomes.back() == RoamingClient::Outcome::SUCCESS);
    }
}

TEST_CASE("A transit FNE that cannot reach the group home leaves a group registration unreachable, never unknown",
    "[p25][fne][roaming][group][unreachable]")
{
    ChainOfThree c;
    c.t.mobility.linkDown(T_TO_M);

    REQUIRE(c.s.mobility.groupAffiliation(SG, S_HOST.peerId, 0x000101U, c.fabric.now));
    c.fabric.advance(15000U);

    P25RoamingService::GroupServingRecord rec;
    REQUIRE(c.s.mobility.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::UNREACHABLE);
    CHECK(c.fabric.count("T>S", NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP) == 0U);

    // the route coming back lets the retry register the group
    c.t.mobility.linkUp(T_TO_M, true, true, 0xDEE00U, 0x911U);
    c.fabric.advance(15000U);
    REQUIRE(c.s.mobility.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::REGISTERED);
}

TEST_CASE("A transit FNE past its cap for a link leaves the request to time out, never answering it unknown",
    "[p25][fne][roaming][caps][unreachable]")
{
    ChainOfThree c;
    c.t.mobility.setLinkRecordCap(1U);

    // the first registration stays open at T: its forwarded copies toward the home are lost
    c.fabric.drop("T>M", NET_SUBFUNC::ROAM_SERVING_REG, 0xFFFFFFFFU);
    REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
    REQUIRE(c.t.mobility.pendingCount() == 1U);

    // a second SU from the same link is over the cap at T
    REQUIRE(c.host.client.requestRegistration(ROAMER_2, true) == RoamingClient::RequestResult::SENT);
    c.fabric.advance(6000U);
    REQUIRE(c.host.outcomes.size() == 2U);
    CHECK(c.host.outcomes[0U] == RoamingClient::Outcome::FAILED);
    CHECK(c.host.outcomes[1U] == RoamingClient::Outcome::FAILED);
    CHECK(c.fabric.count("T>S", NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 0U);
}

TEST_CASE("A home answers a unit its RID ACL disables as registered and radio inhibited",
    "[p25][fne][roaming][inhibit][unreachable]")
{
    ChainOfThree c;
    c.m.authorized.erase(ROAMER.unitId);
    c.m.inhibited.insert(ROAMER.unitId);

    SECTION("Accepted_With_The_Radio_Inhibit_Flag") {
        REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(c.host.outcomes.size() == 1U);
        CHECK(c.host.outcomes[0U] == RoamingClient::Outcome::SUCCESS);
        CHECK(c.host.profiles[0U].inhibited);
        REQUIRE(c.m.mobility.homeRecords().size() == 1U);
        CHECK(c.m.mobility.homeRecords()[0U].inhibited);

        // known-answer octets of the SERVING_REG_RSP: result at offset 14, flags at offset 20 with bit 7 for u-radinhib
        const std::vector<Datagram> rsp = c.fabric.sent("M>T", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(rsp.size() == 1U);
        REQUIRE(rsp[0U].bytes.size() > 20U);
        CHECK(rsp[0U].bytes[14U] == RoamResult::SUCCESS);
        CHECK((rsp[0U].bytes[20U] & ROAM_FLAG_RADIO_INHIBITED) != 0U);

        // revalidation leaves an unchanged state alone
        c.m.mobility.revalidateHomeRecords(c.fabric.now);
        CHECK(c.host.homeDeregs.empty());
        CHECK(c.m.mobility.homeRecords().size() == 1U);
    }

    SECTION("A_Unit_Not_Listed_At_All_Is_Still_Unknown") {
        c.m.inhibited.erase(ROAMER.unitId);
        REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(c.host.outcomes.size() == 1U);
        CHECK(c.host.outcomes[0U] == RoamingClient::Outcome::REJECTED);
        const std::vector<Datagram> rsp = c.fabric.sent("M>T", NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        REQUIRE(rsp.size() == 1U);
        CHECK(rsp[0U].bytes[14U] == RoamResult::MME_SU_UNKNOWN);
    }

    SECTION("A_Change_Of_State_Is_Pushed_With_A_Non_Roamed_Home_Deregistration") {
        c.m.inhibited.erase(ROAMER.unitId);
        c.m.authorized.insert(ROAMER.unitId);
        REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        REQUIRE(c.host.outcomes.back() == RoamingClient::Outcome::SUCCESS);
        CHECK_FALSE(c.host.profiles.back().inhibited);

        // the home disables the unit: the serving side is told to have it register again, and the answer says so
        c.m.authorized.erase(ROAMER.unitId);
        c.m.inhibited.insert(ROAMER.unitId);
        c.m.mobility.revalidateHomeRecords(c.fabric.now);
        REQUIRE(c.host.homeDeregs.size() == 1U);
        CHECK(c.host.homeDeregs[0U] == RoamQualifier::NON_ROAMED);
        CHECK(c.m.mobility.homeRecords().empty());

        c.fabric.advance(1000U);
        REQUIRE(c.host.client.requestRegistration(ROAMER, true) == RoamingClient::RequestResult::SENT);
        CHECK(c.host.outcomes.back() == RoamingClient::Outcome::SUCCESS);
        CHECK(c.host.profiles.back().inhibited);
        c.m.mobility.revalidateHomeRecords(c.fabric.now);
        CHECK(c.host.homeDeregs.size() == 1U);

        // enabled again: pushed the same way
        c.m.inhibited.erase(ROAMER.unitId);
        c.m.authorized.insert(ROAMER.unitId);
        c.m.mobility.revalidateHomeRecords(c.fabric.now);
        CHECK(c.host.homeDeregs.size() == 2U);
    }
}
