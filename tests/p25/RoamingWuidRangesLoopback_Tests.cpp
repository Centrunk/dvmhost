// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
#include "p25/RoamingLoopback.h"
#include "common/network/roaming/P25Roaming.h"

#include <catch2/catch_test_macros.hpp>
#include <cstdint>

using namespace roamloop;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;
    const uint32_t SYS_A = 0x13BU;

    const uint32_t FNE_A_ID = 130000U;
    const uint16_t FNE_A_PORT = 62231U;

    const uint32_t HOST_A1_ID = 1301U;                                              // site 1: takes system WUIDs
    const uint16_t HOST_A1_PORT = 40301U;
    const uint32_t HOST_A2_ID = 1302U;                                              // site 2: a pool of its own
    const uint16_t HOST_A2_PORT = 40302U;
    const uint32_t HOST_A3_ID = 1303U;                                              // site 3: built before the ranges
    const uint16_t HOST_A3_PORT = 40303U;

    const uint32_t SITE2_POOL_START = 9100000U;                                     // outside the system pool
    const uint32_t SITE2_POOL_END = 9100010U;
    const uint32_t SITE3_POOL_START = 9200000U;
    const uint32_t SITE3_POOL_END = 9200010U;

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Gets the ROAM_HOST_WUID_RANGES messages the fabric delivered from one port to another.
     * @param trace Fabric trace.
     * @param from Sender port.
     * @param to Receiver port.
     * @returns std::vector<std::vector<uint8_t>> Message bytes (after the RTP and FNE headers), in delivery order.
     */
    std::vector<std::vector<uint8_t>> rangesDelivered(const std::vector<LoopbackFabric::Trace>& trace, uint16_t from, uint16_t to)
    {
        const size_t fneHeader = RTP_HEADER_LENGTH_BYTES;
        const size_t message = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;

        std::vector<std::vector<uint8_t>> out;
        for (const LoopbackFabric::Trace& datagram : trace) {
            if (datagram.from != from || datagram.to != to || datagram.data.size() < message) {
                continue;
            }

            if (datagram.data[fneHeader + 6U] == network::NET_FUNC::ROAMING &&
                datagram.data[fneHeader + 7U] == network::NET_SUBFUNC::ROAM_HOST_WUID_RANGES) {
                out.emplace_back(datagram.data.begin() + message, datagram.data.end());
            }
        }

        return out;
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief System A: an FNE with the system WUID pool 9000000 - 9000010 and three control channel sites. Site 1 takes
     *  system WUIDs; site 2 has a pool of its own that does not hold the system pool, so it assigns from it; site 3 acts
     *  as a host built before the roaming WUID ranges, with a pool of its own as well.
     */
    class ThreeSites {
    public:
        /**
         * @brief Initializes a new instance of the ThreeSites class and logs the sites in, in order.
         */
        ThreeSites() :
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            hostA2("HOST-A2", HOST_A2_ID, HOST_A2_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 2U, 1U, 1U, 1U, 0x00U, 0)),
            hostA3("HOST-A3", HOST_A3_ID, HOST_A3_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 3U, 1U, 1U, 1U, 0x00U, 0)),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneA.loadRoamingConfig("p25RoamingWuidStart: 9000000\np25RoamingWuidEnd: 9000010\n"));

            fabric.addFNE(&fneA);
            fabric.addHost(&hostA1);
            fabric.addHost(&hostA2);
            fabric.addHost(&hostA3);

            hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostA2.network->setMetadata("HOST-A2", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 2U, 1U);
            hostA3.network->setMetadata("HOST-A3", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 3U, 1U);
            hostA1.configureRoamingControl();
            hostA2.configureRoamingControl({}, SITE2_POOL_START, SITE2_POOL_END);
            hostA3.configureRoamingControl({}, SITE3_POOL_START, SITE3_POOL_END);
            // a host built before the ranges never asks for them
            hostA3.network->setP25RoamingWuidRanges(false);

            hostA1.network->startLogin();
            REQUIRE(fabric.pump());
            hostA2.network->startLogin();
            REQUIRE(fabric.pump());
            hostA3.network->startLogin();
            REQUIRE(fabric.pump());
        }

        LoopbackFNE fneA;                               //!< FNE of system A.
        LoopbackHost hostA1;                            //!< Site 1.
        LoopbackHost hostA2;                            //!< Site 2.
        LoopbackHost hostA3;                            //!< Site 3.
        LoopbackFabric fabric;                          //!< Fabric.
    };
} // namespace

TEST_CASE("P25 roaming loopback: the FNE tells its sites the roaming WUID ranges of the system at login and as they change",
    "[p25][roaming][roamloop][wuidranges]")
{
    ThreeSites world;

    // hand-built: version 1, hop count 8, transaction ID 0, then each range's first and last WUID, 3 octets each
    const std::vector<uint8_t> beforeSite2 = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x89U, 0x54U, 0x40U, 0x89U, 0x54U, 0x4AU };                                 // 9000000 - 9000010
    const std::vector<uint8_t> threeRanges = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U,
        0x89U, 0x54U, 0x40U, 0x89U, 0x54U, 0x4AU,                                   // 9000000 - 9000010 (system pool)
        0x8AU, 0xDAU, 0xE0U, 0x8AU, 0xDAU, 0xEAU,                                   // 9100000 - 9100010 (site 2)
        0x8CU, 0x61U, 0x80U, 0x8CU, 0x61U, 0x8AU };                                 // 9200000 - 9200010 (site 3)

    SECTION("Each_Site_That_Asks_Hears_Every_Pool_Of_The_System") {
        // site 1 heard the system pool at its login, then site 2's and site 3's pools as they logged in
        const std::vector<std::vector<uint8_t>> toSite1 = rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A1_PORT);
        REQUIRE(toSite1.size() == 3U);
        CHECK(toSite1[0U] == beforeSite2);
        CHECK(toSite1[2U] == threeRanges);

        const std::vector<std::vector<uint8_t>> toSite2 = rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A2_PORT);
        REQUIRE_FALSE(toSite2.empty());
        CHECK(toSite2.back() == threeRanges);

        // the site that did not ask is never sent them, though its pool is told to the others
        CHECK(rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A3_PORT).empty());

        // each site now knows the others' visitors' addresses, and nothing beside them
        CHECK(world.hostA1.control->isFneRoamingRangeWuid(SITE2_POOL_START + 5U));
        CHECK(world.hostA1.control->isFneRoamingRangeWuid(SITE3_POOL_END));
        CHECK_FALSE(world.hostA1.control->isFneRoamingRangeWuid(SITE3_POOL_END + 1U));
        CHECK(world.hostA2.control->isFneRoamingRangeWuid(WUID_START));
        CHECK(world.hostA2.control->isFneRoamingRangeWuid(WUID_END));
        CHECK_FALSE(world.hostA2.control->isFneRoamingRangeWuid(WUID_END + 1U));
        CHECK_FALSE(world.hostA3.control->isFneRoamingRangeWuid(WUID_START));
        CHECK_FALSE(world.hostA3.control->isFneRoamingRangeWuid(SITE2_POOL_START));
    }

    SECTION("A_Site_That_Leaves_Takes_Its_Pool_With_It") {
        world.fabric.trace.clear();
        world.fneA.traffic.roaming()->linkDown(network::P25RoamingLink{ HOST_A2_ID, false });
        REQUIRE(world.fabric.pump());

        const std::vector<std::vector<uint8_t>> toSite1 = rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A1_PORT);
        REQUIRE(toSite1.size() == 1U);
        CHECK(toSite1[0U].size() == MSG_ROAM_HOST_WUID_RANGES_HDR_LEN + 2U * ROAM_HOST_WUID_RANGE_LEN);
        CHECK_FALSE(world.hostA1.control->isFneRoamingRangeWuid(SITE2_POOL_START));
        CHECK(world.hostA1.control->isFneRoamingRangeWuid(SITE3_POOL_START));
        CHECK(world.hostA1.control->isFneRoamingRangeWuid(WUID_START));
    }

    SECTION("Ranges_Of_An_Earlier_Login_No_Longer_Hold") {
        REQUIRE(world.hostA1.control->isFneRoamingRangeWuid(SITE2_POOL_START));

        // logging in again: the FNE tells the site again
        world.fabric.trace.clear();
        world.hostA1.network->startLogin();
        REQUIRE(world.fabric.pump());
        REQUIRE(rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A1_PORT).size() == 1U);
        CHECK(world.hostA1.control->isFneRoamingRangeWuid(SITE2_POOL_START));

        // logging in again to an FNE that does not send them (here: the site no longer asks) drops what the earlier
        //  login brought, so the site is left with its own configured range only, exactly as before the ranges
        world.fabric.trace.clear();
        world.hostA1.network->setP25RoamingWuidRanges(false);
        world.hostA1.network->startLogin();
        REQUIRE(world.fabric.pump());
        CHECK(rangesDelivered(world.fabric.trace, FNE_A_PORT, HOST_A1_PORT).empty());
        CHECK_FALSE(world.hostA1.control->isFneRoamingRangeWuid(SITE2_POOL_START));
        CHECK_FALSE(world.hostA1.control->isFneRoamingRangeWuid(WUID_START));
    }
}

TEST_CASE("P25 roaming loopback: a site with roaming off is sent no roaming WUID ranges", "[p25][roaming][roamloop][wuidranges]")
{
    LoopbackFNE fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A);
    LoopbackHost hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, 1U, 1U, 0x00U, 0));
    LoopbackFabric fabric;
    REQUIRE(fneA.configLoaded);
    REQUIRE(fneA.loadRoamingConfig("p25RoamingWuidStart: 9000000\np25RoamingWuidEnd: 9000010\n"));
    fabric.addFNE(&fneA);
    fabric.addHost(&hostA1);

    // the host runs with roaming off: it never negotiates roaming, so nothing roaming reaches it
    hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
    hostA1.select();
    REQUIRE(HostTestHooks::p25ConfigureRoaming(*hostA1.control, false, {}, WUID_START, WUID_END));
    hostA1.network->startLogin();
    REQUIRE(fabric.pump());

    CHECK(rangesDelivered(fabric.trace, FNE_A_PORT, HOST_A1_PORT).empty());
    CHECK_FALSE(hostA1.control->isFneRoamingRangeWuid(WUID_START));
}
