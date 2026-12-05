// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
#include "p25/RoamingLoopback.h"
#include "common/edac/CRC.h"
#include "common/network/roaming/P25Roaming.h"

#include <catch2/catch_test_macros.hpp>

using namespace roamloop;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;
    const uint32_t SYS_A = 0x13BU;                                                  // serving system with two sites
    const uint32_t SYS_B = 0x911U;                                                  // home system of the roamers

    const uint32_t FNE_A_ID = 110000U;
    const uint16_t FNE_A_PORT = 62131U;
    const uint32_t FNE_B_ID = 210000U;
    const uint16_t FNE_B_PORT = 62141U;
    const uint32_t LINK_B_ID = 210001U;                                             // FNE B's upstream link to FNE A
    const uint16_t LINK_B_PORT = 40121U;

    const uint32_t HOST_A1_ID = 1101U;                                              // site 1 of system A
    const uint16_t HOST_A1_PORT = 40101U;
    const uint32_t HOST_A2_ID = 1102U;                                              // site 2 of system A
    const uint16_t HOST_A2_PORT = 40102U;
    const uint32_t HOST_B1_ID = 2101U;
    const uint16_t HOST_B1_PORT = 40111U;

    const uint32_t ROAMER_X = 0x001234U;                                            // homed in B
    const uint32_t ROAMER_Y = 0x001235U;                                            // homed in B
    const uint32_t ROAMER_Z = 0x001236U;                                            // homed in B

    const uint32_t OLD_POOL_START = 9100000U;                                       // own pool of a site that assigns alone
    const uint32_t OLD_POOL_END = 9100010U;

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Reads a big-endian 24-bit field.
     * @param[in] buffer Buffer.
     * @param offset Field offset.
     * @returns uint32_t Value.
     */
    uint32_t get24(const std::vector<uint8_t>& buffer, uint32_t offset)
    {
        return ((uint32_t)buffer[offset] << 16) | ((uint32_t)buffer[offset + 1U] << 8) | (uint32_t)buffer[offset + 2U];
    }

    /**
     * @brief Builds an independently encoded U_REG_REQ ISP trunking block (TIA-102.AABC-D 6.1.16).
     * @param netId SUID WACN ID.
     * @param sysId SUID System ID.
     * @param unitId SUID Unit ID.
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitRegRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_U_REG;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[3U] = (netId >> 12) & 0xFFU;
        raw[4U] = (netId >> 4) & 0xFFU;
        raw[5U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[6U] = sysId & 0xFFU;
        raw[7U] = (unitId >> 16) & 0xFFU;
        raw[8U] = (unitId >> 8) & 0xFFU;
        raw[9U] = unitId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded U_DE_REG_REQ ISP trunking block (TIA-102.AABC-D 6.1.17).
     * @param netId SUID WACN ID.
     * @param sysId SUID System ID.
     * @param unitId SUID Unit ID (the request names the unit by its SUID, not its WUID).
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitDeregRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
    {
        unitRegRequest(netId, sysId, unitId, raw);
        raw[0U] = 0x80U | p25::defines::TSBKO::ISP_U_DEREG_REQ;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief System A with two site hosts on one FNE, and system B, the roamers' home, linked to it.
     */
    class TwoSites {
    public:
        /**
         * @brief Initializes a new instance of the TwoSites class.
         * @param systemPool Flag indicating FNE A has the system WUID pool 9000000 - 9000010.
         * @param oldSite2 Flag indicating site 2 acts as a host built before system WUIDs, with its own pool
         *  9100000 - 9100010.
         */
        explicit TwoSites(bool systemPool, bool oldSite2 = false) :
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            fneB("FNE-B", FNE_B_ID, FNE_B_PORT, WACN, SYS_B),
            hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            hostA2("HOST-A2", HOST_A2_ID, HOST_A2_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 2U, 1U, 1U, 1U, 0x00U, 0)),
            hostB1("HOST-B1", HOST_B1_ID, HOST_B1_PORT, FNE_B_PORT, p25::SiteData(WACN, SYS_B, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            linkB(new LoopbackPeerNetwork(FNE_A_PORT, LINK_B_ID)),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneB.configLoaded);
            if (systemPool) {
                REQUIRE(fneA.loadRoamingConfig("p25RoamingWuidStart: 9000000\np25RoamingWuidEnd: 9000010\n"));
            }

            linkB->setMetadata("FNE-B", 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);
            linkB->setLookups(&fneB.radios, &fneB.talkgroups);
            linkB->setPeerLookups(&fneB.peers);
            linkB->setMasterPeerId(FNE_B_ID);
            linkB->setP25RoamingIdentity(WACN, SYS_B, 0U);
            linkB->setP25RoamingUnitCall(true);
            fneB.upstream.push_back(linkB);
            FNETestHooks::attachUpstreamPeer(fneB.traffic, LINK_B_ID, linkB);

            fabric.addFNE(&fneA);
            fabric.addFNE(&fneB);
            fabric.addHost(&hostA1);
            fabric.addHost(&hostA2);
            fabric.addHost(&hostB1);
            fabric.addLink(linkB, LINK_B_PORT);

            hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostA2.network->setMetadata("HOST-A2", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 2U, 1U);
            hostB1.network->setMetadata("HOST-B1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);
            hostA1.configureRoamingControl();
            if (oldSite2) {
                // a host built before system WUIDs offers roaming and unit call control but not system WUIDs
                hostA2.configureRoamingControl({}, OLD_POOL_START, OLD_POOL_END);
                hostA2.network->setP25RoamingSystemWuid(false, 0U, 0U);
            }
            else {
                hostA2.configureRoamingControl();
            }
            hostB1.configureRoamingControl();

            fneB.radios.addEntry(ROAMER_X, true, "roamer x");
            fneB.radios.addEntry(ROAMER_Y, true, "roamer y");
            fneB.radios.addEntry(ROAMER_Z, true, "roamer z");

            linkB->startLogin();
            REQUIRE(fabric.pump());
            hostA1.network->startLogin();
            hostA2.network->startLogin();
            hostB1.network->startLogin();
            REQUIRE(fabric.pump());
        }

        /**
         * @brief Registers a roamer at a site and returns the WUID it was accepted under.
         * @param host Site host.
         * @param unitId Unit ID of the roamer (homed in system B).
         * @returns uint32_t WUID from the U_REG_RSP, or 0 if not accepted.
         */
        uint32_t registerAt(LoopbackHost& host, uint32_t unitId)
        {
            host.clearAir();
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(WACN, SYS_B, unitId, raw);
            host.rf(raw);
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_U_REG);
            if (rsp.empty() || ((rsp.back()[2U] >> 4) & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                return 0U;
            }

            return get24(rsp.back(), 7U);
        }

        /**
         * @brief Deregisters a roamer at a site (U_DE_REG_REQ names the unit by its SUID, TIA-102.AABC-D 6.1.17).
         * @param host Site host.
         * @param unitId Unit ID of the roamer (homed in system B).
         */
        void deregisterAt(LoopbackHost& host, uint32_t unitId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitDeregRequest(WACN, SYS_B, unitId, raw);
            host.rf(raw);
            REQUIRE(fabric.pump());
            host.drainAir();
        }

        /**
         * @brief Finds the WUID a site holds for a roamer.
         * @param host Site host.
         * @param unitId Unit ID of the roamer (homed in system B).
         * @returns uint32_t WUID, or 0 if the site holds none.
         */
        uint32_t heldAt(LoopbackHost& host, uint32_t unitId)
        {
            uint32_t wuid = 0U;
            const p25::lookups::P25WuidLookup::SUID suid = { WACN, SYS_B, unitId };
            return HostTestHooks::p25WuidLookup(*host.control)->findBySuid(suid, wuid) ? wuid : 0U;
        }

        LoopbackFNE fneA;                           //!< FNE of system A.
        LoopbackFNE fneB;                           //!< FNE of system B (home).
        LoopbackHost hostA1;                        //!< Site 1 of system A.
        LoopbackHost hostA2;                        //!< Site 2 of system A.
        LoopbackHost hostB1;                        //!< Site of system B.
        LoopbackPeerNetwork* linkB;                 //!< FNE B's upstream link (owned by fneB).
        LoopbackFabric fabric;                      //!< Fabric.
    };
} // namespace

TEST_CASE("P25 roaming WUIDs across two sites of one system", "[p25][roaming][wuid][roamloop-wuid]")
{
    SECTION("sites assigning alone give two roamers the same WUID (the defect, kept without a system pool)") {
        TwoSites world(false);
        CHECK_FALSE(world.hostA1.network->isMasterP25SystemWuid());
        CHECK_FALSE(world.hostA2.network->isMasterP25SystemWuid());

        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        const uint32_t y = world.registerAt(world.hostA2, ROAMER_Y);
        REQUIRE(x == WUID_START);
        REQUIRE(y == WUID_START);
    }

    SECTION("with the FNE assigning them, two roamers at two sites hold distinct WUIDs") {
        TwoSites world(true);
        REQUIRE(world.hostA1.network->isMasterP25SystemWuid());
        REQUIRE(world.hostA2.network->isMasterP25SystemWuid());

        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        const uint32_t y = world.registerAt(world.hostA2, ROAMER_Y);
        REQUIRE(x != 0U);
        REQUIRE(y != 0U);
        CHECK(x != y);
        CHECK(x == WUID_START);
        CHECK(y == WUID_START + 1U);

        uint32_t wuid = 0U;
        REQUIRE(world.fneA.traffic.roaming()->systemWuid(SUID{ WACN, SYS_B, ROAMER_Y }, wuid));
        CHECK(wuid == y);
    }

    SECTION("a roamer moving to the other site keeps its WUID, and the first site lets it go") {
        TwoSites world(true);
        const uint32_t y = world.registerAt(world.hostA2, ROAMER_Y);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(y == WUID_START);
        REQUIRE(x == WUID_START + 1U);

        // site 2 would take WUID_START + 1 from its own pool; the roamer keeps the one it holds
        CHECK(world.heldAt(world.hostA2, ROAMER_X) == 0U);
        CHECK(world.registerAt(world.hostA2, ROAMER_X) == x);
        CHECK(world.heldAt(world.hostA2, ROAMER_X) == x);
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == 0U);
        CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 2U);
    }

    SECTION("a WUID freed by deregistration at its site is the next one assigned") {
        TwoSites world(true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);
        REQUIRE(world.registerAt(world.hostA2, ROAMER_Y) == WUID_START + 1U);

        world.deregisterAt(world.hostA1, ROAMER_X);
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == 0U);
        uint32_t wuid = 0U;
        CHECK_FALSE(world.fneA.traffic.roaming()->systemWuid(SUID{ WACN, SYS_B, ROAMER_X }, wuid));
        CHECK(world.registerAt(world.hostA2, ROAMER_Z) == WUID_START);
    }

    SECTION("a site host that logs in again gets its roamer's WUID back") {
        TwoSites world(true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        // the FNE keeps the WUID reserved; the other site's next roamer does not take it
        world.hostA1.network->startLogin();
        REQUIRE(world.fabric.pump());
        CHECK(world.registerAt(world.hostA2, ROAMER_Y) == WUID_START + 1U);
        CHECK(world.registerAt(world.hostA1, ROAMER_X) == x);
    }

    SECTION("after the FNE lost its assignments a site moves a roamer whose WUID another unit took") {
        TwoSites world(true);
        REQUIRE(world.registerAt(world.hostA1, ROAMER_X) == WUID_START);

        // the FNE loses every assignment (as on a restart); site 2's next roamer is given the WUID site 1 holds
        world.fneA.traffic.roaming()->setWuidPool(0U, 0U);
        world.fneA.traffic.roaming()->setWuidPool(WUID_START, WUID_END);
        REQUIRE(world.registerAt(world.hostA2, ROAMER_Y) == WUID_START);

        // site 1's refresh of its roamer offers the WUID it holds; the FNE gives another, and site 1 moves the
        //  roamer to it and commands the radio, still using the old WUID, to register again
        world.hostA1.clearAir();
        const SUID x = { WACN, SYS_B, ROAMER_X };
        world.hostA1.select();
        HostTestHooks::p25RoamingClient(*world.hostA1.control)->requestRegistration(x, false);
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == WUID_START + 1U);
        const std::vector<std::vector<uint8_t>> cmd = world.hostA1.aired(p25::defines::TSBKO::OSP_U_REG_CMD);
        REQUIRE_FALSE(cmd.empty());
        CHECK((get24(cmd.back(), 4U) == WUID_START || get24(cmd.back(), 7U) == WUID_START));

        // the radio registers again and is answered with the new WUID; no two units share one
        CHECK(world.registerAt(world.hostA1, ROAMER_X) == WUID_START + 1U);
        uint32_t wuid = 0U;
        REQUIRE(world.fneA.traffic.roaming()->systemWuid(x, wuid));
        CHECK(wuid == WUID_START + 1U);
        CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 2U);
    }

    SECTION("a site built before system WUIDs keeps its own pool beside the new ones") {
        TwoSites world(true, true);
        CHECK(world.hostA1.network->isMasterP25SystemWuid());
        CHECK_FALSE(world.hostA2.network->isMasterP25SystemWuid());

        CHECK(world.registerAt(world.hostA1, ROAMER_X) == WUID_START);
        CHECK(world.registerAt(world.hostA2, ROAMER_Y) == OLD_POOL_START);
        CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 1U);
    }
}
