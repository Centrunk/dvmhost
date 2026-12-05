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
#include <catch2/generators/catch_generators.hpp>
#include <cstdint>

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

    const uint32_t TG_LOCAL = 1U;                                                   // talkgroup of system A
    const uint32_t GROUP_B = 0x0FA1U;                                               // group homed in system B
    const uint32_t WGID_B = 600U;                                                   // talkgroup system A maps GROUP_B to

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

    /**
     * @brief Builds an independently encoded abbreviated LOC_REG_REQ ISP trunking block: octet 4
     *  LRA, octets 5-6 group address, octets 7-9 source address.
     * @param wuid Source address (the WUID the unit holds).
     * @param groupId Group address (the unit's WGID).
     * @param[out] raw Trunking block (12 bytes).
     */
    void locRegRequest(uint32_t wuid, uint32_t groupId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::ISP_LOC_REG_REQ;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[4U] = 0x01U;                                                            // LRA
        raw[5U] = (groupId >> 8) & 0xFFU;
        raw[6U] = groupId & 0xFFU;
        raw[7U] = (wuid >> 16) & 0xFFU;
        raw[8U] = (wuid >> 8) & 0xFFU;
        raw[9U] = wuid & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded abbreviated GRP_AFF_REQ ISP trunking block: octets
     *  3-4 the group's home System ID (12 bits), octets 5-6 group address, octets 7-9 source address.
     * @param wuid Source address.
     * @param sysId Home System ID of the group.
     * @param groupId Group address.
     * @param[out] raw Trunking block (12 bytes).
     */
    void groupAffRequest(uint32_t wuid, uint32_t sysId, uint32_t groupId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_GRP_AFF;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[3U] = (sysId >> 8) & 0x0FU;
        raw[4U] = sysId & 0xFFU;
        raw[5U] = (groupId >> 8) & 0xFFU;
        raw[6U] = groupId & 0xFFU;
        raw[7U] = (wuid >> 16) & 0xFFU;
        raw[8U] = (wuid >> 8) & 0xFFU;
        raw[9U] = wuid & 0xFFU;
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
         * @param homeGroup Flag indicating group $0FA1 of system B may be registered by system A, whose two sites serve
         *  it on talkgroup 600 (strict roaming groups).
         * @param startupHoldOff Flag indicating FNE A stays inside its start-up WUID hold-off, as just after it started;
         *  otherwise the hold-off is ended before the sites log in.
         */
        explicit TwoSites(bool systemPool, bool oldSite2 = false, bool homeGroup = false, bool startupHoldOff = false) :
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
                if (!startupHoldOff) {
                    endStartupHoldOff();
                }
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

            if (homeGroup) {
                fneB.talkgroups.addEntry(GROUP_B, 0U, true);
                REQUIRE(fneB.loadRoamingConfig("p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"
                    "    talkgroups:\n      - 4001\n"));
                for (LoopbackHost* host : { &hostA1, &hostA2 }) {
                    yaml::Node map;
                    REQUIRE(yaml::Parse(map, std::string("roamingGroupMap:\n  - DEE00.911.0FA1=600\n")));
                    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*host->control, map["roamingGroupMap"], true));
                }
            }

            linkB->startLogin();
            REQUIRE(fabric.pump());
            hostA1.network->startLogin();
            hostA2.network->startLogin();
            hostB1.network->startLogin();
            REQUIRE(fabric.pump());
        }

        /**
         * @brief Ends FNE A's start-up WUID hold-off: its roaming service starts at the wall clock now and is shown a time
         *  ROAM_WUID_STARTUP_HOLD_MS later, after which the hold-off stays over.
         */
        void endStartupHoldOff()
        {
            const uint64_t now = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            fneA.traffic.roaming()->clock(now);
            fneA.traffic.roaming()->clock(now + network::ROAM_WUID_STARTUP_HOLD_MS);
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

        /**
         * @brief Sends an abbreviated location registration from a WUID at a site and lets every answer arrive.
         * @param host Site host.
         * @param wuid WUID the unit holds.
         * @param groupId Group address (the unit's WGID).
         * @returns uint8_t Response of the last LOC_REG_RSP aired, or 0xFF when none was aired.
         */
        uint8_t locRegAt(LoopbackHost& host, uint32_t wuid, uint32_t groupId)
        {
            host.clearAir();
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            locRegRequest(wuid, groupId, raw);
            host.rf(raw);
            REQUIRE(fabric.pump());
            host.drainAir();

            // octet 2 bits 1-0 response, 3-4 group address, 7-9 source address
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::OSP_LOC_REG_RSP);
            if (rsp.empty()) {
                return 0xFFU;
            }

            CHECK(((uint32_t)rsp.back()[3U] << 8 | rsp.back()[4U]) == groupId);
            CHECK(get24(rsp.back(), 7U) == wuid);
            return rsp.back()[2U] & 0x03U;
        }

        /**
         * @brief Tests whether a site aired U_REG_CMD to an address.
         * @param host Site host.
         * @param wuid Address.
         * @returns bool True if a U_REG_CMD naming the address was aired; otherwise, false.
         */
        bool commandedAt(LoopbackHost& host, uint32_t wuid)
        {
            for (const std::vector<uint8_t>& cmd : host.aired(p25::defines::TSBKO::OSP_U_REG_CMD)) {
                if (get24(cmd, 4U) == wuid || get24(cmd, 7U) == wuid) {
                    return true;
                }
            }

            return false;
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

TEST_CASE("P25 roaming WUIDs: a roamer registers its location at the other site of the system", "[p25][roaming][wuid][locreg][roamloop-wuid]")
{
    using namespace p25::defines;

    SECTION("accepted under the same WUID with its group, no registration command, and the first site lets it go") {
        TwoSites world(true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == ResponseCode::ACCEPT);
        CHECK_FALSE(world.commandedAt(world.hostA2, x));
        CHECK_FALSE(world.hostA2.aired(TSBKO::IOSP_ACK_RSP).empty());

        CHECK(world.heldAt(world.hostA2, ROAMER_X) == x);
        CHECK(HostTestHooks::p25IsUnitReg(*world.hostA2.control, x));
        CHECK(HostTestHooks::p25IsGroupAff(*world.hostA2.control, x, TG_LOCAL));
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == 0U);
        CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 1U);

        uint32_t wuid = 0U;
        REQUIRE(world.fneA.traffic.roaming()->systemWuid(SUID{ WACN, SYS_B, ROAMER_X }, wuid));
        CHECK(wuid == x);
        network::P25RoamingService::ServingRecord record;
        REQUIRE(world.fneA.traffic.roaming()->servingRecord(SUID{ WACN, SYS_B, ROAMER_X }, record));
        CHECK(record.link.peerId == HOST_A2_ID);

        // the FNE knows the roamer at the new site by its SUID, with its group
        fne_lookups::P25ForeignAffiliationLookup::Entry entry;
        REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, SUID{ WACN, SYS_B, ROAMER_X }, entry));
        CHECK(entry.peerId == HOST_A2_ID);
        CHECK(entry.talkgroup == TG_LOCAL);

        // the unit is now served at site 2: a second location registration is answered at once
        CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == ResponseCode::ACCEPT);
        CHECK_FALSE(world.commandedAt(world.hostA2, x));
    }

    SECTION("with a group homed in another system, the new site registers it before the answer") {
        TwoSites world(true, false, true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        world.hostA1.clearAir();
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        groupAffRequest(x, SYS_B, GROUP_B, raw);
        world.hostA1.rf(raw);
        REQUIRE(world.fabric.pump());
        REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));

        CHECK(world.locRegAt(world.hostA2, x, WGID_B) == ResponseCode::ACCEPT);
        CHECK_FALSE(world.commandedAt(world.hostA2, x));
        CHECK(HostTestHooks::p25IsGroupAff(*world.hostA2.control, x, WGID_B));
    }

    SECTION("a WUID the FNE binds to no unit is commanded to register") {
        TwoSites world(true);
        REQUIRE(world.registerAt(world.hostA1, ROAMER_X) == WUID_START);

        CHECK(world.locRegAt(world.hostA2, WUID_START + 5U, TG_LOCAL) == 0xFFU);
        CHECK(world.commandedAt(world.hostA2, WUID_START + 5U));
        CHECK(world.heldAt(world.hostA2, ROAMER_X) == 0U);
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == WUID_START);
        CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 1U);
    }

    SECTION("a site built before system WUIDs commands the unit to register, as before") {
        TwoSites world(true, true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == 0xFFU);
        CHECK(world.commandedAt(world.hostA2, x));
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == x);
    }

    SECTION("without a system pool the unit is commanded to register, as before") {
        TwoSites world(false);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == 0xFFU);
        CHECK(world.commandedAt(world.hostA2, x));
    }

    SECTION("a group the new site does not serve on the unit's WGID leaves the unit to register") {
        TwoSites world(true, false, true);
        const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
        REQUIRE(x == WUID_START);

        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        groupAffRequest(x, SYS_B, GROUP_B, raw);
        world.hostA1.rf(raw);
        REQUIRE(world.fabric.pump());
        REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));

        CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == 0xFFU);
        CHECK(world.commandedAt(world.hostA2, x));
        CHECK(world.heldAt(world.hostA1, ROAMER_X) == x);
    }
}

TEST_CASE("P25 roaming WUIDs: just after the FNE starts a roamer new to the system waits out the hold-off, its radio retrying by itself",
    "[p25][roaming][wuid][holdoff][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true, false, false, true);
    const SUID roamer = { WACN, SYS_B, ROAMER_X };

    // the radio is acknowledged and then hears nothing; the home is not asked and no WUID is assigned
    CHECK(world.registerAt(world.hostA1, ROAMER_X) == 0U);
    CHECK_FALSE(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
    CHECK(world.hostA1.aired(TSBKO::IOSP_U_REG).empty());
    network::P25RoamingService::HomeRecord home;
    CHECK_FALSE(world.fneB.traffic.roaming()->homeRecord(roamer, home));
    CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 0U);

    // its own retry inside the hold-off is treated the same, never denied by the site's RetryTime rule
    CHECK(world.registerAt(world.hostA1, ROAMER_X) == 0U);
    CHECK_FALSE(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
    CHECK(world.hostA1.aired(TSBKO::IOSP_U_REG).empty());

    // the retry after the hold-off reaches the home and is accepted
    world.endStartupHoldOff();
    CHECK(world.registerAt(world.hostA1, ROAMER_X) == WUID_START);
    CHECK(world.fneB.traffic.roaming()->homeRecord(roamer, home));
}

TEST_CASE("P25 roaming WUIDs: a roamer denied after its home was unreachable frees its system WUID", "[p25][roaming][wuid][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true);
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);

    // site 1 restarts: it logs in again, and the FNE keeps the roamer's WUID reserved; the site holds nothing for it
    world.hostA1.network->startLogin();
    REQUIRE(world.fabric.pump());
    const SUID roamer = { WACN, SYS_B, ROAMER_X };
    world.hostA1.select();
    HostTestHooks::p25RoamingClient(*world.hostA1.control)->forget(roamer);
    HostTestHooks::p25WuidLookup(*world.hostA1.control)->release(x);
    REQUIRE(world.fneA.traffic.roaming()->systemWuidCount() == 1U);

    // the home cannot be reached: the registration fails and, without roamingAllowUnverified, is denied
    world.fneA.traffic.roaming()->linkDown(network::P25RoamingLink{ LINK_B_ID, false });
    world.hostA1.clearAir();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    unitRegRequest(WACN, SYS_B, ROAMER_X, raw);
    world.hostA1.rf(raw);
    REQUIRE(world.fabric.pump());
    REQUIRE(world.fabric.advance(network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS + 500U));
    world.hostA1.drainAir();

    const std::vector<std::vector<uint8_t>> rsp = world.hostA1.aired(TSBKO::IOSP_U_REG);
    REQUIRE_FALSE(rsp.empty());
    CHECK(((rsp.back()[2U] >> 4) & 0x03U) == ResponseCode::DENY);

    // the WUID the system no longer serves the unit under is free again, and names nobody to another site
    uint32_t wuid = 0U;
    CHECK_FALSE(world.fneA.traffic.roaming()->systemWuid(roamer, wuid));
    CHECK(world.fneA.traffic.roaming()->systemWuidCount() == 0U);
    CHECK(world.locRegAt(world.hostA2, x, TG_LOCAL) == 0xFFU);
    CHECK(world.commandedAt(world.hostA2, x));
}

TEST_CASE("P25 roaming WUIDs: a roamer refused a group under strict roaming groups holds no group", "[p25][roaming][group][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true);
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);

    yaml::Node map;
    REQUIRE(yaml::Parse(map, std::string("roamingGroupMap:\n  - DEE00.911.0FA2=601\n")));
    REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*world.hostA1.control, map["roamingGroupMap"], true));

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupAffRequest(x, SYS_A, TG_LOCAL, raw);
    world.hostA1.rf(raw);
    REQUIRE(world.fabric.pump());
    REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, TG_LOCAL));
    fne_lookups::P25ForeignAffiliationLookup::Entry entry;
    const SUID roamer = { WACN, SYS_B, ROAMER_X };
    REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, roamer, entry));
    REQUIRE(entry.talkgroup == TG_LOCAL);

    // a group homed in system B that this site has no map entry for is refused; the unit is in the Invalid ID state
    //  and holds no group, here or at the FNE
    world.hostA1.clearAir();
    groupAffRequest(x, SYS_B, GROUP_B, raw);
    world.hostA1.rf(raw);
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();

    const std::vector<AirFrame> rsp = world.hostA1.airedAMBT(TSBKO::IOSP_GRP_AFF);
    REQUIRE_FALSE(rsp.empty());
    CHECK((rsp.back().pduData[8U] & 0x03U) == ResponseCode::REFUSED);
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, TG_LOCAL));
    REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, roamer, entry));
    CHECK(entry.talkgroup == 0U);
    CHECK(entry.peerId == HOST_A1_ID);
}

TEST_CASE("P25 roaming WUIDs: a roamer's location registration moves its group report and affiliation to the new site at once",
    "[p25][roaming][wuid][locreg][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true, false, true);
    const SUID roamer = { WACN, SYS_B, ROAMER_X };
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupAffRequest(x, SYS_B, GROUP_B, raw);
    world.hostA1.rf(raw);
    REQUIRE(world.fabric.pump());
    REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));

    network::P25RoamingService::HostGroupReport report;
    REQUIRE(world.fneA.traffic.roaming()->hostGroupReport(HOST_A1_ID, roamer, report));

    // the roamer moves to site 2 and registers its location there
    CHECK(world.locRegAt(world.hostA2, x, WGID_B) == ResponseCode::ACCEPT);
    CHECK_FALSE(world.commandedAt(world.hostA2, x));

    // the new site reports the group homed elsewhere and announces the affiliation by SUID; the site the unit left
    //  removes its report as it lets the unit go, without waiting for a refresh or the report expiry
    CHECK(world.fneA.traffic.roaming()->hostGroupReport(HOST_A2_ID, roamer, report));
    CHECK(report.sgid == network::roaming::SGID{ WACN, SYS_B, GROUP_B });
    CHECK_FALSE(world.fneA.traffic.roaming()->hostGroupReport(HOST_A1_ID, roamer, report));
    fne_lookups::P25ForeignAffiliationLookup::Entry entry;
    REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, roamer, entry));
    CHECK(entry.peerId == HOST_A2_ID);
    CHECK(entry.talkgroup == WGID_B);
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));
}

TEST_CASE("P25 roaming WUIDs: a location registration answers the roamer before airing the radio inhibit its home reports",
    "[p25][roaming][wuid][locreg][inhibit][roamloop-wuid]")
{
    using namespace p25::defines;

    // position on the air log of the first trunking block with an LCO, or of the first AMBT with an opcode
    auto tsbkAt = [](const LoopbackHost& host, uint8_t lco) -> size_t {
        for (size_t i = 0U; i < host.air.size(); i++) {
            if (!host.air[i].tsbk.empty() && (host.air[i].tsbk[0U] & 0x3FU) == lco) {
                return i;
            }
        }
        return SIZE_MAX;
    };
    auto ambtAt = [](const LoopbackHost& host, uint8_t opcode) -> size_t {
        for (size_t i = 0U; i < host.air.size(); i++) {
            const AirFrame& f = host.air[i];
            if (f.pduComplete && f.pduHeader.getFormat() == PDUFormatType::AMBT && f.pduHeader.getAMBTOpcode() == opcode) {
                return i;
            }
        }
        return SIZE_MAX;
    };

    const bool groupHomedElsewhere = GENERATE(false, true);
    TwoSites world(true, false, true);
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);

    uint32_t wgid = TG_LOCAL;
    if (groupHomedElsewhere) {
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        groupAffRequest(x, SYS_B, GROUP_B, raw);
        world.hostA1.rf(raw);
        REQUIRE(world.fabric.pump());
        REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));
        wgid = WGID_B;
    }

    // the home inhibits the unit, then the unit moves to site 2
    world.fneB.traffic.roaming()->recordRadioInhibit(ROAMER_X);
    CHECK(world.locRegAt(world.hostA2, x, wgid) == ResponseCode::ACCEPT);

    // ACK_RSP_FNE, then LOC_REG_RSP, and only then the extended radio inhibit from the FNE address (TIA-102.AABD-B
    //  6.5.1.2, 6.5.1.3, 13.3)
    const size_t ack = tsbkAt(world.hostA2, TSBKO::IOSP_ACK_RSP);
    const size_t rsp = tsbkAt(world.hostA2, TSBKO::OSP_LOC_REG_RSP);
    const size_t inhibit = ambtAt(world.hostA2, TSBKO::IOSP_EXT_FNCT);
    REQUIRE(rsp != SIZE_MAX);
    REQUIRE(inhibit != SIZE_MAX);
    CHECK(ack < rsp);
    CHECK(rsp < inhibit);
    const std::vector<AirFrame> ext = world.hostA2.airedAMBT(TSBKO::IOSP_EXT_FNCT);
    REQUIRE(ext.size() == 1U);
    CHECK(ext[0U].pduHeader.getLLId() == x);
    CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::INHIBIT);
}

TEST_CASE("P25 roaming WUIDs: a location registration whose WGID names a group homed elsewhere the old site did not report is commanded to register",
    "[p25][roaming][wuid][locreg][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true, false, true);
    const SUID roamer = { WACN, SYS_B, ROAMER_X };
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);

    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    groupAffRequest(x, SYS_B, GROUP_B, raw);
    world.hostA1.rf(raw);
    REQUIRE(world.fabric.pump());
    REQUIRE(HostTestHooks::p25IsGroupAff(*world.hostA1.control, x, WGID_B));

    // site 1's report is lost (the FNE dropped it, site 1 keeps the unit on the group)
    world.hostA1.select();
    REQUIRE(HostTestHooks::p25RoamingGroupClient(*world.hostA1.control)->release(x));
    REQUIRE(world.fabric.pump());
    network::P25RoamingService::HostGroupReport report;
    REQUIRE_FALSE(world.fneA.traffic.roaming()->hostGroupReport(HOST_A1_ID, roamer, report));

    // site 2 cannot tell the unit's group: it is not held on the talkgroup as a local group, but commanded to register
    CHECK(world.locRegAt(world.hostA2, x, WGID_B) == 0xFFU);
    CHECK(world.commandedAt(world.hostA2, x));
    CHECK_FALSE(HostTestHooks::p25IsGroupAff(*world.hostA2.control, x, WGID_B));
    CHECK(world.heldAt(world.hostA1, ROAMER_X) == x);
}

TEST_CASE("P25 roaming WUIDs: a roamer's location registration at the site that holds it announces its new affiliation by SUID",
    "[p25][roaming][wuid][locreg][roamloop-wuid]")
{
    using namespace p25::defines;

    TwoSites world(true);
    const SUID roamer = { WACN, SYS_B, ROAMER_X };
    const uint32_t x = world.registerAt(world.hostA1, ROAMER_X);
    REQUIRE(x == WUID_START);
    REQUIRE(world.locRegAt(world.hostA1, x, TG_LOCAL) == ResponseCode::ACCEPT);

    fne_lookups::P25ForeignAffiliationLookup::Entry entry;
    REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, roamer, entry));
    CHECK(entry.peerId == HOST_A1_ID);
    CHECK(entry.talkgroup == TG_LOCAL);

    // a location registration naming no group leaves the unit registered with no group at the FNE as well
    REQUIRE(world.locRegAt(world.hostA1, x, 0U) == ResponseCode::ACCEPT);
    REQUIRE(FNETestHooks::findSuidRegistration(world.fneA.traffic, roamer, entry));
    CHECK(entry.peerId == HOST_A1_ID);
    CHECK(entry.talkgroup == 0U);
}
