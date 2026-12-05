// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */
#include "p25/RoamingLoopback.h"
#include "common/edac/CRC.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"

#include <catch2/catch_test_macros.hpp>

using namespace roamloop;
using namespace network::roaming;

// Radio inhibit between two real systems: a unit of system A asks for one of system B's units to be inhibited. System
//  B's FNE, the target's home, refuses it unless its configuration lists system A.

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;                                                 // both systems share one WACN
    const uint32_t SYS_A = 0x13BU;                                                  // requesting system
    const uint32_t SYS_B = 0x911U;                                                  // target unit's home system

    const uint32_t FNE_A_ID = 100000U;
    const uint16_t FNE_A_PORT = 62031U;
    const uint32_t FNE_B_ID = 200000U;
    const uint16_t FNE_B_PORT = 62041U;
    const uint32_t LINK_B_ID = 200001U;                                             // FNE B's upstream link to FNE A
    const uint16_t LINK_B_PORT = 40021U;

    const uint32_t HOST_A1_ID = 1001U;
    const uint16_t HOST_A1_PORT = 40001U;
    const uint32_t HOST_B1_ID = 2001U;
    const uint16_t HOST_B1_PORT = 40011U;

    const uint32_t OWN_A = 0x003001U;                                               // requester, homed in A, at A
    const uint32_t HOME_UNIT_B = 0x002001U;                                         // target, homed in B, at B

    /** @brief Offset of a ROAMING message in a traced datagram (RTP, RTP extension and FNE headers). */
    const size_t MESSAGE_OFFSET = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
    /** @brief Offset of the FNE function octet in a traced datagram (FNE header octet 6 after the RTP header). */
    const size_t FUNCTION_OFFSET = RTP_HEADER_LENGTH_BYTES + 6U;
    /** @brief Octet of the result in an SD_RSP (TN.1000 SD Result, octet 41). */
    const size_t SD_RESULT_OCTET = 41U;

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

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Two P25 systems on one WACN, each with its own real FNE and a real control channel host, system B's FNE
     *  linked upstream to system A's FNE as a neighbour. The requester is registered at A, the target at B.
     */
    class TwoSystems {
    public:
        /**
         * @brief Initializes a new instance of the TwoSystems class, logs every endpoint in and registers both units.
         * @param bListsA Flag indicating system B's FNE lists system A in p25RoamingInhibitSystems.
         */
        explicit TwoSystems(bool bListsA) :
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            fneB("FNE-B", FNE_B_ID, FNE_B_PORT, WACN, SYS_B),
            hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            hostB1("HOST-B1", HOST_B1_ID, HOST_B1_PORT, FNE_B_PORT, p25::SiteData(WACN, SYS_B, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            linkB(new LoopbackPeerNetwork(FNE_A_PORT, LINK_B_ID)),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneB.configLoaded);
            if (bListsA) {
                REQUIRE(fneB.loadRoamingConfig("p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));
            }

            // FNE B's upstream link to FNE A offers system B's identity, as HostFNE::createPeerNetworks() sets it up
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
            fabric.addHost(&hostB1);
            fabric.addLink(linkB, LINK_B_PORT);

            hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostB1.network->setMetadata("HOST-B1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_B, 1U, 1U);
            hostA1.configureRoamingControl();
            hostB1.configureRoamingControl();

            // each home FNE knows its own unit (RID ACL)
            fneA.radios.addEntry(OWN_A, true, "requester of A");
            fneB.radios.addEntry(HOME_UNIT_B, true, "target of B");

            linkB->startLogin();
            REQUIRE(fabric.pump());
            hostA1.network->startLogin();
            hostB1.network->startLogin();
            REQUIRE(fabric.pump());

            REQUIRE(registerOwnUnit(hostA1, SYS_A, OWN_A));
            REQUIRE(registerOwnUnit(hostB1, SYS_B, HOME_UNIT_B));
            hostA1.clearAir();
            hostB1.clearAir();
            fabric.trace.clear();
        }

        /**
         * @brief Registers an own unit of a system at that system's host.
         * @param host Host of the unit's own system.
         * @param sysId System ID of the host's system.
         * @param unitId Unit ID.
         * @returns bool True if accepted on air.
         */
        bool registerOwnUnit(LoopbackHost& host, uint32_t sysId, uint32_t unitId)
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(WACN, sysId, unitId, raw);
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_U_REG);
            return !rsp.empty() && ((rsp.back()[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Sends system A's request, as host A1's calling serving role would send it, for a function aimed at the
         *  target unit of system B, and moves every frame until nothing is in flight.
         * @param function Function (SuppDataFunction::E).
         * @param txnId Hop transaction ID and tag sequence.
         */
        void requestFromA(uint8_t function, uint32_t txnId)
        {
            SuppDataMessage msg;
            msg.subFunc = network::NET_SUBFUNC::ROAM_SD_REQ;
            msg.txnId = txnId;
            msg.tagSeq = txnId;
            msg.tagRfss = { WACN, SYS_A, 1U };
            msg.source = { WACN, SYS_A, OWN_A };
            msg.destUnit = { WACN, SYS_B, HOME_UNIT_B };
            msg.function = function;
            msg.targetRole = SuppDataRole::CALLING_SERVING;

            uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
            const uint32_t len = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            hostA1.select();
            REQUIRE(hostA1.network->writeRoaming(network::NET_SUBFUNC::ROAM_SD_REQ, buffer, len));
            REQUIRE(fabric.pump());
            hostA1.drainAir();
            hostB1.drainAir();
        }

        /**
         * @brief Lists the result octets of every SD_RSP FNE A sent to host A1 since the trace was last cleared.
         * @returns std::vector<uint8_t> Result octets, in order.
         */
        std::vector<uint8_t> resultsAtA() const
        {
            std::vector<uint8_t> results;
            for (const LoopbackFabric::Trace& datagram : fabric.trace) {
                if (datagram.to != HOST_A1_PORT || datagram.data.size() <= MESSAGE_OFFSET + SD_RESULT_OCTET) {
                    continue;
                }

                if (datagram.data[FUNCTION_OFFSET] == network::NET_FUNC::ROAMING &&
                    datagram.data[FUNCTION_OFFSET + 1U] == network::NET_SUBFUNC::ROAM_SD_RSP) {
                    results.push_back(datagram.data[MESSAGE_OFFSET + SD_RESULT_OCTET]);
                }
            }

            return results;
        }

        /**
         * @brief Counts the extended function commands host B1 aired to the target unit. The source is a unit of
         *  system A, so each is the extended format: header target address the target unit and source WACN ID
         *  b19-b4, data octets 0-1 the source WACN ID b3-b0 and System ID, 2-3 the function, 4-6 the argument (the
         *  source's Source ID).
         * @param function Extended function.
         * @returns size_t Number aired.
         */
        size_t airedAtB(uint32_t function) const
        {
            size_t count = 0U;
            for (const AirFrame& ext : hostB1.airedAMBT(p25::defines::TSBKO::IOSP_EXT_FNCT)) {
                const std::vector<uint8_t>& d = ext.pduData;
                const uint32_t netId = ((uint32_t)ext.pduHeader.getAMBTField8() << 12) |
                    ((uint32_t)ext.pduHeader.getAMBTField9() << 4) | (d[0U] >> 4);
                const uint32_t sysId = ((uint32_t)(d[0U] & 0x0FU) << 8) | d[1U];
                if (ext.pduHeader.getLLId() == HOME_UNIT_B && ((((uint32_t)d[2U] << 8) | d[3U]) == function) &&
                    get24(d, 4U) == OWN_A && netId == WACN && sysId == SYS_A) {
                    count++;
                }
            }

            return count;
        }

        LoopbackFNE fneA;                           //!< System A's FNE (requester's home and serving system).
        LoopbackFNE fneB;                           //!< System B's FNE (target's home and serving system).
        LoopbackHost hostA1;                        //!< System A control channel host.
        LoopbackHost hostB1;                        //!< System B control channel host.
        LoopbackPeerNetwork* linkB;                 //!< FNE B's upstream link to FNE A (owned by fneB).
        LoopbackFabric fabric;                      //!< Frame mover.
    };
} // namespace

TEST_CASE("P25 roaming loopback: system B refuses system A's radio inhibit and uninhibit of its unit unless it lists A",
    "[p25][roaming][roamloop][sd][inhibit]")
{
    using namespace p25::defines;

    const std::pair<uint8_t, uint32_t> functions[] = {
        { SuppDataFunction::RADIO_INHIBIT, ExtendedFunctions::INHIBIT },
        { SuppDataFunction::RADIO_UNINHIBIT, ExtendedFunctions::UNINHIBIT }
    };

    for (const auto& function : functions) {
        {
            // default: B answers SDE_CALLED_NOT_AUTH ($17), which reaches host A1; nothing is aired at B
            TwoSystems world(false);
            world.requestFromA(function.first, 0x51U);
            const std::vector<uint8_t> results = world.resultsAtA();
            REQUIRE(results.size() == 1U);
            CHECK(results[0U] == 0x17U);
            CHECK(world.airedAtB(function.second) == 0U);
            CHECK(world.hostB1.aired(TSBKO::IOSP_EXT_FNCT).empty());
        }

        {
            // positive control, differing only in B's list: the request is aired to the target at B and no answer has
            //  come back yet (the unit has not acknowledged)
            TwoSystems world(true);
            world.requestFromA(function.first, 0x52U);
            CHECK(world.resultsAtA().empty());
            CHECK(world.airedAtB(function.second) >= 1U);
        }
    }
}

TEST_CASE("P25 roaming loopback: system A's other unit functions reach system B's unit without B's inhibit list",
    "[p25][roaming][roamloop][sd][inhibit]")
{
    using namespace p25::defines;

    // a radio check of the same shape is delivered on air at B by default
    TwoSystems world(false);
    world.requestFromA(SuppDataFunction::RADIO_CHECK, 0x53U);
    CHECK(world.resultsAtA().empty());
    CHECK(world.airedAtB(ExtendedFunctions::CHECK) >= 1U);
}
