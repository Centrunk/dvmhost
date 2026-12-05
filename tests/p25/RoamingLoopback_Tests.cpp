// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
#include "p25/RoamingLoopback.h"
#include "common/edac/CRC.h"
#include "common/p25/data/DataBlock.h"
#include "fne/network/callhandler/TagP25Data.h"
#include "common/network/roaming/P25Roaming.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

using namespace roamloop;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;                                                 // system A's WACN (and B's unless given)
    const uint32_t WACN_X = 0xA4321U;                                               // system B's WACN in a world of two WACNs
    const uint32_t SYS_A = 0x13BU;                                                  // serving system of the roamer
    const uint32_t SYS_B = 0x911U;                                                  // home system of the roamer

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

    const uint32_t ROAMER = 0x001234U;                                              // homed in B, roams to A
    const uint32_t HOME_UNIT_B = 0x002001U;                                         // homed in B, stays in B
    const uint32_t OWN_A = 0x003001U;                                               // homed in A, stays in A
    const uint32_t ABSENT_UNIT_B = 0x002002U;                                       // homed in B, registered nowhere
    const uint32_t GROUP_B = 0x0FA1U;                                               // group homed in B
    const uint32_t WGID_A = 600U;                                                   // talkgroup serving GROUP_B at A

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
     * @brief Checks the identities of an aired extended format two block OSP (ACK_RSP_FNE, CALL_ALRT, MSG_UPDT,
     *  STS_UPDT, STS_Q): header target address and source WACN ID b19-b4; data octets 0-1 source WACN ID b3-b0 and
     *  System ID, 2-4 Source ID, 10-12 Source Address, 13-16 target WACN ID and System ID, 17-19 Target ID.
     * @param air_ Aired frame.
     * @param targetAddress Expected Target Address.
     * @param srcSysId Expected source System ID.
     * @param srcUnitId Expected Source ID.
     * @param srcAddress Expected Source Address (0 for "No unit").
     * @param dstSysId Expected target System ID.
     * @param dstUnitId Expected Target ID.
     * @param srcNetId Expected source WACN ID.
     * @param dstNetId Expected target WACN ID.
     */
    void checkExtendedOSP(const AirFrame& air_, uint32_t targetAddress, uint32_t srcSysId, uint32_t srcUnitId, uint32_t srcAddress,
        uint32_t dstSysId, uint32_t dstUnitId, uint32_t srcNetId = WACN, uint32_t dstNetId = WACN)
    {
        const std::vector<uint8_t>& d = air_.pduData;
        REQUIRE(d.size() >= 20U);
        CHECK(air_.pduHeader.getOutbound());
        CHECK(air_.pduHeader.getBlocksToFollow() == 2U);
        CHECK(air_.pduHeader.getLLId() == targetAddress);
        CHECK(((uint32_t)air_.pduHeader.getAMBTField8() << 12 | (uint32_t)air_.pduHeader.getAMBTField9() << 4 | (d[0U] >> 4)) == srcNetId);
        CHECK((((uint32_t)(d[0U] & 0x0FU) << 8) | d[1U]) == srcSysId);
        CHECK(get24(d, 2U) == srcUnitId);
        CHECK(get24(d, 10U) == srcAddress);
        CHECK((get24(d, 13U) >> 4) == dstNetId);
        CHECK((get24(d, 14U) & 0xFFFU) == dstSysId);
        CHECK(get24(d, 17U) == dstUnitId);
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
     * @param unitId Source address.
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitDeregRequest(uint32_t netId, uint32_t sysId, uint32_t unitId, uint8_t* raw)
    {
        unitRegRequest(netId, sysId, unitId, raw);
        raw[0U] = 0x80U | p25::defines::TSBKO::ISP_U_DEREG_REQ;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded abbreviated UU_VCH_REQ ISP trunking block (TIA-102.AABC-D 6.1.21).
     * @param srcId Source address.
     * @param dstId Target address.
     * @param[out] raw Trunking block (12 bytes).
     */
    void uuVchRequest(uint32_t srcId, uint32_t dstId, uint8_t* raw)
    {
        ::memset(raw, 0x00U, p25::defines::P25_TSBK_LENGTH_BYTES);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_VCH;
        raw[1U] = p25::defines::MFG_STANDARD;
        raw[2U] = 0x04U;                                                            // service options: priority 4
        raw[4U] = (dstId >> 16) & 0xFFU;
        raw[5U] = (dstId >> 8) & 0xFFU;
        raw[6U] = dstId & 0xFFU;
        raw[7U] = (srcId >> 16) & 0xFFU;
        raw[8U] = (srcId >> 8) & 0xFFU;
        raw[9U] = srcId & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded abbreviated UU_ANS_RSP ISP trunking block (TIA-102.AABC-D 6.1.22).
     * @param responderId Answering unit (source address).
     * @param callerId Calling unit (target address), or 0 for the unit it was asked to answer.
     * @param response Answer response.
     * @param[out] raw Trunking block (12 bytes).
     */
    void uuAnswerResponse(uint32_t responderId, uint32_t callerId, uint8_t response, uint8_t* raw)
    {
        uuVchRequest(responderId, callerId, raw);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_UU_ANS;
        raw[3U] = response;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded CAN_SRV_REQ ISP trunking block: octet 2 the AIV flag and the service
     *  type, octet 3 the reason, octets 4 - 6 the additional information, octets 7 - 9 the source address.
     * @param srcId Cancelling unit (source address).
     * @param service Opcode of the service cancelled.
     * @param targetId Additional information (the other unit of a unit-to-unit service).
     * @param[out] raw Trunking block (12 bytes).
     */
    void cancelServiceRequest(uint32_t srcId, uint8_t service, uint32_t targetId, uint8_t* raw)
    {
        uuVchRequest(srcId, targetId, raw);
        raw[0U] = 0x80U | p25::defines::TSBKO::ISP_CAN_SRV_REQ;
        raw[2U] = 0x80U | (service & 0x3FU);                                       // AIV set, service type
        raw[3U] = 0x00U;                                                            // reason
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an extended unit-addressed request AMBT naming the target by its full identity
     *  (TIA-102.AABC-D 6.2.8, 6.2.9).
     * @param opcode AMBT opcode.
     * @param srcId Source address.
     * @param netId Target WACN ID.
     * @param sysId Target System ID.
     * @param unitId Target Unit ID.
     * @param response Answer response (UU_ANS_RSP only).
     * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
     */
    std::unique_ptr<p25::lc::AMBT> extendedUnitRequest(uint8_t opcode, uint32_t srcId, uint32_t netId, uint32_t sysId,
        uint32_t unitId, uint8_t response = 0U)
    {
        // header 3-5 source address, 8 service options, 9 reserved (request) or answer response; data 0 reserved,
        //  1-3 (b7-b4) WACN ID, 3 (b3-b0)-4 System ID, 5-7 Unit ID
        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::AMBT);
        header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
        header.setMFId(p25::defines::MFG_STANDARD);
        header.setOutbound(false);
        header.setLLId(srcId);
        header.setBlocksToFollow(1U);
        header.setAMBTOpcode(opcode);
        header.setAMBTField8(0x04U);
        header.setAMBTField9(response);

        uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[1U] = (netId >> 12) & 0xFFU;
        raw[2U] = (netId >> 4) & 0xFFU;
        raw[3U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[4U] = sysId & 0xFFU;
        raw[5U] = (unitId >> 16) & 0xFFU;
        raw[6U] = (unitId >> 8) & 0xFFU;
        raw[7U] = unitId & 0xFFU;

        p25::data::DataBlock blocks[1U];
        blocks[0U].setFormat(header);
        blocks[0U].setData(raw);
        return p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    }

    /**
     * @brief Builds an independently encoded abbreviated unit-addressed supplementary data ISP trunking block
     *  (CALL_ALRT_REQ, MSG_UPDT_REQ, STS_UPDT_REQ; TIA-102.AABC-D 6.1).
     * @param opcode Trunking block opcode.
     * @param srcId Source address.
     * @param dstId Target address.
     * @param value Octets 2 - 3 (message or status value).
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitSdRequest(uint8_t opcode, uint32_t srcId, uint32_t dstId, uint16_t value, uint8_t* raw)
    {
        uuVchRequest(srcId, dstId, raw);
        raw[0U] = 0x80U | opcode;
        raw[2U] = (value >> 8) & 0xFFU;
        raw[3U] = value & 0xFFU;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an independently encoded ACK_RSP_U ISP trunking block a unit answers a delivery with
     *  (TIA-102.AABC-D 6.1.1).
     * @param senderId Acknowledging unit (source address).
     * @param targetId Unit acknowledged (target address).
     * @param service Opcode of the service acknowledged.
     * @param[out] raw Trunking block (12 bytes).
     */
    void unitAck(uint32_t senderId, uint32_t targetId, uint8_t service, uint8_t* raw)
    {
        uuVchRequest(senderId, targetId, raw);
        raw[0U] = 0x80U | p25::defines::TSBKO::IOSP_ACK_RSP;
        raw[2U] = 0x80U | (service & 0x3FU);                                       // AIV set, service type
        raw[3U] = 0x00U;
        edac::CRC::addCCITT162(raw, p25::defines::P25_TSBK_LENGTH_BYTES);
    }

    /**
     * @brief Builds an extended CALL_ALRT_REQ AMBT naming the target by its full identity (TIA-102.AABC-D 6.2.3):
     *  header octets 8 - 9 the WACN ID b19 - b4, data octet 0 the WACN ID b3 - b0 and the System ID b11 - b8, data
     *  octet 1 the System ID b7 - b0, data octets 2 - 4 the Target ID.
     * @param srcId Source address.
     * @param netId Target WACN ID.
     * @param sysId Target System ID.
     * @param unitId Target Unit ID.
     * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
     */
    std::unique_ptr<p25::lc::AMBT> extendedCallAlert(uint32_t srcId, uint32_t netId, uint32_t sysId, uint32_t unitId)
    {
        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::AMBT);
        header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
        header.setMFId(p25::defines::MFG_STANDARD);
        header.setOutbound(false);
        header.setLLId(srcId);
        header.setBlocksToFollow(1U);
        header.setAMBTOpcode(p25::defines::TSBKO::IOSP_CALL_ALRT);
        header.setAMBTField8((netId >> 12) & 0xFFU);
        header.setAMBTField9((netId >> 4) & 0xFFU);

        uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[1U] = sysId & 0xFFU;
        raw[2U] = (unitId >> 16) & 0xFFU;
        raw[3U] = (unitId >> 8) & 0xFFU;
        raw[4U] = unitId & 0xFFU;

        p25::data::DataBlock blocks[1U];
        blocks[0U].setFormat(header);
        blocks[0U].setData(raw);
        return p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    }

    /**
     * @brief Builds an extended GRP_AFF_REQ AMBT naming the group by its home identity (TIA-102.AABC-D 6.2.5):
     *  header octets 8 - 9 the WACN ID b19 - b4, data octet 0 the WACN ID b3 - b0 and the System ID b11 - b8, data
     *  octet 1 the System ID b7 - b0, data octets 2 - 3 the Group ID.
     * @param srcId Source address.
     * @param netId Group home WACN ID.
     * @param sysId Group home System ID.
     * @param groupId Group ID.
     * @returns std::unique_ptr<p25::lc::AMBT> Decoded AMBT.
     */
    std::unique_ptr<p25::lc::AMBT> extendedGroupAff(uint32_t srcId, uint32_t netId, uint32_t sysId, uint32_t groupId)
    {
        p25::data::DataHeader header;
        header.setFormat(p25::defines::PDUFormatType::AMBT);
        header.setSAP(p25::defines::PDUSAP::TRUNK_CTRL);
        header.setMFId(p25::defines::MFG_STANDARD);
        header.setOutbound(false);
        header.setLLId(srcId);
        header.setBlocksToFollow(1U);
        header.setAMBTOpcode(p25::defines::TSBKO::IOSP_GRP_AFF);
        header.setAMBTField8((netId >> 12) & 0xFFU);
        header.setAMBTField9((netId >> 4) & 0xFFU);

        uint8_t raw[p25::defines::P25_PDU_UNCONFIRMED_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = (uint8_t)(((netId & 0x0FU) << 4) | ((sysId >> 8) & 0x0FU));
        raw[1U] = sysId & 0xFFU;
        raw[2U] = (groupId >> 8) & 0xFFU;
        raw[3U] = groupId & 0xFFU;

        p25::data::DataBlock blocks[1U];
        blocks[0U].setFormat(header);
        blocks[0U].setData(raw);
        return p25::lc::tsbk::TSBKFactory::createAMBT(header, blocks);
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Two P25 systems, on one WACN or on two, each with its own real FNE and a real control channel host, the
     *  home system's FNE linked upstream to the serving system's FNE as a neighbour, the way a deployment joins them.
     */
    class TwoSystems {
    public:
        /**
         * @brief Initializes a new instance of the TwoSystems class and logs every endpoint in.
         * @param login Flag indicating every endpoint logs in during construction.
         * @param netIdB WACN ID of system B (system A's WACN unless the world spans two WACNs).
         */
        explicit TwoSystems(bool login = true, uint32_t netIdB = WACN) :
            netB(netIdB),
            fneA("FNE-A", FNE_A_ID, FNE_A_PORT, WACN, SYS_A),
            fneB("FNE-B", FNE_B_ID, FNE_B_PORT, netIdB, SYS_B),
            hostA1("HOST-A1", HOST_A1_ID, HOST_A1_PORT, FNE_A_PORT, p25::SiteData(WACN, SYS_A, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            hostB1("HOST-B1", HOST_B1_ID, HOST_B1_PORT, FNE_B_PORT, p25::SiteData(netIdB, SYS_B, 1U, 1U, 1U, 1U, 1U, 0x00U, 0)),
            linkB(new LoopbackPeerNetwork(FNE_A_PORT, LINK_B_ID)),
            fabric()
        {
            REQUIRE(fneA.configLoaded);
            REQUIRE(fneB.configLoaded);

            // FNE B's upstream link to FNE A offers system B's identity with unit call control and names FNE B as its
            //  master, as HostFNE::createPeerNetworks() sets it up
            linkB->setMetadata("FNE-B", 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 1U, netB, SYS_B, 1U, 1U);
            linkB->setLookups(&fneB.radios, &fneB.talkgroups);
            linkB->setPeerLookups(&fneB.peers);
            linkB->setMasterPeerId(FNE_B_ID);
            linkB->setP25RoamingIdentity(netB, SYS_B, 0U);
            linkB->setP25RoamingUnitCall(true);
            fneB.upstream.push_back(linkB);
            FNETestHooks::attachUpstreamPeer(fneB.traffic, LINK_B_ID, linkB);

            fabric.addFNE(&fneA);
            fabric.addFNE(&fneB);
            fabric.addHost(&hostA1);
            fabric.addHost(&hostB1);
            fabric.addLink(linkB, LINK_B_PORT);

            hostA1.network->setMetadata("HOST-A1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, WACN, SYS_A, 1U, 1U);
            hostB1.network->setMetadata("HOST-B1", 0U, 0U, 0.0F, 0.0F, 1U, 1U, 0U, 0.0F, 0.0F, 0, "", 1U, netB, SYS_B, 1U, 1U);
            hostA1.configureRoamingControl();
            hostB1.configureRoamingControl();

            // the home FNE knows its own units (RID ACL); both units are homed in system B
            fneB.radios.addEntry(ROAMER, true, "roamer");
            fneB.radios.addEntry(HOME_UNIT_B, true, "home unit");
            fneA.radios.addEntry(OWN_A, true, "own unit of A");
            fneB.radios.addEntry(ABSENT_UNIT_B, true, "absent unit");

            // group $0FA1 is homed in B, which lets system A register it; A serves it on talkgroup 600
            fneB.talkgroups.addEntry(GROUP_B, 0U, true);
            REQUIRE(fneB.loadRoamingConfig("p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"
                "    talkgroups:\n      - 4001\n"));
            yaml::Node map;
            char mapText[64];
            ::snprintf(mapText, sizeof(mapText), "roamingGroupMap:\n  - %05X.911.0FA1=600\n", netB);
            REQUIRE(yaml::Parse(map, std::string(mapText)));
            REQUIRE(HostTestHooks::p25SetRoamingGroupMap(*hostA1.control, map["roamingGroupMap"], true));

            if (login) {
                loginAll();
            }
        }

        /**
         * @brief Runs the real login exchange of every endpoint.
         */
        void loginAll()
        {
            linkB->startLogin();
            REQUIRE(fabric.pump());
            hostA1.network->startLogin();
            hostB1.network->startLogin();
            REQUIRE(fabric.pump());
        }

        /**
         * @brief Registers the roamer at host A1 and returns the WUID it was accepted under.
         * @returns uint32_t WUID from the U_REG_RSP, or 0 if not accepted.
         */
        uint32_t registerRoamerAtA()
        {
            uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
            unitRegRequest(netB, SYS_B, ROAMER, raw);
            REQUIRE(hostA1.rf(raw));
            REQUIRE(fabric.pump());
            hostA1.drainAir();

            // an SU of another WACN is answered in the extended format (TIA-102.AABC-E 6.2.21.2): header octets 8 - 9
            //  its WACN ID b19 - b4, data octets 0 - 1 its WACN ID b3 - b0 and System ID, 2 - 4 its Unit ID, octet 5 the
            //  RV, header Source Address its WUID
            if (netB != WACN) {
                CHECK(hostA1.aired(p25::defines::TSBKO::IOSP_U_REG).empty());
                const std::vector<AirFrame> ext = hostA1.airedAMBT(p25::defines::TSBKO::IOSP_U_REG);
                if (ext.empty() || ext.back().pduData.size() < 6U ||
                    (ext.back().pduData[5U] & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                    return 0U;
                }

                const AirFrame& air_ = ext.back();
                CHECK(air_.pduHeader.getBlocksToFollow() == 1U);
                CHECK((((uint32_t)air_.pduHeader.getAMBTField8() << 12) | ((uint32_t)air_.pduHeader.getAMBTField9() << 4) |
                    (air_.pduData[0U] >> 4)) == netB);
                CHECK((((uint32_t)(air_.pduData[0U] & 0x0FU) << 8) | air_.pduData[1U]) == SYS_B);
                CHECK(get24(air_.pduData, 2U) == ROAMER);
                return air_.pduHeader.getLLId();
            }

            const std::vector<std::vector<uint8_t>> rsp = hostA1.aired(p25::defines::TSBKO::IOSP_U_REG);
            if (rsp.empty() || ((rsp.back()[2U] >> 4) & 0x03U) != p25::defines::ResponseCode::ACCEPT) {
                return 0U;
            }

            return get24(rsp.back(), 7U);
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
            unitRegRequest((&host == &hostB1) ? netB : WACN, sysId, unitId, raw);
            REQUIRE(host.rf(raw));
            REQUIRE(fabric.pump());
            host.drainAir();
            const std::vector<std::vector<uint8_t>> rsp = host.aired(p25::defines::TSBKO::IOSP_U_REG);
            return !rsp.empty() && ((rsp.back()[2U] >> 4) & 0x03U) == p25::defines::ResponseCode::ACCEPT;
        }

        /**
         * @brief Registers a home unit at host B1 (an own unit of system B registering locally).
         * @param unitId Unit ID.
         * @returns bool True if accepted on air.
         */
        bool registerHomeUnitAtB(uint32_t unitId) { return registerOwnUnit(hostB1, SYS_B, unitId); }

        /**
         * @brief Lists the P25 network messages carrying a legacy unit-to-unit trunking block that any endpoint wrote
         *  since the trace was last cleared: a voice channel request or grant, an answer request or response, a cancel
         *  service request, or an acknowledge, queue or deny response (message octets 0 - 3 the tag, octet 4 the LCO,
         *  octet 22 the DUID).
         * @returns std::vector<std::string> One entry per message, naming the LCO and the sending and receiving ports.
         */
        std::vector<std::string> legacyUnitBlocks() const
        {
            using namespace p25::defines;

            const size_t offset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
            std::vector<std::string> blocks;
            for (const LoopbackFabric::Trace& datagram : fabric.trace) {
                if (datagram.data.size() < offset + 24U) {
                    continue;
                }

                const uint8_t* message = datagram.data.data() + offset;
                if (::memcmp(message, TAG_P25_DATA, 4U) != 0 || message[22U] != DUID::TSDU) {
                    continue;
                }

                switch (message[4U]) {
                case TSBKO::IOSP_UU_VCH:
                case TSBKO::IOSP_UU_ANS:
                case TSBKO::ISP_CAN_SRV_REQ:
                case TSBKO::IOSP_ACK_RSP:
                case TSBKO::OSP_QUE_RSP:
                case TSBKO::OSP_DENY_RSP:
                    blocks.push_back("LCO " + std::to_string(message[4U]) + " from port " + std::to_string(datagram.from) +
                        " to port " + std::to_string(datagram.to));
                    break;
                default:
                    break;
                }
            }

            return blocks;
        }

        uint32_t netB;                              //!< WACN ID of system B.
        LoopbackFNE fneA;                           //!< System A's FNE (serving system of the roamer).
        LoopbackFNE fneB;                           //!< System B's FNE (home system of the roamer).
        LoopbackHost hostA1;                        //!< System A control channel host.
        LoopbackHost hostB1;                        //!< System B control channel host.
        LoopbackPeerNetwork* linkB;                 //!< FNE B's upstream link to FNE A (owned by fneB).
        LoopbackFabric fabric;                      //!< Frame mover.
    };
} // namespace

TEST_CASE("P25 roaming loopback: real hosts and FNEs log in and negotiate roaming", "[p25][roaming][roamloop][login]")
{
    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);

    CHECK(world.hostA1.network->getStatus() == network::NET_STAT_RUNNING);
    CHECK(world.hostB1.network->getStatus() == network::NET_STAT_RUNNING);
    CHECK(world.linkB->getStatus() == network::NET_STAT_RUNNING);

    // each host learned its FNE's identity from the 7-octet ACK and negotiated roaming with unit call control
    CHECK(world.hostA1.network->isP25RoamingActive());
    CHECK(world.hostA1.network->getMasterP25NetId() == WACN);
    CHECK(world.hostA1.network->getMasterP25SysId() == SYS_A);
    CHECK(world.hostA1.network->isMasterP25UnitCall());
    CHECK(world.hostB1.network->isP25RoamingActive());
    CHECK(world.hostB1.network->getMasterP25NetId() == netB);
    CHECK(world.hostB1.network->getMasterP25SysId() == SYS_B);

    // FNE B's upstream link negotiated roaming with FNE A, and each FNE's roaming service holds the other system's link
    CHECK(world.linkB->isP25RoamingActive());
    CHECK(world.linkB->getMasterP25SysId() == SYS_A);
    network::P25RoamingLink toB;
    REQUIRE(world.fneA.traffic.roaming()->systemLink(netB, SYS_B, toB));
    CHECK(toB.peerId == LINK_B_ID);
    CHECK_FALSE(toB.upstream);
    network::P25RoamingLink toA;
    REQUIRE(world.fneB.traffic.roaming()->systemLink(WACN, SYS_A, toA));
    CHECK(toA.peerId == LINK_B_ID);
    CHECK(toA.upstream);

    std::shared_ptr<network::FNEPeerConnection> host = FNETestHooks::retainPeer(world.fneA.traffic, HOST_A1_ID);
    REQUIRE(host != nullptr);
    CHECK(host->p25RoamingCapable());
}

TEST_CASE("P25 roaming loopback: a roamer registers at a serving site through its home and deregisters", "[p25][roaming][roamloop][registration]")
{
    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    const SUID roamer = { netB, SYS_B, ROAMER };

    const uint32_t wuid = world.registerRoamerAtA();
    CHECK(wuid == WUID_START);

    // ACK_RSP_FNE went out before the home's answer
    CHECK_FALSE(world.hostA1.aired(p25::defines::TSBKO::IOSP_ACK_RSP).empty());

    // the home FNE holds the location record, the serving FNE the served record
    network::P25RoamingService::HomeRecord home;
    REQUIRE(world.fneB.traffic.roaming()->homeRecord(roamer, home));
    network::P25RoamingService::ServingRecord serving;
    REQUIRE(world.fneA.traffic.roaming()->servingRecord(roamer, serving));
    CHECK(serving.link.peerId == HOST_A1_ID);
    CHECK_FALSE(serving.link.upstream);

    // the roamer deregisters at A (U_DE_REG_REQ carries the SUID, TIA-102.AABC-D 6.1.17): both records are cleared
    world.hostA1.clearAir();
    uint8_t raw[p25::defines::P25_TSBK_LENGTH_BYTES];
    unitDeregRequest(netB, SYS_B, ROAMER, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();
    CHECK_FALSE(world.hostA1.aired(p25::defines::TSBKO::OSP_U_DEREG_ACK).empty());
    CHECK_FALSE(world.fneA.traffic.roaming()->servingRecord(roamer, serving));
    CHECK_FALSE(world.fneB.traffic.roaming()->homeRecord(roamer, home));
}

TEST_CASE("P25 roaming loopback: a roamer calls a unit of its home system across the two FNEs", "[p25][roaming][roamloop][u2u]")
{
    using namespace p25::defines;

    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerHomeUnitAtB(HOME_UNIT_B));
    world.hostA1.clearAir();
    world.hostB1.clearAir();

    // the roamer asks for a call to the home unit by its full identity (it has no address at the serving site)
    world.hostA1.select();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
        extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, netB, SYS_B, HOME_UNIT_B)));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();
    world.hostB1.drainAir();

    CHECK_FALSE(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
    CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());

    // the called serving host asks the home unit to answer, naming the caller by its own address in system B
    const std::vector<std::vector<uint8_t>> ansReq = world.hostB1.aired(TSBKO::IOSP_UU_ANS);
    REQUIRE_FALSE(ansReq.empty());
    CHECK(get24(ansReq.back(), 4U) == HOME_UNIT_B);
    CHECK(get24(ansReq.back(), 7U) == ROAMER);

    // the home unit proceeds: both ends grant
    world.hostA1.clearAir();
    world.hostB1.clearAir();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uuAnswerResponse(HOME_UNIT_B, ROAMER, ResponseCode::ANS_PROCEED, raw);
    REQUIRE(world.hostB1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();
    world.hostB1.drainAir();
    CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    CHECK(world.hostB1.aired(TSBKO::OSP_DENY_RSP).empty());

    // the calling serving site grants with the extended form: the roamer is the source (its WUID as the address,
    //  its home identity expanded) and talks first
    const std::vector<AirFrame> gA = world.hostA1.airedAMBT(TSBKO::IOSP_UU_VCH);
    REQUIRE(gA.size() == 1U);
    CHECK(gA[0U].pduHeader.getLLId() == wuid);
    CHECK(gA[0U].pduData[0U] == ((netB >> 12) & 0xFFU));                                // source WACN ID
    CHECK(gA[0U].pduData[1U] == ((netB >> 4) & 0xFFU));
    CHECK(gA[0U].pduData[2U] == (uint8_t)(((netB & 0x0FU) << 4) | ((SYS_B >> 8) & 0x0FU)));    // source System ID $911
    CHECK(gA[0U].pduData[3U] == 0x11U);
    CHECK(get24(gA[0U].pduData, 4U) == ROAMER);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));

    // the called serving site grants with the abbreviated form: target the home unit, source the roamer by its address
    //  in system B
    const std::vector<std::vector<uint8_t>> gB = world.hostB1.aired(TSBKO::IOSP_UU_VCH);
    REQUIRE_FALSE(gB.empty());
    CHECK(get24(gB.back(), 4U) == HOME_UNIT_B);
    CHECK(get24(gB.back(), 7U) == ROAMER);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, ROAMER, HOME_UNIT_B));

    CHECK(world.fneA.traffic.roamingCall()->connectedCount() == 1U);
    CHECK(world.fneB.traffic.roamingCall()->connectedCount() == 1U);

    SECTION("Caller_Releases") {
        // the roamer's voice channel ends at A, where the grant is held under the roamer's WUID (the called unit has no
        //  address there); the release callback runs before the grant is removed
        world.hostA1.select();
        HostTestHooks::p25UnitCallGrantReleased(*world.hostA1.control, wuid);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostA1.control, wuid));
        REQUIRE(world.fabric.pump());
    }

    SECTION("Callee_Releases") {
        // the home unit's voice channel ends at B, where the grant is held under the home unit (the listener)
        world.hostB1.select();
        HostTestHooks::p25UnitCallGrantReleased(*world.hostB1.control, HOME_UNIT_B);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostB1.control, HOME_UNIT_B));
        REQUIRE(world.fabric.pump());
    }

    // the release crosses both FNEs: every record and both grants are gone
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, ROAMER, HOME_UNIT_B));
    CHECK(world.fneA.traffic.roamingCall()->callCount() == 0U);
    CHECK(world.fneB.traffic.roamingCall()->callCount() == 0U);
}

TEST_CASE("P25 roaming loopback: a unit of one system calls a unit of the other system", "[p25][roaming][roamloop][u2u]")
{
    using namespace p25::defines;

    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    REQUIRE(world.registerOwnUnit(world.hostA1, SYS_A, OWN_A));
    REQUIRE(world.registerHomeUnitAtB(HOME_UNIT_B));
    world.hostA1.clearAir();
    world.hostB1.clearAir();

    // the home unit of B asks for a call to the own unit of A by its full identity
    world.hostB1.select();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostB1.control,
        extendedUnitRequest(TSBKO::IOSP_UU_VCH, HOME_UNIT_B, WACN, SYS_A, OWN_A)));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();
    world.hostB1.drainAir();
    CHECK_FALSE(world.hostB1.aired(TSBKO::IOSP_ACK_RSP).empty());
    CHECK(world.hostB1.aired(TSBKO::OSP_DENY_RSP).empty());

    // the caller has no address at A: the extended answer request names it by its identity
    const std::vector<AirFrame> ansReq = world.hostA1.airedAMBT(TSBKO::IOSP_UU_ANS);
    REQUIRE(ansReq.size() == 1U);
    CHECK(ansReq[0U].pduHeader.getLLId() == OWN_A);
    CHECK(ansReq[0U].pduData[1U] == ((netB >> 12) & 0xFFU));                            // calling WACN ID
    CHECK(ansReq[0U].pduData[2U] == ((netB >> 4) & 0xFFU));
    CHECK(ansReq[0U].pduData[3U] == (uint8_t)(((netB & 0x0FU) << 4) | ((SYS_B >> 8) & 0x0FU)));    // calling System ID $911
    CHECK(ansReq[0U].pduData[4U] == 0x11U);
    CHECK(get24(ansReq[0U].pduData, 5U) == HOME_UNIT_B);

    // the own unit of A proceeds, naming the caller it was asked to answer by address 0
    world.hostA1.clearAir();
    world.hostB1.clearAir();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    uuAnswerResponse(OWN_A, 0U, ResponseCode::ANS_PROCEED, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();
    world.hostB1.drainAir();
    CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    CHECK(world.hostB1.aired(TSBKO::OSP_DENY_RSP).empty());

    // the called serving site names the caller by its identity with source address 0; the calling serving site names
    //  the caller by its address
    const std::vector<AirFrame> gA = world.hostA1.airedAMBT(TSBKO::IOSP_UU_VCH);
    REQUIRE(gA.size() == 1U);
    CHECK(gA[0U].pduHeader.getLLId() == 0U);
    CHECK(gA[0U].pduData[0U] == ((netB >> 12) & 0xFFU));                                // source WACN ID
    CHECK(gA[0U].pduData[1U] == ((netB >> 4) & 0xFFU));
    CHECK(gA[0U].pduData[2U] == (uint8_t)(((netB & 0x0FU) << 4) | ((SYS_B >> 8) & 0x0FU)));    // source System ID $911
    CHECK(gA[0U].pduData[3U] == 0x11U);
    CHECK(get24(gA[0U].pduData, 4U) == HOME_UNIT_B);
    CHECK(get24(gA[0U].pduData, 7U) == OWN_A);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, 0U, OWN_A));

    const std::vector<AirFrame> gB = world.hostB1.airedAMBT(TSBKO::IOSP_UU_VCH);
    REQUIRE(gB.size() == 1U);
    CHECK(gB[0U].pduHeader.getLLId() == HOME_UNIT_B);
    CHECK(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, HOME_UNIT_B, 0U));
    CHECK(world.fneA.traffic.roamingCall()->connectedCount() == 1U);
    CHECK(world.fneB.traffic.roamingCall()->connectedCount() == 1U);

    // the called unit's voice channel ends: the call is released end to end
    world.hostA1.select();
    HostTestHooks::p25UnitCallGrantReleased(*world.hostA1.control, OWN_A);
    REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostA1.control, OWN_A));
    REQUIRE(world.fabric.pump());
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    CHECK_FALSE(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, HOME_UNIT_B, 0U));
    CHECK(world.fneA.traffic.roamingCall()->callCount() == 0U);
    CHECK(world.fneB.traffic.roamingCall()->callCount() == 0U);
}

TEST_CASE("P25 roaming loopback: supplementary data crosses both systems and is answered on air", "[p25][roaming][roamloop][sd]")
{
    using namespace p25::defines;

    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerHomeUnitAtB(HOME_UNIT_B));
    REQUIRE(world.registerOwnUnit(world.hostA1, SYS_A, OWN_A));
    world.hostA1.clearAir();
    world.hostB1.clearAir();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    SECTION("Call_Alert_From_The_Roamer_To_A_Unit_At_Home") {
        // the roamer alerts the home unit by its full identity: pending at A, aired at B with the roamer named by its
        //  own address in system B
        world.hostA1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control, extendedCallAlert(wuid, netB, SYS_B, HOME_UNIT_B)));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        world.hostB1.drainAir();
        std::vector<std::vector<uint8_t>> ack = world.hostA1.aired(TSBKO::IOSP_ACK_RSP);
        REQUIRE_FALSE(ack.empty());
        // the pending acknowledgement names the roamer alone, by its home WACN ID, System ID and Target ID (AIV 1, EX 1)
        CHECK((ack.back()[2U] & 0xC0U) == 0xC0U);
        const uint32_t system = (get24(ack.back(), 3U) << 8) | ack.back()[6U];
        CHECK((system >> 12) == netB);
        CHECK((system & 0xFFFU) == SYS_B);
        CHECK(get24(ack.back(), 7U) == ROAMER);

        const std::vector<std::vector<uint8_t>> alert = world.hostB1.aired(TSBKO::IOSP_CALL_ALRT);
        REQUIRE_FALSE(alert.empty());
        CHECK(get24(alert.back(), 4U) == HOME_UNIT_B);
        CHECK(get24(alert.back(), 7U) == ROAMER);

        // the unit acknowledges at B: the roamer hears the acceptance at A in the extended ACK_RSP_FNE, which names
        //  the alerted unit by its full identity ("No unit" as its address at A)
        world.hostA1.clearAir();
        unitAck(HOME_UNIT_B, ROAMER, TSBKO::IOSP_CALL_ALRT, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        CHECK(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
        const std::vector<AirFrame> extAck = world.hostA1.airedAMBT(TSBKO::IOSP_ACK_RSP);
        REQUIRE_FALSE(extAck.empty());
        checkExtendedOSP(extAck.back(), wuid, SYS_B, HOME_UNIT_B, 0U, SYS_B, ROAMER, netB, netB);
        CHECK((extAck.back().pduData[9U] & 0x3FU) == TSBKO::IOSP_CALL_ALRT);
        CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    }

    SECTION("Short_Message_From_An_Own_Unit_To_The_Roamer_Through_Its_Home") {
        // both units are at A; the roamer's home (B) answers for it, so the request crosses to B and back
        unitSdRequest(TSBKO::IOSP_MSG_UPDT, OWN_A, wuid, 0x1234U, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        // the roamer is away from its home: the extended MSG_UPDT names both units by their full identities
        CHECK(world.hostA1.aired(TSBKO::IOSP_MSG_UPDT).empty());
        const std::vector<AirFrame> msg = world.hostA1.airedAMBT(TSBKO::IOSP_MSG_UPDT);
        REQUIRE_FALSE(msg.empty());
        checkExtendedOSP(msg.back(), wuid, SYS_A, OWN_A, OWN_A, SYS_B, ROAMER, WACN, netB);
        CHECK(msg.back().pduData[5U] == 0x12U);                                    // message
        CHECK(msg.back().pduData[6U] == 0x34U);

        world.hostA1.clearAir();
        unitAck(wuid, OWN_A, TSBKO::IOSP_MSG_UPDT, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        CHECK(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
        const std::vector<AirFrame> ack = world.hostA1.airedAMBT(TSBKO::IOSP_ACK_RSP);
        REQUIRE_FALSE(ack.empty());
        checkExtendedOSP(ack.back(), OWN_A, SYS_B, ROAMER, wuid, SYS_A, OWN_A, netB, WACN);
        CHECK((ack.back().pduData[9U] & 0x3FU) == TSBKO::IOSP_MSG_UPDT);
    }

    SECTION("Status_Update_From_The_Roamer_To_An_Own_Unit_Through_Its_Home") {
        unitSdRequest(TSBKO::IOSP_STS_UPDT, wuid, OWN_A, 0xA55AU, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        // the source's home is not the own unit's: the extended STS_UPDT names both units by their full identities
        CHECK(world.hostA1.aired(TSBKO::IOSP_STS_UPDT).empty());
        const std::vector<AirFrame> sts = world.hostA1.airedAMBT(TSBKO::IOSP_STS_UPDT);
        REQUIRE_FALSE(sts.empty());
        checkExtendedOSP(sts.back(), OWN_A, SYS_B, ROAMER, wuid, SYS_A, OWN_A, netB, WACN);
        CHECK(sts.back().pduData[5U] == 0xA5U);                                    // user status
        CHECK(sts.back().pduData[6U] == 0x5AU);                                    // unit status

        world.hostA1.clearAir();
        unitAck(OWN_A, wuid, TSBKO::IOSP_STS_UPDT, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        CHECK(world.hostA1.aired(TSBKO::IOSP_ACK_RSP).empty());
        const std::vector<AirFrame> ack = world.hostA1.airedAMBT(TSBKO::IOSP_ACK_RSP);
        REQUIRE_FALSE(ack.empty());
        checkExtendedOSP(ack.back(), wuid, SYS_A, OWN_A, OWN_A, SYS_B, ROAMER, WACN, netB);
        CHECK((ack.back().pduData[9U] & 0x3FU) == TSBKO::IOSP_STS_UPDT);
    }

    SECTION("Unacknowledged_Delivery_Times_Out_As_A_Deny") {
        world.hostA1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control, extendedCallAlert(wuid, netB, SYS_B, HOME_UNIT_B)));
        REQUIRE(world.fabric.pump());
        world.hostA1.clearAir();

        // the home unit never acknowledges: the delivery is repeated, then answered unsuccessful, and the roamer is
        //  denied with the target unavailable
        REQUIRE(world.fabric.advance(3000U));
        world.hostA1.drainAir();
        world.hostB1.drainAir();
        CHECK(world.hostB1.aired(TSBKO::IOSP_CALL_ALRT).size() >= 2U);
        const std::vector<std::vector<uint8_t>> deny = world.hostA1.aired(TSBKO::OSP_DENY_RSP);
        REQUIRE_FALSE(deny.empty());
        CHECK(deny.back()[3U] == ReasonCode::DENY_TGT_UNIT_UNAVAILABLE);
        CHECK(get24(deny.back(), 7U) == wuid);
    }

    // nothing is left pending anywhere once the answered transactions have lingered for repeats
    REQUIRE(world.fabric.advance(network::roaming::ROAM_SD_LINGER_MS + 200U));
    CHECK(HostTestHooks::p25SuppDataRequestCount(*world.hostA1.control) == 0U);
    CHECK(FNETestHooks::sdTransactionCount(*FNETestHooks::roamingSuppData(world.fneA.traffic)) == 0U);
    CHECK(FNETestHooks::sdTransactionCount(*FNETestHooks::roamingSuppData(world.fneB.traffic)) == 0U);
}

TEST_CASE("P25 roaming loopback: a roamer joins and talks on a group of its home system", "[p25][roaming][roamloop][group]")
{
    using namespace p25::defines;

    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    world.hostA1.clearAir();

    world.hostA1.select();
    REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control, extendedGroupAff(wuid, netB, SYS_B, GROUP_B)));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();

    // accepted once the group home registered system A: the extended response names the group by its home identity
    //  and assigns the mapped talkgroup
    const std::vector<AirFrame> rsp = world.hostA1.airedAMBT(TSBKO::IOSP_GRP_AFF);
    REQUIRE(rsp.size() == 1U);
    CHECK(rsp[0U].pduHeader.getLLId() == wuid);
    CHECK(rsp[0U].pduHeader.getAMBTField8() == ((netB >> 12) & 0xFFU));                 // group WACN ID
    CHECK(rsp[0U].pduHeader.getAMBTField9() == ((netB >> 4) & 0xFFU));
    CHECK(rsp[0U].pduData[0U] == (uint8_t)(((netB & 0x0FU) << 4) | ((SYS_B >> 8) & 0x0FU)));   // group System ID $911
    CHECK(rsp[0U].pduData[1U] == 0x11U);
    CHECK(((uint32_t)rsp[0U].pduData[2U] << 8 | rsp[0U].pduData[3U]) == GROUP_B);
    CHECK(((uint32_t)rsp[0U].pduData[6U] << 8 | rsp[0U].pduData[7U]) == WGID_A);
    CHECK((rsp[0U].pduData[8U] & 0x03U) == ResponseCode::ACCEPT);
    CHECK(HostTestHooks::p25IsGroupAff(*world.hostA1.control, wuid, WGID_A));
    world.hostA1.clearAir();

    const network::roaming::SGID sgid = { netB, SYS_B, GROUP_B };
    const network::roaming::SUID roamer = { netB, SYS_B, ROAMER };

    SECTION("Talk_Spurt_Granted_By_The_Group_Home") {
        // GRP_V_REQ on the mapped talkgroup goes to the group home through both FNEs and comes back as a grant
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        ::memset(raw, 0x00U, sizeof(raw));
        raw[0U] = 0x80U | TSBKO::IOSP_GRP_VCH;
        raw[1U] = MFG_STANDARD;
        raw[2U] = 0x04U;                                                           // service options: priority 4
        raw[5U] = (WGID_A >> 8) & 0xFFU;
        raw[6U] = WGID_A & 0xFFU;
        raw[7U] = (wuid >> 16) & 0xFFU;
        raw[8U] = (wuid >> 8) & 0xFFU;
        raw[9U] = wuid & 0xFFU;
        edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();

        CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
        const std::vector<std::vector<uint8_t>> grant = world.hostA1.aired(TSBKO::IOSP_GRP_VCH);
        REQUIRE_FALSE(grant.empty());
        CHECK(((uint32_t)grant.back()[5U] << 8 | grant.back()[6U]) == WGID_A);
        CHECK(get24(grant.back(), 7U) == wuid);
        CHECK(HostTestHooks::p25IsGranted(*world.hostA1.control, WGID_A));
    }

    // the group home's deny reason, written by the FNE's grant denial into header byte 13, is aired by the host as
    //  the closest deny code (BACA has no reason on the wire; TIA-102.AABC-D 6.1.9 deny reasons)
    struct Reason {
        uint8_t reason;                                                             //!< GroupPttDeny reason.
        uint8_t air;                                                                //!< Expected deny reason on air.
    };
    const Reason reasons[] = {
        { network::roaming::GroupPttDeny::UNSPECIFIED, ReasonCode::DENY_PTT_COLLIDE },
        { network::roaming::GroupPttDeny::BUSY, ReasonCode::DENY_PTT_COLLIDE },
        { network::roaming::GroupPttDeny::PROTECTION, ReasonCode::DENY_PROTECT_OPTION_NOT_VALID },
        { network::roaming::GroupPttDeny::NOT_ALLOWED, ReasonCode::DENY_TGT_GROUP_NOT_AUTH },
        { network::roaming::GroupPttDeny::NO_SEGMENT, ReasonCode::DENY_NO_NET_RSRC_AVAIL },
        { network::roaming::GroupPttDeny::PREEMPTED, ReasonCode::DENY_PTT_COLLIDE },
        { 0x7FU, ReasonCode::DENY_PTT_COLLIDE },                                     // undefined reason
    };
    for (const Reason& entry : reasons) {
        DYNAMIC_SECTION("Floor_Denied_Reason_" << (uint32_t)entry.reason) {
            world.fneA.traffic.p25TrafficHandler()->writeGroupFloorDenied(HOST_A1_ID, sgid, roamer, entry.reason);
            REQUIRE(world.fabric.pump());
            world.hostA1.drainAir();
            const std::vector<std::vector<uint8_t>> deny = world.hostA1.aired(TSBKO::OSP_DENY_RSP);
            REQUIRE_FALSE(deny.empty());
            CHECK(deny.back()[3U] == entry.air);
            CHECK(get24(deny.back(), 7U) == wuid);
            CHECK(((uint32_t)deny.back()[5U] << 8 | deny.back()[6U]) == WGID_A);
        }
    }
}

TEST_CASE("P25 roaming loopback: a unit call across the two FNEs is denied to the roamer with the called side's reason", "[p25][roaming][roamloop][u2u][deny]")
{
    using namespace p25::defines;

    TwoSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerHomeUnitAtB(HOME_UNIT_B));
    world.hostA1.clearAir();
    world.hostB1.clearAir();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    // the roamer calls a unit of its home system by its full identity
    const auto call = [&](uint32_t unitId) {
        world.hostA1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
            extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, WACN, SYS_B, unitId)));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        world.hostB1.drainAir();
    };

    // the roamer's deny names the reason in octet 3 and the roamer in octets 7 - 9
    const auto denied = [&](uint8_t reason) {
        world.hostA1.drainAir();
        const std::vector<std::vector<uint8_t>> deny = world.hostA1.aired(TSBKO::OSP_DENY_RSP);
        REQUIRE_FALSE(deny.empty());
        CHECK(deny.back()[3U] == reason);
        CHECK(get24(deny.back(), 7U) == wuid);
    };

    SECTION("Called_Unit_Not_Registered") {
        // the called home knows the unit but has no location for it (VCE_CALLED_SU_NOT_REG, BACA 6.5.2.3)
        call(ABSENT_UNIT_B);
        denied(ReasonCode::DENY_TGT_UNIT_NOT_REG_HOME);
        CHECK(world.hostB1.aired(TSBKO::IOSP_UU_ANS).empty());
    }

    SECTION("Called_Unit_Refuses") {
        call(HOME_UNIT_B);
        REQUIRE_FALSE(world.hostB1.aired(TSBKO::IOSP_UU_ANS).empty());
        uuAnswerResponse(HOME_UNIT_B, ROAMER, ResponseCode::ANS_DENY, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        denied(ReasonCode::DENY_TGT_UNIT_REFUSED);
    }

    SECTION("Called_Unit_Does_Not_Answer") {
        // no answer from the called unit is reported by the called serving site as busy (BACA 6.5.2.4) before the
        //  calling side's own setup timer gives up
        call(HOME_UNIT_B);
        REQUIRE_FALSE(world.hostB1.aired(TSBKO::IOSP_UU_ANS).empty());
        world.hostA1.clearAir();
        REQUIRE(world.fabric.advance(30000U));
        denied(ReasonCode::DENY_TGT_UNIT_UNAVAILABLE);
    }

    // nothing is left of the call anywhere
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
    CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    CHECK(world.fneA.traffic.roamingCall()->callCount() == 0U);
    CHECK(world.fneB.traffic.roamingCall()->callCount() == 0U);
}

/*
 * A call set up by roaming call control is carried between systems by the call control messages alone. When the
 *  caller is a roamer of the called unit's own system, the called serving host knows both units by their addresses,
 *  yet none of the call's trunking blocks (answer request, answer response, grant, a talk-back request, cancel, or
 *  the responses) may go to the network as a legacy block: the home FNE would name the roamer by home identity and
 *  relay the block to the serving FNE, which drops it as a unit-to-unit block that needs roaming call control.
 */
TEST_CASE("P25 roaming loopback: a roaming call's answer request is not handed to the network as a trunking block", "[p25][roaming][roamloop][u2u]")
{
    using namespace p25::defines;

    TwoSystems world;
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid == WUID_START);
    REQUIRE(world.registerHomeUnitAtB(HOME_UNIT_B));
    REQUIRE(world.registerOwnUnit(world.hostA1, SYS_A, OWN_A));
    world.hostA1.clearAir();
    world.hostB1.clearAir();
    world.fabric.trace.clear();
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    const auto drain = [&]() {
        world.hostA1.drainAir();
        world.hostB1.drainAir();
    };

    // the roamer at A asks for a call to a unit of its home system by its full identity
    const auto roamerCalls = [&](uint32_t unitId) {
        world.hostA1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
            extendedUnitRequest(TSBKO::IOSP_UU_VCH, wuid, WACN, SYS_B, unitId)));
        REQUIRE(world.fabric.pump());
        drain();
    };

    // the home unit at B answers the roamer, which it knows by the roamer's address in system B
    const auto homeUnitAnswers = [&](uint8_t response) {
        uuAnswerResponse(HOME_UNIT_B, ROAMER, response, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
    };

    // the call is set up at B1 with both units known there by their addresses: the abbreviated answer request
    const auto answerRequestedAtB = [&]() {
        const std::vector<std::vector<uint8_t>> ansReq = world.hostB1.aired(TSBKO::IOSP_UU_ANS);
        REQUIRE_FALSE(ansReq.empty());
        CHECK(get24(ansReq.back(), 4U) == HOME_UNIT_B);
        CHECK(get24(ansReq.back(), 7U) == ROAMER);
    };

    const auto establishedAtB = [&]() {
        roamerCalls(HOME_UNIT_B);
        answerRequestedAtB();
        homeUnitAnswers(ResponseCode::ANS_PROCEED);
        REQUIRE(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, ROAMER, HOME_UNIT_B));
        REQUIRE(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, wuid, 0U));
    };

    SECTION("Roamer_Calls_Home_Unit_Both_Talk_And_The_Caller_Releases") {
        establishedAtB();

        // the home unit asks to talk on the established call, by the roamer's address in system B
        world.hostB1.clearAir();
        uuVchRequest(HOME_UNIT_B, ROAMER, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(world.hostB1.aired(TSBKO::OSP_DENY_RSP).empty());
        CHECK_FALSE(world.hostB1.aired(TSBKO::IOSP_UU_VCH).empty());

        // the roamer asks again to talk
        world.hostA1.clearAir();
        roamerCalls(HOME_UNIT_B);
        CHECK(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());

        world.hostA1.select();
        HostTestHooks::p25UnitCallGrantReleased(*world.hostA1.control, wuid);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostA1.control, wuid));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    }

    SECTION("Roamer_Calls_Home_Unit_And_The_Called_Unit_Cancels_The_Established_Call") {
        establishedAtB();
        cancelServiceRequest(HOME_UNIT_B, TSBKO::IOSP_UU_VCH, ROAMER, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    }

    SECTION("Called_Unit_Waits_Then_Refuses") {
        roamerCalls(HOME_UNIT_B);
        answerRequestedAtB();
        homeUnitAnswers(ResponseCode::ANS_WAIT);
        CHECK_FALSE(world.hostA1.aired(TSBKO::OSP_QUE_RSP).empty());
        homeUnitAnswers(ResponseCode::ANS_DENY);
        const std::vector<std::vector<uint8_t>> deny = world.hostA1.aired(TSBKO::OSP_DENY_RSP);
        REQUIRE_FALSE(deny.empty());
        CHECK(deny.back()[3U] == ReasonCode::DENY_TGT_UNIT_REFUSED);
    }

    SECTION("Called_Unit_Does_Not_Answer") {
        roamerCalls(HOME_UNIT_B);
        answerRequestedAtB();
        REQUIRE(world.fabric.advance(30000U));
        drain();
        CHECK_FALSE(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    }

    SECTION("Caller_Cancels_During_Setup") {
        roamerCalls(HOME_UNIT_B);
        answerRequestedAtB();
        cancelServiceRequest(wuid, TSBKO::IOSP_UU_VCH, 0U, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    }

    SECTION("Called_Unit_Cancels_During_Setup") {
        roamerCalls(HOME_UNIT_B);
        answerRequestedAtB();
        cancelServiceRequest(HOME_UNIT_B, TSBKO::IOSP_UU_ANS, ROAMER, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    }

    SECTION("Called_Unit_Not_Registered") {
        roamerCalls(ABSENT_UNIT_B);
        CHECK_FALSE(world.hostA1.aired(TSBKO::OSP_DENY_RSP).empty());
    }

    SECTION("Home_Unit_Calls_An_Own_Unit_Of_The_Other_System") {
        world.hostB1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostB1.control,
            extendedUnitRequest(TSBKO::IOSP_UU_VCH, HOME_UNIT_B, WACN, SYS_A, OWN_A)));
        REQUIRE(world.fabric.pump());
        drain();
        REQUIRE(world.hostA1.airedAMBT(TSBKO::IOSP_UU_ANS).size() == 1U);

        uuAnswerResponse(OWN_A, 0U, ResponseCode::ANS_PROCEED, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        REQUIRE(HostTestHooks::p25IsU2UGranted(*world.hostA1.control, 0U, OWN_A));

        world.hostA1.select();
        HostTestHooks::p25UnitCallGrantReleased(*world.hostA1.control, OWN_A);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostA1.control, OWN_A));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostB1.control) == 0U);
    }

    SECTION("Own_Unit_Of_A_Calls_A_Home_Unit_Of_B") {
        world.hostA1.select();
        REQUIRE(HostTestHooks::p25ProcessAMBT(*world.hostA1.control,
            extendedUnitRequest(TSBKO::IOSP_UU_VCH, OWN_A, WACN, SYS_B, HOME_UNIT_B)));
        REQUIRE(world.fabric.pump());
        drain();
        REQUIRE(world.hostB1.airedAMBT(TSBKO::IOSP_UU_ANS).size() == 1U);

        uuAnswerResponse(HOME_UNIT_B, 0U, ResponseCode::ANS_PROCEED, raw);
        REQUIRE(world.hostB1.rf(raw));
        REQUIRE(world.fabric.pump());
        drain();
        REQUIRE(HostTestHooks::p25IsU2UGranted(*world.hostB1.control, 0U, HOME_UNIT_B));

        world.hostB1.select();
        HostTestHooks::p25UnitCallGrantReleased(*world.hostB1.control, HOME_UNIT_B);
        REQUIRE(HostTestHooks::p25ReleaseU2UGrant(*world.hostB1.control, HOME_UNIT_B));
        REQUIRE(world.fabric.pump());
        drain();
        CHECK(HostTestHooks::p25UnitCallCount(*world.hostA1.control) == 0U);
    }

    // no endpoint wrote a legacy unit-to-unit trunking block to the network at any step of the call
    CHECK(world.legacyUnitBlocks() == std::vector<std::string>());
}

TEST_CASE("P25 roaming loopback: a roamer its home RID ACL disables is refused registration and never inhibited on air",
    "[p25][roaming][roamloop][registration][inhibit]")
{
    using namespace p25::defines;

    // offsets in a traced datagram: the FNE function octets follow the RTP header, the ROAMING message follows the RTP,
    //  RTP extension and FNE headers; SERVING_REG_RSP octet 14 is the result, octet 20 the flags (TN.1000)
    const size_t functionOffset = RTP_HEADER_LENGTH_BYTES + 6U;
    const size_t messageOffset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
    TwoSystems world;
    auto regResponsesToA = [&]() {
        std::vector<std::vector<uint8_t>> rsp;
        for (const LoopbackFabric::Trace& datagram : world.fabric.trace) {
            if (datagram.to == HOST_A1_PORT && datagram.data.size() > messageOffset + 20U &&
                datagram.data[functionOffset] == network::NET_FUNC::ROAMING &&
                datagram.data[functionOffset + 1U] == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP) {
                rsp.push_back(std::vector<uint8_t>(datagram.data.begin() + messageOffset, datagram.data.end()));
            }
        }
        return rsp;
    };

    SECTION("Disabled") {
        // the home refuses it as registration disallowed ($18), with no radio inhibit flag; nothing is inhibited at A
        world.fneB.radios.addEntry(ROAMER, false, "roamer");
        world.fabric.trace.clear();
        CHECK(world.registerRoamerAtA() == 0U);
        const std::vector<std::vector<uint8_t>> rsp = regResponsesToA();
        REQUIRE(rsp.size() == 1U);
        CHECK(rsp[0U][14U] == 0x18U);
        CHECK(rsp[0U][20U] == 0x00U);
        CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
    }

    SECTION("Inhibited") {
        // positive control: a unit its home sent a radio inhibit is accepted with the flag and inhibited at A on air
        world.fneB.traffic.roaming()->recordRadioInhibit(ROAMER);
        world.fabric.trace.clear();
        const uint32_t wuid = world.registerRoamerAtA();
        CHECK(wuid != 0U);
        const std::vector<std::vector<uint8_t>> rsp = regResponsesToA();
        REQUIRE(rsp.size() == 1U);
        CHECK(rsp[0U][14U] == 0x00U);
        CHECK(rsp[0U][20U] == 0x80U);
        const std::vector<AirFrame> ext = world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT);
        REQUIRE(ext.size() == 1U);
        CHECK(ext[0U].pduHeader.getLLId() == wuid);
        CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::INHIBIT);
    }
}

TEST_CASE("P25 roaming loopback: a roamer registering on air while a Not Confirmed refresh is pending is accepted",
    "[p25][roaming][roamloop][registration][supersede]")
{
    using namespace p25::defines;

    // offsets in a traced datagram: the FNE function octets follow the RTP header, the ROAMING message follows the RTP,
    //  RTP extension and FNE headers
    const size_t functionOffset = RTP_HEADER_LENGTH_BYTES + 6U;
    const size_t messageOffset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
    TwoSystems world;
    const SUID roamer = { WACN, SYS_B, ROAMER };

    // decodes every message of a sub-function that crossed one port since the trace was last cleared
    auto messages = [&](uint16_t from, uint16_t to, uint8_t subFunc) {
        std::vector<RoamingMessage> out;
        for (const LoopbackFabric::Trace& datagram : world.fabric.trace) {
            if (datagram.from != from || datagram.to != to || datagram.data.size() <= messageOffset ||
                datagram.data[functionOffset] != network::NET_FUNC::ROAMING || datagram.data[functionOffset + 1U] != subFunc) {
                continue;
            }

            RoamingMessage msg;
            REQUIRE(P25Roaming::decode(subFunc, datagram.data.data() + messageOffset, (uint32_t)(datagram.data.size() - messageOffset),
                msg) == RoamDecode::OK);
            out.push_back(msg);
        }
        return out;
    };

    // the roamer registers at A, then at its home site B1: the home records it there and A lets it go
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid != 0U);
    REQUIRE(world.registerHomeUnitAtB(ROAMER));

    // A sends the Not Confirmed refresh it would send for a roamer whose Home Deregistration was lost, and the radio
    //  registers at A again before the home answers it
    world.fabric.trace.clear();
    world.hostA1.clearAir();
    world.hostA1.select();
    REQUIRE(HostTestHooks::p25RoamingClient(*world.hostA1.control)->requestRegistration(roamer, false) ==
        p25::RoamingClient::RequestResult::SENT);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    unitRegRequest(WACN, SYS_B, ROAMER, raw);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.pump());
    world.hostA1.drainAir();

    // one Not Confirmed and one Confirmed request left A in two transactions; the home answered the first with
    //  must-confirm and accepted the second
    const std::vector<RoamingMessage> regs = messages(HOST_A1_PORT, FNE_A_PORT, network::NET_SUBFUNC::ROAM_SERVING_REG);
    REQUIRE(regs.size() == 2U);
    CHECK(regs[0U].presence == RoamPresence::NOT_CONFIRMED);
    CHECK(regs[1U].presence == RoamPresence::CONFIRMED);
    CHECK(regs[0U].txnId != regs[1U].txnId);

    const std::vector<RoamingMessage> rsps = messages(FNE_A_PORT, HOST_A1_PORT, network::NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(rsps.size() == 2U);
    for (const RoamingMessage& rsp : rsps) {
        if (rsp.txnId == regs[0U].txnId) {
            CHECK(rsp.result == RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        }
        else {
            CHECK(rsp.txnId == regs[1U].txnId);
            CHECK(rsp.result == RoamResult::SUCCESS);
        }
    }

    // the radio is accepted and never denied
    const std::vector<std::vector<uint8_t>> aired = world.hostA1.aired(TSBKO::IOSP_U_REG);
    REQUIRE_FALSE(aired.empty());
    for (const std::vector<uint8_t>& rsp : aired) {
        CHECK(((rsp[2U] >> 4) & 0x03U) == ResponseCode::ACCEPT);
    }

    // the home records the roamer at A again
    network::P25RoamingService::HomeRecord home;
    REQUIRE(world.fneB.traffic.roaming()->homeRecord(roamer, home));
    CHECK(home.serving.sysId == SYS_A);
    CHECK(HostTestHooks::p25RoamingClient(*world.hostA1.control)->isRoamer(roamer));
}

TEST_CASE("P25 roaming loopback: a pending uninhibit is started again by the home when the roamer registers at another system",
    "[p25][roaming][roamloop][registration][inhibit]")
{
    using namespace p25::defines;

    // offsets in a traced datagram, as in the registration inhibit test: SERVING_REG_RSP octet 20 is the flags
    const size_t functionOffset = RTP_HEADER_LENGTH_BYTES + 6U;
    const size_t messageOffset = RTP_HEADER_LENGTH_BYTES + RTP_EXTENSION_HEADER_LENGTH_BYTES + RTP_FNE_HEADER_LENGTH_BYTES;
    TwoSystems world;

    // the home holds an uninhibit of the roamer pending (TIA-102.AABD-B 13.4.1)
    world.fneB.traffic.roaming()->recordRadioUninhibitPending(ROAMER);
    world.fabric.trace.clear();
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid != 0U);

    // accepted with no radio inhibit flag, so A airs no inhibit
    size_t responses = 0U;
    for (const LoopbackFabric::Trace& datagram : world.fabric.trace) {
        if (datagram.to == HOST_A1_PORT && datagram.data.size() > messageOffset + 20U &&
            datagram.data[functionOffset] == network::NET_FUNC::ROAMING &&
            datagram.data[functionOffset + 1U] == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP) {
            CHECK(datagram.data[messageOffset + 20U] == 0x00U);
            responses++;
        }
    }
    CHECK(responses == 1U);

    // the home starts the uninhibit at its next clock; A airs it to the roamer's WUID in the extended EXT_FNCT CMD, as
    //  the roamer is away from its home, naming the home's General FNE address: header LLID the target, octets 8 - 9
    //  and data octets 0 - 1 the source WACN ID and System ID, 2 - 3 the function, 4 - 6 the argument (Source ID)
    REQUIRE(world.fabric.advance(200U));
    world.hostA1.drainAir();
    CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
    const std::vector<AirFrame> ext = world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT);
    REQUIRE(ext.size() == 1U);
    REQUIRE(ext[0U].pduData.size() >= 7U);
    CHECK(ext[0U].pduHeader.getLLId() == wuid);
    CHECK(ext[0U].pduHeader.getAMBTField8() == ((WACN >> 12) & 0xFFU));
    CHECK(ext[0U].pduHeader.getAMBTField9() == ((WACN >> 4) & 0xFFU));
    CHECK(ext[0U].pduData[0U] == (uint8_t)(((WACN & 0x0FU) << 4) | ((SYS_B >> 8) & 0x0FU)));
    CHECK(ext[0U].pduData[1U] == (SYS_B & 0xFFU));
    CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::UNINHIBIT);
    CHECK(get24(ext[0U].pduData, 4U) == WUID_FNE);
    CHECK(world.fneB.traffic.roaming()->isUninhibitPending(ROAMER));

    // the roamer acknowledges (EXT_FNCT RSP: octets 2-3 the function, 4-6 the argument, 7-9 the responder): the
    //  home's record is cleared
    uint8_t raw[P25_TSBK_LENGTH_BYTES];
    ::memset(raw, 0x00U, P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | TSBKO::IOSP_EXT_FNCT;
    raw[1U] = MFG_STANDARD;
    raw[2U] = (ExtendedFunctions::UNINHIBIT_ACK >> 8) & 0xFFU;
    raw[3U] = ExtendedFunctions::UNINHIBIT_ACK & 0xFFU;
    raw[4U] = (WUID_FNE >> 16) & 0xFFU;
    raw[5U] = (WUID_FNE >> 8) & 0xFFU;
    raw[6U] = WUID_FNE & 0xFFU;
    raw[7U] = (wuid >> 16) & 0xFFU;
    raw[8U] = (wuid >> 8) & 0xFFU;
    raw[9U] = wuid & 0xFFU;
    edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
    REQUIRE(world.hostA1.rf(raw));
    REQUIRE(world.fabric.advance(200U));
    CHECK_FALSE(world.fneB.traffic.roaming()->isUninhibitPending(ROAMER));
    CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));

    // nothing more is aired
    REQUIRE(world.fabric.advance(5000U));
    world.hostA1.drainAir();
    CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).size() == 1U);
}

/**
 * @brief Builds a roamer's EXT_FNCT RSP acknowledging an extended function sourced by the General FNE address (octets
 *  2-3 the function, 4-6 the argument, 7-9 the responder).
 * @param function Acknowledged extended function.
 * @param wuid Responding roamer's WUID.
 * @param[out] raw Trunking block with its CRC.
 */
static void extFunctionAck(uint32_t function, uint32_t wuid, uint8_t* raw)
{
    using namespace p25::defines;

    ::memset(raw, 0x00U, P25_TSBK_LENGTH_BYTES);
    raw[0U] = 0x80U | TSBKO::IOSP_EXT_FNCT;
    raw[1U] = MFG_STANDARD;
    raw[2U] = (function >> 8) & 0xFFU;
    raw[3U] = function & 0xFFU;
    raw[4U] = (WUID_FNE >> 16) & 0xFFU;
    raw[5U] = (WUID_FNE >> 8) & 0xFFU;
    raw[6U] = WUID_FNE & 0xFFU;
    raw[7U] = (wuid >> 16) & 0xFFU;
    raw[8U] = (wuid >> 8) & 0xFFU;
    raw[9U] = wuid & 0xFFU;
    edac::CRC::addCCITT162(raw, P25_TSBK_LENGTH_BYTES);
}

TEST_CASE("P25 roaming loopback: an operator's inhibit and uninhibit of a roamer at a site go through its home and are aired from it",
    "[p25][roaming][roamloop][sd][inhibit][rest]")
{
    using namespace p25::defines;

    const uint32_t netB = GENERATE(WACN, WACN_X);
    TwoSystems world(true, netB);
    const std::string groupSystems = "p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n    talkgroups:\n      - 4001\n";
    const uint32_t wuid = world.registerRoamerAtA();
    REQUIRE(wuid != 0U);

    SECTION("Inhibit_Listed_At_Both_Ends") {
        // A lets its site host originate an operator's request; the roamer's home B accepts system A's inhibits
        REQUIRE(world.fneA.loadRoamingConfig("p25RoamingOperatorPeers:\n  - 1001\n"));
        REQUIRE(world.fneB.loadRoamingConfig(groupSystems + "p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));
        world.hostA1.drainAir();
        world.hostA1.clearAir();

        // nothing is aired until the home's delivery returns; then A airs the extended EXT_FNCT CMD to the WUID naming
        //  system A's General FNE address as the source (header octets 8 - 9 and data octets 0 - 1 the source WACN ID
        //  and System ID, 2 - 3 the function, 4 - 6 the argument)
        REQUIRE(world.hostA1.control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, wuid));
        REQUIRE(world.fabric.pump());
        CHECK(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
        world.hostA1.drainAir();
        CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
        const std::vector<AirFrame> ext = world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT);
        REQUIRE_FALSE(ext.empty());
        REQUIRE(ext[0U].pduData.size() >= 7U);
        CHECK(ext[0U].pduHeader.getLLId() == wuid);
        CHECK(ext[0U].pduHeader.getAMBTField8() == ((WACN >> 12) & 0xFFU));
        CHECK(ext[0U].pduHeader.getAMBTField9() == ((WACN >> 4) & 0xFFU));
        CHECK(ext[0U].pduData[0U] == (uint8_t)(((WACN & 0x0FU) << 4) | ((SYS_A >> 8) & 0x0FU)));
        CHECK(ext[0U].pduData[1U] == (SYS_A & 0xFFU));
        CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::INHIBIT);
        CHECK(get24(ext[0U].pduData, 4U) == WUID_FNE);

        // the roamer's acknowledgement ends the airing; the home keeps the unit radio inhibited
        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        extFunctionAck(ExtendedFunctions::INHIBIT_ACK, wuid, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.advance(200U));
        world.hostA1.drainAir();
        world.hostA1.clearAir();
        REQUIRE(world.fabric.advance(5000U));
        world.hostA1.drainAir();
        CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
    }

    SECTION("Uninhibit_Listed_At_Both_Ends") {
        REQUIRE(world.fneA.loadRoamingConfig("p25RoamingOperatorPeers:\n  - 1001\n"));
        REQUIRE(world.fneB.loadRoamingConfig(groupSystems + "p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));
        world.fneB.traffic.roaming()->recordRadioInhibit(ROAMER);
        world.hostA1.drainAir();
        world.hostA1.clearAir();

        // the uninhibit is pending at the home until the roamer acknowledges it, which clears the home's record
        REQUIRE(world.hostA1.control->writeRF_OperatorExtFunc(ExtendedFunctions::UNINHIBIT, WUID_FNE, wuid));
        REQUIRE(world.fabric.pump());
        CHECK(world.fneB.traffic.roaming()->isUninhibitPending(ROAMER));
        CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
        world.hostA1.drainAir();
        const std::vector<AirFrame> ext = world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT);
        REQUIRE_FALSE(ext.empty());
        REQUIRE(ext[0U].pduData.size() >= 7U);
        CHECK(ext[0U].pduData[1U] == (SYS_A & 0xFFU));
        CHECK(((uint32_t)ext[0U].pduData[2U] << 8 | ext[0U].pduData[3U]) == ExtendedFunctions::UNINHIBIT);

        uint8_t raw[P25_TSBK_LENGTH_BYTES];
        extFunctionAck(ExtendedFunctions::UNINHIBIT_ACK, wuid, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.advance(200U));
        CHECK_FALSE(world.fneB.traffic.roaming()->isUninhibitPending(ROAMER));
        CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
    }

    SECTION("Host_Not_Listed_At_Its_FNE") {
        REQUIRE(world.fneB.loadRoamingConfig(groupSystems + "p25RoamingInhibitSystems:\n  - netId: \"DEE00\"\n    sysId: \"13B\"\n"));
        world.hostA1.drainAir();
        world.hostA1.clearAir();
        REQUIRE(world.hostA1.control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, wuid));
        REQUIRE(world.fabric.advance(5000U));
        world.hostA1.drainAir();
        CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
    }

    SECTION("System_Not_Listed_At_The_Home") {
        REQUIRE(world.fneA.loadRoamingConfig("p25RoamingOperatorPeers:\n  - 1001\n"));
        world.hostA1.drainAir();
        world.hostA1.clearAir();
        REQUIRE(world.hostA1.control->writeRF_OperatorExtFunc(ExtendedFunctions::INHIBIT, WUID_FNE, wuid));
        REQUIRE(world.fabric.advance(5000U));
        world.hostA1.drainAir();
        CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK(world.hostA1.aired(TSBKO::IOSP_EXT_FNCT).empty());
        CHECK_FALSE(world.fneB.traffic.roaming()->isHomeUnitInhibited(ROAMER));
    }
}

TEST_CASE("P25 roaming loopback: a roamer of an unknown system of another WACN or of a WACN in BEE00 - BEEFF is refused",
    "[p25][roaming][roamloop][registration][wacn]")
{
    using namespace p25::defines;

    // system B lies in another WACN; both FNEs reach each other
    TwoSystems world(true, WACN_X);
    uint8_t raw[P25_TSBK_LENGTH_BYTES];

    // the WACN ID and System ID an extended U_REG_RSP names (TIA-102.AABC-E 6.2.21.2)
    auto named = [](const AirFrame& air_) -> std::pair<uint32_t, uint32_t> {
        const uint32_t netId = ((uint32_t)air_.pduHeader.getAMBTField8() << 12) | ((uint32_t)air_.pduHeader.getAMBTField9() << 4) |
            (air_.pduData[0U] >> 4);
        return std::make_pair(netId, ((uint32_t)(air_.pduData[0U] & 0x0FU) << 8) | air_.pduData[1U]);
    };

    SECTION("Unknown_System_Of_Another_WACN_Times_Out_As_Unreachable") {
        // no FNE reaches system $54321.$911: the serving FNE has no route and the site host answers once its home timer
        //  expires, as it does for an unknown system of its own WACN
        const SUID unknown = { 0x54321U, SYS_B, ROAMER };
        unitRegRequest(unknown.netId, unknown.sysId, unknown.unitId, raw);
        REQUIRE(world.hostA1.rf(raw));
        REQUIRE(world.fabric.pump());
        world.hostA1.drainAir();
        CHECK(world.hostA1.airedAMBT(TSBKO::IOSP_U_REG).empty());
        REQUIRE(world.fabric.advance(network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS + 1000U));
        world.hostA1.drainAir();

        const std::vector<AirFrame> rsp = world.hostA1.airedAMBT(TSBKO::IOSP_U_REG);
        REQUIRE(rsp.size() == 1U);
        REQUIRE(rsp[0U].pduData.size() >= 6U);
        CHECK(rsp[0U].pduHeader.getLLId() == 0U);
        CHECK(named(rsp[0U]) == std::make_pair(0x54321U, SYS_B));
        CHECK(get24(rsp[0U].pduData, 2U) == ROAMER);
        CHECK((rsp[0U].pduData[5U] & 0x03U) == ResponseCode::DENY);
        network::P25RoamingService::ServingRecord serving;
        CHECK_FALSE(world.fneA.traffic.roaming()->servingRecord(unknown, serving));
        CHECK(world.hostA1.aired(TSBKO::IOSP_U_REG).empty());
    }

    for (uint32_t netId : { 0xBEE00U, 0xBEE42U, 0xBEEFFU }) {
        DYNAMIC_SECTION("Protected_WACN_Refused_At_Once_" << std::hex << netId) {
            // a unit presenting a home WACN in the protected range is denied on air at once and nothing leaves the site
            const SUID unit = { netId, SYS_B, ROAMER };
            world.hostA1.clearAir();
            unitRegRequest(netId, SYS_B, ROAMER, raw);
            REQUIRE(world.hostA1.rf(raw));
            REQUIRE(world.fabric.pump());
            world.hostA1.drainAir();

            const std::vector<AirFrame> rsp = world.hostA1.airedAMBT(TSBKO::IOSP_U_REG);
            REQUIRE(rsp.size() == 1U);
            REQUIRE(rsp[0U].pduData.size() >= 6U);
            CHECK(rsp[0U].pduHeader.getLLId() == 0U);
            CHECK(named(rsp[0U]) == std::make_pair(netId, SYS_B));
            CHECK((rsp[0U].pduData[5U] & 0x03U) == ResponseCode::DENY);
            CHECK(world.fneA.traffic.roaming()->pendingCount() == 0U);
            network::P25RoamingService::ServingRecord serving;
            CHECK_FALSE(world.fneA.traffic.roaming()->servingRecord(unit, serving));
            network::P25RoamingService::HomeRecord home;
            CHECK_FALSE(world.fneB.traffic.roaming()->homeRecord(unit, home));
        }
    }
}
