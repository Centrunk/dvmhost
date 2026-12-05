// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

/*
 * P25 host roaming branches not reached by the other roaming tests: the group
 * call control denials for a group homed elsewhere, a unit-to-unit request
 * between the parties of a call still being set up, and a zero
 * roamingHomeTimeout.
 */

#include "host/Defines.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/Network.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/p25/P25Defines.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/yaml/Yaml.h"
#include "host/p25/lookups/P25WuidLookup.h"
#include "host/modem/Modem.h"
#include "modem/port/IModemPort.h"
#include "host/HostTestHooks.h"

#include <catch2/catch_test_macros.hpp>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <vector>

extern network::NetRPC* g_RPC;
#include "host/p25/Control.h"
#include "host/p25/GroupCallControl.h"
#include "host/p25/RoamingClient.h"
#include "host/p25/UnitCallControl.h"

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief Local talkgroup that serves the group homed elsewhere. */
    const uint32_t WGID = 600U;
    /** @brief Group homed in System $002 of this WACN (the site is $BB800.$001). */
    const network::roaming::SGID GROUP_HOMED_ELSEWHERE = { 0xBB800U, 0x002U, 0x01F4U };
    /** @brief First WUID of the roaming pool. */
    const uint32_t POOL_START = 0xE00000U;
    /** @brief Last WUID of the roaming pool. */
    const uint32_t POOL_END = 0xE000FFU;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Modem port that accepts every write and never returns data.
     * @ingroup host_p25
     */
    class UncoveredModemPort final : public modem::port::IModemPort {
    public:
        /**
         * @brief Opens the port.
         * @returns bool Always true.
         */
        bool open() override { return true; }
        /**
         * @brief Reads from the port.
         * @param[out] buffer Unused.
         * @param length Unused.
         * @returns int Always zero.
         */
        int read(uint8_t* buffer, uint32_t length) override { (void)buffer; (void)length; return 0; }
        /**
         * @brief Writes to the port.
         * @param[in] buffer Unused.
         * @param length Number of bytes offered.
         * @returns int The offered length.
         */
        int write(const uint8_t* buffer, uint32_t length) override { (void)buffer; return (int)length; }
        /**
         * @brief Closes the port.
         */
        void close() override { }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Host network marked running with P25 roaming and unit call control negotiated, writing to a bound
     *  loopback socket that nobody reads.
     * @ingroup host_p25
     */
    class RoamingLoopbackNetwork final : public network::Network {
    public:
        /**
         * @brief Initializes a new instance of the RoamingLoopbackNetwork class (peer 1).
         */
        RoamingLoopbackNetwork() : network::Network("127.0.0.1", 1U, 0U, 1U, "test", true, false, true, true, true, true,
                true, true, false, false, false, false, false),
            m_sinkFd(-1)
        {
            /* stub */
        }
        /**
         * @brief Finalizes a instance of the RoamingLoopbackNetwork class.
         */
        ~RoamingLoopbackNetwork() override
        {
            if (m_sinkFd >= 0) {
                ::close(m_sinkFd);
            }
        }

        /**
         * @brief Binds a loopback sink, aims the network at it and marks roaming and unit call control negotiated.
         * @returns bool True if the network is ready, otherwise false.
         */
        bool activate()
        {
            m_sinkFd = ::socket(AF_INET, SOCK_DGRAM, 0);
            sockaddr_in addr = {};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t addrLen = sizeof(addr);
            if (m_sinkFd < 0 || ::bind(m_sinkFd, (sockaddr*)&addr, sizeof(addr)) != 0 ||
                ::getsockname(m_sinkFd, (sockaddr*)&addr, &addrLen) != 0) {
                return false;
            }
            if (network::udp::Socket::lookup("127.0.0.1", ntohs(addr.sin_port), m_addr, m_addrLen) != 0) {
                return false;
            }
            if (!m_socket->open(m_addr.ss_family)) {
                return false;
            }

            m_enabled = true;
            m_status = network::NET_STAT_RUNNING;
            m_p25RoamingActive = true;
            m_masterP25NetId = 0xBB800U;
            m_masterP25SysId = 0x001U;
            m_masterP25UnitCall = true;
            return true;
        }

        /**
         * @brief Marks the master as answering P25 capable with the talker SUID field bit.
         */
        void carryTalkerSuid()
        {
            m_masterP25Capable = true;
            m_masterP25TalkerSuid = true;
        }

    private:
        int m_sinkFd;                           //!< Loopback sink socket (never read).
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Authoritative duplex P25 controller on site $BB800.$001 with a roaming network and a WUID pool.
     * @ingroup host_p25
     */
    class UncoveredP25Harness {
    public:
        /**
         * @brief Initializes a new instance of the UncoveredP25Harness class.
         */
        UncoveredP25Harness() :
            m_rpc("127.0.0.1", 1U, 0U, "test", false),
            m_modem(new UncoveredModemPort(), false, false, false, false, false, false, 0U, 0U, 0U, 1024U, 4096U, 1024U,
                true, true, false, false, false, false),
            m_chLookup(),
            m_ridLookup("", 0U, false, false),
            m_ridAliasLookup("", 0U, false),
            m_tidLookup("", 0U, false, false),
            m_idenLookup("", 0U),
            m_rssiMapper(),
            m_network(),
            m_control(nullptr)
        {
            g_RPC = &m_rpc;
            m_modem.setModeParams(false, true, false);
            m_ridAliasLookup.clear();
            m_control = new p25::Control(true, 0x293U, 1U, 4096U, &m_modem, &m_network, 5U, 2U, true, &m_chLookup,
                &m_ridLookup, &m_ridAliasLookup, &m_tidLookup, &m_idenLookup, &m_rssiMapper, false, false, false, true, true);
            REQUIRE(m_network.activate());
            HostTestHooks::p25ConfigureU2U(*m_control, true);
            REQUIRE(HostTestHooks::p25WuidLookup(*m_control)->setPool(POOL_START, POOL_END));
            drain();
        }
        /**
         * @brief Finalizes a instance of the UncoveredP25Harness class.
         */
        ~UncoveredP25Harness()
        {
            delete m_control;
            g_RPC = nullptr;
        }

        /**
         * @brief Adds an RF voice channel.
         * @param chNo Channel number.
         */
        void addChannel(uint32_t chNo)
        {
            m_chLookup.setRFChData(chNo, lookups::VoiceChData(1U, chNo, "", 0U, ""));
            REQUIRE(m_chLookup.initializeRFCh(chNo));
        }

        /**
         * @brief Assigns a WUID to a roaming SU.
         * @param netId Home WACN ID.
         * @param sysId Home System ID.
         * @param unitId Home Unit ID.
         * @returns uint32_t Assigned WUID.
         */
        uint32_t serveRoamer(uint32_t netId, uint32_t sysId, uint32_t unitId)
        {
            const p25::lookups::P25WuidLookup::SUID suid = { netId, sysId, unitId };
            const uint32_t wuid = HostTestHooks::p25WuidLookup(*m_control)->allocate(suid);
            REQUIRE(wuid != 0U);
            return wuid;
        }

        /**
         * @brief Drains every on-air TSDU and returns the decoded raw TSBK octets.
         * @returns std::vector<std::vector<uint8_t>> Raw TSBKs (12 octets with CRC) in queue order.
         */
        std::vector<std::vector<uint8_t>> drain()
        {
            std::vector<std::vector<uint8_t>> out;
            uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
            uint32_t len = 0U;
            while ((len = m_control->getFrame(frame)) > 0U) {
                if (frame[0U] == modem::TAG_EOT || len != p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                    continue;
                }

                std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
                if (tsbk != nullptr && tsbk->getDecodedRaw() != nullptr) {
                    const uint8_t* raw = tsbk->getDecodedRaw();
                    out.push_back(std::vector<uint8_t>(raw, raw + p25::defines::P25_TSBK_LENGTH_BYTES));
                }
            }

            return out;
        }

        network::NetRPC m_rpc;                  //!< RPC stub required by the controller.
        modem::Modem m_modem;                   //!< Modem over the accepting port.
        lookups::ChannelLookup m_chLookup;      //!< RF channel lookup.
        lookups::RadioIdLookup m_ridLookup;     //!< Radio ID lookup.
        lookups::RadioAliasLookup m_ridAliasLookup; //!< Radio alias lookup.
        lookups::TalkgroupRulesLookup m_tidLookup; //!< Talkgroup rules lookup.
        lookups::IdenTableLookup m_idenLookup;  //!< Identity table lookup.
        lookups::RSSIInterpolator m_rssiMapper; //!< RSSI mapper.
        RoamingLoopbackNetwork m_network;       //!< Roaming network.
        p25::Control* m_control;                //!< P25 controller.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Collects the reasons of every DENY_RSP among trunking blocks.
     * @param tsbks Raw TSBKs.
     * @returns std::vector<uint8_t> Deny reasons in order.
     */
    std::vector<uint8_t> denyReasons(const std::vector<std::vector<uint8_t>>& tsbks)
    {
        std::vector<uint8_t> out;
        for (const std::vector<uint8_t>& tsbk : tsbks) {
            if ((tsbk[0U] & 0x3FU) == p25::defines::TSBKO::OSP_DENY_RSP) {
                out.push_back(tsbk[3U]);
            }
        }

        return out;
    }

    /**
     * @brief Counts the standard ACK_RSP_FNE blocks among trunking blocks.
     * @param tsbks Raw TSBKs.
     * @returns size_t Number of acknowledgements.
     */
    size_t ackCount(const std::vector<std::vector<uint8_t>>& tsbks)
    {
        size_t count = 0U;
        for (const std::vector<uint8_t>& tsbk : tsbks) {
            if ((tsbk[0U] & 0x3FU) == p25::defines::TSBKO::IOSP_ACK_RSP) {
                count++;
            }
        }

        return count;
    }

    /**
     * @brief Checks that the blocks hold at least one deny and that every deny carries the given reason.
     * @param tsbks Raw TSBKs.
     * @param reason Expected deny reason.
     */
    void checkDenied(const std::vector<std::vector<uint8_t>>& tsbks, uint8_t reason)
    {
        const std::vector<uint8_t> reasons = denyReasons(tsbks);
        REQUIRE_FALSE(reasons.empty());
        for (uint8_t actual : reasons) {
            CHECK((uint32_t)actual == (uint32_t)reason);
        }
    }
} // namespace

TEST_CASE("P25 group call control denies group voice on a group homed elsewhere with the code each failure names", "[p25][host][roaming][group][grpcall][uncovered]")
{
    using namespace p25::defines;

    UncoveredP25Harness harness;
    p25::GroupCallControl* groupCall = HostTestHooks::p25GroupCall(*harness.m_control);
    REQUIRE(groupCall != nullptr);

    SECTION("Third_System_Roamer_Gets_Service_Unsupported") {
        // a roamer of System $003 cannot be named in a request to the group's home in System $002
        const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x003U, 77U);
        groupCall->processRequest(wuid, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        checkDenied(harness.drain(), ReasonCode::DENY_SYS_UNSUPPORTED_SVC);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);

        // control: a roamer of the group's own system is asked for by its home Unit ID, not denied
        const uint32_t sameSystem = harness.serveRoamer(0xBB800U, 0x002U, 88U);
        groupCall->processRequest(sameSystem, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        CHECK(denyReasons(harness.drain()).empty());
        uint32_t netSrcId = 0U;
        uint8_t roamFlags = 0U;
        network::roaming::SGID sgid;
        REQUIRE(HostTestHooks::p25GroupCallRequest(*harness.m_control, sameSystem, WGID, netSrcId, roamFlags, sgid));
        CHECK(netSrcId == 88U);
        CHECK(roamFlags == network::roaming::ROAM_GRANT_REQ_DST);
    }

    SECTION("Third_System_Roamer_Is_Asked_For_In_Full_Toward_A_Master_That_Carries_The_Field") {
        // the request names the roamer's home Unit ID flagged by the destination alone; its system goes in the field
        harness.m_network.carryTalkerSuid();
        const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x003U, 77U);
        groupCall->processRequest(wuid, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        CHECK(denyReasons(harness.drain()).empty());
        uint32_t netSrcId = 0U;
        uint8_t roamFlags = 0U;
        network::roaming::SGID sgid;
        REQUIRE(HostTestHooks::p25GroupCallRequest(*harness.m_control, wuid, WGID, netSrcId, roamFlags, sgid));
        CHECK(netSrcId == 77U);
        CHECK(roamFlags == network::roaming::ROAM_GRANT_REQ_DST);
        CHECK(sgid == GROUP_HOMED_ELSEWHERE);
    }

    SECTION("Unassigned_Pool_WUID_Gets_Requesting_Unit_Not_Valid") {
        // a pool WUID with no roaming SU behind it names nobody the home could grant
        groupCall->processRequest(POOL_START + 0x10U, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        checkDenied(harness.drain(), ReasonCode::DENY_REQ_UNIT_NOT_VALID);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
    }

    SECTION("Request_Beyond_The_Pending_Limit_Gets_No_Network_Resources") {
        // GROUP_CALL_MAX_PENDING (64) requests wait on the FNE; the next is denied and not queued
        for (uint32_t unit = 1U; unit <= 64U; unit++) {
            groupCall->processRequest(unit, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        }
        CHECK(denyReasons(harness.drain()).empty());
        REQUIRE(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 64U);

        groupCall->processRequest(65U, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        checkDenied(harness.drain(), ReasonCode::DENY_NO_NET_RSRC_AVAIL);
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 64U);
    }

    SECTION("Grant_From_The_FNE_Without_A_Free_Voice_Channel_Gets_No_RF_Resources") {
        // no RF channel is configured, so the FNE's grant cannot be aired
        groupCall->processRequest(1001U, WGID, GROUP_HOMED_ELSEWHERE, 0x04U);
        harness.drain();
        REQUIRE(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 1U);

        CHECK_FALSE(groupCall->processGranted(1001U, WGID, 0x04U));
        checkDenied(harness.drain(), ReasonCode::DENY_NO_RF_RSRC_AVAIL);
        network::roaming::SGID sgid;
        CHECK_FALSE(HostTestHooks::p25GroupCallGrant(*harness.m_control, WGID, sgid));
        CHECK(HostTestHooks::p25GroupCallRequestCount(*harness.m_control) == 0U);
        CHECK_FALSE(HostTestHooks::p25IsGranted(*harness.m_control, WGID));
    }
}

TEST_CASE("P25 unit call control answers a request between the parties of a call in setup by its direction", "[p25][host][roaming][u2u][call][uncovered]")
{
    using namespace p25::defines;

    UncoveredP25Harness harness;
    harness.addChannel(1U);
    p25::UnitCallControl* unitCall = HostTestHooks::p25UnitCall(*harness.m_control);
    REQUIRE(unitCall != nullptr);

    // own unit 1001 calls a roamer of System $002 served here
    const uint32_t wuid = harness.serveRoamer(0xBB800U, 0x002U, 88U);
    p25::UnitParty own;
    own.address = 1001U;
    own.suid = network::roaming::SUID{ 0xBB800U, 0x001U, 1001U };
    p25::UnitParty roamer;
    roamer.address = wuid;
    roamer.wuid = true;
    roamer.foreign = true;
    roamer.suid = network::roaming::SUID{ 0xBB800U, 0x002U, 88U };

    unitCall->processRequest(own, roamer, 0x04U);
    std::vector<std::vector<uint8_t>> tsbks = harness.drain();
    CHECK(denyReasons(tsbks).empty());
    CHECK(ackCount(tsbks) >= 1U);
    REQUIRE(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);

    SECTION("Repeat_From_The_Caller_Is_Acknowledged_Again") {
        unitCall->processRequest(own, roamer, 0x04U);
        tsbks = harness.drain();
        CHECK(denyReasons(tsbks).empty());
        CHECK(ackCount(tsbks) >= 1U);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }

    SECTION("Request_From_The_Called_Party_During_Setup_Gets_Service_In_Use") {
        unitCall->processRequest(roamer, own, 0x04U);
        tsbks = harness.drain();
        checkDenied(tsbks, ReasonCode::DENY_SVC_IN_USE);
        const std::vector<uint8_t>* deny = nullptr;
        for (const std::vector<uint8_t>& tsbk : tsbks) {
            if ((tsbk[0U] & 0x3FU) == TSBKO::OSP_DENY_RSP) {
                deny = &tsbk;
            }
        }
        REQUIRE(deny != nullptr);
        // the deny names the requesting roamer by its WUID (raw TSBK octets 7 to 9)
        const uint32_t target = GET_UINT24(deny->data(), 7U);
        CHECK(target == wuid);
        CHECK(HostTestHooks::p25UnitCallCount(*harness.m_control) == 1U);
    }
}

TEST_CASE("P25 roamingHomeTimeout of zero falls back to the default", "[p25][host][roaming][config][uncovered]")
{
    auto homeTimeoutFor = [](const std::string& value) {
        UncoveredP25Harness harness;
        const std::string document = "system:\n    identity: TEST\nprotocols:\n    p25:\n        roamingHomeTimeout: " + value + "\n";
        yaml::Node conf;
        REQUIRE(yaml::Parse(conf, document));
        harness.m_control->setOptions(conf, "", lookups::VoiceChData(1U, 1U, "", 0U, ""), 0xBB800U, 0x001U, 1U, 1U, 1U, 1U, false);
        return HostTestHooks::p25RoamingClient(*harness.m_control)->homeTimeout();
    };

    CHECK(homeTimeoutFor("0") == network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
    CHECK(homeTimeoutFor("1234") == 1234U);
}
