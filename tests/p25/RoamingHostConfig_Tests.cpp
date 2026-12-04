// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

#include "host/Defines.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/NetRPC.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/yaml/Yaml.h"
#include "host/p25/lookups/P25WuidLookup.h"
#include "host/modem/Modem.h"
#include "modem/port/IModemPort.h"
#include "host/HostTestHooks.h"

#include <catch2/catch_test_macros.hpp>
#include <string>

extern network::NetRPC* g_RPC;
#include "host/p25/Control.h"
#include "host/p25/RoamingClient.h"

namespace {
    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Modem port that accepts and discards everything.
     */
    class RoamingConfigModemPort final : public modem::port::IModemPort {
    public:
        /**
         * @brief Finalizes the instance of the RoamingConfigModemPort class.
         */
        ~RoamingConfigModemPort() override = default;

        /**
         * @brief Opens the modem port.
         * @returns bool True, always.
         */
        bool open() override { return true; }

        /**
         * @brief Reads data from the modem port.
         * @param buffer The buffer to store the read data.
         * @param length The number of bytes to read.
         * @returns int Zero, always.
         */
        int read(uint8_t* buffer, uint32_t length) override
        {
            (void)buffer;
            (void)length;
            return 0;
        }

        /**
         * @brief Writes data to the modem port.
         * @param buffer The buffer containing the data to write.
         * @param length The number of bytes to write.
         * @returns int The number of bytes written.
         */
        int write(const uint8_t* buffer, uint32_t length) override
        {
            (void)buffer;
            return static_cast<int>(length);
        }

        /**
         * @brief Closes the modem port.
         */
        void close() override { }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Builds a P25 host control that reads its roaming keys through setOptions().
     */
    class RoamingConfigHost {
    public:
        /**
         * @brief Initializes a new instance of the RoamingConfigHost class.
         */
        RoamingConfigHost() :
            m_rpc("127.0.0.1", 1U, 0U, "test", false),
            m_modem(new RoamingConfigModemPort(), false, false, false, false, false, false,
                0U, 0U, 0U, 1024U, 4096U, 1024U, true, true, false, false, false, false),
            m_chLookup(),
            m_ridLookup("", 0U, false, false),
            m_ridAliasLookup("", 0U, false),
            m_tidLookup("", 0U, false, false),
            m_idenLookup("", 0U),
            m_rssiMapper(),
            m_control(nullptr)
        {
            g_RPC = &m_rpc;
            m_modem.setModeParams(false, true, false);
            m_ridAliasLookup.clear();

            m_control = new p25::Control(true, 0x293U, 1U, 4096U, &m_modem, nullptr,
                5U, 2U, false, &m_chLookup, &m_ridLookup, &m_ridAliasLookup, &m_tidLookup, &m_idenLookup,
                &m_rssiMapper, false, false, false, true, true);
        }
        /**
         * @brief Finalizes an instance of the RoamingConfigHost class.
         */
        ~RoamingConfigHost()
        {
            delete m_control;
            g_RPC = nullptr;
        }

        /**
         * @brief Reads the p25 section of a host configuration as the host does at startup.
         * @param p25Keys YAML text of the keys under protocols.p25, indented by four spaces.
         */
        void load(const std::string& p25Keys)
        {
            const std::string document =
                "system:\n"
                "    config:\n"
                "        pSuperGroup: FFFE\n"
                "protocols:\n"
                "    p25:\n" + p25Keys;

            yaml::Node conf;
            REQUIRE(yaml::Parse(conf, document));

            const p25::SiteData previous = p25::lc::TSBK::getSiteData();
            m_control->setOptions(conf, "TEST", ::lookups::VoiceChData(), 0xBB800U, 0x001U, 1U, 1U, 1U, 1U, false);
            p25::lc::TSBK::setSiteData(previous);
        }

    public:
        network::NetRPC m_rpc;
        modem::Modem m_modem;
        lookups::ChannelLookup m_chLookup;
        lookups::RadioIdLookup m_ridLookup;
        lookups::RadioAliasLookup m_ridAliasLookup;
        lookups::TalkgroupRulesLookup m_tidLookup;
        lookups::IdenTableLookup m_idenLookup;
        lookups::RSSIInterpolator m_rssiMapper;
        p25::Control* m_control;
    };
} // namespace

TEST_CASE("P25 host reads the roaming keys by their exact names from YAML", "[p25][host][roaming][config][yaml]")
{
    RoamingConfigHost host;
    host.load(
        "        allowRoaming: true\n"
        "        roamingSysIds:\n"
        "            - \"002\"\n"
        "        roamingWuidStart: 9000000\n"
        "        roamingWuidEnd: 9000010\n"
        "        roamingAllowUnverified: true\n"
        "        roamingGroupMap:\n"
        "            - \"DEE01.001.01F4=500\"\n"
        "        roamingStrictGroups: true\n"
        "        roamingHomeTimeout: 7000\n");

    // allowRoaming, roamingWuidStart and roamingWuidEnd: the pool is only installed when roaming is allowed
    CHECK(HostTestHooks::p25WuidLookup(*host.m_control)->poolStart() == 9000000U);
    CHECK(HostTestHooks::p25WuidLookup(*host.m_control)->poolEnd() == 9000010U);

    // roamingGroupMap: the mapped group resolves to its local talkgroup, an unmapped one does not
    uint32_t wgid = 0U;
    CHECK(HostTestHooks::p25ResolveRoamingGroup(*host.m_control, 0xDEE01U, 0x001U, 0x01F4U, wgid));
    CHECK(wgid == 500U);
    CHECK_FALSE(HostTestHooks::p25ResolveRoamingGroup(*host.m_control, 0xDEE01U, 0x001U, 0x01F5U, wgid));

    // roamingHomeTimeout
    CHECK(HostTestHooks::p25RoamingClient(*host.m_control)->homeTimeout() == 7000U);
}

TEST_CASE("P25 host ignores roaming keys spelled any other way and keeps roaming off by default", "[p25][host][roaming][config][yaml]")
{
    RoamingConfigHost host;
    host.load(
        "        allowroaming: true\n"
        "        roamingWuidstart: 9000000\n"
        "        roamingWuidend: 9000010\n"
        "        roaminggroupmap:\n"
        "            - \"DEE01.001.01F4=500\"\n"
        "        roamingHomeTimeOut: 7000\n");

    CHECK(HostTestHooks::p25WuidLookup(*host.m_control)->poolStart() == 0U);
    CHECK(HostTestHooks::p25WuidLookup(*host.m_control)->poolEnd() == 0U);

    uint32_t wgid = 0U;
    CHECK_FALSE(HostTestHooks::p25ResolveRoamingGroup(*host.m_control, 0xDEE01U, 0x001U, 0x01F4U, wgid));
    CHECK(HostTestHooks::p25RoamingClient(*host.m_control)->homeTimeout() == network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
}

TEST_CASE("P25 host ignores roamingGroupMap while allowRoaming is off and replaces a zero roamingHomeTimeout", "[p25][host][roaming][config][yaml]")
{
    RoamingConfigHost host;
    host.load(
        "        allowRoaming: false\n"
        "        roamingSysIds:\n"
        "            - \"002\"\n"
        "        roamingWuidStart: 9000000\n"
        "        roamingWuidEnd: 9000010\n"
        "        roamingGroupMap:\n"
        "            - \"DEE01.001.01F4=500\"\n"
        "        roamingHomeTimeout: 0\n");

    CHECK(HostTestHooks::p25WuidLookup(*host.m_control)->poolStart() == 0U);

    uint32_t wgid = 0U;
    CHECK_FALSE(HostTestHooks::p25ResolveRoamingGroup(*host.m_control, 0xDEE01U, 0x001U, 0x01F4U, wgid));
    CHECK(HostTestHooks::p25RoamingClient(*host.m_control)->homeTimeout() == network::roaming::ROAM_DEFAULT_HOME_TIMEOUT_MS);
}
