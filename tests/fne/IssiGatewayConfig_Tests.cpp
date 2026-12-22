// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/network/issi/GatewayConfig.h"
#include "fne/network/P25RoamingConfig.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/yaml/Yaml.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace network;
using namespace network::issi;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief issi section of a valid gateway of system DEE00.13B, before its systems list. */
    const std::string GATEWAY =
        "enable: true\n"
        "homePeerId: 9000990\n";

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Builds the roaming configuration of a gateway's own system, DEE00.13B, with roaming enabled.
     * @returns P25RoamingConfig Roaming configuration.
     */
    P25RoamingConfig roamingSystem()
    {
        P25RoamingConfig roamingConfig;
        REQUIRE(roamingConfig.set(0xDEE00U, 0x13BU, 20000U));
        REQUIRE(roamingConfig.enabled());
        return roamingConfig;
    }

    /**
     * @brief Loads an ISSI gateway configuration from YAML text holding the keys of the issi section.
     * @param document YAML text.
     * @param roamingConfig The gateway FNE's roaming configuration.
     * @param[out] config Configuration to load.
     * @returns GatewayConfigLoad::E Load result.
     */
    GatewayConfigLoad::E loadYaml(const std::string& document, const P25RoamingConfig& roamingConfig, GatewayConfig& config)
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return config.load(root, roamingConfig);
    }

    /**
     * @brief Builds a systems list with one entry.
     * @param netId WACN ID text.
     * @param sysId System ID text.
     * @returns std::string YAML text of the systems key.
     */
    std::string oneSystem(const std::string& netId, const std::string& sysId)
    {
        return "systems:\n  - netId: \"" + netId + "\"\n    sysId: \"" + sysId + "\"\n";
    }
} // namespace

TEST_CASE("ISSI gateway configuration is disabled when the section is absent or not enabled", "[fne][issi][isgw][config][yaml]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    GatewayConfig config;
    CHECK_FALSE(config.enabled());

    // no gateway, as before the section existed; nothing else in the section is read
    yaml::Node root;
    REQUIRE(yaml::Parse(root, std::string("other: 1\n")));
    CHECK(config.load(root["issi"], roamingConfig) == GatewayConfigLoad::OK);
    CHECK_FALSE(config.enabled());

    CHECK(loadYaml("enable: false\nhomePeerId: 0\nsystems: 5\n", roamingConfig, config) == GatewayConfigLoad::OK);
    CHECK_FALSE(config.enabled());
    CHECK(config.homePeerId() == 0U);
    CHECK(config.systems().empty());

    // a disabled gateway needs no roaming
    CHECK(loadYaml("enable: false\n", P25RoamingConfig(), config) == GatewayConfigLoad::OK);
    CHECK_FALSE(config.enabled());
}

TEST_CASE("ISSI gateway configuration reads its home link and the remote systems it serves", "[fne][issi][isgw][config][yaml]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    GatewayConfig config;
    REQUIRE(loadYaml(GATEWAY + "systems:\n  - netId: \"A4C21\"\n    sysId: \"2F1\"\n  - netId: \"0xDEE00\"\n    sysId: \"911\"\n",
        roamingConfig, config) == GatewayConfigLoad::OK);
    CHECK(config.enabled());
    CHECK(config.homePeerId() == 9000990U);
    REQUIRE(config.systems().size() == 2U);
    CHECK(config.systems()[0U].netId == 0xA4C21U);
    CHECK(config.systems()[0U].sysId == 0x2F1U);
    CHECK(config.systems()[0U].rfssId == 0U);
    // another system of this WACN is another system
    CHECK(config.systems()[1U].netId == 0xDEE00U);
    CHECK(config.systems()[1U].sysId == 0x911U);

    // a failed reload leaves the gateway disabled, never half configured
    CHECK(loadYaml(GATEWAY + "systems: []\n", roamingConfig, config) == GatewayConfigLoad::INVALID_SYSTEMS);
    CHECK_FALSE(config.enabled());
    CHECK(config.homePeerId() == 0U);
    CHECK(config.systems().empty());
}

TEST_CASE("ISSI gateway configuration requires P25 roaming of the gateway's own system", "[fne][issi][isgw][config][yaml]")
{
    GatewayConfig config;
    const std::string valid = GATEWAY + oneSystem("A4C21", "2F1");

    // no identity at all
    CHECK(loadYaml(valid, P25RoamingConfig(), config) == GatewayConfigLoad::ROAMING_REQUIRED);
    CHECK_FALSE(config.enabled());

    // an identity of a whole WACN (System ID 0) enforces the identity but cannot roam
    yaml::Node system;
    REQUIRE(yaml::Parse(system, std::string("systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"0\"\n")));
    P25RoamingConfig wacnOnly;
    REQUIRE(wacnOnly.load(system) == RoamingConfigLoad::OK);
    REQUIRE(wacnOnly.enforced());
    REQUIRE_FALSE(wacnOnly.enabled());
    CHECK(loadYaml(valid, wacnOnly, config) == GatewayConfigLoad::ROAMING_REQUIRED);
    CHECK_FALSE(config.enabled());

    CHECK(loadYaml(valid, roamingSystem(), config) == GatewayConfigLoad::OK);
    CHECK(config.enabled());
}

TEST_CASE("ISSI gateway configuration refuses a home link peer ID outside 1 - 999999999", "[fne][issi][isgw][config][yaml]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    const std::string systems = oneSystem("A4C21", "2F1");
    GatewayConfig config;

    CHECK(loadYaml("enable: true\n" + systems, roamingConfig, config) == GatewayConfigLoad::INVALID_HOME_PEER);
    CHECK(loadYaml("enable: true\nhomePeerId: 0\n" + systems, roamingConfig, config) == GatewayConfigLoad::INVALID_HOME_PEER);
    CHECK(loadYaml("enable: true\nhomePeerId: 1000000000\n" + systems, roamingConfig, config) ==
        GatewayConfigLoad::INVALID_HOME_PEER);
    CHECK_FALSE(config.enabled());

    CHECK(loadYaml("enable: true\nhomePeerId: 1\n" + systems, roamingConfig, config) == GatewayConfigLoad::OK);
    CHECK(config.homePeerId() == 1U);
    CHECK(loadYaml("enable: true\nhomePeerId: 999999999\n" + systems, roamingConfig, config) == GatewayConfigLoad::OK);
    CHECK(config.homePeerId() == 999999999U);
}

TEST_CASE("ISSI gateway configuration refuses an absent, empty, malformed or invalid systems list",
    "[fne][issi][isgw][config][yaml]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    GatewayConfig config;

    auto refused = [&](const std::string& systems) {
        INFO(systems);
        CHECK(loadYaml(GATEWAY + systems, roamingConfig, config) == GatewayConfigLoad::INVALID_SYSTEMS);
        CHECK_FALSE(config.enabled());
    };
    auto accepted = [&](const std::string& systems) {
        INFO(systems);
        CHECK(loadYaml(GATEWAY + systems, roamingConfig, config) == GatewayConfigLoad::OK);
        CHECK(config.enabled());
    };

    SECTION("Shape") {
        refused("");
        refused("systems: []\n");
        refused("systems: 5\n");
        refused("systems:\n  netId: \"A4C21\"\n  sysId: \"2F1\"\n");
        refused("systems:\n  - \"A4C21\"\n");
        refused("systems:\n  - netId: \"A4C21\"\n");
        refused("systems:\n  - sysId: \"2F1\"\n");
    }

    SECTION("Values") {
        refused(oneSystem("G4C21", "2F1"));
        refused(oneSystem("A4C21", "2G1"));
        refused(oneSystem("0", "2F1"));
        refused(oneSystem("A4C21", "0"));
        refused(oneSystem("100000", "2F1"));
        refused(oneSystem("A4C21", "1000"));
        accepted(oneSystem("FFFFF", "FFF"));
        accepted(oneSystem("1", "1"));
    }

    SECTION("Protected_WACN") {
        // BEE00 - BEEFF is never served (see AGENTS.md); the range ends are exact
        refused(oneSystem("BEE00", "2F1"));
        refused(oneSystem("BEE80", "2F1"));
        refused(oneSystem("BEEFF", "2F1"));
        accepted(oneSystem("BEDFF", "2F1"));
        accepted(oneSystem("BEF00", "2F1"));
    }

    SECTION("This_System_And_Duplicates") {
        refused(oneSystem("DEE00", "13B"));
        refused("systems:\n  - netId: \"A4C21\"\n    sysId: \"2F1\"\n  - netId: \"0A4C21\"\n    sysId: \"2f1\"\n");
        accepted("systems:\n  - netId: \"A4C21\"\n    sysId: \"2F1\"\n  - netId: \"A4C21\"\n    sysId: \"2F2\"\n");
    }

    SECTION("Count") {
        // the home FNE admits a gateway listing 1 - ROAM_ISGW_MAX_SYSTEMS systems
        std::string list = "systems:\n";
        for (uint32_t i = 1U; i <= ROAM_ISGW_MAX_SYSTEMS; i++) {
            char entry[64];
            ::snprintf(entry, sizeof(entry), "  - netId: \"A4C21\"\n    sysId: \"%X\"\n", i);
            list += entry;
        }

        accepted(list);
        CHECK(config.systems().size() == ROAM_ISGW_MAX_SYSTEMS);
        refused(list + "  - netId: \"A4C22\"\n    sysId: \"1\"\n");
    }
}

TEST_CASE("ISSI gateway configuration set applies the validation of load", "[fne][issi][isgw][config]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    GatewayConfig config;
    const std::vector<RfssIdentity> systems = { RfssIdentity{ 0xA4C21U, 0x2F1U, 0x00U } };

    CHECK(config.set(9000990U, systems, roamingConfig) == GatewayConfigLoad::OK);
    CHECK(config.enabled());
    CHECK(config.homePeerId() == 9000990U);

    CHECK(config.set(9000990U, std::vector<RfssIdentity>(), roamingConfig) == GatewayConfigLoad::INVALID_SYSTEMS);
    CHECK_FALSE(config.enabled());
    CHECK(config.set(0U, systems, roamingConfig) == GatewayConfigLoad::INVALID_HOME_PEER);
    CHECK(config.set(9000990U, systems, P25RoamingConfig()) == GatewayConfigLoad::ROAMING_REQUIRED);
    CHECK(config.set(9000990U, { RfssIdentity{ 0xBEE10U, 0x001U, 0x00U } }, roamingConfig) == GatewayConfigLoad::INVALID_SYSTEMS);
    CHECK_FALSE(config.enabled());

    CHECK(GatewayConfig::validSystems(systems, 0xDEE00U, 0x13BU));
    CHECK_FALSE(GatewayConfig::validSystems(systems, 0xA4C21U, 0x2F1U));
}

TEST_CASE("ISSI gateway configuration serves only the remote systems it lists", "[fne][issi][isgw][config]")
{
    const P25RoamingConfig roamingConfig = roamingSystem();
    GatewayConfig config;
    CHECK_FALSE(config.serves(0xA4C21U, 0x2F1U));

    REQUIRE(config.set(9000990U, { RfssIdentity{ 0xA4C21U, 0x2F1U, 0x00U }, RfssIdentity{ 0xA4C22U, 0x001U, 0x00U } },
        roamingConfig) == GatewayConfigLoad::OK);
    CHECK(config.serves(0xA4C21U, 0x2F1U));
    CHECK(config.serves(0xA4C22U, 0x001U));
    CHECK_FALSE(config.serves(0xA4C21U, 0x2F2U));
    CHECK_FALSE(config.serves(0xA4C22U, 0x2F1U));
    CHECK_FALSE(config.serves(0xDEE00U, 0x13BU));

    // a failed set leaves nothing served
    REQUIRE(config.set(0U, { RfssIdentity{ 0xA4C21U, 0x2F1U, 0x00U } }, roamingConfig) == GatewayConfigLoad::INVALID_HOME_PEER);
    CHECK_FALSE(config.serves(0xA4C21U, 0x2F1U));
}
