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

#include "fne/network/P25RoamingConfig.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/yaml/Yaml.h"

#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Loads a roaming configuration from YAML text holding the keys of the FNE system section.
     * @param document YAML text.
     * @param[out] config Configuration to load.
     * @returns RoamingConfigLoad::E Load result.
     */
    RoamingConfigLoad::E loadYaml(const std::string& document, P25RoamingConfig& config)
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return config.load(root);
    }

    /** @brief Roaming keys of the FNE system section, each set to a value other than its default. */
    const std::string ALL_KEYS =
        "systemIdentityEnforcement: true\n"
        "p25NetId: \"DEE00\"\n"
        "p25SysId: \"13B\"\n"
        "p25RoamingExpires: 20000\n"
        "p25RoamingUnitCall: 3\n"
        "p25RoamingUnitSecure: true\n"
        "p25RoamingGroupSystems:\n"
        "  - netId: \"DEE00\"\n"
        "    sysId: \"222\"\n"
        "    talkgroups:\n"
        "      - 4001\n"
        "      - 4002\n"
        "p25RoamingPeerSystems:\n"
        "  - peerId: 9119001\n"
        "    netId: \"DEE00\"\n"
        "    sysId: \"911\"\n";
} // namespace

TEST_CASE("FNE P25 roaming configuration reads every key by its exact name from YAML", "[p25][fne][roaming][config][yaml]")
{
    P25RoamingConfig config;

    REQUIRE(loadYaml(ALL_KEYS, config) == RoamingConfigLoad::OK);
    CHECK(config.enforced());
    CHECK(config.enabled());
    CHECK(config.netId() == 0xDEE00U);
    CHECK(config.sysId() == 0x13BU);
    CHECK(config.expires() == 20000U);
    CHECK(config.unitProfile().unitCall == RoamUnitCall::BOTH);
    CHECK(config.unitProfile().secure);

    REQUIRE(config.groupSystems().size() == 1U);
    CHECK(config.groupSystems()[0U].netId == 0xDEE00U);
    CHECK(config.groupSystems()[0U].sysId == 0x222U);
    CHECK(config.groupSystems()[0U].talkgroups == std::vector<uint32_t>({ 4001U, 4002U }));

    REQUIRE(config.peerSystems().size() == 1U);
    CHECK(config.peerSystems()[0U].peerId == 9119001U);
    CHECK(config.peerSystems()[0U].netId == 0xDEE00U);
    CHECK(config.peerSystems()[0U].sysId == 0x911U);

    // each key read on its own leaves the others at their defaults
    const std::string base = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n";
    REQUIRE(loadYaml(base, config) == RoamingConfigLoad::OK);
    CHECK(config.expires() == ROAM_DEFAULT_EXPIRES);
    CHECK(config.unitProfile().unitCall == RoamUnitCall::NONE);
    CHECK_FALSE(config.unitProfile().secure);
    CHECK(config.groupSystems().empty());
    CHECK(config.peerSystems().empty());

    REQUIRE(loadYaml(base + "p25RoamingExpires: 20000\n", config) == RoamingConfigLoad::OK);
    CHECK(config.expires() == 20000U);
    CHECK(config.unitProfile().unitCall == RoamUnitCall::NONE);

    REQUIRE(loadYaml(base + "p25RoamingUnitSecure: true\n", config) == RoamingConfigLoad::OK);
    CHECK(config.unitProfile().secure);
    CHECK(config.unitProfile().unitCall == RoamUnitCall::NONE);
    CHECK(config.expires() == ROAM_DEFAULT_EXPIRES);

    REQUIRE(loadYaml(base + "p25RoamingUnitSecure: false\n", config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.unitProfile().secure);

    REQUIRE(loadYaml(base + "p25RoamingGroupSystems:\n  - netId: \"DEE00\"\n    sysId: \"222\"\n    talkgroups:\n      - 7\n", config) ==
        RoamingConfigLoad::OK);
    REQUIRE(config.groupSystems().size() == 1U);
    CHECK(config.groupSystems()[0U].talkgroups == std::vector<uint32_t>({ 7U }));
    CHECK(config.peerSystems().empty());

    REQUIRE(loadYaml(base + "p25RoamingPeerSystems:\n  - peerId: 5\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::OK);
    REQUIRE(config.peerSystems().size() == 1U);
    CHECK(config.peerSystems()[0U].peerId == 5U);
    CHECK(config.groupSystems().empty());

    // a key spelled any other way is not read (key names are case sensitive)
    REQUIRE(loadYaml(base + "p25roamingunitcall: 3\nP25RoamingUnitSecure: true\np25RoamingExpiry: 20000\n"
        "p25RoamingGroupSystem:\n  - netId: \"DEE00\"\n    sysId: \"222\"\n    talkgroups:\n      - 7\n"
        "p25RoamingPeerSystem:\n  - peerId: 5\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::OK);
    CHECK(config.unitProfile().unitCall == RoamUnitCall::NONE);
    CHECK_FALSE(config.unitProfile().secure);
    CHECK(config.expires() == ROAM_DEFAULT_EXPIRES);
    CHECK(config.groupSystems().empty());
    CHECK(config.peerSystems().empty());
}

TEST_CASE("FNE P25 roaming configuration reads the unit-to-unit permission from YAML and rejects an invalid one", "[p25][fne][roaming][config][yaml]")
{
    P25RoamingConfig config;
    const std::string base = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n";

    // every valid value is read back as written
    const uint8_t values[] = { RoamUnitCall::NONE, RoamUnitCall::RECEIVE, RoamUnitCall::INITIATE, RoamUnitCall::BOTH };
    for (const uint8_t value : values) {
        INFO("p25RoamingUnitCall = " << static_cast<uint32_t>(value));
        REQUIRE(loadYaml(base + "p25RoamingUnitCall: " + std::to_string(value) + "\n", config) == RoamingConfigLoad::OK);
        CHECK(config.unitProfile().unitCall == value);
    }

    // one past the highest valid value stops the FNE from starting, and no identity is taken over
    CHECK(loadYaml(base + "p25RoamingUnitCall: 4\n", config) == RoamingConfigLoad::UNIT_CALL_INVALID);
    CHECK_FALSE(config.enabled());
    CHECK_FALSE(config.enforced());
    CHECK(loadYaml(base + "p25RoamingUnitCall: 255\n", config) == RoamingConfigLoad::UNIT_CALL_INVALID);

    // the check runs before, and independently of, the identity checks
    CHECK(loadYaml("p25RoamingUnitCall: 4\n", config) == RoamingConfigLoad::UNIT_CALL_INVALID);

    // the secure capability reads true only from true
    REQUIRE(loadYaml(base + "p25RoamingUnitSecure: true\n", config) == RoamingConfigLoad::OK);
    CHECK(config.unitProfile().secure);
    REQUIRE(loadYaml(base, config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.unitProfile().secure);
}

TEST_CASE("FNE P25 roaming configuration reads the group call permission and rejects an invalid one", "[p25][fne][roaming][config][yaml][gcall]")
{
    P25RoamingConfig config;
    const std::string base = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n";

    // absent is both permissions, which is also BACA's absent u-gcall
    REQUIRE(loadYaml(base, config) == RoamingConfigLoad::OK);
    CHECK(config.unitProfile().groupCall == RoamGroupCall::BOTH);

    const uint8_t values[] = { RoamGroupCall::NONE, RoamGroupCall::NON_EMERGENCY, RoamGroupCall::EMERGENCY, RoamGroupCall::BOTH };
    for (const uint8_t value : values) {
        INFO("p25RoamingGroupCall = " << static_cast<uint32_t>(value));
        REQUIRE(loadYaml(base + "p25RoamingGroupCall: " + std::to_string(value) + "\n", config) == RoamingConfigLoad::OK);
        CHECK(config.unitProfile().groupCall == value);
    }

    // one past the highest stops the FNE from starting, with or without an identity
    CHECK(loadYaml(base + "p25RoamingGroupCall: 4\n", config) == RoamingConfigLoad::GROUP_CALL_INVALID);
    CHECK_FALSE(config.enabled());
    CHECK(loadYaml("p25RoamingGroupCall: 255\n", config) == RoamingConfigLoad::GROUP_CALL_INVALID);
}

TEST_CASE("FNE P25 roaming configuration reads the call idle timeout and never lets it shorten", "[p25][fne][roaming][config][yaml][idle]")
{
    P25RoamingConfig config;
    const std::string base = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n";

    // absent keeps the 40 second timer of earlier builds
    REQUIRE(loadYaml(base, config) == RoamingConfigLoad::OK);
    CHECK(config.callIdleTimeout() == 40U);

    // the minimum, a longer value and the largest value whose milliseconds fit 32 bits are taken
    for (const uint32_t value : { 40U, 41U, 600U, 4294967U }) {
        INFO("p25RoamingCallIdleTimeout = " << value);
        REQUIRE(loadYaml(base + "p25RoamingCallIdleTimeout: " + std::to_string(value) + "\n", config) == RoamingConfigLoad::OK);
        CHECK(config.callIdleTimeout() == value);
    }

    // one below the minimum, zero and one past the largest stop the FNE from starting
    for (const uint32_t value : { 39U, 0U, 4294968U }) {
        INFO("p25RoamingCallIdleTimeout = " << value);
        CHECK(loadYaml(base + "p25RoamingCallIdleTimeout: " + std::to_string(value) + "\n", config) == RoamingConfigLoad::CALL_IDLE_TIMEOUT_INVALID);
    }

    // a reload without the key returns to the default; the setter refuses the same values and keeps the last good one
    REQUIRE(loadYaml(base + "p25RoamingCallIdleTimeout: 90\n", config) == RoamingConfigLoad::OK);
    REQUIRE(loadYaml(base, config) == RoamingConfigLoad::OK);
    CHECK(config.callIdleTimeout() == 40U);
    CHECK(config.setCallIdleTimeout(120U));
    CHECK_FALSE(config.setCallIdleTimeout(39U));
    CHECK(config.callIdleTimeout() == 120U);
}

TEST_CASE("FNE P25 roaming configuration reads the home state file path, empty when absent or roaming is off",
    "[p25][fne][roaming][config][yaml][persist]")
{
    // absent: the home records stay in memory only, as before the key existed
    P25RoamingConfig config;
    REQUIRE(loadYaml(ALL_KEYS, config) == RoamingConfigLoad::OK);
    CHECK(config.stateFile().empty());

    REQUIRE(loadYaml(ALL_KEYS + "p25RoamingStateFile: \"/var/lib/dvm/p25-roaming-state.dat\"\n", config) == RoamingConfigLoad::OK);
    CHECK(config.stateFile() == "/var/lib/dvm/p25-roaming-state.dat");

    // the key is read only while roaming is available
    REQUIRE(loadYaml("systemIdentityEnforcement: false\np25RoamingStateFile: \"/tmp/x\"\n", config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.enabled());
    CHECK(config.stateFile().empty());
}

TEST_CASE("FNE P25 roaming configuration reads the ISSI gateway systems and guard time", "[p25][fne][roaming][config][yaml][isgw]")
{
    // ALL_KEYS is system DEE00.13B and pins peer 9119001 to DEE00.911
    auto gatewaySystems = [](const std::string& entries) {
        return ALL_KEYS + "p25RoamingIssiGatewaySystems:\n" + entries;
    };

    SECTION("Absent_Admits_No_Gateway") {
        P25RoamingConfig config;
        REQUIRE(loadYaml(ALL_KEYS, config) == RoamingConfigLoad::OK);
        CHECK(config.issiGatewaySystems().empty());
        CHECK_FALSE(config.issiGatewaySystemAllowed(0xA4C21U, 0x2F1U));
        CHECK(config.issiGatewayGuardTime() == ROAM_ISSI_GATEWAY_GUARD_TIME_DEFAULT);
        CHECK(config.issiGatewayGuardTime() == 10U);
    }

    SECTION("Example_Form") {
        // the form shown in configs/fne-config.example.yml
        P25RoamingConfig config;
        REQUIRE(loadYaml(gatewaySystems("  - netId: \"A4C21\"\n    sysId: \"2F1\"\n  - netId: \"BEDFF\"\n    sysId: \"1\"\n"
            "  - netId: \"BEF00\"\n    sysId: \"FFF\"\n") + "p25RoamingIssiGatewayGuardTime: 30\n", config) == RoamingConfigLoad::OK);
        REQUIRE(config.issiGatewaySystems().size() == 3U);
        CHECK(config.issiGatewaySystems()[0U].netId == 0xA4C21U);
        CHECK(config.issiGatewaySystems()[0U].sysId == 0x2F1U);
        CHECK(config.issiGatewaySystemAllowed(0xA4C21U, 0x2F1U));
        CHECK(config.issiGatewaySystemAllowed(0xBEDFFU, 0x001U));
        CHECK(config.issiGatewaySystemAllowed(0xBEF00U, 0xFFFU));
        CHECK_FALSE(config.issiGatewaySystemAllowed(0xA4C21U, 0x2F2U));
        CHECK_FALSE(config.issiGatewaySystemAllowed(0xDEE00U, 0x911U));
        CHECK(config.issiGatewayGuardTime() == 30U);

        // a reload without the keys returns to the defaults
        REQUIRE(loadYaml(ALL_KEYS, config) == RoamingConfigLoad::OK);
        CHECK(config.issiGatewaySystems().empty());
        CHECK(config.issiGatewayGuardTime() == 10U);
    }

    SECTION("Malformed_Entries_Stop_The_FNE") {
        const char* const entries[] = {
            "  netId: \"A4C21\"\n",                                         // not a sequence
            "  - \"A4C21\"\n",                                              // entry not a map
            "  - netId: \"A4C21\"\n",                                       // sysId missing
            "  - netId: \"A4C21\"\n    sysId: \"G1\"\n",                    // not hexadecimal
            "  - netId: \"0\"\n    sysId: \"2F1\"\n",                       // WACN ID 0
            "  - netId: \"A4C21\"\n    sysId: \"0\"\n",                     // System ID 0
            "  - netId: \"A4C21\"\n    sysId: \"1000\"\n",                  // System ID past FFF
            "  - netId: \"100000\"\n    sysId: \"2F1\"\n",                  // WACN ID past FFFFF
            "  - netId: \"BEE00\"\n    sysId: \"1\"\n",                     // protected WACN, first
            "  - netId: \"BEEFF\"\n    sysId: \"1\"\n",                     // protected WACN, last
            "  - netId: \"DEE00\"\n    sysId: \"13B\"\n",                   // this system
            "  - netId: \"DEE00\"\n    sysId: \"911\"\n",                   // pinned to an FNE link
            "  - netId: \"A4C21\"\n    sysId: \"2F1\"\n  - netId: \"a4c21\"\n    sysId: \"2f1\"\n",   // listed twice
        };

        for (const char* entry : entries) {
            INFO(entry);
            P25RoamingConfig config;
            CHECK(loadYaml(gatewaySystems(entry), config) == RoamingConfigLoad::INVALID_ISSI_GATEWAY_SYSTEMS);
            CHECK_FALSE(config.enabled());
        }

        // a system listed behind an FNE link is reached through that link, never through the gateways
        P25RoamingConfig config;
        const std::string behind = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n"
            "p25RoamingPeerSystems:\n  - peerId: 9001001\n    netId: \"DEE00\"\n    sysId: \"500\"\n    upstream: true\n"
            "    behind:\n      - netId: \"DEE00\"\n        sysId: \"444\"\n";
        CHECK(loadYaml(behind + "p25RoamingIssiGatewaySystems:\n  - netId: \"DEE00\"\n    sysId: \"444\"\n", config) ==
            RoamingConfigLoad::INVALID_ISSI_GATEWAY_SYSTEMS);
        CHECK(loadYaml(behind + "p25RoamingIssiGatewaySystems:\n  - netId: \"DEE00\"\n    sysId: \"445\"\n", config) ==
            RoamingConfigLoad::OK);
    }

    SECTION("At_Most_64_Systems") {
        std::string entries;
        for (uint32_t sysId = 1U; sysId <= ROAM_ISGW_MAX_SYSTEMS; sysId++) {
            entries += "  - netId: \"A4C21\"\n    sysId: \"" + std::to_string(sysId) + "\"\n";
        }

        P25RoamingConfig config;
        REQUIRE(loadYaml(gatewaySystems(entries), config) == RoamingConfigLoad::OK);
        CHECK(config.issiGatewaySystems().size() == 64U);

        entries += "  - netId: \"A4C22\"\n    sysId: \"1\"\n";
        CHECK(loadYaml(gatewaySystems(entries), config) == RoamingConfigLoad::INVALID_ISSI_GATEWAY_SYSTEMS);
    }

    SECTION("Guard_Time_Bounds") {
        for (const uint32_t value : { 1U, 300U }) {
            INFO("p25RoamingIssiGatewayGuardTime = " << value);
            P25RoamingConfig config;
            REQUIRE(loadYaml(ALL_KEYS + "p25RoamingIssiGatewayGuardTime: " + std::to_string(value) + "\n", config) == RoamingConfigLoad::OK);
            CHECK(config.issiGatewayGuardTime() == value);
        }

        for (const uint32_t value : { 0U, 301U }) {
            INFO("p25RoamingIssiGatewayGuardTime = " << value);
            P25RoamingConfig config;
            CHECK(loadYaml(ALL_KEYS + "p25RoamingIssiGatewayGuardTime: " + std::to_string(value) + "\n", config) ==
                RoamingConfigLoad::ISSI_GATEWAY_GUARD_TIME_INVALID);
        }
    }

    SECTION("Read_Only_With_Roaming") {
        P25RoamingConfig config;
        REQUIRE(loadYaml("systemIdentityEnforcement: false\np25RoamingIssiGatewayGuardTime: 0\n"
            "p25RoamingIssiGatewaySystems:\n  - netId: \"BEE00\"\n    sysId: \"1\"\n", config) == RoamingConfigLoad::OK);
        CHECK_FALSE(config.enabled());
        CHECK(config.issiGatewaySystems().empty());
        CHECK(config.issiGatewayGuardTime() == 10U);
    }

    SECTION("Setters_Keep_A_System_Reached_One_Way") {
        P25RoamingConfig config;
        REQUIRE(loadYaml(ALL_KEYS, config) == RoamingConfigLoad::OK);

        std::vector<RfssIdentity> systems(1U);
        systems[0U].netId = 0xDEE00U;
        systems[0U].sysId = 0x911U;
        CHECK_FALSE(config.setIssiGatewaySystems(systems));
        CHECK(config.issiGatewaySystems().empty());

        systems[0U].sysId = 0x912U;
        REQUIRE(config.setIssiGatewaySystems(systems));
        CHECK(config.issiGatewaySystemAllowed(0xDEE00U, 0x912U));

        // pinning an FNE link to a system the gateways serve is refused, and the pins are kept
        std::vector<P25RoamingPeerSystem> pins(1U);
        pins[0U].peerId = 9119002U;
        pins[0U].netId = 0xDEE00U;
        pins[0U].sysId = 0x912U;
        CHECK_FALSE(config.setPeerSystems(pins));
        REQUIRE(config.peerSystems().size() == 1U);
        CHECK(config.peerSystems()[0U].sysId == 0x911U);

        CHECK(config.setIssiGatewayGuardTime(60U));
        CHECK_FALSE(config.setIssiGatewayGuardTime(0U));
        CHECK(config.issiGatewayGuardTime() == 60U);

        // roaming off takes no list
        P25RoamingConfig off;
        CHECK_FALSE(off.setIssiGatewaySystems(systems));
    }
}
