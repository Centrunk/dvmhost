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
