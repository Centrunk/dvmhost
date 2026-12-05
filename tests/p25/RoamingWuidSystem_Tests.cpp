// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */

#include <catch2/catch_test_macros.hpp>

#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"
#include "common/yaml/Yaml.h"
#include "fne/network/P25RoamingConfig.h"
#include "host/p25/lookups/P25WuidLookup.h"

#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Loads an FNE system section from YAML text.
     * @param keys Keys after the enforced identity DEE00/13B.
     * @param[out] config Configuration to load.
     * @returns RoamingConfigLoad::E Load result.
     */
    RoamingConfigLoad::E loadSystem(const std::string& keys, P25RoamingConfig& config)
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"13B\"\n") + keys));
        return config.load(root);
    }

    /**
     * @brief Parses an RPTC configuration JSON text.
     * @param text JSON text.
     * @param[out] peer Offered identity.
     * @returns bool True if parseConfig() accepted the object.
     */
    bool parseOffer(const std::string& text, RoamingPeerConfig& peer)
    {
        json::value v;
        REQUIRE(json::parse(v, text).empty());
        return P25Roaming::parseConfig(v.get<json::object>(), peer);
    }
} // namespace

TEST_CASE("P25 roaming system WUID field: known-answer encodings", "[p25][roaming][wuid][codec]")
{
    SECTION("ROAM_SERVING_REG with the WUID held, 24 octets") {
        // octets 0-5 header, 6-13 SUID, 14-19 serving RFSS, 20 presence, 21-23 WUID held (TN.1000 unit mobility)
        const uint8_t expected[24U] = {
            0x01U, 0x05U, 0x11U, 0x22U, 0x33U, 0x44U,                               // version 1, hop 5, txn
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U,                 // SUID DEE00.911.001234
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U,                               // serving DEE00.13B.01
            0x01U,                                                                  // Confirmed
            0x89U, 0x54U, 0x42U                                                     // WUID 9000002
        };

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        msg.version = 1U;
        msg.hopCount = 5U;
        msg.txnId = 0x11223344U;
        msg.suid = { 0xDEE00U, 0x911U, 0x001234U };
        msg.serving = { 0xDEE00U, 0x13BU, 0x01U };
        msg.presence = RoamPresence::CONFIRMED;
        msg.hasWuid = true;
        msg.wuid = 9000002U;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_REG_WUID_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + 24U) == std::vector<uint8_t>(expected, expected + 24U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, expected, 24U, decoded) == RoamDecode::OK);
        CHECK(decoded.hasWuid);
        CHECK(decoded.wuid == 9000002U);
        CHECK(decoded.presence == RoamPresence::CONFIRMED);

        // the 21 octet form is the same message without the field
        RoamingMessage plain;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, expected, 21U, plain) == RoamDecode::OK);
        CHECK_FALSE(plain.hasWuid);
    }

    SECTION("ROAM_SERVING_REG_RSP with the unit service profile and the system WUID, 30 octets") {
        // octets 14 result, 15-18 expires, 19 access, 20 flags, 21-26 profile, 27-29 system WUID
        const uint8_t expected[30U] = {
            0x01U, 0x04U, 0x00U, 0x00U, 0x00U, 0x2AU,
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U,
            0x00U, 0x00U, 0x00U, 0x9CU, 0x40U, 0x01U, 0x00U,                        // success, 40000 s, full, no flags
            0x03U, 0x00U, 0x00U, 0x00U, 0x03U, 0x00U,                               // u-ucall 3, u-availcheck 3
            0x89U, 0x54U, 0x40U                                                     // WUID 9000000
        };

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        msg.version = 1U;
        msg.hopCount = 4U;
        msg.txnId = 0x2AU;
        msg.suid = { 0xDEE00U, 0x911U, 0x001234U };
        msg.result = RoamResult::SUCCESS;
        msg.expires = 40000U;
        msg.access = RoamAccess::FULL;
        msg.hasUnitProfile = true;
        msg.unitProfile.unitCall = 3U;
        msg.unitProfile.availCheck = 3U;
        msg.hasWuid = true;
        msg.wuid = 9000000U;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_REG_RSP_PROFILE_WUID_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + 30U) == std::vector<uint8_t>(expected, expected + 30U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, expected, 30U, decoded) == RoamDecode::OK);
        CHECK(decoded.hasUnitProfile);
        CHECK(decoded.unitProfile.unitCall == 3U);
        CHECK(decoded.hasWuid);
        CHECK(decoded.wuid == 9000000U);

        // without the profile the WUID moves up to octets 21-23
        msg.hasUnitProfile = false;
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_REG_RSP_WUID_LEN);
        CHECK(buffer[21U] == 0x89U);
        CHECK(buffer[22U] == 0x54U);
        CHECK(buffer[23U] == 0x40U);
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, buffer, 24U, decoded) == RoamDecode::OK);
        CHECK_FALSE(decoded.hasUnitProfile);
        CHECK(decoded.wuid == 9000000U);
    }
}

TEST_CASE("P25 roaming system WUID field: boundaries", "[p25][roaming][wuid][codec]")
{
    RoamingMessage reg;
    reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
    reg.txnId = 1U;
    reg.suid = { 0xDEE00U, 0x911U, 0x001234U };
    reg.serving = { 0xDEE00U, 0x13BU, 0x01U };
    reg.hasWuid = true;

    uint8_t buffer[MSG_ROAM_MAX_LEN];

    // 0 (none) and the largest assignable WUID encode; the reserved addresses above it do not
    reg.wuid = 0U;
    CHECK(P25Roaming::encode(reg, buffer, sizeof(buffer)) == 24U);
    reg.wuid = ROAM_MAX_WUID;
    REQUIRE(P25Roaming::encode(reg, buffer, sizeof(buffer)) == 24U);
    RoamingMessage decoded;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, buffer, 24U, decoded) == RoamDecode::OK);
    reg.wuid = ROAM_MAX_WUID + 1U;
    CHECK(P25Roaming::encode(reg, buffer, sizeof(buffer)) == 0U);
    buffer[23U] = 0xFCU;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, buffer, 24U, decoded) == RoamDecode::OUT_OF_RANGE);

    // one octet short or long is malformed
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, buffer, 23U, decoded) == RoamDecode::MALFORMED_LENGTH);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG, buffer, 25U, decoded) == RoamDecode::MALFORMED_LENGTH);

    // a short buffer encodes nothing
    reg.wuid = 1U;
    CHECK(P25Roaming::encode(reg, buffer, 23U) == 0U);

    // only a success carries the WUID
    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
    rsp.txnId = 2U;
    rsp.suid = reg.suid;
    rsp.result = RoamResult::MME_SU_REG_DISALLOWED;
    rsp.hasWuid = true;
    rsp.wuid = 9000000U;
    CHECK(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 0U);
    rsp.result = RoamResult::SUCCESS;
    rsp.access = RoamAccess::FULL;
    REQUIRE(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 24U);
    buffer[14U] = RoamResult::MME_SU_REG_DISALLOWED;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, buffer, 24U, decoded) == RoamDecode::OUT_OF_RANGE);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_REG_RSP, buffer, 25U, decoded) == RoamDecode::MALFORMED_LENGTH);

    // no other message carries it
    RoamingMessage dereg;
    dereg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
    dereg.txnId = 3U;
    dereg.suid = reg.suid;
    dereg.serving = reg.serving;
    dereg.hasWuid = true;
    CHECK(P25Roaming::encode(dereg, buffer, sizeof(buffer)) == 0U);
    dereg.hasWuid = false;
    REQUIRE(P25Roaming::encode(dereg, buffer, sizeof(buffer)) == MSG_ROAM_SERVING_DEREG_LEN);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_SERVING_DEREG, buffer, MSG_ROAM_SERVING_DEREG_LEN + 3U, decoded) == RoamDecode::MALFORMED_LENGTH);
}

TEST_CASE("P25 roaming system WUIDs: login negotiation", "[p25][roaming][wuid][login]")
{
    SECTION("RPTC ACK byte 0 bit 4") {
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, ROAM_VERSION, true) == CONFIG_ACK_ROAMING_LEN);
        CHECK(payload[0U] == 0xF0U);

        bool capable = false;
        bool unitCall = false;
        bool systemWuid = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        uint8_t version = 0U;
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, &unitCall, &version, &systemWuid));
        CHECK(capable);
        CHECK(unitCall);
        CHECK(systemWuid);

        // without unit call control the bit is never set, and a stray bit 4 is not read as an assignment
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, false, ROAM_VERSION, true) == CONFIG_ACK_ROAMING_LEN);
        CHECK(payload[0U] == 0xC0U);
        payload[0U] = 0xD0U;
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, &unitCall, &version, &systemWuid));
        CHECK_FALSE(systemWuid);

        // the ACK of a master built before system WUIDs (bits 7, 6 and 5) negotiates none
        payload[0U] = 0xE0U;
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, &unitCall, &version, &systemWuid));
        CHECK(unitCall);
        CHECK_FALSE(systemWuid);

        // the 1 byte payload of an FNE without roaming
        payload[0U] = CONFIG_ACK_ALT_DIAG_PORT;
        systemWuid = true;
        REQUIRE(P25Roaming::decodeConfigAck(payload, 1U, capable, netId, sysId, &unitCall, &version, &systemWuid));
        CHECK_FALSE(systemWuid);
    }

    SECTION("RPTC p25Roaming members") {
        json::object offer = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true, true, true, 9000000U, 9000010U);
        json::object config = json::object();
        config["p25Roaming"].set<json::object>(offer);
        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.unitCall);
        CHECK(peer.systemWuid);
        CHECK(peer.wuidStart == 9000000U);
        CHECK(peer.wuidEnd == 9000010U);

        // offered only with roaming and unit call control: an older master's object is unchanged
        json::object noCall = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true, false, true, 9000000U, 9000010U);
        CHECK(noCall.find("systemWuid") == noCall.end());
        CHECK(noCall.find("wuidStart") == noCall.end());
        json::object plain = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x01U, true, true);
        CHECK(plain.find("systemWuid") == plain.end());

        // an offer without a pool, or without unit call control, is no offer; a non-numeric member rejects the object
        REQUIRE(parseOffer("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"unitCall\": 1, \"systemWuid\": 1 }}", peer));
        CHECK_FALSE(peer.systemWuid);
        REQUIRE(parseOffer("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"systemWuid\": 1, \"wuidStart\": 5, \"wuidEnd\": 9 }}", peer));
        CHECK_FALSE(peer.systemWuid);
        CHECK(peer.wuidStart == 0U);
        RoamingPeerConfig rejected;
        CHECK_FALSE(parseOffer("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"unitCall\": 1, \"systemWuid\": \"yes\" }}", rejected));
        CHECK_FALSE(parseOffer("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"unitCall\": 1, \"systemWuid\": 1, \"wuidStart\": \"1\", \"wuidEnd\": 9 }}", rejected));
    }
}

TEST_CASE("P25 roaming system WUIDs: FNE configuration", "[p25][roaming][wuid][config]")
{
    SECTION("loader") {
        P25RoamingConfig config;
        REQUIRE(loadSystem("p25RoamingWuidStart: 9000000\np25RoamingWuidEnd: 9000010\n", config) == RoamingConfigLoad::OK);
        CHECK(config.wuidStart() == 9000000U);
        CHECK(config.wuidEnd() == 9000010U);

        // absent, or both 0, leaves every site to its own pool
        REQUIRE(loadSystem("", config) == RoamingConfigLoad::OK);
        CHECK(config.wuidStart() == 0U);
        REQUIRE(loadSystem("p25RoamingWuidStart: 0\np25RoamingWuidEnd: 0\n", config) == RoamingConfigLoad::OK);
        CHECK(config.wuidStart() == 0U);

        // one key alone, a reversed range, or a range into the reserved addresses fails startup
        CHECK(loadSystem("p25RoamingWuidStart: 9000000\n", config) == RoamingConfigLoad::INVALID_WUID_POOL);
        CHECK(loadSystem("p25RoamingWuidEnd: 9000000\n", config) == RoamingConfigLoad::INVALID_WUID_POOL);
        CHECK(loadSystem("p25RoamingWuidStart: 9000010\np25RoamingWuidEnd: 9000000\n", config) == RoamingConfigLoad::INVALID_WUID_POOL);
        CHECK(loadSystem("p25RoamingWuidStart: 16777200\np25RoamingWuidEnd: 16777212\n", config) == RoamingConfigLoad::INVALID_WUID_POOL);
        CHECK(config.wuidStart() == 0U);
        REQUIRE(loadSystem("p25RoamingWuidStart: 16777200\np25RoamingWuidEnd: 16777211\n", config) == RoamingConfigLoad::OK);
        CHECK(config.wuidEnd() == ROAM_MAX_WUID);
        REQUIRE(loadSystem("p25RoamingWuidStart: 7\np25RoamingWuidEnd: 7\n", config) == RoamingConfigLoad::OK);
        CHECK(config.wuidStart() == 7U);

        // without roaming the keys are not read
        yaml::Node root;
        REQUIRE(yaml::Parse(root, std::string("systemIdentityEnforcement: false\np25RoamingWuidStart: 9000000\n")));
        CHECK(config.load(root) == RoamingConfigLoad::OK);
        CHECK(config.wuidStart() == 0U);
    }

    SECTION("which site hosts the FNE assigns WUIDs for") {
        P25RoamingConfig config;
        REQUIRE(loadSystem("p25RoamingWuidStart: 9000000\np25RoamingWuidEnd: 9000010\n", config) == RoamingConfigLoad::OK);

        RoamingPeerConfig host;
        host.roaming = true;
        host.unitCall = true;
        host.systemWuid = true;
        host.wuidStart = 9000000U;
        host.wuidEnd = 9000010U;
        CHECK(config.evaluateSystemWuid(host) == RoamingWuidLogin::ASSIGNED);

        // a larger host pool holds the system pool; a host pool missing a WUID at either end does not
        host.wuidStart = 8000000U;
        host.wuidEnd = 9999999U;
        CHECK(config.evaluateSystemWuid(host) == RoamingWuidLogin::ASSIGNED);
        host.wuidStart = 9000001U;
        CHECK(config.evaluateSystemWuid(host) == RoamingWuidLogin::OUTSIDE_HOST_POOL);
        host.wuidStart = 9000000U;
        host.wuidEnd = 9000009U;
        CHECK(config.evaluateSystemWuid(host) == RoamingWuidLogin::OUTSIDE_HOST_POOL);

        host.wuidEnd = 9000010U;
        host.systemWuid = false;
        CHECK(config.evaluateSystemWuid(host) == RoamingWuidLogin::NOT_OFFERED);

        host.systemWuid = true;
        P25RoamingConfig noPool;
        REQUIRE(loadSystem("", noPool) == RoamingConfigLoad::OK);
        CHECK(noPool.evaluateSystemWuid(host) == RoamingWuidLogin::NO_POOL);

        // the ACK flag follows the decision, and a refused link gets the 1 byte payload
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        REQUIRE(config.buildConfigAck(payload, sizeof(payload), false, ROAM_VERSION, true) == CONFIG_ACK_ROAMING_LEN);
        CHECK((payload[0U] & CONFIG_ACK_SYSTEM_WUID) != 0U);
        REQUIRE(config.buildConfigAck(payload, sizeof(payload), false, ROAM_VERSION, false) == CONFIG_ACK_ROAMING_LEN);
        CHECK((payload[0U] & CONFIG_ACK_SYSTEM_WUID) == 0U);
        CHECK(config.buildConfigAck(payload, sizeof(payload), true, ROAM_VERSION, true) == 1U);
    }
}

TEST_CASE("P25 roaming system WUIDs: a site takes the WUID the FNE assigned", "[p25][roaming][wuid][lookup]")
{
    p25::lookups::P25WuidLookup lookup;
    REQUIRE(lookup.setPool(100U, 103U));
    const p25::lookups::P25WuidLookup::SUID a = { 0xDEE00U, 0x911U, 1U };
    const p25::lookups::P25WuidLookup::SUID b = { 0xDEE00U, 0x911U, 2U };

    // the offer a site makes: the WUID it holds, otherwise its lowest free one
    CHECK(lookup.candidate(a) == 100U);

    uint32_t previous = 0U;
    REQUIRE(lookup.assign(a, 102U, previous));
    CHECK(previous == 0U);
    CHECK(lookup.candidate(a) == 102U);
    CHECK(lookup.candidate(b) == 100U);

    // a WUID names one SU, outside the pool none
    CHECK_FALSE(lookup.assign(b, 102U, previous));
    CHECK_FALSE(lookup.assign(b, 104U, previous));
    CHECK_FALSE(lookup.assign(b, 99U, previous));
    REQUIRE(lookup.assign(a, 102U, previous));

    // an SU holds one WUID: a new assignment moves it
    REQUIRE(lookup.assign(a, 101U, previous));
    CHECK(previous == 102U);
    p25::lookups::P25WuidLookup::SUID found;
    CHECK_FALSE(lookup.findByWuid(102U, found));
    REQUIRE(lookup.findByWuid(101U, found));
    CHECK(found.unitId == 1U);
    CHECK(lookup.count() == 1U);
}

TEST_CASE("P25 roaming WUID binding query: known-answer encodings", "[p25][roaming][wuid][codec]")
{
    SECTION("ROAM_HOST_WUID_QUERY, 9 octets") {
        // octets 0-5 header, 6-8 WUID asked about
        const uint8_t expected[9U] = {
            0x01U, 0x05U, 0x11U, 0x22U, 0x33U, 0x44U,                               // version 1, hop 5, txn
            0x89U, 0x54U, 0x42U                                                     // WUID 9000002
        };

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY;
        msg.version = 1U;
        msg.hopCount = 5U;
        msg.txnId = 0x11223344U;
        msg.wuid = 9000002U;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_HOST_WUID_QUERY_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + 9U) == std::vector<uint8_t>(expected, expected + 9U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, expected, 9U, decoded) == RoamDecode::OK);
        CHECK(decoded.txnId == 0x11223344U);
        CHECK(decoded.wuid == 9000002U);
        CHECK_FALSE(decoded.hasWuid);
        CHECK(P25Roaming::isHostWuid(NET_SUBFUNC::ROAM_HOST_WUID_QUERY));
        CHECK(P25Roaming::isRequest(NET_SUBFUNC::ROAM_HOST_WUID_QUERY));
        CHECK_FALSE(P25Roaming::isHostGroup(NET_SUBFUNC::ROAM_HOST_WUID_QUERY));
    }

    SECTION("ROAM_HOST_WUID_QUERY_RSP bound, with the group homed elsewhere, 25 octets") {
        // octets 6-8 WUID, 9 result, 10-17 SUID, 18-24 SGID
        const uint8_t expected[25U] = {
            0x01U, 0x04U, 0x00U, 0x00U, 0x00U, 0x2AU,
            0x89U, 0x54U, 0x40U,                                                    // WUID 9000000
            0x00U,                                                                  // success
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x12U, 0x34U,                 // SUID DEE00.911.001234
            0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U                         // SGID DEE00.911.0FA1
        };

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
        msg.version = 1U;
        msg.hopCount = 4U;
        msg.txnId = 0x2AU;
        msg.wuid = 9000000U;
        msg.result = RoamResult::SUCCESS;
        msg.suid = { 0xDEE00U, 0x911U, 0x001234U };
        msg.sgid = { 0xDEE00U, 0x911U, 0x0FA1U };

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == MSG_ROAM_HOST_WUID_QUERY_RSP_LEN);
        CHECK(std::vector<uint8_t>(buffer, buffer + 25U) == std::vector<uint8_t>(expected, expected + 25U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, expected, 25U, decoded) == RoamDecode::OK);
        CHECK(decoded.wuid == 9000000U);
        CHECK(decoded.result == RoamResult::SUCCESS);
        CHECK(decoded.suid == msg.suid);
        CHECK(decoded.sgid == msg.sgid);
    }

    SECTION("ROAM_HOST_WUID_QUERY_RSP bound, no group homed elsewhere: zero SGID octets") {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
        msg.txnId = 0x2BU;
        msg.wuid = 9000001U;
        msg.result = RoamResult::SUCCESS;
        msg.suid = { 0xDEE00U, 0x911U, 0x001235U };

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 25U);
        CHECK(std::vector<uint8_t>(buffer + 18U, buffer + 25U) == std::vector<uint8_t>(7U, 0x00U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, buffer, 25U, decoded) == RoamDecode::OK);
        CHECK(decoded.sgid.groupId == 0U);
        CHECK(decoded.suid == msg.suid);
    }

    SECTION("ROAM_HOST_WUID_QUERY_RSP not bound: result only") {
        const uint8_t expected[25U] = {
            0x01U, 0x05U, 0x00U, 0x00U, 0x00U, 0x07U,
            0x89U, 0x54U, 0x4AU,                                                    // WUID 9000010
            0x22U,                                                                  // MME_SU_UNKNOWN
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
        };

        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
        msg.version = 1U;
        msg.hopCount = 5U;
        msg.txnId = 7U;
        msg.wuid = 9000010U;
        msg.result = RoamResult::MME_SU_UNKNOWN;
        msg.suid = { 0xDEE00U, 0x911U, 0x001234U };                                 // never written without success

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        REQUIRE(P25Roaming::encode(msg, buffer, sizeof(buffer)) == 25U);
        CHECK(std::vector<uint8_t>(buffer, buffer + 25U) == std::vector<uint8_t>(expected, expected + 25U));

        RoamingMessage decoded;
        REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, expected, 25U, decoded) == RoamDecode::OK);
        CHECK(decoded.result == RoamResult::MME_SU_UNKNOWN);
        CHECK(decoded.suid.unitId == 0U);
    }
}

TEST_CASE("P25 roaming WUID binding query: boundaries", "[p25][roaming][wuid][codec]")
{
    uint8_t buffer[MSG_ROAM_MAX_LEN];
    RoamingMessage decoded;

    RoamingMessage query;
    query.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY;
    query.txnId = 1U;

    // $000000 and the reserved addresses name no system WUID
    query.wuid = 0U;
    CHECK(P25Roaming::encode(query, buffer, sizeof(buffer)) == 0U);
    query.wuid = ROAM_MAX_WUID + 1U;
    CHECK(P25Roaming::encode(query, buffer, sizeof(buffer)) == 0U);
    query.wuid = 1U;
    REQUIRE(P25Roaming::encode(query, buffer, sizeof(buffer)) == 9U);
    query.wuid = ROAM_MAX_WUID;
    REQUIRE(P25Roaming::encode(query, buffer, sizeof(buffer)) == 9U);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, buffer, 9U, decoded) == RoamDecode::OK);
    buffer[8U] = 0xFCU;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, buffer, 9U, decoded) == RoamDecode::OUT_OF_RANGE);
    buffer[6U] = 0x00U;
    buffer[7U] = 0x00U;
    buffer[8U] = 0x00U;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, buffer, 9U, decoded) == RoamDecode::OUT_OF_RANGE);

    // one octet short or long is malformed; a short buffer encodes nothing
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, buffer, 8U, decoded) == RoamDecode::MALFORMED_LENGTH);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY, buffer, 10U, decoded) == RoamDecode::MALFORMED_LENGTH);
    query.wuid = 1U;
    CHECK(P25Roaming::encode(query, buffer, 8U) == 0U);

    // the query never carries the Serving Registration WUID flag
    query.hasWuid = true;
    CHECK(P25Roaming::encode(query, buffer, sizeof(buffer)) == 0U);

    RoamingMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP;
    rsp.txnId = 2U;
    rsp.wuid = 9000000U;
    rsp.result = RoamResult::SUCCESS;

    // a success names a unit of an assigned system
    CHECK(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 0U);
    rsp.suid = { 0xDEE00U, 0x911U, 0x001234U };
    REQUIRE(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 25U);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, buffer, 24U, decoded) == RoamDecode::MALFORMED_LENGTH);
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, buffer, 26U, decoded) == RoamDecode::MALFORMED_LENGTH);
    std::vector<uint8_t> unitZero(buffer, buffer + 25U);
    unitZero[15U] = 0x00U;
    unitZero[16U] = 0x00U;
    unitZero[17U] = 0x00U;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, unitZero.data(), 25U, decoded) == RoamDecode::OUT_OF_RANGE);

    // a group, when named, has a nonzero Group ID in an assigned system
    std::vector<uint8_t> groupZero(buffer, buffer + 25U);
    groupZero[18U] = 0x0DU;
    groupZero[19U] = 0xEEU;
    groupZero[21U] = 0x09U;
    groupZero[22U] = 0x11U;
    CHECK(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, groupZero.data(), 25U, decoded) == RoamDecode::OUT_OF_RANGE);
    rsp.sgid = { 0xDEE00U, 0x911U, 0x0000U };
    REQUIRE(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 25U);
    CHECK(std::vector<uint8_t>(buffer + 18U, buffer + 25U) == std::vector<uint8_t>(7U, 0x00U));
    rsp.sgid = { 0x00000U, 0x000U, 0x0FA1U };
    CHECK(P25Roaming::encode(rsp, buffer, sizeof(buffer)) == 0U);

    // any other result is not read past the result octet
    std::vector<uint8_t> refused(25U, 0xFFU);
    refused[0U] = 0x01U;
    refused[6U] = 0x00U;
    refused[7U] = 0x00U;
    refused[8U] = 0x01U;
    refused[9U] = RoamResult::MME_SU_UNKNOWN;
    REQUIRE(P25Roaming::decode(NET_SUBFUNC::ROAM_HOST_WUID_QUERY_RSP, refused.data(), 25U, decoded) == RoamDecode::OK);
    CHECK(decoded.wuid == 1U);
    CHECK(decoded.suid.unitId == 0U);
}
