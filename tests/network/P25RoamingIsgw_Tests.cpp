// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Nyx Gallini
 *
 */
#include "common/Defines.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

// The ISSI gateway exchanges between a home FNE and its gateways. The expected bytes are written by hand from the
// field layouts: common header (version, hop count, transaction ID 0), then the fields in order, big-endian.

namespace
{
    /* Parses a JSON text that must be well formed. */
    json::object parsed(const std::string& text)
    {
        json::value value;
        REQUIRE(json::parse(value, text).empty());
        REQUIRE(value.is<json::object>());
        return value.get<json::object>();
    }

    /* Builds an RPTC configuration whose p25Roaming object carries an isgw member written as text. */
    json::object loginWith(const std::string& isgw)
    {
        return parsed("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"isgw\": " + isgw + " }}");
    }
} // namespace

TEST_CASE("P25 roaming ISSI gateway sub-functions", "[p25][network][roaming][isgw]")
{
    SECTION("Values_And_Classification") {
        CHECK(NET_SUBFUNC::ROAM_ISGW_ROLE == 0x20U);
        CHECK(NET_SUBFUNC::ROAM_ISGW_STATUS == 0x22U);
        CHECK(NET_SUBFUNC::ROAM_ISGW_ENVELOPE == 0x24U);

        CHECK(P25Roaming::isIsgw(NET_SUBFUNC::ROAM_ISGW_ROLE));
        CHECK(P25Roaming::isIsgw(NET_SUBFUNC::ROAM_ISGW_STATUS));
        CHECK(P25Roaming::isIsgw(NET_SUBFUNC::ROAM_ISGW_ENVELOPE));
        CHECK_FALSE(P25Roaming::isIsgw(NET_SUBFUNC::ROAM_HOST_WUID_RANGES));
        CHECK_FALSE(P25Roaming::isIsgw(0x21U));
        CHECK_FALSE(P25Roaming::isIsgw(NET_SUBFUNC::ROAM_SERVING_REG));

        // none is a fixed-length mobility message, so a peer that does not run them answers GEN_PROC_UNSUPPORTED
        CHECK(P25Roaming::messageLength(NET_SUBFUNC::ROAM_ISGW_ROLE) == 0U);
        CHECK(P25Roaming::messageLength(NET_SUBFUNC::ROAM_ISGW_STATUS) == 0U);
        CHECK(P25Roaming::messageLength(NET_SUBFUNC::ROAM_ISGW_ENVELOPE) == 0U);
    }

    SECTION("Envelope_Covers_Every_Message") {
        CHECK(MSG_ROAM_ANY_MAX_LEN <= ROAM_ISGW_INNER_MAX_LEN);
        CHECK(MSG_ROAM_HOST_WUID_RANGES_MAX_LEN <= ROAM_ISGW_INNER_MAX_LEN);
        CHECK(MSG_ROAM_SD_MAX_LEN <= ROAM_ISGW_INNER_MAX_LEN);
        CHECK(MSG_ROAM_ISGW_ENVELOPE_MAX_LEN == 144U);
    }
}

TEST_CASE("P25 roaming ISSI gateway role codec", "[p25][network][roaming][isgw]")
{
    const uint8_t active[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x01U, 0x02U, 0x03U, 0x04U };

    SECTION("Known_Bytes") {
        uint8_t buffer[MSG_ROAM_ISGW_ROLE_LEN];
        REQUIRE(P25Roaming::encodeIsgwRole(1U, RoamIsgwRole::ACTIVE, 0x01020304U, buffer, sizeof(buffer)) == sizeof(active));
        CHECK(::memcmp(buffer, active, sizeof(active)) == 0);

        uint8_t role = 0xFFU;
        uint32_t epoch = 0U;
        REQUIRE(P25Roaming::decodeIsgwRole(active, sizeof(active), role, epoch) == RoamDecode::OK);
        CHECK(role == RoamIsgwRole::ACTIVE);
        CHECK(epoch == 0x01020304U);

        const uint8_t standby[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU };
        REQUIRE(P25Roaming::encodeIsgwRole(1U, RoamIsgwRole::STANDBY, 0xFFFFFFFFU, buffer, sizeof(buffer)) == sizeof(standby));
        CHECK(::memcmp(buffer, standby, sizeof(standby)) == 0);
        REQUIRE(P25Roaming::decodeIsgwRole(standby, sizeof(standby), role, epoch) == RoamDecode::OK);
        CHECK(role == RoamIsgwRole::STANDBY);
        CHECK(epoch == 0xFFFFFFFFU);
    }

    SECTION("Undefined_Role_And_Epoch_Zero_Refused") {
        uint8_t buffer[MSG_ROAM_ISGW_ROLE_LEN];
        CHECK(P25Roaming::encodeIsgwRole(1U, 2U, 1U, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwRole(1U, RoamIsgwRole::ACTIVE, 0U, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwRole(0U, RoamIsgwRole::ACTIVE, 1U, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwRole(1U, RoamIsgwRole::ACTIVE, 1U, buffer, sizeof(buffer) - 1U) == 0U);
        CHECK(P25Roaming::encodeIsgwRole(1U, RoamIsgwRole::ACTIVE, 1U, nullptr, sizeof(buffer)) == 0U);

        uint8_t role = 0x55U;
        uint32_t epoch = 0x55U;
        uint8_t bad[sizeof(active)];
        ::memcpy(bad, active, sizeof(active));
        bad[6U] = 0x02U;
        CHECK(P25Roaming::decodeIsgwRole(bad, sizeof(bad), role, epoch) == RoamDecode::OUT_OF_RANGE);
        ::memcpy(bad, active, sizeof(active));
        ::memset(bad + 7U, 0x00U, 4U);
        CHECK(P25Roaming::decodeIsgwRole(bad, sizeof(bad), role, epoch) == RoamDecode::OUT_OF_RANGE);
        ::memcpy(bad, active, sizeof(active));
        bad[0U] = ROAM_VERSION + 1U;
        CHECK(P25Roaming::decodeIsgwRole(bad, sizeof(bad), role, epoch) == RoamDecode::BAD_VERSION);
        CHECK(role == 0x55U);
        CHECK(epoch == 0x55U);
    }

    SECTION("Length_Is_Exact") {
        uint8_t padded[sizeof(active) + 1U] = {};
        ::memcpy(padded, active, sizeof(active));
        uint8_t role = 0U;
        uint32_t epoch = 0U;
        for (uint32_t len = 0U; len < sizeof(active); len++) {
            INFO("length " << len);
            CHECK(P25Roaming::decodeIsgwRole(active, len, role, epoch) == RoamDecode::MALFORMED_LENGTH);
        }

        CHECK(P25Roaming::decodeIsgwRole(padded, sizeof(padded), role, epoch) == RoamDecode::MALFORMED_LENGTH);
        CHECK(P25Roaming::decodeIsgwRole(nullptr, sizeof(active), role, epoch) == RoamDecode::MALFORMED_LENGTH);
        CHECK(epoch == 0U);
    }
}

TEST_CASE("P25 roaming ISSI gateway status codec", "[p25][network][roaming][isgw]")
{
    const uint8_t readyActive[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x01U, 0x00U, 0x00U, 0x00U, 0x2AU };

    SECTION("Known_Bytes") {
        uint8_t buffer[MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(P25Roaming::encodeIsgwStatus(1U, true, RoamIsgwRole::ACTIVE, 42U, buffer, sizeof(buffer)) == sizeof(readyActive));
        CHECK(::memcmp(buffer, readyActive, sizeof(readyActive)) == 0);

        bool ready = false;
        uint8_t role = 0xFFU;
        uint32_t epoch = 0U;
        REQUIRE(P25Roaming::decodeIsgwStatus(readyActive, sizeof(readyActive), ready, role, epoch) == RoamDecode::OK);
        CHECK(ready);
        CHECK(role == RoamIsgwRole::ACTIVE);
        CHECK(epoch == 42U);
    }

    SECTION("Standby_Before_Any_Epoch") {
        // a gateway that has just logged in holds no epoch yet
        const uint8_t fresh[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        uint8_t buffer[MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(P25Roaming::encodeIsgwStatus(1U, false, RoamIsgwRole::STANDBY, 0U, buffer, sizeof(buffer)) == sizeof(fresh));
        CHECK(::memcmp(buffer, fresh, sizeof(fresh)) == 0);

        bool ready = true;
        uint8_t role = 0xFFU;
        uint32_t epoch = 1U;
        REQUIRE(P25Roaming::decodeIsgwStatus(fresh, sizeof(fresh), ready, role, epoch) == RoamDecode::OK);
        CHECK_FALSE(ready);
        CHECK(role == RoamIsgwRole::STANDBY);
        CHECK(epoch == 0U);
    }

    SECTION("Active_Needs_An_Epoch") {
        uint8_t buffer[MSG_ROAM_ISGW_STATUS_LEN];
        CHECK(P25Roaming::encodeIsgwStatus(1U, true, RoamIsgwRole::ACTIVE, 0U, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwStatus(1U, true, 2U, 1U, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwStatus(1U, true, RoamIsgwRole::ACTIVE, 1U, buffer, sizeof(buffer) - 1U) == 0U);

        uint8_t bad[sizeof(readyActive)];
        ::memcpy(bad, readyActive, sizeof(readyActive));
        ::memset(bad + 8U, 0x00U, 4U);
        bool ready = false;
        uint8_t role = 0x55U;
        uint32_t epoch = 0x55U;
        CHECK(P25Roaming::decodeIsgwStatus(bad, sizeof(bad), ready, role, epoch) == RoamDecode::OUT_OF_RANGE);
        ::memcpy(bad, readyActive, sizeof(readyActive));
        bad[7U] = 0x02U;
        CHECK(P25Roaming::decodeIsgwStatus(bad, sizeof(bad), ready, role, epoch) == RoamDecode::OUT_OF_RANGE);
        CHECK(role == 0x55U);
        CHECK(epoch == 0x55U);
    }

    SECTION("Reserved_Flags_Ignored") {
        uint8_t other[sizeof(readyActive)];
        ::memcpy(other, readyActive, sizeof(readyActive));
        other[6U] = 0x7FU;
        bool ready = true;
        uint8_t role = 0U;
        uint32_t epoch = 0U;
        REQUIRE(P25Roaming::decodeIsgwStatus(other, sizeof(other), ready, role, epoch) == RoamDecode::OK);
        CHECK_FALSE(ready);
    }

    SECTION("Length_Is_Exact") {
        bool ready = false;
        uint8_t role = 0U;
        uint32_t epoch = 0U;
        CHECK(P25Roaming::decodeIsgwStatus(readyActive, sizeof(readyActive) - 1U, ready, role, epoch) == RoamDecode::MALFORMED_LENGTH);
        uint8_t padded[sizeof(readyActive) + 1U] = {};
        ::memcpy(padded, readyActive, sizeof(readyActive));
        CHECK(P25Roaming::decodeIsgwStatus(padded, sizeof(padded), ready, role, epoch) == RoamDecode::MALFORMED_LENGTH);
        CHECK(P25Roaming::decodeIsgwStatus(nullptr, sizeof(readyActive), ready, role, epoch) == RoamDecode::MALFORMED_LENGTH);
    }
}

TEST_CASE("P25 roaming ISSI gateway envelope codec", "[p25][network][roaming][isgw]")
{
    // a QUERY header and nine octets stand for the carried message, which the envelope copies unread
    const std::vector<uint8_t> carried = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x2AU, 0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U,
        0x16U, 0x17U, 0x18U };
    const uint8_t expected[] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x07U, 0x0DU, 0xEEU, 0x00U, 0x01U,
        0x3BU, 0x06U, 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x2AU, 0x10U, 0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U, 0x18U };

    IsgwEnvelope envelope;
    envelope.epoch = 7U;
    envelope.netId = 0xDEE00U;
    envelope.sysId = 0x13BU;
    envelope.subFunc = NET_SUBFUNC::ROAM_QUERY;
    envelope.message = carried;

    SECTION("Known_Bytes") {
        uint8_t buffer[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
        REQUIRE(P25Roaming::encodeIsgwEnvelope(1U, envelope, buffer, sizeof(buffer)) == sizeof(expected));
        CHECK(::memcmp(buffer, expected, sizeof(expected)) == 0);

        IsgwEnvelope decoded;
        REQUIRE(P25Roaming::decodeIsgwEnvelope(expected, sizeof(expected), decoded) == RoamDecode::OK);
        CHECK(decoded.epoch == 7U);
        CHECK(decoded.netId == 0xDEE00U);
        CHECK(decoded.sysId == 0x13BU);
        CHECK(decoded.subFunc == NET_SUBFUNC::ROAM_QUERY);
        CHECK(decoded.message == carried);
    }

    SECTION("Carried_Length_Bounds") {
        uint8_t buffer[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN + 1U];

        // a carried message is at least a common header and at most ROAM_ISGW_INNER_MAX_LEN octets
        const uint32_t lengths[] = { ROAM_HEADER_LEN, ROAM_ISGW_INNER_MAX_LEN };
        for (uint32_t len : lengths) {
            INFO("carried " << len);
            IsgwEnvelope sized = envelope;
            sized.message.assign(len, 0x5AU);
            const uint32_t written = P25Roaming::encodeIsgwEnvelope(1U, sized, buffer, sizeof(buffer));
            REQUIRE(written == MSG_ROAM_ISGW_ENVELOPE_HDR_LEN + len);

            IsgwEnvelope decoded;
            REQUIRE(P25Roaming::decodeIsgwEnvelope(buffer, written, decoded) == RoamDecode::OK);
            CHECK(decoded.message == sized.message);
        }

        const uint32_t refused[] = { 0U, ROAM_HEADER_LEN - 1U, ROAM_ISGW_INNER_MAX_LEN + 1U };
        for (uint32_t len : refused) {
            INFO("carried " << len);
            IsgwEnvelope sized = envelope;
            sized.message.assign(len, 0x5AU);
            CHECK(P25Roaming::encodeIsgwEnvelope(1U, sized, buffer, sizeof(buffer)) == 0U);

            ::memcpy(buffer, expected, MSG_ROAM_ISGW_ENVELOPE_HDR_LEN);
            ::memset(buffer + MSG_ROAM_ISGW_ENVELOPE_HDR_LEN, 0x5AU, len);
            IsgwEnvelope decoded = envelope;
            CHECK(P25Roaming::decodeIsgwEnvelope(buffer, MSG_ROAM_ISGW_ENVELOPE_HDR_LEN + len, decoded) == RoamDecode::MALFORMED_LENGTH);
            CHECK(decoded.message == carried);
        }

        CHECK(P25Roaming::encodeIsgwEnvelope(1U, envelope, buffer, sizeof(expected) - 1U) == 0U);
        CHECK(P25Roaming::encodeIsgwEnvelope(1U, envelope, nullptr, sizeof(buffer)) == 0U);
        IsgwEnvelope decoded;
        CHECK(P25Roaming::decodeIsgwEnvelope(nullptr, sizeof(expected), decoded) == RoamDecode::MALFORMED_LENGTH);
    }

    SECTION("Epoch_Version_And_Nesting_Checked") {
        uint8_t buffer[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
        IsgwEnvelope bad = envelope;
        bad.epoch = 0U;
        CHECK(P25Roaming::encodeIsgwEnvelope(1U, bad, buffer, sizeof(buffer)) == 0U);
        CHECK(P25Roaming::encodeIsgwEnvelope(0U, envelope, buffer, sizeof(buffer)) == 0U);

        const uint8_t nested[] = { NET_SUBFUNC::ROAM_ISGW_ROLE, NET_SUBFUNC::ROAM_ISGW_STATUS, NET_SUBFUNC::ROAM_ISGW_ENVELOPE };
        for (uint8_t subFunc : nested) {
            INFO("carried sub-function " << (int)subFunc);
            bad = envelope;
            bad.subFunc = subFunc;
            CHECK(P25Roaming::encodeIsgwEnvelope(1U, bad, buffer, sizeof(buffer)) == 0U);

            uint8_t wire[sizeof(expected)];
            ::memcpy(wire, expected, sizeof(expected));
            wire[15U] = subFunc;
            IsgwEnvelope decoded = envelope;
            CHECK(P25Roaming::decodeIsgwEnvelope(wire, sizeof(wire), decoded) == RoamDecode::UNKNOWN_SUBFUNC);
            CHECK(decoded.subFunc == NET_SUBFUNC::ROAM_QUERY);
        }

        uint8_t wire[sizeof(expected)];
        ::memcpy(wire, expected, sizeof(expected));
        ::memset(wire + 6U, 0x00U, 4U);
        IsgwEnvelope decoded;
        CHECK(P25Roaming::decodeIsgwEnvelope(wire, sizeof(wire), decoded) == RoamDecode::OUT_OF_RANGE);
        ::memcpy(wire, expected, sizeof(expected));
        wire[0U] = 0x00U;
        CHECK(P25Roaming::decodeIsgwEnvelope(wire, sizeof(wire), decoded) == RoamDecode::BAD_VERSION);
    }

    SECTION("Remote_System_Checked_With_BEE00_Refused") {
        struct Case {
            uint32_t netId;
            uint32_t sysId;
            bool carried;
        };
        const Case cases[] = {
            { 0xBEDFFU, 0x001U, true }, { 0xBEE00U, 0x001U, false }, { 0xBEE80U, 0x001U, false }, { 0xBEEFFU, 0x001U, false },
            { 0xBEF00U, 0x001U, true }, { 0x00000U, 0x001U, false }, { 0x00001U, 0x000U, false }, { 0xFFFFFU, 0xFFFU, true },
        };

        for (const Case& c : cases) {
            INFO("WACN " << c.netId << " system " << c.sysId);
            IsgwEnvelope system = envelope;
            system.netId = c.netId;
            system.sysId = c.sysId;
            uint8_t buffer[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
            CHECK((P25Roaming::encodeIsgwEnvelope(1U, system, buffer, sizeof(buffer)) != 0U) == c.carried);

            uint8_t wire[sizeof(expected)];
            ::memcpy(wire, expected, sizeof(expected));
            wire[10U] = (uint8_t)(c.netId >> 16);
            wire[11U] = (uint8_t)(c.netId >> 8);
            wire[12U] = (uint8_t)c.netId;
            wire[13U] = (uint8_t)(c.sysId >> 8);
            wire[14U] = (uint8_t)c.sysId;
            IsgwEnvelope decoded;
            CHECK((P25Roaming::decodeIsgwEnvelope(wire, sizeof(wire), decoded) == RoamDecode::OK) == c.carried);
        }
    }
}

TEST_CASE("P25 roaming ISSI gateway login offer and RPTC ACK bit", "[p25][network][roaming][isgw]")
{
    SECTION("Offer_Round_Trips") {
        std::vector<RfssIdentity> systems(2U);
        systems[0U].netId = 0x00002U;
        systems[0U].sysId = 0x002U;
        systems[1U].netId = 0xA4C21U;
        systems[1U].sysId = 0xFFFU;

        json::object config;
        config["p25Roaming"].set<json::object>(P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x00U, true, true, false, 0U, 0U, false,
            systems));
        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(config, peer));
        CHECK(peer.isgw);
        REQUIRE(peer.isgwSystems.size() == 2U);
        CHECK(peer.isgwSystems[0U].netId == 0x00002U);
        CHECK(peer.isgwSystems[0U].sysId == 0x002U);
        CHECK(peer.isgwSystems[1U].netId == 0xA4C21U);
        CHECK(peer.isgwSystems[1U].sysId == 0xFFFU);

        // the offer as text, from a peer that sends numbers as doubles
        REQUIRE(P25Roaming::parseConfig(loginWith("{ \"version\": 1, \"systems\": [ { \"netId\": 2, \"sysId\": 2 } ] }"), peer));
        CHECK(peer.isgw);
        REQUIRE(peer.isgwSystems.size() == 1U);
    }

    SECTION("No_Offer_Leaves_The_Object_Unchanged") {
        json::object plain = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x00U, true, true);
        CHECK(plain.find("isgw") == plain.end());

        // no roaming offered, no gateway offered
        std::vector<RfssIdentity> systems(1U);
        systems[0U].netId = 2U;
        systems[0U].sysId = 2U;
        json::object identityOnly = P25Roaming::buildConfig(0xDEE00U, 0x13BU, 0x00U, false, false, false, 0U, 0U, false, systems);
        CHECK(identityOnly.find("isgw") == identityOnly.end());

        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(parsed("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315 }}"), peer));
        CHECK_FALSE(peer.isgw);
        CHECK(peer.isgwSystems.empty());

        REQUIRE(P25Roaming::parseConfig(parsed("{\"p25Roaming\": { \"version\": 1, \"netId\": 912896, \"sysId\": 315, \"roaming\": false, "
            "\"isgw\": { \"version\": 1, \"systems\": [ { \"netId\": 2, \"sysId\": 2 } ] } }}"), peer));
        CHECK_FALSE(peer.isgw);
        CHECK(peer.isgwSystems.empty());

        // a well formed object of version 0 offers nothing
        REQUIRE(P25Roaming::parseConfig(loginWith("{ \"version\": 0, \"systems\": [ { \"netId\": 2, \"sysId\": 2 } ] }"), peer));
        CHECK_FALSE(peer.isgw);
    }

    SECTION("Malformed_Offers_Refused") {
        const char* const offers[] = {
            "1",
            "{ \"systems\": [ { \"netId\": 2, \"sysId\": 2 } ] }",
            "{ \"version\": 1 }",
            "{ \"version\": 1, \"systems\": {} }",
            "{ \"version\": 1, \"systems\": [] }",
            "{ \"version\": 1, \"systems\": [ 1 ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 2 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 2, \"sysId\": 2.5 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 0, \"sysId\": 2 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 1048576, \"sysId\": 2 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 2, \"sysId\": 4096 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 781824, \"sysId\": 2 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 782079, \"sysId\": 2 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 912896, \"sysId\": 315 } ] }",
            "{ \"version\": 1, \"systems\": [ { \"netId\": 2, \"sysId\": 2 }, { \"netId\": 2, \"sysId\": 2 } ] }",
        };

        for (const char* offer : offers) {
            INFO(offer);
            RoamingPeerConfig peer;
            peer.netId = 0x55U;
            CHECK_FALSE(P25Roaming::parseConfig(loginWith(offer), peer));
            CHECK(peer.netId == 0x55U);
        }

        // BEE00 and BEEFF bound the protected WACNs; their neighbours are ordinary systems
        RoamingPeerConfig peer;
        CHECK(P25Roaming::parseConfig(loginWith("{ \"version\": 1, \"systems\": [ { \"netId\": 781823, \"sysId\": 2 } ] }"), peer));
        CHECK(P25Roaming::parseConfig(loginWith("{ \"version\": 1, \"systems\": [ { \"netId\": 782080, \"sysId\": 2 } ] }"), peer));
    }

    SECTION("System_Count_Capped") {
        std::string list;
        for (uint32_t i = 1U; i <= ROAM_ISGW_MAX_SYSTEMS + 1U; i++) {
            if (i <= ROAM_ISGW_MAX_SYSTEMS) {
                list += std::string((i == 1U) ? "" : ", ") + "{ \"netId\": 2, \"sysId\": " + std::to_string(i) + " }";
            }
        }

        RoamingPeerConfig peer;
        REQUIRE(P25Roaming::parseConfig(loginWith("{ \"version\": 1, \"systems\": [ " + list + " ] }"), peer));
        CHECK(peer.isgwSystems.size() == ROAM_ISGW_MAX_SYSTEMS);

        list += ", { \"netId\": 3, \"sysId\": 1 }";
        CHECK_FALSE(P25Roaming::parseConfig(loginWith("{ \"version\": 1, \"systems\": [ " + list + " ] }"), peer));
    }

    SECTION("ACK_Bit") {
        uint8_t payload[CONFIG_ACK_ROAMING_LEN];
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, false, true, true, true, true) ==
            CONFIG_ACK_ROAMING_LEN);
        CHECK(payload[0U] == 0xEFU);

        bool capable = false;
        uint32_t netId = 0U;
        uint32_t sysId = 0U;
        bool isgw = false;
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &isgw));
        CHECK(capable);
        CHECK(isgw);

        // a master that admits no gateway leaves the bit clear, so the ACK is byte for byte the one sent before it existed
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), true, 0xDEE00U, 0x13BU, true, 1U, false, true, true, true) ==
            CONFIG_ACK_ROAMING_LEN);
        CHECK(payload[0U] == 0xEEU);
        REQUIRE(P25Roaming::decodeConfigAck(payload, sizeof(payload), capable, netId, sysId, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &isgw));
        CHECK_FALSE(isgw);

        // a master that is not roaming capable admits no gateway
        REQUIRE(P25Roaming::encodeConfigAck(payload, sizeof(payload), false, 0xDEE00U, 0x13BU, false, 1U, false, false, false, false,
            true) == 1U);
        CHECK(payload[0U] == CONFIG_ACK_ALT_DIAG_PORT);
        isgw = true;
        REQUIRE(P25Roaming::decodeConfigAck(payload, 1U, capable, netId, sysId, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            &isgw));
        CHECK_FALSE(capable);
        CHECK_FALSE(isgw);
    }
}
