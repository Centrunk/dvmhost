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

#include "fne/FNETestHooks.h"
#include "fne/HostFNE.h"
#include "fne/network/PeerNetwork.h"
#include "fne/network/P25RoamingConfig.h"
#include "common/BitManipulation.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/p25/P25Utils.h"
#include "common/p25/Sync.h"
#include "common/p25/lc/tsbk/IOSP_STS_UPDT.h"
#include "common/p25/lc/tsbk/IOSP_UU_ANS.h"
#include "common/p25/lc/tsbk/ISP_CAN_SRV_REQ.h"
#include "common/p25/lc/tsbk/ISP_EMERG_ALRM_REQ.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/yaml/Yaml.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Socket-free FNE harness for roaming tests (the traffic network is never opened).
     */
    class RoamingFNEHarness {
    public:
        /**
         * @brief Initializes a new instance of the RoamingFNEHarness class.
         */
        RoamingFNEHarness() :
            configFile("fne-test.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, true, false),
            traffic(&host, "127.0.0.1", 62041U, 999999U, "test-password", "test-fne",
                false, false, false, false, true, true, true, true, true,
                0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, "127.0.0.1", 62042U, 2U)
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, nullptr);
        }
        /**
         * @brief Finalizes a instance of the RoamingFNEHarness class.
         */
        ~RoamingFNEHarness()
        {
            FNETestHooks::clearPeerWriteCapture(traffic);
            FNETestHooks::clearMetadataWriteCapture(metadata);
            FNETestHooks::clearPeers(traffic);
        }

        std::string configFile;
        HostFNE host;
        lookups::RadioIdLookup radios;
        lookups::TalkgroupRulesLookup talkgroups;
        lookups::PeerListLookup peers;
        network::TrafficNetwork traffic;
        network::MetadataNetwork metadata;
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Builds an enabled roaming configuration.
     * @param netId System WACN ID.
     * @param sysId System ID.
     * @returns P25RoamingConfig Enabled configuration with the default expires.
     */
    P25RoamingConfig configFor(uint32_t netId, uint32_t sysId)
    {
        P25RoamingConfig config;
        REQUIRE(config.set(netId, sysId, ROAM_DEFAULT_EXPIRES));
        return config;
    }

    /**
     * @brief Loads a roaming configuration from a YAML document holding system keys.
     * @param document YAML text.
     * @param[out] config Configuration to load.
     * @returns RoamingConfigLoad::E Load result.
     */
    RoamingConfigLoad::E loadFrom(const std::string& document, P25RoamingConfig& config)
    {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return config.load(root);
    }

    /**
     * @brief Parses a JSON object literal.
     * @param text JSON text.
     * @returns json::object Parsed object.
     */
    json::object parseObject(const std::string& text)
    {
        json::value v;
        REQUIRE(json::parse(v, text).empty());
        REQUIRE(v.is<json::object>());
        return v.get<json::object>();
    }

    /**
     * @brief Builds an RPTC packet (8-byte header, then JSON) as FNETestHooks::dispatchTraffic delivers it.
     * @param json Configuration JSON text.
     * @returns std::vector<uint8_t> Packet bytes.
     */
    std::vector<uint8_t> rptcPacket(const std::string& json)
    {
        std::vector<uint8_t> packet(8U, 0x00U);
        ::memcpy(packet.data(), "RPTC", 4U);
        packet.insert(packet.end(), json.begin(), json.end());
        return packet;
    }

    /**
     * @brief Registers a roamer through the FNE as the mobility service does in production: the site host's Serving
     *  Registration is relayed toward the roamer's home over an FNE link to that system, and the home accepts it.
     * @param traffic FNE traffic network (roaming identity already set).
     * @param sitePeerId Control channel host the roamer registered at (linked up as a host unless the link is
     *  already up), or a downstream FNE relaying the registration.
     * @param homePeerId Downstream FNE link toward the roamer's home system (linked up unless already up).
     * @param suid Roamer.
     * @param txnId Transaction ID the host uses.
     */
    void serveRoamer(network::TrafficNetwork& traffic, uint32_t sitePeerId, uint32_t homePeerId, const SUID& suid, uint32_t txnId)
    {
        uint32_t netId = 0U, sysId = 0U;
        REQUIRE(traffic.roaming()->identity(netId, sysId));

        const P25RoamingLink site = { sitePeerId, false };
        const P25RoamingLink home = { homePeerId, false };
        if (!traffic.roaming()->isLinkCapable(site)) {
            traffic.roaming()->linkUp(site, true, false, netId, sysId);
        }
        if (!traffic.roaming()->isLinkCapable(home)) {
            traffic.roaming()->linkUp(home, true, true, suid.netId, suid.sysId);
        }

        auto deliver = [&](const P25RoamingLink& from, const RoamingMessage& msg) {
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(length > 0U);
            traffic.roaming()->process(from, msg.subFunc, buffer, length, 0U);
        };

        // a host names this system as serving; a downstream FNE relays a registration of its own system
        uint32_t servingNetId = netId, servingSysId = sysId;
        traffic.roaming()->foreignSystem(site, servingNetId, servingSysId);

        RoamingMessage reg;
        reg.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = txnId;
        reg.suid = suid;
        reg.serving = RfssIdentity{ servingNetId, servingSysId, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;
        deliver(site, reg);

        RoamingMessage accepted;
        accepted.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        accepted.txnId = txnId;
        accepted.suid = suid;
        accepted.result = RoamResult::SUCCESS;
        accepted.expires = ROAM_DEFAULT_EXPIRES;
        accepted.access = RoamAccess::FULL;
        deliver(home, accepted);

        P25RoamingService::ServingRecord record;
        REQUIRE(traffic.roaming()->servingRecord(suid, record));
        REQUIRE(record.link == site);
    }

    /**
     * @brief Registers a unit of this system as served at another system over an FNE link, as that system's Serving
     *  Registration arrives at this FNE as the unit's home and is accepted.
     * @param traffic FNE traffic network (roaming identity already set).
     * @param linkPeerId Downstream FNE link toward the serving system (linked up unless already up).
     * @param linkNetId WACN ID of the serving system.
     * @param linkSysId System ID of the serving system.
     * @param unitId Unit ID of the home unit.
     * @param txnId Transaction ID the serving system uses.
     */
    void serveHomeUnit(network::TrafficNetwork& traffic, uint32_t linkPeerId, uint32_t linkNetId, uint32_t linkSysId, uint32_t unitId,
        uint32_t txnId)
    {
        uint32_t netId = 0U, sysId = 0U;
        REQUIRE(traffic.roaming()->identity(netId, sysId));

        const P25RoamingLink link = { linkPeerId, false };
        if (!traffic.roaming()->isLinkCapable(link)) {
            traffic.roaming()->linkUp(link, true, true, linkNetId, linkSysId);
        }

        RoamingMessage reg;
        reg.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = txnId;
        reg.suid = SUID{ netId, sysId, unitId };
        reg.serving = RfssIdentity{ linkNetId, linkSysId, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(reg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        traffic.roaming()->process(link, reg.subFunc, buffer, length, 0U);

        P25RoamingService::HomeRecord record;
        REQUIRE(traffic.roaming()->homeRecord(reg.suid, record));
        REQUIRE(record.link == link);
    }
} // namespace

TEST_CASE("FNE P25 roaming configuration loads and validates the system identity", "[p25][fne][roaming][config]")
{
    P25RoamingConfig config;
    const std::string on = "systemIdentityEnforcement: true\n";

    // enforcement off (the default): no identity, no roaming
    CHECK(loadFrom("identity: MASTERFNE\n", config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.enforced());
    CHECK_FALSE(config.enabled());
    CHECK(config.expires() == ROAM_DEFAULT_EXPIRES);

    CHECK(loadFrom("p25NetId: 0\np25SysId: 0\n", config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.enforced());

    // identity keys without enforcement are ignored, whatever they hold
    CHECK(loadFrom("p25NetId: DEE00\np25SysId: 13B\n", config) == RoamingConfigLoad::IDENTITY_IGNORED);
    CHECK(loadFrom("systemIdentityEnforcement: false\np25NetId: DEE00\n", config) == RoamingConfigLoad::IDENTITY_IGNORED);
    CHECK(loadFrom("p25SysId: XYZ\n", config) == RoamingConfigLoad::IDENTITY_IGNORED);
    CHECK_FALSE(config.enforced());
    CHECK_FALSE(config.enabled());
    CHECK(config.netId() == 0U);
    CHECK(config.sysId() == 0U);

    // enforcement with a specific System ID enables roaming
    REQUIRE(loadFrom(on + "p25NetId: DEE00\np25SysId: 13B\n", config) == RoamingConfigLoad::OK);
    CHECK(config.enforced());
    CHECK(config.enabled());
    CHECK(config.netId() == 0xDEE00U);
    CHECK(config.sysId() == 0x13BU);
    CHECK(config.expires() == 18000U);

    REQUIRE(loadFrom(on + "p25NetId: 0xDEE00\np25SysId: 0x911\np25RoamingExpires: 14401\n", config) == RoamingConfigLoad::OK);
    CHECK(config.enabled());
    CHECK(config.sysId() == 0x911U);
    CHECK(config.expires() == 14401U);

    CHECK(loadFrom(on + "p25NetId: DEE00\np25SysId: 13B\np25RoamingExpires: 14400\n", config) == RoamingConfigLoad::EXPIRES_TOO_SHORT);
    CHECK_FALSE(config.enabled());

    // enforcement with System ID 0 or absent accepts any System ID in the WACN, without roaming
    REQUIRE(loadFrom(on + "p25NetId: DEE00\np25SysId: 0\n", config) == RoamingConfigLoad::OK);
    CHECK(config.enforced());
    CHECK_FALSE(config.enabled());
    CHECK(config.netId() == 0xDEE00U);
    CHECK(config.sysId() == 0U);
    REQUIRE(loadFrom(on + "p25NetId: DEE00\n", config) == RoamingConfigLoad::OK);
    CHECK(config.enforced());
    CHECK_FALSE(config.enabled());
    // without roaming the expires floor does not apply
    CHECK(loadFrom(on + "p25NetId: DEE00\np25SysId: 0\np25RoamingExpires: 100\n", config) == RoamingConfigLoad::OK);

    // the BEE00 - BEEFF range is never accepted (AGENTS.md P25 WACN protection), with or without enforcement
    CHECK(loadFrom(on + "p25NetId: BEE00\np25SysId: 13B\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom(on + "p25NetId: BEE10\np25SysId: 13B\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom(on + "p25NetId: BEEFF\np25SysId: 13B\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK_FALSE(config.enforced());
    CHECK_FALSE(config.enabled());
    // the protected range fails startup whatever p25SysId holds
    CHECK(loadFrom(on + "p25NetId: BEE00\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom(on + "p25NetId: BEE00\np25SysId: 0\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom(on + "p25NetId: BEEFF\np25SysId: XYZ\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom(on + "p25NetId: BEE80\np25SysId: 1000\np25RoamingExpires: 100\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK(loadFrom("p25NetId: BEE00\np25SysId: 13B\n", config) == RoamingConfigLoad::PROTECTED_WACN);
    CHECK_FALSE(config.enabled());
    CHECK(loadFrom(on + "p25NetId: BEDFF\np25SysId: 13B\n", config) == RoamingConfigLoad::OK);
    CHECK(loadFrom(on + "p25NetId: BEF00\np25SysId: 13B\n", config) == RoamingConfigLoad::OK);

    // enforcement requires a valid, non-zero WACN ID and a valid System ID
    CHECK(loadFrom(on, config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25NetId: 0\np25SysId: 13B\n", config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25SysId: 13B\n", config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25NetId: XYZ\np25SysId: 13B\n", config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25NetId: 100000\np25SysId: 13B\n", config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25NetId: DEE00\np25SysId: 1000\n", config) == RoamingConfigLoad::INVALID);
    CHECK(loadFrom(on + "p25NetId: DEE00\np25SysId: XYZ\n", config) == RoamingConfigLoad::INVALID);
    CHECK_FALSE(config.enforced());
    CHECK_FALSE(config.enabled());

    uint32_t value = 0U;
    CHECK(P25RoamingConfig::parseHex("FFFFF", ROAM_MAX_WACN, value));
    CHECK(value == 0xFFFFFU);
    CHECK_FALSE(P25RoamingConfig::parseHex("", ROAM_MAX_WACN, value));
    CHECK_FALSE(P25RoamingConfig::parseHex("0x", ROAM_MAX_WACN, value));
    CHECK_FALSE(P25RoamingConfig::parseHex("-1", ROAM_MAX_WACN, value));
    CHECK_FALSE(P25RoamingConfig::parseHex("12 3", ROAM_MAX_WACN, value));
    CHECK_FALSE(P25RoamingConfig::parseHex("123456789", 0xFFFFFFFFU, value));
}

TEST_CASE("FNE P25 roaming configuration loads the systems allowed to register this system's talkgroups", "[p25][fne][roaming][config][group]")
{
    P25RoamingConfig config;
    const std::string base = "systemIdentityEnforcement: true\np25NetId: DEE00\np25SysId: 911\n";
    const std::string key = "p25RoamingGroupSystems:\n";

    // absent: no system is allowed
    REQUIRE(loadFrom(base, config) == RoamingConfigLoad::OK);
    CHECK(config.groupSystems().empty());

    REQUIRE(loadFrom(base + key +
        "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 4001\n      - 65535\n"
        "  - netId: \"0xDEE01\"\n    sysId: 1\n    talkgroups:\n      - 1\n", config) == RoamingConfigLoad::OK);
    REQUIRE(config.groupSystems().size() == 2U);
    CHECK(config.groupSystems()[0U].netId == 0xDEE00U);
    CHECK(config.groupSystems()[0U].sysId == 0x13BU);
    CHECK(config.groupSystems()[0U].talkgroups == std::vector<uint32_t>({ 4001U, 65535U }));
    CHECK(config.groupSystems()[1U].netId == 0xDEE01U);
    CHECK(config.groupSystems()[1U].talkgroups == std::vector<uint32_t>({ 1U }));
    CHECK(config.enabled());

    // the form shown in configs/fne-config.example.yml
    REQUIRE(loadFrom(base + key + "    - netId: \"DEE00\"\n      sysId: \"13B\"\n      talkgroups:\n          - 1\n          - 2\n", config) ==
        RoamingConfigLoad::OK);
    REQUIRE(config.groupSystems().size() == 1U);
    CHECK(config.groupSystems()[0U].sysId == 0x13BU);
    CHECK(config.groupSystems()[0U].talkgroups == std::vector<uint32_t>({ 1U, 2U }));

    // a malformed entry fails startup
    const std::vector<std::string> bad = {
        key + "  netId: DEE00\n",                                                         // not a sequence
        key + "  - 4001\n",                                                               // entry not a map
        key + "  - sysId: 13B\n    talkgroups:\n      - 4001\n",                          // no netId
        key + "  - netId: DEE00\n    talkgroups:\n      - 4001\n",                        // no sysId
        key + "  - netId: DEE00\n    sysId: XYZ\n    talkgroups:\n      - 4001\n",        // bad hex
        key + "  - netId: DEE00\n    sysId: 0\n    talkgroups:\n      - 4001\n",          // System ID 0
        key + "  - netId: BEE00\n    sysId: 13B\n    talkgroups:\n      - 4001\n",        // protected WACN
        key + "  - netId: BEEFF\n    sysId: 13B\n    talkgroups:\n      - 4001\n",        // protected WACN
        key + "  - netId: DEE00\n    sysId: 911\n    talkgroups:\n      - 4001\n",        // this system
        key + "  - netId: DEE00\n    sysId: 13B\n",                                       // no talkgroups
        key + "  - netId: DEE00\n    sysId: 13B\n    talkgroups: 4001\n",                 // talkgroups not a list
        key + "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 0\n",           // Group ID 0
        key + "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 65536\n",       // above 16 bits
        key + "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 0x0FA1\n",      // not decimal
        key + "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 4001\n"
              "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 4002\n"         // listed twice
    };
    for (const std::string& entry : bad) {
        INFO(entry);
        CHECK(loadFrom(base + entry, config) == RoamingConfigLoad::INVALID_GROUP_SYSTEMS);
        CHECK_FALSE(config.enabled());
        CHECK(config.groupSystems().empty());
    }

    // ignored while roaming is disabled
    CHECK(loadFrom("systemIdentityEnforcement: true\np25NetId: DEE00\n" + key + "  - 4001\n", config) == RoamingConfigLoad::OK);
    CHECK(config.groupSystems().empty());
    CHECK(loadFrom(key + "  - 4001\n", config) == RoamingConfigLoad::OK);
}

TEST_CASE("FNE P25 roaming login evaluation and configuration ACK", "[p25][fne][roaming][login]")
{
    const P25RoamingConfig config = configFor(0xDEE00U, 0x13BU);
    RoamingPeerConfig peer;

    // example: WACN 912896 ($DEE00), System 315 ($13B)
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::CAPABLE);
    CHECK(peer.rfssId == 1U);

    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::REJECT_MISMATCH);
    CHECK(peer.sysId == 0x911U);

    CHECK(config.evaluateLogin(parseObject("{\"identity\": \"old host\"}"), false, peer) == RoamingLogin::NOT_CAPABLE);
    // a later version is accepted and negotiated down to version 1; version 0 offers nothing
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 2, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1}}"), false, peer) ==
        RoamingLogin::CAPABLE);
    CHECK(peer.version == 1U);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 0, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"), false, peer) ==
        RoamingLogin::NOT_CAPABLE);

    // a downstream FNE is another system and may carry any identity
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::CAPABLE);
    CHECK(peer.sysId == 0x911U);

    // a downstream FNE offering this system's own identity would be a second home (one FNE per system holds it)
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::SAME_SYSTEM_FNE);
    CHECK(peer.sysId == 0x13BU);

    // a protected BEE00 - BEEFF WACN is refused from any peer
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 781824, \"sysId\": 2321, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::REJECT_PROTECTED_WACN);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 782079, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::REJECT_PROTECTED_WACN);

    // a host that offers its identity for the login check only is checked, but never roaming capable
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"roaming\": false}}"),
        false, peer) == RoamingLogin::NOT_CAPABLE);
    CHECK_FALSE(peer.roaming);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1, \"roaming\": false}}"),
        false, peer) == RoamingLogin::REJECT_MISMATCH);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 781824, \"sysId\": 315, \"rfssId\": 1, \"roaming\": false}}"),
        false, peer) == RoamingLogin::REJECT_PROTECTED_WACN);

    // an FNE without an identity never negotiates and never rejects
    P25RoamingConfig disabled;
    CHECK(disabled.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::NOT_CAPABLE);

    uint8_t payload[CONFIG_ACK_ROAMING_LEN];
    REQUIRE(config.buildConfigAck(payload, sizeof(payload)) == 7U);
    CHECK(std::vector<uint8_t>(payload, payload + 7U) == std::vector<uint8_t>({ 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
    REQUIRE(disabled.buildConfigAck(payload, sizeof(payload)) == 1U);
    CHECK(payload[0U] == 0x80U);

    // a refused claim gets the payload a peer without roaming gets
    REQUIRE(config.buildConfigAck(payload, sizeof(payload), true) == 1U);
    CHECK(payload[0U] == 0x80U);
}

TEST_CASE("FNE P25 roaming peer system pins", "[p25][fne][roaming][login][pin]")
{
    P25RoamingConfig config;
    const std::string base = "systemIdentityEnforcement: true\np25NetId: DEE00\np25SysId: 13B\n";
    REQUIRE(loadFrom(base + "p25RoamingPeerSystems:\n  - peerId: 9119001\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) ==
        RoamingConfigLoad::OK);
    REQUIRE(config.peerSystems().size() == 1U);
    CHECK(config.peerSystems()[0U].peerId == 9119001U);
    CHECK(config.peerSystems()[0U].netId == 0xDEE00U);
    CHECK(config.peerSystems()[0U].sysId == 0x911U);

    RoamingPeerConfig peer;
    const json::object claim911 = parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 0}}");
    const json::object claim222 = parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 546, \"rfssId\": 0}}");

    // pin match, pin mismatch, a pinned system claimed by another peer, and an unpinned peer and system
    CHECK(config.evaluateLogin(claim911, true, peer, 9119001U) == RoamingLogin::CAPABLE);
    CHECK(config.evaluateLogin(claim222, true, peer, 9119001U) == RoamingLogin::PIN_REFUSED);
    CHECK(peer.sysId == 0x222U);
    CHECK(config.evaluateLogin(claim911, true, peer, 9119002U) == RoamingLogin::PIN_REFUSED);
    CHECK(config.evaluateLogin(claim222, true, peer, 9119002U) == RoamingLogin::CAPABLE);

    // pins apply to downstream FNE claims only; a host is held to this system's identity
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer, 9119001U) == RoamingLogin::CAPABLE);

    // no pin configured: any downstream claim is capable, as before
    const P25RoamingConfig unpinned = configFor(0xDEE00U, 0x13BU);
    CHECK(unpinned.peerSystems().empty());
    CHECK(unpinned.evaluateLogin(claim911, true, peer, 9119002U) == RoamingLogin::CAPABLE);

    // malformed entries stop the FNE: a missing or non-decimal peer ID, a peer listed twice, this system, the protected
    //  range, an unassigned identity, or a value that is not a sequence
    const std::string key = "p25RoamingPeerSystems:\n";
    CHECK(loadFrom(base + key + "  - netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 91a\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 0\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 1000000000\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) ==
        RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 1\n    netId: \"DEE00\"\n    sysId: \"911\"\n"
        "  - peerId: 1\n    netId: \"DEE00\"\n    sysId: \"222\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 1\n    netId: \"DEE00\"\n    sysId: \"13B\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 1\n    netId: \"BEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  - peerId: 1\n    netId: \"DEE00\"\n    sysId: \"0\"\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadFrom(base + key + "  peerId: 1\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);

    // two peers may be pinned to the same system
    REQUIRE(loadFrom(base + key + "  - peerId: 1\n    netId: \"DEE00\"\n    sysId: \"911\"\n"
        "  - peerId: 2\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::OK);
    CHECK(config.evaluateLogin(claim911, true, peer, 2U) == RoamingLogin::CAPABLE);

    // ignored while roaming is disabled
    CHECK(loadFrom("systemIdentityEnforcement: true\np25NetId: DEE00\n" + key + "  - peerId: 0\n", config) == RoamingConfigLoad::OK);
    CHECK(config.peerSystems().empty());
}

TEST_CASE("FNE enforcing a WACN ID without a System ID accepts any System ID and never negotiates roaming", "[p25][fne][roaming][login]")
{
    P25RoamingConfig config;
    REQUIRE(loadFrom("systemIdentityEnforcement: true\np25NetId: DEE00\n", config) == RoamingConfigLoad::OK);
    REQUIRE(config.enforced());
    REQUIRE_FALSE(config.enabled());

    RoamingPeerConfig peer;

    // any System ID inside the WACN is accepted, but the link is never roaming capable
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::NOT_CAPABLE);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::NOT_CAPABLE);

    // a host on another WACN is rejected
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 703710, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::REJECT_MISMATCH);
    CHECK(peer.netId == 0xABCDEU);

    // a host that presents no identity is accepted
    CHECK(config.evaluateLogin(parseObject("{\"identity\": \"old host\"}"), false, peer) == RoamingLogin::NOT_CAPABLE);

    // an identity offered for the login check only is held to the same WACN ID
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1, \"roaming\": false}}"),
        false, peer) == RoamingLogin::NOT_CAPABLE);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 703710, \"sysId\": 315, \"rfssId\": 1, \"roaming\": false}}"),
        false, peer) == RoamingLogin::REJECT_MISMATCH);

    // the protected range is refused from hosts and downstream FNEs alike
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 781824, \"sysId\": 315, \"rfssId\": 1}}"),
        false, peer) == RoamingLogin::REJECT_PROTECTED_WACN);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 781824, \"sysId\": 315, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::REJECT_PROTECTED_WACN);

    // a downstream FNE is another system: exempt from the mismatch check, and never roaming capable here
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 703710, \"sysId\": 2321, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::NOT_CAPABLE);
    CHECK(config.evaluateLogin(parseObject("{\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 0}}"),
        true, peer) == RoamingLogin::NOT_CAPABLE);

    // the RPTC ACK carries no roaming capability or identity
    uint8_t payload[CONFIG_ACK_ROAMING_LEN];
    REQUIRE(config.buildConfigAck(payload, sizeof(payload)) == 1U);
    CHECK(payload[0U] == 0x80U);
}

TEST_CASE("FNE without a P25 identity accepts any host identity as not roaming capable", "[p25][fne][roaming][login]")
{
    RoamingFNEHarness harness;
    REQUIRE_FALSE(harness.traffic.p25RoamingConfig().enabled());

    network::FNEPeerConnection& host = FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"SITE911\", \"peerClass\": 0, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"));
    REQUIRE(FNETestHooks::hasPeer(harness.traffic, 1001U));
    CHECK(FNETestHooks::peerState(harness.traffic, 1001U) == network::NET_STAT_RUNNING);
    CHECK_FALSE(host.p25RoamingCapable());
}

TEST_CASE("FNE decides the neighbor exemption with the same precedence as the peer class", "[p25][fne][roaming][login]")
{
    const std::string foreign = "\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}";

    // peerClass overrides externalPeer: a standard host claiming externalPeer is still checked and rejected
    {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
            rptcPacket("{\"identity\": \"SITE911\", \"externalPeer\": true, \"peerClass\": 0, " + foreign + "}"));
        CHECK_FALSE(FNETestHooks::hasPeer(harness.traffic, 1001U));
    }
    {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
            rptcPacket("{\"identity\": \"SITE911\", \"externalPeer\": true, \"peerClass\": 2, " + foreign + "}"));
        CHECK_FALSE(FNETestHooks::hasPeer(harness.traffic, 1001U));
    }

    // a downstream FNE (externalPeer, or peerClass neighbor) may carry any identity
    {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        network::FNEPeerConnection& neighbor = FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
            rptcPacket("{\"identity\": \"FNE911\", \"externalPeer\": true, " + foreign + "}"));
        REQUIRE(FNETestHooks::hasPeer(harness.traffic, 1001U));
        CHECK(neighbor.peerClass() == network::PEER_CONN_CLASS_NEIGHBOR);
        CHECK(neighbor.p25RoamingCapable());
    }
    {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        network::FNEPeerConnection& neighbor = FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
            rptcPacket("{\"identity\": \"FNE911\", \"peerClass\": 1, " + foreign + "}"));
        REQUIRE(FNETestHooks::hasPeer(harness.traffic, 1001U));
        CHECK(neighbor.peerClass() == network::PEER_CONN_CLASS_NEIGHBOR);
        CHECK(neighbor.p25RoamingCapable());
    }
}

namespace {
    /**
     * @brief Builds a 24-byte GRANT_REQ payload (layout in BaseNetwork.h writeGrantReq).
     * @param srcId Source unit ID.
     * @param dstId Destination unit ID.
     * @param netId Source WACN ID (0 = own system).
     * @param sysId Source System ID (0 = own system).
     * @returns std::vector<uint8_t> Payload bytes.
     */
    std::vector<uint8_t> grantRequest(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId)
    {
        const uint8_t P25_MODE = 2U;                                                // DVM_STATE::STATE_P25 (src/host/modem/Modem.h:120)
        std::vector<uint8_t> packet(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(netId, packet.data(), 4U);
        SET_UINT16(sysId, packet.data(), 7U);
        SET_UINT24(srcId, packet.data(), 11U);
        SET_UINT24(dstId, packet.data(), 15U);
        packet[19U] = 0x80U;                                                        // unit-to-unit
        packet[20U] = P25_MODE;
        packet[21U] = 0x04U;                                                        // service options
        return packet;
    }
} // namespace

TEST_CASE("FNE grant requests honor the source system fields", "[p25][fne][roaming][grant]")
{
    constexpr uint32_t SOURCE_PEER = 1001U;
    constexpr uint32_t TARGET_PEER = 1002U;
    constexpr uint32_t SOURCE_ID = 2001U;
    constexpr uint32_t DESTINATION_ID = 2002U;

    auto run = [&](const std::vector<uint8_t>& packet) {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, SOURCE_PEER, network::NET_STAT_RUNNING, true);
        FNETestHooks::addPeer(harness.traffic, TARGET_PEER, network::NET_STAT_RUNNING, true);
        harness.radios.addEntry(SOURCE_ID, true, "test source");
        harness.radios.addEntry(DESTINATION_ID, true, "test destination");
        FNETestHooks::registerP25Unit(harness.traffic, TARGET_PEER, DESTINATION_ID);

        std::vector<uint32_t> writes;
        FNETestHooks::capturePeerWrites(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SOURCE_PEER, packet);
        std::sort(writes.begin(), writes.end());
        return writes;
    };

    // zero (older hosts) and this system's own identity are processed exactly as before
    CHECK(run(grantRequest(SOURCE_ID, DESTINATION_ID, 0U, 0U)) == std::vector<uint32_t>({ SOURCE_PEER, TARGET_PEER }));
    CHECK(run(grantRequest(SOURCE_ID, DESTINATION_ID, 0xDEE00U, 0x13BU)) == std::vector<uint32_t>({ SOURCE_PEER, TARGET_PEER }));

    // a cross-system source from a site that did not negotiate P25 roaming is dropped
    CHECK(run(grantRequest(SOURCE_ID, DESTINATION_ID, 0xDEE00U, 0x911U)).empty());

    // an out-of-range System ID is dropped
    std::vector<uint8_t> badSys = grantRequest(SOURCE_ID, DESTINATION_ID, 0U, 0U);
    badSys[7U] = 0x10U;
    CHECK(run(badSys).empty());

    // a request without the home system fields (22 or 23 bytes, an older peer) is processed as before; a request too
    //  short for the service options is refused to the requesting peer only
    for (uint32_t length : { 22U, 23U }) {
        std::vector<uint8_t> base = grantRequest(SOURCE_ID, DESTINATION_ID, 0U, 0U);
        base.resize(length);
        CHECK(run(base) == std::vector<uint32_t>({ SOURCE_PEER, TARGET_PEER }));
    }
    std::vector<uint8_t> truncated = grantRequest(SOURCE_ID, DESTINATION_ID, 0U, 0U);
    truncated.resize(21U);
    CHECK(run(truncated) == std::vector<uint32_t>({ SOURCE_PEER }));
}

TEST_CASE("FNE grants a group call to a roaming source named by its home identity", "[p25][fne][roaming][grant]")
{
    constexpr uint32_t SOURCE_PEER = 1001U;
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t UNIT_ID = 0x00235BU;

    auto run = [&](bool capable, bool admissionList, uint32_t netId, uint32_t sysId) {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, SOURCE_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(capable);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        if (admissionList) {
            lookups::TalkgroupRuleGroupVoice rule = harness.talkgroups.find(TALKGROUP, 0U);
            lookups::TalkgroupRuleConfig config = rule.config();
            config.permittedRIDs({ UNIT_ID });
            rule.config(config);
            harness.talkgroups.addEntry(rule);
        }
        if (netId != 0U) {
            serveRoamer(harness.traffic, SOURCE_PEER, 3001U, SUID{ netId, sysId, UNIT_ID }, 0x7001U);
        }

        std::vector<uint8_t> packet = grantRequest(UNIT_ID, TALKGROUP, netId, sysId);
        packet[19U] = 0x00U;                                                        // group

        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SOURCE_PEER, packet);
        return writes;
    };

    // the requesting site receives the grant with the source's home identity in the message header
    const std::vector<FNETestHooks::PeerWrite> granted = run(true, false, 0xDEE00U, 0x911U);
    REQUIRE(granted.size() == 1U);
    CHECK(granted[0U].peerId == SOURCE_PEER);
    REQUIRE(granted[0U].data.size() >= 24U);
    const uint8_t* header = granted[0U].data.data();
    const uint32_t headerSrcId = GET_UINT24(header, 5U);
    const uint32_t headerDstId = GET_UINT24(header, 8U);
    const uint32_t headerNetId = GET_UINT24(header, 16U);
    CHECK(headerSrcId == UNIT_ID);
    CHECK(headerDstId == TALKGROUP);
    CHECK(granted[0U].data[11U] == 0x09U);
    CHECK(granted[0U].data[12U] == 0x11U);
    CHECK((granted[0U].data[14U] & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID);
    CHECK(headerNetId == 0xDEE00U);

    // a home source keeps the unflagged header
    const std::vector<FNETestHooks::PeerWrite> home = run(true, false, 0U, 0U);
    REQUIRE(home.size() == 1U);
    CHECK((home[0U].data[14U] & network::NET_CTRL_SRC_SUID) == 0x00U);

    // a site that did not negotiate P25 roaming may not present a roaming source
    CHECK(run(false, false, 0xDEE00U, 0x911U).empty());

    // a talkgroup with a RID admission list admits no roaming source, even one whose Unit ID is listed
    CHECK(run(true, true, 0xDEE00U, 0x911U).empty());
}

TEST_CASE("FNE releases the group grant of a roaming source named by its home identity", "[p25][fne][roaming][grant]")
{
    constexpr uint32_t SOURCE_PEER = 1001U;
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t UNIT_ID = 0x00235BU;
    constexpr uint32_t POOL_WUID = 9000000U;

    // GRANT_REL bytes as a host writes them: home WACN ID in 4-6, home System ID in 7-8, source in 11-13,
    //  destination in 15-17, unit-to-unit flag in 19, mode in 20
    auto release = [](uint32_t srcId, uint32_t netId, uint32_t sysId, bool unitToUnit) {
        std::vector<uint8_t> packet(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(netId, packet.data(), 4U);
        SET_UINT16(sysId, packet.data(), 7U);
        SET_UINT24(srcId, packet.data(), 11U);
        SET_UINT24(TALKGROUP, packet.data(), 15U);
        packet[19U] = unitToUnit ? 0x80U : 0x00U;
        packet[20U] = 2U;                                                           // DVM_STATE::STATE_P25
        return packet;
    };

    auto run = [&](bool capable, const std::vector<uint8_t>& rel) {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        network::FNEPeerConnection& site = FNETestHooks::addPeer(harness.traffic, SOURCE_PEER, network::NET_STAT_RUNNING, true);
        site.p25RoamingCapable(true);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        serveRoamer(harness.traffic, SOURCE_PEER, 3001U, SUID{ 0xDEE00U, 0x911U, UNIT_ID }, 0x7001U);

        std::vector<uint8_t> request = grantRequest(UNIT_ID, TALKGROUP, 0xDEE00U, 0x911U);
        request[19U] = 0x00U;                                                       // group
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SOURCE_PEER, request);
        REQUIRE(FNETestHooks::isGranted(harness.traffic, TALKGROUP));

        site.p25RoamingCapable(capable);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REL, network::NET_SUBFUNC::NOP, SOURCE_PEER, rel);
        return FNETestHooks::isGranted(harness.traffic, TALKGROUP);
    };

    // the release naming the source by its home identity frees the grant stored under the home Unit ID
    CHECK_FALSE(run(true, release(UNIT_ID, 0xDEE00U, 0x911U, false)));

    // a pool WUID is not the identity the grant was stored under
    CHECK(run(true, release(POOL_WUID, 0U, 0U, false)));

    // a roaming source from a link that does not negotiate P25 roaming, or on a unit-to-unit release, names no
    //  grant this FNE holds
    CHECK(run(false, release(UNIT_ID, 0xDEE00U, 0x911U, false)));
    CHECK(run(true, release(UNIT_ID, 0xDEE00U, 0x911U, true)));
}

TEST_CASE("FNE drops every repeat of traffic naming a home identity from a link without P25 roaming",
    "[p25][fne][roaming][compat][traffic][grant]")
{
    constexpr uint32_t SITE_PEER = 1001U;
    constexpr uint32_t LISTENER = 1002U;
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t HOME_UNIT = 2001U;
    constexpr uint32_t FOREIGN_UNIT = 0x00235BU;
    // more repeats than the one warning logged per peer in each warning interval: the drop itself is never
    //  rate-limited (whether the warnings are suppressed is not observed here, as no test hook exposes that state)
    constexpr uint32_t REPEATS = 5U;

    // P25 network LDU1 message: 24-octet header, frame type in octet 180
    auto ldu1 = [&](uint8_t lco, uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t controlByte) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = lco;
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(dstId, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    auto release = [&](uint32_t srcId, uint32_t netId, uint32_t sysId) {
        std::vector<uint8_t> packet(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(netId, packet.data(), 4U);
        SET_UINT16(sysId, packet.data(), 7U);
        SET_UINT24(srcId, packet.data(), 11U);
        SET_UINT24(TALKGROUP, packet.data(), 15U);
        packet[20U] = 2U;                                                           // DVM_STATE::STATE_P25
        return packet;
    };

    auto voiceTo = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) {
        return std::any_of(writes.begin(), writes.end(), [&](const FNETestHooks::PeerWrite& write) {
            return write.peerId == peerId && write.data.size() >= 24U && write.data[22U] == 0x05U;
        });
    };

    // roaming disabled on the FNE, and roaming enabled but not negotiated by the site
    for (bool roamingEnabled : { false, true }) {
        INFO("roamingEnabled = " << roamingEnabled);
        RoamingFNEHarness harness;
        if (roamingEnabled) {
            harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        }
        FNETestHooks::addPeer(harness.traffic, SITE_PEER, network::NET_STAT_RUNNING, true);
        FNETestHooks::addPeer(harness.traffic, LISTENER, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        harness.radios.addEntry(HOME_UNIT, true, "home unit");
        harness.radios.addEntry(FOREIGN_UNIT, true, "foreign unit id");

        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        for (uint32_t i = 0U; i < REPEATS; i++) {
            const uint32_t streamId = 0x5100U + (i * 4U);

            // a flagged source, a group destination flag and a flagged unit destination
            FNETestHooks::processP25Frame(harness.traffic, ldu1(0x00U, FOREIGN_UNIT, TALKGROUP, 0xDEE00U, 0x911U,
                network::NET_CTRL_SRC_SUID), SITE_PEER, streamId);
            FNETestHooks::processP25Frame(harness.traffic, ldu1(0x00U, HOME_UNIT, TALKGROUP, 0xDEE00U, 0x911U,
                network::NET_CTRL_DST_SUID), SITE_PEER, streamId + 1U);
            FNETestHooks::processP25Frame(harness.traffic, ldu1(0x03U, HOME_UNIT, FOREIGN_UNIT, 0xDEE00U, 0x911U,
                network::NET_CTRL_DST_SUID | network::NET_CTRL_U2U), SITE_PEER, streamId + 2U);

            // a group grant request and release naming another system, and party flags without a home system
            std::vector<uint8_t> request = grantRequest(FOREIGN_UNIT, TALKGROUP, 0xDEE00U, 0x911U);
            request[19U] = 0x00U;                                                   // group
            FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_PEER, request);

            std::vector<uint8_t> flags = grantRequest(HOME_UNIT, TALKGROUP, 0U, 0U);
            flags[19U] = ROAM_GRANT_REQ_DST;                                        // group, destination flag
            FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_PEER, flags);

            FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REL, network::NET_SUBFUNC::NOP, SITE_PEER,
                release(FOREIGN_UNIT, 0xDEE00U, 0x911U));
        }

        CHECK(writes.empty());
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, TALKGROUP));

        // the same link's own-system voice is still repeated
        FNETestHooks::processP25Frame(harness.traffic, ldu1(0x00U, HOME_UNIT, TALKGROUP, 0U, 0U, 0x00U), SITE_PEER, 0x5200U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        CHECK(voiceTo(writes, LISTENER));
    }
}

TEST_CASE("FNE grants a roaming source only while its home accepted the registration through this FNE from the requesting link", "[p25][fne][roaming][grant][admission]")
{
    constexpr uint32_t SITE_A = 1001U;
    constexpr uint32_t SITE_B = 1002U;
    constexpr uint32_t HOME_FNE = 3001U;                                            // FNE link to DEE00.911, the roamer's home
    constexpr uint32_t TRANSIT_FNE = 3002U;                                         // FNE link to DEE00.222 relaying for its sites
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t UNIT_ID = 0x00235BU;
    const SUID roamer = { 0xDEE00U, 0x911U, UNIT_ID };

    // registeredBehind: link the home accepted the roamer's registration from (0 = never registered)
    auto run = [&](uint32_t registeredBehind, uint32_t requestPeer, uint32_t netId, uint32_t sysId) {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, TRANSIT_FNE, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_B, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, TRANSIT_FNE, false, true, 0xDEE00U, 0x222U);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        // the same Unit ID is disabled in this system's RID ACL; naming it by a foreign home must not get around that
        harness.radios.addEntry(UNIT_ID, false, "disabled local unit");
        if (registeredBehind != 0U) {
            serveRoamer(harness.traffic, registeredBehind, HOME_FNE, roamer, 0x7001U);
        }

        std::vector<uint8_t> packet = grantRequest(UNIT_ID, TALKGROUP, netId, sysId);
        packet[19U] = 0x00U;                                                        // group
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, requestPeer, packet);
        return FNETestHooks::isGranted(harness.traffic, TALKGROUP);
    };

    // a site naming a Unit ID by a foreign home the FNE holds no registration for gets no grant
    CHECK_FALSE(run(0U, SITE_A, roamer.netId, roamer.sysId));

    // the roamer registered through this FNE from the asking site is granted
    CHECK(run(SITE_A, SITE_A, roamer.netId, roamer.sysId));

    // a registration behind one site does not admit the same SUID from another site
    CHECK_FALSE(run(SITE_A, SITE_B, roamer.netId, roamer.sysId));

    // a registration relayed through this FNE by a downstream FNE admits the roamer from that FNE link only
    CHECK(run(TRANSIT_FNE, TRANSIT_FNE, roamer.netId, roamer.sysId));
    CHECK_FALSE(run(TRANSIT_FNE, SITE_A, roamer.netId, roamer.sysId));
    CHECK_FALSE(run(SITE_A, TRANSIT_FNE, roamer.netId, roamer.sysId));

    // the own unit keeps the RID ACL check
    CHECK_FALSE(run(SITE_A, SITE_A, 0U, 0U));
}

TEST_CASE("FNE repeats a roaming source's voice from a site only while its home accepted the registration through this FNE from that site", "[p25][fne][roaming][traffic][admission]")
{
    constexpr uint32_t SITE_A = 1001U;
    constexpr uint32_t VC_A = 1011U;                                                // voice channel of SITE_A
    constexpr uint32_t SITE_B = 1002U;                                              // conventional host, no control channel
    constexpr uint32_t LISTENER = 1003U;
    constexpr uint32_t HOME_FNE = 3001U;                                            // FNE link to DEE00.911, the roamer's home
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t UNIT_ID = 0x00235BU;
    const SUID roamer = { 0xDEE00U, 0x911U, UNIT_ID };

    // P25 network LDU1 message: 24-octet header, frame type in octet 180
    auto ldu1 = [&](uint8_t controlByte, uint32_t netId, uint32_t sysId) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        SET_UINT24(UNIT_ID, message.data(), 5U);
        SET_UINT24(TALKGROUP, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    // registeredBehind: link the home accepted the roamer's registration from (0 = never registered)
    auto repeated = [&](uint32_t registeredBehind, uint32_t fromPeer, const std::vector<uint8_t>& message) {
        RoamingFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, VC_A, network::NET_STAT_RUNNING, true).ccPeerId(SITE_A);
        FNETestHooks::addPeer(harness.traffic, SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, LISTENER, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);
        FNETestHooks::addPeer(harness.traffic, HOME_FNE, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_B, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, HOME_FNE, false, true, 0xDEE00U, 0x911U);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        // the same Unit ID is disabled in this system's RID ACL; naming it by a foreign home must not get around that
        harness.radios.addEntry(UNIT_ID, false, "disabled local unit");
        if (registeredBehind != 0U) {
            serveRoamer(harness.traffic, registeredBehind, HOME_FNE, roamer, 0x7001U);
        }

        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, fromPeer, 0x1001U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return std::any_of(writes.begin(), writes.end(), [&](const FNETestHooks::PeerWrite& write) {
            return write.peerId == LISTENER && write.data.size() >= 24U && write.data[22U] == 0x05U;
        });
    };

    const std::vector<uint8_t> flagged = ldu1(network::NET_CTRL_SRC_SUID, roamer.netId, roamer.sysId);

    // a site naming a Unit ID by a foreign home the FNE holds no registration for is not repeated (conventional
    //  host path: no grant request precedes the voice)
    CHECK_FALSE(repeated(0U, SITE_B, flagged));
    CHECK_FALSE(repeated(0U, SITE_A, flagged));

    // the roamer registered behind the site is repeated, from its control channel host, its voice channels, or a
    //  conventional host it registered at
    CHECK(repeated(SITE_A, SITE_A, flagged));
    CHECK(repeated(SITE_A, VC_A, flagged));
    CHECK(repeated(SITE_B, SITE_B, flagged));

    // a registration behind one site does not admit the same SUID from another site
    CHECK_FALSE(repeated(SITE_A, SITE_B, flagged));
    CHECK_FALSE(repeated(SITE_B, VC_A, flagged));

    // a unit of the other system arriving over that system's FNE link is that system's to admit
    CHECK(repeated(0U, HOME_FNE, ldu1(0x00U, 0U, 0U)));
}

TEST_CASE("FNE names traffic sources by home identity across a link to another system", "[p25][fne][roaming][traffic]")
{
    constexpr uint32_t SITE_PEER = 1001U;
    constexpr uint32_t PLAIN_PEER = 1002U;
    constexpr uint32_t CONVENTIONAL_PEER = 1003U;
    constexpr uint32_t NEIGHBOR_PEER = 3001U;
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t HOME_UNIT = 2001U;
    constexpr uint32_t FOREIGN_UNIT = 0x00235BU;

    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, SITE_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, PLAIN_PEER, network::NET_STAT_RUNNING, true);
    // a current host without a P25 identity (conventional, DVRS) says it understands home identities
    FNETestHooks::addPeer(harness.traffic, CONVENTIONAL_PEER, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);
    FNETestHooks::addPeer(harness.traffic, NEIGHBOR_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_PEER, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, NEIGHBOR_PEER, false, true, 0xDEE00U, 0x911U);
    harness.talkgroups.addEntry(TALKGROUP, 0U, true);
    harness.radios.addEntry(HOME_UNIT, true, "home unit");
    serveRoamer(harness.traffic, SITE_PEER, NEIGHBOR_PEER, SUID{ 0xDEE00U, 0x911U, FOREIGN_UNIT }, 0x7001U);

    // P25 network LDU1 message: 24-octet header, frame type in octet 180
    auto ldu1 = [&](uint32_t srcId, uint32_t netId, uint32_t sysId, uint8_t controlByte) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = 0x00U;                                                        // LCO, group voice
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(TALKGROUP, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return writes;
    };

    auto find = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.data.size() >= 24U && write.data[22U] == 0x05U)
                return &write;
        }
        return nullptr;
    };

    auto sysIdOf = [](const FNETestHooks::PeerWrite& write) { return (uint32_t)((write.data[11U] << 8) | write.data[12U]); };
    auto netIdOf = [](const FNETestHooks::PeerWrite& write) {
        return (uint32_t)((write.data[16U] << 16) | (write.data[17U] << 8) | write.data[18U]);
    };

    SECTION("Home_Unit_Is_Flagged_Only_Toward_The_Other_System") {
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, 0x00U), SITE_PEER, 0x1001U);
        const FNETestHooks::PeerWrite* neighbor = find(writes, NEIGHBOR_PEER);
        REQUIRE(neighbor != nullptr);
        CHECK((neighbor->data[14U] & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID);
        CHECK(netIdOf(*neighbor) == 0xDEE00U);
        CHECK(sysIdOf(*neighbor) == 0x13BU);

        const FNETestHooks::PeerWrite* plain = find(writes, PLAIN_PEER);
        REQUIRE(plain != nullptr);
        CHECK((plain->data[14U] & network::NET_CTRL_SRC_SUID) == 0x00U);
    }

    SECTION("Unit_Of_The_Other_System_Arrives_Named_By_That_System") {
        // the far end did not flag its own unit; its Unit ID is not in this system's RID ACL
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(FOREIGN_UNIT, 0U, 0U, 0x00U), NEIGHBOR_PEER, 0x1002U);
        const FNETestHooks::PeerWrite* site = find(writes, SITE_PEER);
        REQUIRE(site != nullptr);
        CHECK((site->data[14U] & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID);
        CHECK(netIdOf(*site) == 0xDEE00U);
        CHECK(sysIdOf(*site) == 0x911U);
    }

    SECTION("Own_Unit_Roaming_In_The_Other_System_Arrives_As_A_Home_Unit") {
        // the other system's FNE says it serves the unit, and this home accepted its registration through that link
        serveHomeUnit(harness.traffic, NEIGHBOR_PEER, 0xDEE00U, 0x911U, HOME_UNIT, 0x7101U);
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID),
            NEIGHBOR_PEER, 0x1003U);
        const FNETestHooks::PeerWrite* site = find(writes, SITE_PEER);
        REQUIRE(site != nullptr);
        CHECK((site->data[14U] & network::NET_CTRL_SRC_SUID) == 0x00U);
    }

    SECTION("Own_Unit_Not_Registered_Through_The_Link_Is_Refused_Before_Anything_Is_Touched") {
        // the far end claims one of our units that this home does not record as served through it: nothing is repeated,
        //  whatever the frame (voice, header or terminator), and no talk spurt state is left behind
        CHECK(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x1013U).empty());
        std::vector<uint8_t> ldu2 = ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID);
        ldu2[22U] = 0x0AU;
        CHECK(run(ldu2, NEIGHBOR_PEER, 0x1013U).empty());
        std::vector<uint8_t> tdu = ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID);
        tdu[22U] = 0x03U;
        CHECK(run(tdu, NEIGHBOR_PEER, 0x1013U).empty());

        // the same unit served at the other system afterward is heard on its next talk spurt
        serveHomeUnit(harness.traffic, NEIGHBOR_PEER, 0xDEE00U, 0x911U, HOME_UNIT, 0x7102U);
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x1014U), SITE_PEER) != nullptr);
    }

    SECTION("Own_Unit_Served_Through_Another_Link_Is_Refused") {
        // the unit is served through a different system's link: this link's claim of it is forged or stale
        constexpr uint32_t OTHER_NEIGHBOR = 3002U;
        FNETestHooks::addPeer(harness.traffic, OTHER_NEIGHBOR, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        serveHomeUnit(harness.traffic, OTHER_NEIGHBOR, 0xDEE00U, 0x912U, HOME_UNIT, 0x7103U);

        CHECK(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x1015U).empty());
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), OTHER_NEIGHBOR, 0x1016U), SITE_PEER) != nullptr);
    }

    SECTION("Unit_Of_The_Link_System_And_Of_A_Third_System_Need_No_Home_Record") {
        // an unflagged talker is a unit of the link's own system, whatever the home holds
        CHECK(find(run(ldu1(FOREIGN_UNIT, 0U, 0U, 0x00U), NEIGHBOR_PEER, 0x1017U), SITE_PEER) != nullptr);

        // a talker flagged with the link system's own identity is the same unit named in full
        CHECK(find(run(ldu1(FOREIGN_UNIT, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x1018U), SITE_PEER) != nullptr);
    }

    SECTION("Unit_Moving_Between_Serving_Systems_Is_Heard_From_The_Old_One_Until_It_Releases_The_Unit") {
        constexpr uint32_t SECOND_NEIGHBOR = 3002U;
        FNETestHooks::addPeer(harness.traffic, SECOND_NEIGHBOR, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        serveHomeUnit(harness.traffic, NEIGHBOR_PEER, 0xDEE00U, 0x911U, HOME_UNIT, 0x7104U);

        // the unit registers at the second system: the home deregisters the first and waits for its answer
        std::vector<FNETestHooks::PeerWrite> sent;
        FNETestHooks::capturePeerWriteData(harness.traffic, sent);
        serveHomeUnit(harness.traffic, SECOND_NEIGHBOR, 0xDEE00U, 0x912U, HOME_UNIT, 0x7105U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);

        uint32_t deregTxn = 0U;
        for (const FNETestHooks::PeerWrite& write : sent) {
            RoamingMessage msg;
            if (write.peerId == NEIGHBOR_PEER && write.subFunction == network::NET_SUBFUNC::ROAM_HOME_DEREG &&
                P25Roaming::decode(write.subFunction, write.data.data(), (uint32_t)write.data.size(), msg) == RoamDecode::OK) {
                deregTxn = msg.txnId;
            }
        }
        REQUIRE(deregTxn != 0U);

        // the tail of the call still arrives from the first system, and the second system's talker is heard as well
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x1019U), SITE_PEER) != nullptr);
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), SECOND_NEIGHBOR, 0x101AU), SITE_PEER) != nullptr);

        // once the first system has released the unit, its claim is refused
        RoamingMessage released;
        released.subFunc = network::NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
        released.txnId = deregTxn;
        released.suid = SUID{ 0xDEE00U, 0x13BU, HOME_UNIT };
        released.result = RoamResult::SUCCESS;
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(released, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        harness.traffic.roaming()->process(P25RoamingLink{ NEIGHBOR_PEER, false }, released.subFunc, buffer, length, 0U);

        CHECK(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), NEIGHBOR_PEER, 0x101BU).empty());
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), SECOND_NEIGHBOR, 0x101CU), SITE_PEER) != nullptr);
    }

    SECTION("Roaming_Source_From_A_Site_Reaches_Other_Sites_And_The_Other_System_Unchanged") {
        // the older host is kept out, as the older-peer compatibility case asserts (Roamer_Group_Voice_Never_Reaches_Older_Peers)
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(FOREIGN_UNIT, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID),
            SITE_PEER, 0x1004U);
        for (uint32_t peerId : { CONVENTIONAL_PEER, NEIGHBOR_PEER }) {
            const FNETestHooks::PeerWrite* write = find(writes, peerId);
            REQUIRE(write != nullptr);
            CHECK((write->data[14U] & network::NET_CTRL_SRC_SUID) == network::NET_CTRL_SRC_SUID);
            CHECK(netIdOf(*write) == 0xDEE00U);
            CHECK(sysIdOf(*write) == 0x911U);
        }
    }

    SECTION("Roaming_Source_From_A_Site_Without_P25_Roaming_Is_Dropped") {
        CHECK(run(ldu1(FOREIGN_UNIT, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID), PLAIN_PEER, 0x1005U).empty());
    }

    SECTION("Source_Flagged_With_This_Systems_Identity_Is_An_Own_Unit") {
        // never a roaming source: the flag is cleared and the unit is checked against this system's RID ACL
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID),
            SITE_PEER, 0x1006U);
        const FNETestHooks::PeerWrite* plain = find(writes, PLAIN_PEER);
        REQUIRE(plain != nullptr);
        CHECK((plain->data[14U] & network::NET_CTRL_SRC_SUID) == 0x00U);

        harness.radios.addEntry(HOME_UNIT, false, "home unit");
        CHECK(find(run(ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), SITE_PEER, 0x1007U), PLAIN_PEER) == nullptr);
    }
}

TEST_CASE("FNE names parties per link on TSDUs and parrot playback sent to every peer", "[p25][fne][roaming][traffic]")
{
    constexpr uint32_t SITE_PEER = 1001U;
    constexpr uint32_t NEIGHBOR_PEER = 3001U;
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t HOME_UNIT = 2001U;
    constexpr uint32_t HOME_UNIT_2 = 2002U;
    constexpr uint32_t FOREIGN_UNIT = 0x00235BU;

    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, SITE_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, NEIGHBOR_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_PEER, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, NEIGHBOR_PEER, false, true, 0xDEE00U, 0x911U);
    harness.talkgroups.addEntry(TALKGROUP, 0U, true);

    auto find = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.data.size() >= 24U)
                return &write;
        }
        return nullptr;
    };

    SECTION("TSDU_To_Every_Peer_Names_Own_Units_Toward_The_Other_System") {
        p25::lc::tsbk::IOSP_STS_UPDT iosp;
        iosp.setSrcId(HOME_UNIT);
        iosp.setDstId(HOME_UNIT_2);
        iosp.setStatus(0x0101U);

        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::writeP25BroadcastTSDU(harness.traffic, &iosp);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);

        // the other system receives both units named by this system's identity: flags in octet 14, System ID in
        //  octets 11-12, WACN ID in octets 16-18
        const FNETestHooks::PeerWrite* neighbor = find(writes, NEIGHBOR_PEER);
        REQUIRE(neighbor != nullptr);
        CHECK(neighbor->data[11U] == 0x01U);
        CHECK(neighbor->data[12U] == 0x3BU);
        CHECK(neighbor->data[14U] == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID));
        CHECK(neighbor->data[16U] == 0x0DU);
        CHECK(neighbor->data[17U] == 0xEEU);
        CHECK(neighbor->data[18U] == 0x00U);

        // a site of this system receives the units as plain own units
        const FNETestHooks::PeerWrite* site = find(writes, SITE_PEER);
        REQUIRE(site != nullptr);
        CHECK(site->data[14U] == 0x00U);
    }

    // P25 network LDU1 message: 24-octet header, frame type in octet 180
    auto ldu1 = [&](uint32_t srcId, uint32_t netId, uint32_t sysId, uint8_t controlByte) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = 0x00U;                                                        // LCO, group voice
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(TALKGROUP, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    auto playback = [&](const std::vector<uint8_t>& message, uint32_t srcId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::playbackP25ParrotMessage(harness.traffic, SITE_PEER, message, srcId, TALKGROUP);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return writes;
    };

    SECTION("Parrot_Playback_Names_An_Own_Talker_Toward_The_Other_System") {
        const std::vector<FNETestHooks::PeerWrite> writes = playback(ldu1(HOME_UNIT, 0U, 0U, 0x00U), HOME_UNIT);

        const FNETestHooks::PeerWrite* neighbor = find(writes, NEIGHBOR_PEER);
        REQUIRE(neighbor != nullptr);
        CHECK(neighbor->data[11U] == 0x01U);
        CHECK(neighbor->data[12U] == 0x3BU);
        CHECK(neighbor->data[14U] == network::NET_CTRL_SRC_SUID);
        CHECK(neighbor->data[16U] == 0x0DU);
        CHECK(neighbor->data[17U] == 0xEEU);

        const FNETestHooks::PeerWrite* site = find(writes, SITE_PEER);
        REQUIRE(site != nullptr);
        CHECK(site->data[14U] == 0x00U);
    }

    SECTION("Parrot_Playback_Keeps_A_Roaming_Talker_Named_By_Its_Home_Identity") {
        const std::vector<FNETestHooks::PeerWrite> writes = playback(ldu1(FOREIGN_UNIT, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID),
            FOREIGN_UNIT);

        for (uint32_t peerId : { SITE_PEER, NEIGHBOR_PEER }) {
            INFO("peer " << peerId);
            const FNETestHooks::PeerWrite* write = find(writes, peerId);
            REQUIRE(write != nullptr);
            CHECK(write->data[11U] == 0x09U);
            CHECK(write->data[12U] == 0x11U);
            CHECK(write->data[14U] == network::NET_CTRL_SRC_SUID);
        }
    }
}

TEST_CASE("FNE accepts SUID announcements only from roaming-capable peers", "[p25][fne][roaming][suid][announce]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, 2002U, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, 2003U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);

    const SUID roamer = { 0xDEE00U, 0x911U, 0x0F4240U };
    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    auto announce = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE, subFunc, peerId, payload);
    };
    fne_lookups::P25ForeignAffiliationLookup::Entry entry;

    // a peer that did not negotiate roaming is ignored
    announce(2002U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));

    // malformed lengths change nothing
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, std::vector<uint8_t>(unitBytes.begin(), unitBytes.end() - 1));
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));

    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.peerId == 2001U);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);

    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.talkgroup == 4001U);

    // a deregistration from another peer is ignored
    announce(2003U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.peerId == 2001U);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);

    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes);
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);

    // an own-system SUID is never accepted as a SUID announcement
    const std::vector<uint8_t> ownBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU };
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, ownBytes);
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, SUID{ 0xDEE00U, 0x13BU, 0x0F4240U }, entry));

    // bulk snapshots replace the peer's foreign registrations
    const SUID second = { 0xDEE00U, 0x911U, 0x000001U };
    std::vector<uint8_t> bulk = { 0x00U, 0x00U, 0x00U, 0x02U };
    bulk.insert(bulk.end(), unitBytes.begin(), unitBytes.end());
    const std::vector<uint8_t> secondBytes = { 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    bulk.insert(bulk.end(), secondBytes.begin(), secondBytes.end());
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, bulk);
    CHECK(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(FNETestHooks::findSuidRegistration(harness.traffic, second, entry));

    std::vector<uint8_t> single = { 0x00U, 0x00U, 0x00U, 0x01U };
    single.insert(single.end(), unitBytes.begin(), unitBytes.end());
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, single);
    CHECK(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, second, entry));
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, second) == 0U);

    // a count that disagrees with the length changes nothing
    std::vector<uint8_t> mismatch = { 0x00U, 0x00U, 0x00U, 0x05U };
    mismatch.insert(mismatch.end(), unitBytes.begin(), unitBytes.end());
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, mismatch);
    CHECK(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));

    std::vector<uint8_t> affs = { 0x00U, 0x00U, 0x00U, 0x01U };
    affs.insert(affs.end(), affilBytes.begin(), affilBytes.end());
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affs);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.talkgroup == 4001U);

    // an empty affiliation snapshot clears the peer's affiliations and keeps the registrations
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, { 0x00U, 0x00U, 0x00U, 0x00U });
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.talkgroup == 0U);

    // peer teardown removes the peer's foreign units and their routes, even though addPeer() gave the peer no
    //  affiliation lookup; another peer's foreign route is untouched
    const std::vector<uint8_t> thirdBytes = { 0x00U, 0x00U, 0x03U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const SUID third = { 0xDEE00U, 0x911U, 0x000003U };
    announce(2003U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, thirdBytes);
    REQUIRE(FNETestHooks::findSuidRoute(harness.traffic, third) == 2003U);
    REQUIRE(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);
    FNETestHooks::teardownPeer(harness.traffic, 2001U);
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, third) == 2003U);
    CHECK(FNETestHooks::findSuidRegistration(harness.traffic, third, entry));

    // the table itself refuses peer 0 and an out-of-range WACN ID (the wire decoder never produces either)
    fne_lookups::P25ForeignAffiliationLookup table;
    CHECK_FALSE(table.registerUnit(roamer, 0U));
    CHECK_FALSE(table.registerUnit(SUID{ 0x100000U, 0x911U, 1U }, 2001U));
}

TEST_CASE("FNE drops a foreign SU's route behind its old peer when another peer's affiliation takes the SU over", "[p25][fne][roaming][suid][announce]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, 2003U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);

    const SUID roamer = { 0xDEE00U, 0x911U, 0x0F4240U };
    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    std::vector<uint8_t> affs = { 0x00U, 0x00U, 0x00U, 0x01U };
    affs.insert(affs.end(), affilBytes.begin(), affilBytes.end());
    auto announce = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE, subFunc, peerId, payload);
    };
    fne_lookups::P25ForeignAffiliationLookup::Entry entry;

    // an affiliation (single or snapshot) from another peer takes the SU over: the registration behind the old peer
    //  and its route end, so no route is left that the old peer's deregistration or teardown could no longer remove
    auto takeOver = [&](network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
        REQUIRE(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);

        announce(2003U, subFunc, payload);
        REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
        CHECK(entry.peerId == 2003U);
        CHECK_FALSE(entry.registered);
        CHECK(entry.talkgroup == 4001U);
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);

        announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes);
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);

        // the new peer's registration routes to it as before
        announce(2003U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2003U);
        announce(2003U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes);
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);
    };

    SECTION("Single_Affiliation") {
        takeOver(network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes);
    }

    SECTION("Affiliation_Snapshot") {
        takeOver(network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affs);
    }

    // an affiliation from the peer the SU is registered behind keeps the registration and its route
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affs);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
    CHECK(entry.registered);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);
}

TEST_CASE("FNE keeps a foreign SU's registration and route on one peer after each SUID announcement", "[p25][fne][roaming][suid][announce]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, 2003U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);

    const SUID roamer = { 0xDEE00U, 0x911U, 0x0F4240U };
    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    auto announce = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE, subFunc, peerId, payload);
    };

    // the route names the peer the SU is registered behind, and no route exists without a registration
    auto agrees = [&](uint32_t expectedPeer) {
        fne_lookups::P25ForeignAffiliationLookup::Entry entry;
        const bool found = FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry);
        const uint32_t route = FNETestHooks::findSuidRoute(harness.traffic, roamer);
        if (found && entry.registered) {
            CHECK(entry.peerId == expectedPeer);
            CHECK(route == entry.peerId);
        }
        else {
            CHECK(expectedPeer == 0U);
            CHECK(route == 0U);
        }
    };

    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    agrees(2001U);
    announce(2003U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    agrees(2003U);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes);
    agrees(0U);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    agrees(2001U);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes);
    agrees(0U);
}

TEST_CASE("FNE adds nothing from a SUID announcement still in flight when its peer is erased", "[p25][fne][roaming][suid][announce]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);

    const SUID roamer = { 0xDEE00U, 0x911U, 0x0F4240U };
    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    std::vector<uint8_t> regs = { 0x00U, 0x00U, 0x00U, 0x01U };
    regs.insert(regs.end(), unitBytes.begin(), unitBytes.end());
    std::vector<uint8_t> affs = { 0x00U, 0x00U, 0x00U, 0x01U };
    affs.insert(affs.end(), affilBytes.begin(), affilBytes.end());

    // the peer is erased after the announcement found it and before the SUID tables change; with relogin, the same
    //  peer ID logs in again at once on a new connection
    bool relogin = false;
    bool erased = false;
    FNETestHooks::setSuidAnnouncementHandler(harness.traffic, [&](uint32_t peerId) {
        if (!erased) {
            erased = true;
            FNETestHooks::teardownPeer(harness.traffic, peerId);
            if (relogin) {
                FNETestHooks::addPeer(harness.traffic, peerId, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
            }
        }
    });

    auto inFlight = [&](network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE, subFunc, 2001U, payload);
        REQUIRE(erased);

        fne_lookups::P25ForeignAffiliationLookup::Entry entry;
        CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer, entry));
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 0U);
    };

    SECTION("Unit_Registration") {
        inFlight(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);
    }

    SECTION("Affiliation") {
        inFlight(network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affilBytes);
    }

    SECTION("Registration_Snapshot") {
        inFlight(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, regs);
    }

    SECTION("Affiliation_Snapshot") {
        inFlight(network::NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID, affs);
    }

    SECTION("Unit_Registration_With_Relogin") {
        relogin = true;
        inFlight(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes);

        // the new connection's own announcement is taken
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, 2001U, unitBytes);
        CHECK(FNETestHooks::findSuidRoute(harness.traffic, roamer) == 2001U);
    }

    FNETestHooks::setSuidAnnouncementHandler(harness.traffic, nullptr);
}

TEST_CASE("FNE dispatches ROAMING frames to the mobility service on negotiated links", "[p25][fne][roaming][dispatch]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);
    const P25RoamingLink oldPeer = { 2002U, false };
    FNETestHooks::addPeer(harness.traffic, 2002U, network::NET_STAT_RUNNING, true);
    harness.traffic.roaming()->linkUp(oldPeer, false, false, 0U, 0U);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    // ROAM_SERVING_REG known-answer bytes (Task 2): $DEE00.$911.0F4240 served by $DEE00.$13B RFSS 1
    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    const std::vector<uint8_t> expectedRsp = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U };

    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == 2001U);
    CHECK(writes[0U].function == network::NET_FUNC::ROAMING);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    CHECK(writes[0U].data == expectedRsp);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, SUID{ 0xDEE00U, 0x911U, 0x0F4240U }) == 2001U);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);

    // a link that did not negotiate roaming is ignored
    writes.clear();
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2002U, reg);
    CHECK(writes.empty());

    // the SU registering on one of this system's own sites deregisters the serving RFSS (Roamed)
    FNETestHooks::registerP25Unit(harness.traffic, 501U, 0x0F4240U);
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == 2001U);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_HOME_DEREG);
    REQUIRE(writes[0U].data.size() == MSG_ROAM_HOME_DEREG_LEN);
    CHECK(writes[0U].data[14U] == RoamQualifier::ROAMED);
    CHECK(harness.traffic.roaming()->homeRecords().empty());

    // peer teardown drops the link
    FNETestHooks::teardownPeer(harness.traffic, 2001U);
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(fne13B));
}

TEST_CASE("FNE homes a group from its talkgroup rules and maps only the strapping into the group service profile", "[p25][fne][roaming][dispatch][group]")
{
    RoamingFNEHarness harness;
    P25RoamingConfig config;
    REQUIRE(loadFrom("systemIdentityEnforcement: true\np25NetId: DEE00\np25SysId: 911\np25RoamingGroupSystems:\n"
        "  - netId: DEE00\n    sysId: 13B\n    talkgroups:\n      - 4001\n      - 4002\n      - 4003\n      - 4004\n", config) == RoamingConfigLoad::OK);
    harness.traffic.setP25RoamingConfig(config);
    harness.talkgroups.addEntry(4001U, 0U, true, false, false, lookups::TG_STRAPPING_STRAPPED);
    harness.talkgroups.addEntry(4002U, 0U, true, false, false, lookups::TG_STRAPPING_CLEAR);
    harness.talkgroups.addEntry(4003U, 0U, true, false, false, lookups::TG_STRAPPING_SELECTABLE);
    harness.talkgroups.addEntry(4004U, 0U, false, false, false, lookups::TG_STRAPPING_STRAPPED);       // inactive

    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(P25RoamingLink{ 2001U, false }, true, true, 0xDEE00U, 0x13BU);
    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    // GRP_SERVING_REG $DEE00.$911.<group> from $DEE00.$13B RFSS 0; answer: result at 13, presence at 18-19, g-sec at 36
    auto reg = [&](uint16_t groupId) {
        const std::vector<uint8_t> bytes = { 0x01U, 0x08U, 0x00U, 0x00U, 0x10U, (uint8_t)(groupId & 0xFFU), 0x0DU, 0xEEU, 0x00U, 0x09U,
            0x11U, (uint8_t)(groupId >> 8), (uint8_t)(groupId & 0xFFU), 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U };
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG, 2001U, bytes);
        REQUIRE(writes.size() == 1U);
        CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
        return writes[0U].data;
    };

    std::vector<uint8_t> rsp = reg(4001U);
    REQUIRE(rsp.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    CHECK(rsp[13U] == RoamResult::SUCCESS);
    CHECK(rsp[18U] == 0x01U);
    CHECK(rsp[19U] == 0x00U);
    CHECK(rsp[36U] == ROAM_GSP_SEC_SECURE);

    rsp = reg(4002U);
    REQUIRE(rsp.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    CHECK(rsp[18U] == 0x01U);
    CHECK(rsp[36U] == ROAM_GSP_SEC_CLEAR);

    // selectable: every attribute absent
    rsp = reg(4003U);
    REQUIRE(rsp.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    CHECK(rsp[13U] == RoamResult::SUCCESS);
    CHECK(rsp[18U] == 0x00U);
    CHECK(rsp[19U] == 0x00U);
    CHECK(rsp[36U] == 0x00U);

    // an inactive or missing rule does not home the group
    rsp = reg(4004U);
    REQUIRE(rsp.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    CHECK(rsp[13U] == RoamResult::MME_SG_UNKNOWN);
    rsp = reg(4005U);
    REQUIRE(rsp.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    CHECK(rsp[13U] == RoamResult::MME_SG_UNKNOWN);

    REQUIRE(harness.traffic.roaming()->groupHomeRecords().size() == 3U);
    const std::vector<P25RoamingService::GroupHomeRecord> links = harness.traffic.roaming()->groupServingLinks(SGID{ 0xDEE00U, 0x911U, 4001U });
    CHECK(std::any_of(links.begin(), links.end(), [](const P25RoamingService::GroupHomeRecord& rec) { return rec.link == P25RoamingLink{ 2001U, false }; }));

    // the rule turning inactive deregisters the serving RFSS at the next revalidation
    lookups::TalkgroupRuleGroupVoice rule = harness.talkgroups.find(4001U, 0U);
    lookups::TalkgroupRuleConfig ruleConfig = rule.config();
    ruleConfig.active(false);
    rule.config(ruleConfig);
    harness.talkgroups.addEntry(rule);
    writes.clear();
    harness.traffic.roaming()->revalidateHomeRecords(0U);
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_GRP_HOME_DEREG);
    CHECK(harness.traffic.roaming()->groupHomeRecords().size() == 2U);
}

TEST_CASE("FNE registers a group a site host reports with the group home on an inbound FNE link and pushes the outcome", "[p25][fne][roaming][dispatch][group][hostgroup]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));                 // this FNE serves $13B

    // a site host of $13B and the group home's FNE ($DEE00.$911) both log in on this FNE's own port
    network::FNEPeerConnection& site = FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"SITE315\", \"peerClass\": 0, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 2}}"));
    network::FNEPeerConnection& home = FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 2001U,
        rptcPacket("{\"identity\": \"FNE911\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"));
    REQUIRE(site.p25RoamingCapable());
    REQUIRE(home.p25RoamingCapable());
    REQUIRE(home.peerClass() == network::PEER_CONN_CLASS_NEIGHBOR);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    // HOST_GRP_AFFIL txnId $00000001: unit $DEE00.$13B.$001234 affiliated to $DEE00.$911.$0FA1
    const std::vector<uint8_t> report = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U };
    // HOST_GRP_AFFIL_RSP: REGISTERING, all-zero profile
    std::vector<uint8_t> registering = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U, 0x00U };
    registering.insert(registering.end(), 21U, 0x00U);

    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, 1001U, report);
    REQUIRE(writes.size() == 2U);
    const auto reg = std::find_if(writes.begin(), writes.end(), [](const FNETestHooks::PeerWrite& w) { return w.peerId == 2001U; });
    const auto rsp = std::find_if(writes.begin(), writes.end(), [](const FNETestHooks::PeerWrite& w) { return w.peerId == 1001U; });
    REQUIRE(reg != writes.end());
    REQUIRE(rsp != writes.end());
    CHECK(reg->function == network::NET_FUNC::ROAMING);
    CHECK(reg->subFunction == network::NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    REQUIRE(reg->data.size() == MSG_ROAM_GRP_SERVING_REG_LEN);
    CHECK(rsp->subFunction == network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP);
    CHECK(rsp->data == registering);

    // GRP_SERVING_REG_RSP from the group home: SUCCESS, expires 18000 s, g-sec 2 only
    std::vector<uint8_t> answer = { 0x01U, 0x08U, reg->data[2U], reg->data[3U], reg->data[4U], reg->data[5U], 0x0DU, 0xEEU, 0x00U, 0x09U,
        0x11U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U };
    answer.insert(answer.end(), 16U, 0x00U);
    answer.insert(answer.end(), { 0x02U, 0x00U, 0x00U });
    REQUIRE(answer.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    // HOST_GRP_STATUS: txnId 0, REGISTERED, presence $0100, g-sec 2 at byte 32
    std::vector<uint8_t> status = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U, 0x01U, 0x01U, 0x00U };
    status.insert(status.end(), 16U, 0x00U);
    status.insert(status.end(), { 0x02U, 0x00U, 0x00U });
    REQUIRE(status.size() == MSG_ROAM_HOST_GRP_STATUS_LEN);

    writes.clear();
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, 2001U, answer);
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == 1001U);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_HOST_GRP_STATUS);
    CHECK(writes[0U].data == status);

    // the group home's FNE link cannot send the host exchange
    writes.clear();
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, 2001U, report);
    CHECK(writes.empty());
    CHECK(harness.traffic.roaming()->hostGroupReports().size() == 1U);

    // the unit leaving deregisters this serving RFSS with the group home
    std::vector<uint8_t> removal = report;
    removal[5U] = 0x02U;
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, 1001U, removal);
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == 2001U);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::ROAM_GRP_SERVING_DEREG);
    CHECK(harness.traffic.roaming()->hostGroupReports().empty());
}

TEST_CASE("FNE ignores unit registrations from a neighbor FNE for the home-site deregistration", "[p25][fne][roaming][dispatch]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));
    harness.radios.addEntry(0x0F4240U, true, "home roamer");

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);
    network::FNEPeerConnection& neighbor = FNETestHooks::addPeer(harness.traffic, 2003U, network::NET_STAT_RUNNING, true);
    neighbor.peerClass(network::PEER_CONN_CLASS_NEIGHBOR);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);
    writes.clear();

    // a neighbor FNE is another system: its bare Unit IDs are not registrations on a home site of this system
    FNETestHooks::registerP25Unit(harness.traffic, 2003U, 0x0F4240U);
    CHECK(writes.empty());
    CHECK(harness.traffic.roaming()->homeRecords().size() == 1U);
}

TEST_CASE("FNE does not record unit routes for registrations arriving from an upstream link", "[p25][fne][roaming][dispatch]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");

    // the upstream link's ID is a PeerNetwork key; give it the value of a real downstream peer to catch a collision
    const P25RoamingLink upstream = { 2001U, true };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true);
    harness.traffic.roaming()->linkUp(upstream, true, true, 0xDEE00U, 0x13BU);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    harness.traffic.processUpstreamRoaming(2001U, network::NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), static_cast<uint32_t>(reg.size()));

    // the home record exists but the upstream key is not written into the (downstream peer) unit route table
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, SUID{ 0xDEE00U, 0x911U, 0x0F4240U }) == 0U);
    CHECK(FNETestHooks::findPeerUnitReg(harness.traffic, 0x0F4240U) == 0U);

    // dropping the upstream link leaves no stale route
    harness.traffic.roaming()->linkDown(upstream);
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, SUID{ 0xDEE00U, 0x911U, 0x0F4240U }) == 0U);
}

TEST_CASE("FNE keeps a roamed home unit's route SUID-only so bare Unit ID lookups never pick the neighbor link", "[p25][fne][roaming][route]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");
    FNETestHooks::configurePrivateCallRouting(harness.traffic, true, "reject", false, 0U);

    // the SU roams to system $13B behind a neighbor FNE link
    const P25RoamingLink fne13B = { 2001U, false };
    network::FNEPeerConnection& neighbor = FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true);
    neighbor.peerClass(network::PEER_CONN_CLASS_NEIGHBOR);
    neighbor.p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);

    // the roaming route is kept by full SUID for the location data
    const SUID home = { 0xDEE00U, 0x911U, 0x0F4240U };
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, home) == 2001U);

    // bare Unit ID consumers (REST/SubscriberOperation targets, U2U availability and routing) behave as before roaming:
    //  the unit is unknown here and never addressed by bare ID on the foreign system
    CHECK(FNETestHooks::findPeerUnitReg(harness.traffic, 0x0F4240U) == 0U);
    CHECK_FALSE(FNETestHooks::isUnitRouteAvailable(harness.traffic, 0x0F4240U));

    // a local re-registration restores the normal bare route
    FNETestHooks::registerP25Unit(harness.traffic, 501U, 0x0F4240U);
    CHECK(FNETestHooks::findPeerUnitReg(harness.traffic, 0x0F4240U) == 501U);
    CHECK(FNETestHooks::isUnitRouteAvailable(harness.traffic, 0x0F4240U));
    CHECK(FNETestHooks::findSuidRoute(harness.traffic, home) == 0U);
    CHECK(harness.traffic.roaming()->homeRecords().empty());
}

TEST_CASE("FNE does not treat a traffic-learned unit route as a home-site registration", "[p25][fne][roaming][dispatch]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");
    FNETestHooks::configurePrivateCallRouting(harness.traffic, true, "reject", true, 300000U);

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);

    // a home site with an existing registration table (another unit registered there)
    FNETestHooks::addPeer(harness.traffic, 501U, network::NET_STAT_RUNNING, true);
    FNETestHooks::registerP25Unit(harness.traffic, 501U, 1234U);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    // traffic carrying the same bare Unit ID through a home site is not a P25 registration on that site
    FNETestHooks::learnUnitRoute(harness.traffic, 501U, 0x0F4240U, 501U);
    auto homeDeregs = [&]() {
        return std::count_if(writes.begin(), writes.end(), [](const FNETestHooks::PeerWrite& write) {
            return write.subFunction == network::NET_SUBFUNC::ROAM_HOME_DEREG;
        });
    };
    CHECK(writes.empty());
    CHECK(homeDeregs() == 0);
    CHECK(harness.traffic.roaming()->homeRecords().size() == 1U);

    // control: the capture is live, as a P25-tagged unit registration of the same unit on that home site deregisters
    //  the serving RFSS
    FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
        network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, 501U, { 0x0FU, 0x42U, 0x40U, 0x01U });
    CHECK(homeDeregs() == 1);
    CHECK(harness.traffic.roaming()->homeRecords().empty());
    FNETestHooks::clearPeerWriteCapture(harness.traffic);
}

TEST_CASE("FNE keeps a P25 registration through traffic on other peers so the home site registration is released on roaming", "[p25][fne][roaming][dispatch][route]")
{
    constexpr uint32_t CC_PEER = 501U;
    constexpr uint32_t VC_PEER = 502U;                                              // voice channel of CC_PEER's site
    constexpr uint32_t OTHER_PEER = 503U;                                           // another site
    constexpr uint32_t HOME_UNIT = 0x0F4240U;
    constexpr uint32_t OTHER_UNIT = 2222U;

    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(HOME_UNIT, true, "home unit");
    FNETestHooks::configurePrivateCallRouting(harness.traffic, true, "reject", true, 300000U);

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);

    FNETestHooks::addPeer(harness.traffic, CC_PEER, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, VC_PEER, network::NET_STAT_RUNNING, true).ccPeerId(CC_PEER);
    FNETestHooks::addPeer(harness.traffic, OTHER_PEER, network::NET_STAT_RUNNING, true);
    // every peer holds a registration table, as after login
    FNETestHooks::registerP25Unit(harness.traffic, VC_PEER, 1234U);
    FNETestHooks::registerP25Unit(harness.traffic, OTHER_PEER, 1235U);
    FNETestHooks::registerP25Unit(harness.traffic, CC_PEER, HOME_UNIT);

    // the unit's calls go through the site's voice channel, its control channel, and another site's peer: none of
    //  them replaces the P25 registration it holds on the control channel
    FNETestHooks::learnUnitRoute(harness.traffic, VC_PEER, HOME_UNIT, VC_PEER);
    CHECK(FNETestHooks::findUnitRoute(harness.traffic, HOME_UNIT) == CC_PEER);
    FNETestHooks::learnUnitRoute(harness.traffic, CC_PEER, HOME_UNIT, CC_PEER);
    CHECK(FNETestHooks::findUnitRoute(harness.traffic, HOME_UNIT) == CC_PEER);
    FNETestHooks::learnUnitRoute(harness.traffic, OTHER_PEER, HOME_UNIT, OTHER_PEER);
    CHECK(FNETestHooks::findUnitRoute(harness.traffic, HOME_UNIT) == CC_PEER);
    CHECK_FALSE(FNETestHooks::peerAffiliations(harness.traffic, VC_PEER)->isUnitReg(HOME_UNIT));

    // a route that is not a P25 registration still follows the traffic as before
    FNETestHooks::learnUnitRoute(harness.traffic, OTHER_PEER, OTHER_UNIT, OTHER_PEER);
    FNETestHooks::learnUnitRoute(harness.traffic, VC_PEER, OTHER_UNIT, VC_PEER);
    CHECK(FNETestHooks::findUnitRoute(harness.traffic, OTHER_UNIT) == VC_PEER);

    // the unit roams to another system: its home site registration is found and released
    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);
    CHECK_FALSE(FNETestHooks::peerAffiliations(harness.traffic, CC_PEER)->isUnitReg(HOME_UNIT));
    CHECK(FNETestHooks::findUnitRoute(harness.traffic, HOME_UNIT) == 0U);
}

TEST_CASE("FNE releases a roamed home unit only on a P25-tagged unit registration from a host", "[p25][fne][roaming][dispatch][announce]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);

    // a home site with a registration table (another unit registered there)
    FNETestHooks::addPeer(harness.traffic, 501U, network::NET_STAT_RUNNING, true);
    FNETestHooks::registerP25Unit(harness.traffic, 501U, 1234U);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
    REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    auto announceReg = [&](const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, 501U, payload);
    };
    auto homeDeregs = [&]() {
        return std::count_if(writes.begin(), writes.end(), [](const FNETestHooks::PeerWrite& write) {
            return write.subFunction == network::NET_SUBFUNC::ROAM_HOME_DEREG;
        });
    };

    // radios share unit numbers across protocols: a DMR, NXDN or untagged (older host) registration of the same
    //  Unit ID is a different radio and never ends the P25 roamer's serving registration
    announceReg({ 0x0FU, 0x42U, 0x40U, 0x00U });                                    // DMR
    CHECK(FNETestHooks::peerAffiliations(harness.traffic, 501U)->isUnitReg(0x0F4240U));
    CHECK(homeDeregs() == 0);
    CHECK(harness.traffic.roaming()->homeRecords().size() == 1U);

    announceReg({ 0x0FU, 0x42U, 0x40U, 0x02U });                                    // NXDN
    CHECK(homeDeregs() == 0);
    CHECK(harness.traffic.roaming()->homeRecords().size() == 1U);

    announceReg({ 0x0FU, 0x42U, 0x40U });                                           // untagged 3-byte form
    CHECK(FNETestHooks::peerAffiliations(harness.traffic, 501U)->isUnitReg(0x0F4240U));
    CHECK(homeDeregs() == 0);
    CHECK(harness.traffic.roaming()->homeRecords().size() == 1U);

    // a P25-tagged registration on the home site deregisters the serving RFSS (Roamed, BACA 5.1)
    announceReg({ 0x0FU, 0x42U, 0x40U, 0x01U });                                    // P25
    REQUIRE(homeDeregs() == 1);
    CHECK(writes.back().peerId == 2001U);
    REQUIRE(writes.back().data.size() == MSG_ROAM_HOME_DEREG_LEN);
    CHECK(writes.back().data[14U] == RoamQualifier::ROAMED);
    CHECK(harness.traffic.roaming()->homeRecords().empty());
}

TEST_CASE("FNE serving registration leaves a DMR registration of the same Unit ID at a home site", "[p25][fne][roaming][dispatch]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));                 // this FNE is the home of $911
    harness.radios.addEntry(0x0F4240U, true, "home roamer");

    const P25RoamingLink fne13B = { 2001U, false };
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(fne13B, true, true, 0xDEE00U, 0x13BU);

    // a roaming-capable home site, so a release would also send it a Home Deregistration
    const P25RoamingLink site = { 501U, false };
    FNETestHooks::addPeer(harness.traffic, 501U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    harness.traffic.roaming()->linkUp(site, true, false, 0xDEE00U, 0x911U);
    FNETestHooks::registerP25Unit(harness.traffic, 501U, 1234U);

    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    std::vector<FNETestHooks::PeerWrite> writes;

    SECTION("DMR registration is kept") {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, 501U, { 0x0FU, 0x42U, 0x40U, 0x00U });
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);

        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
        REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);
        for (const FNETestHooks::PeerWrite& write : writes) {
            CHECK(write.peerId != 501U);
        }
        CHECK(FNETestHooks::peerAffiliations(harness.traffic, 501U)->isUnitReg(0x0F4240U));
    }

    SECTION("P25 registration is released") {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, 501U, { 0x0FU, 0x42U, 0x40U, 0x01U });
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);

        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 2001U, reg);
        REQUIRE(harness.traffic.roaming()->homeRecords().size() == 1U);
        const bool siteDereg = std::any_of(writes.begin(), writes.end(), [](const FNETestHooks::PeerWrite& write) {
            return write.peerId == 501U && write.subFunction == network::NET_SUBFUNC::ROAM_HOME_DEREG;
        });
        CHECK(siteDereg);
        CHECK_FALSE(FNETestHooks::peerAffiliations(harness.traffic, 501U)->isUnitReg(0x0F4240U));
    }
}

TEST_CASE("FNE treats a downstream FNE offering this system's own identity as not roaming capable", "[p25][fne][roaming][login]")
{
    // exactly one FNE per system (WACN + System ID) holds the identity: the home (one Home RFSS per SU)
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    network::FNEPeerConnection& neighbor = FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"FNE315B\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 0}}"));

    // the login is accepted, but the link never negotiates roaming
    REQUIRE(FNETestHooks::hasPeer(harness.traffic, 1001U));
    CHECK(FNETestHooks::peerState(harness.traffic, 1001U) == network::NET_STAT_RUNNING);
    CHECK(neighbor.peerClass() == network::PEER_CONN_CLASS_NEIGHBOR);
    CHECK_FALSE(neighbor.p25RoamingCapable());
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(P25RoamingLink{ 1001U, false }));
}

TEST_CASE("FNE rejects a downstream FNE offering a protected BEE00 - BEEFF WACN", "[p25][fne][roaming][login]")
{
    // the same protection as this FNE's own p25NetId: subscribers must never roam onto a BEExx system
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"FNEBEE\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 781824, \"sysId\": 2321, \"rfssId\": 0}}"));
    CHECK_FALSE(FNETestHooks::hasPeer(harness.traffic, 1001U));

    // the last WACN of the range is protected too; the first WACN past it is not
    FNETestHooks::addPeer(harness.traffic, 1002U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1002U,
        rptcPacket("{\"identity\": \"FNEBEEFF\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 782079, \"sysId\": 2321, \"rfssId\": 0}}"));
    CHECK_FALSE(FNETestHooks::hasPeer(harness.traffic, 1002U));

    network::FNEPeerConnection& next = FNETestHooks::addPeer(harness.traffic, 1003U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1003U,
        rptcPacket("{\"identity\": \"FNEBEF00\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 782080, \"sysId\": 2321, \"rfssId\": 0}}"));
    REQUIRE(FNETestHooks::hasPeer(harness.traffic, 1003U));
    CHECK(next.p25RoamingCapable());
}

TEST_CASE("FNE RPTC handler answers with the exact roaming ACK and identity-mismatch NAK bytes", "[p25][fne][roaming][login]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    // ACK: peer ID (4), 2 zero bytes, then the 6-byte roaming payload and the 4-byte zero trailer
    FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"SITE315\", \"peerClass\": 0, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 2}}"));
    const FNETestHooks::PeerWrite* ack = nullptr;
    for (const FNETestHooks::PeerWrite& write : writes) {
        if (write.peerId == 1001U && write.function == network::NET_FUNC::ACK) {
            ack = &write;
        }
    }
    REQUIRE(ack != nullptr);
    CHECK(ack->data == std::vector<uint8_t>({ 0x00U, 0x00U, 0x03U, 0xE9U, 0x00U, 0x00U,
        0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U }));

    // NAK: 6 zero bytes, peer ID (4), reason NET_CONN_NAK_INVALID_CONFIG_DATA (2)
    writes.clear();
    FNETestHooks::addPeer(harness.traffic, 1002U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1002U,
        rptcPacket("{\"identity\": \"SITE911\", \"peerClass\": 0, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 1}}"));
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == 1002U);
    CHECK(writes[0U].function == network::NET_FUNC::NAK);
    CHECK(writes[0U].data == std::vector<uint8_t>({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x03U, 0xEAU, 0x00U, (uint8_t)network::NET_CONN_NAK_INVALID_CONFIG_DATA }));
    CHECK(network::NET_CONN_NAK_INVALID_CONFIG_DATA == 5);
    CHECK_FALSE(FNETestHooks::hasPeer(harness.traffic, 1002U));
}

TEST_CASE("FNE binds a site host to the RFSS ID it offered at login", "[p25][fne][roaming][login][rfssbind]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));

    FNETestHooks::addPeer(harness.traffic, 1001U, network::NET_STAT_WAITING_CONFIG);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 1001U,
        rptcPacket("{\"identity\": \"SITE315\", \"peerClass\": 0, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 2}}"));

    network::P25RoamingLink link;
    link.peerId = 1001U;
    REQUIRE(harness.traffic.roaming()->isLinkCapable(link));

    // the RFSS ID of the p25Roaming object, not linkUp()'s default of 1, is the one the host may name
    network::ActionList actions;
    CHECK(harness.traffic.roaming()->admitRfssClaim(actions, link, network::NET_SUBFUNC::ROAM_SERVING_REG,
        network::roaming::RfssIdentity{ 0xDEE00U, 0x13BU, 0x02U }));
    CHECK(actions.empty());
    CHECK_FALSE(harness.traffic.roaming()->admitRfssClaim(actions, link, network::NET_SUBFUNC::ROAM_SERVING_REG,
        network::roaming::RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U }));
    CHECK(actions.size() == 1U);
}

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    const uint32_t U2U_SITE_A = 1001U;                                              // roaming-capable host
    const uint32_t U2U_SITE_B = 1002U;                                              // roaming-capable host
    const uint32_t U2U_PLAIN = 1003U;                                               // host without P25 roaming
    const uint32_t U2U_LINK_911 = 3001U;                                            // FNE link to DEE00.911
    const uint32_t U2U_LINK_912 = 3002U;                                            // FNE link to DEE00.912

    const uint32_t U2U_ROAMER = 0x00235BU;                                          // unit of DEE00.911
    const uint32_t U2U_ROAMER_2 = 0x00235CU;                                        // unit of DEE00.911
    const uint32_t U2U_OWN = 2001U;                                                 // unit of DEE00.13B
    const uint32_t U2U_OWN_2 = 2002U;                                               // unit of DEE00.13B

    const uint8_t U2U_CTRL_MASK = network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID;

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Builds a P25 network LDU1 message for unit-to-unit voice.
     * @param srcId Source Unit ID.
     * @param dstId Destination Unit ID.
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param partyFlags Source/destination home identity flags.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> privateLdu1(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t partyFlags)
    {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = 0x03U;                                                        // LCO, unit-to-unit voice
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(dstId, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = network::NET_CTRL_U2U | partyFlags;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    }

    /**
     * @brief Builds a P25 network TSDU message carrying one encoded trunking block.
     * @param tsbk Trunking block (source and destination taken from it).
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param partyFlags Source/destination home identity flags.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> tsduMessage(p25::lc::TSBK& tsbk, uint32_t netId, uint32_t sysId, uint8_t partyFlags)
    {
        using namespace p25::defines;

        uint8_t data[P25_TSDU_FRAME_LENGTH_BYTES];
        ::memset(data, 0x00U, P25_TSDU_FRAME_LENGTH_BYTES);
        p25::Sync::addP25Sync(data);
        tsbk.setLastBlock(true);
        tsbk.encode(data);
        p25::P25Utils::addStatusBits(data, P25_TSDU_FRAME_LENGTH_BYTES, false, true);
        p25::P25Utils::setStatusBitsStartIdle(data);

        std::vector<uint8_t> message(24U + P25_TSDU_FRAME_LENGTH_BYTES, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = tsbk.getLCO();
        SET_UINT24(tsbk.getSrcId(), message.data(), 5U);
        SET_UINT24(tsbk.getDstId(), message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = partyFlags;
        message[15U] = tsbk.getMFId();
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = DUID::TSDU;
        message[23U] = P25_TSDU_FRAME_LENGTH_BYTES;
        ::memcpy(message.data() + 24U, data, P25_TSDU_FRAME_LENGTH_BYTES);
        return message;
    }

    /**
     * @brief Builds a 24-byte GRANT_REQ payload with an explicit byte 19.
     * @param srcId Source Unit ID.
     * @param dstId Destination Unit ID.
     * @param netId Bytes 4-6 WACN ID.
     * @param sysId Bytes 7-8 System ID.
     * @param byte19 Slot, unit-to-unit and party flags.
     * @returns std::vector<uint8_t> Payload bytes.
     */
    std::vector<uint8_t> partyGrantRequest(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t byte19)
    {
        std::vector<uint8_t> packet = grantRequest(srcId, dstId, netId, sysId);
        packet[19U] = byte19;
        return packet;
    }

    /**
     * @brief Returns the header party flags of a P25 network message.
     * @param message Message bytes.
     * @returns uint8_t Source/destination home identity flags.
     */
    uint8_t partyFlagsOf(const std::vector<uint8_t>& message) { return message[14U] & U2U_CTRL_MASK; }

    /**
     * @brief Returns the header WACN ID of a P25 network message.
     * @param message Message bytes.
     * @returns uint32_t WACN ID.
     */
    uint32_t headerNetIdOf(const std::vector<uint8_t>& message) { return GET_UINT24(message.data(), 16U); }

    /**
     * @brief Returns the header System ID of a P25 network message.
     * @param message Message bytes.
     * @returns uint32_t System ID.
     */
    uint32_t headerSysIdOf(const std::vector<uint8_t>& message) { return (uint32_t)((message[11U] << 8) | message[12U]); }

    /**
     * @brief Keeps only the P25 protocol messages of a write capture (in-call control and NAKs are dropped).
     * @param writes Captured writes.
     * @returns std::vector<FNETestHooks::PeerWrite> P25 protocol writes.
     */
    std::vector<FNETestHooks::PeerWrite> p25Writes(const std::vector<FNETestHooks::PeerWrite>& writes)
    {
        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.data.size() >= 24U && ::memcmp(write.data.data(), "P25D", 4U) == 0)
                out.push_back(write);
        }
        return out;
    }

    /**
     * @brief Sets up two roaming-capable hosts, a host without P25 roaming and FNE links to DEE00.911 and DEE00.912.
     * @param harness Harness to set up.
     */
    void setUpUnitToUnit(RoamingFNEHarness& harness)
    {
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::configurePrivateCallRouting(harness.traffic, true, "flood", false, 0U);
        FNETestHooks::addPeer(harness.traffic, U2U_SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, U2U_SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, U2U_PLAIN, network::NET_STAT_RUNNING, true);
        FNETestHooks::addPeer(harness.traffic, U2U_LINK_911, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, U2U_LINK_912, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, U2U_SITE_A, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, U2U_SITE_B, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, U2U_LINK_911, false, true, 0xDEE00U, 0x911U);
        FNETestHooks::roamingLinkUp(harness.traffic, U2U_LINK_912, false, true, 0xDEE00U, 0x912U);
        harness.radios.addEntry(U2U_OWN, true, "own unit");
        harness.radios.addEntry(U2U_OWN_2, true, "own unit 2");
    }
} // namespace

TEST_CASE("FNE decodes grant request party flags apart from the slot and leaves unit-to-unit calls with a roaming party to call control", "[p25][fne][roaming][grant][u2u]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);
    FNETestHooks::registerP25Unit(harness.traffic, U2U_SITE_B, U2U_OWN);
    FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_B, SUID{ 0xDEE00U, 0x911U, U2U_ROAMER_2 });

    auto run = [&](const std::vector<uint8_t>& packet, uint32_t peerId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, peerId, packet);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        std::vector<FNETestHooks::PeerWrite> out = p25Writes(writes);
        std::sort(out.begin(), out.end(), [](const FNETestHooks::PeerWrite& a, const FNETestHooks::PeerWrite& b) { return a.peerId < b.peerId; });
        return out;
    };

    const uint8_t U2U = 0x80U;
    const uint8_t DST = ROAM_GRANT_REQ_DST;
    const uint8_t SRC_OWN = ROAM_GRANT_REQ_SRC_OWN;

    SECTION("Unit_To_Unit_Grant_Requests_With_A_Roaming_Party_Grant_Nothing") {
        // no party flags: bytes 4-8 name the source, a roamer
        CHECK(run(partyGrantRequest(U2U_ROAMER, U2U_OWN, 0xDEE00U, 0x911U, U2U), U2U_SITE_A).empty());
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN));

        // the low bits (the DMR slot) never disturb the party flags
        CHECK(run(partyGrantRequest(U2U_OWN_2, U2U_ROAMER_2, 0xDEE00U, 0x911U, U2U | DST | SRC_OWN | 0x02U), U2U_SITE_A).empty());
        CHECK(run(partyGrantRequest(U2U_ROAMER, U2U_ROAMER_2, 0xDEE00U, 0x911U, U2U | DST), U2U_SITE_A).empty());
        CHECK(run(partyGrantRequest(U2U_OWN_2, 0x000111U, 0xDEE00U, 0x915U, U2U | DST | SRC_OWN), U2U_SITE_A).empty());
        CHECK(run(partyGrantRequest(U2U_OWN_2, 0x000111U, 0xDEE00U, 0x911U, U2U | DST | SRC_OWN), U2U_SITE_A).empty());
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN_2));
    }

    // Each input below is one that is answered when its fault is removed (the positive control beside it), so only
    //  the check the section names can drop it. A unit-to-unit request with a roaming party is not used here: call
    //  control drops it anyway (first section).
    SECTION("Party_Flags_From_A_Host_Without_P25_Roaming_Are_Dropped") {
        // a host that understands home identities (a conventional or DVRS host) but did not negotiate P25 roaming: an
        //  answer naming a home identity would reach it, so only the drop of its request keeps it silent
        const uint32_t HOME_ID_HOST = 1004U;
        FNETestHooks::addPeer(harness.traffic, HOME_ID_HOST, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);

        // a group request naming group $0FA1 of $DEE00.$911 by the destination flag, from own unit 2002
        const std::vector<uint8_t> request = partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U, DST | SRC_OWN);
        CHECK(run(request, HOME_ID_HOST).empty());
        CHECK(run(request, U2U_PLAIN).empty());

        // control: from a host that negotiated P25 roaming the same request reaches roaming group call control, which
        //  answers the host (with a denial, as this FNE holds no registration for the group)
        const std::vector<FNETestHooks::PeerWrite> writes = run(request, U2U_SITE_A);
        REQUIRE(writes.size() == 1U);
        CHECK(writes[0U].peerId == U2U_SITE_A);
    }

    SECTION("Malformed_Party_Flags_Are_Dropped") {
        SECTION("Own_Source_Flag_Without_The_Destination_Flag") {
            // both parties own units, named with this system's identity
            CHECK(run(partyGrantRequest(U2U_OWN_2, U2U_OWN, 0xDEE00U, 0x13BU, U2U | SRC_OWN), U2U_SITE_A).empty());
            CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN));

            // control: with the destination flag beside it the same call is granted
            const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, U2U_OWN, 0xDEE00U, 0x13BU,
                U2U | DST | SRC_OWN), U2U_SITE_A);
            CHECK(writes.size() == 2U);
            CHECK(FNETestHooks::isGranted(harness.traffic, U2U_OWN));
        }

        SECTION("Destination_Flag_On_A_Group_ID_Wider_Than_16_Bits") {
            CHECK(run(partyGrantRequest(U2U_OWN_2, 0x010000U, 0xDEE00U, 0x911U, DST | SRC_OWN), U2U_SITE_A).empty());

            // control: a 16-bit Group ID reaches roaming group call control, which answers the host
            const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U,
                DST | SRC_OWN), U2U_SITE_A);
            REQUIRE(writes.size() == 1U);
            CHECK(writes[0U].peerId == U2U_SITE_A);
        }

        SECTION("Party_Flags_Without_A_Home_System") {
            CHECK(run(partyGrantRequest(U2U_OWN_2, U2U_OWN, 0U, 0U, U2U | DST), U2U_SITE_A).empty());
            CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN));

            // control: without the party flags the same call is granted
            const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, U2U_OWN, 0U, 0U, U2U), U2U_SITE_A);
            CHECK(writes.size() == 2U);
            CHECK(FNETestHooks::isGranted(harness.traffic, U2U_OWN));
        }
    }

    SECTION("Party_Flags_With_This_Systems_Identity_Name_Own_Units") {
        const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, U2U_OWN, 0xDEE00U, 0x13BU,
            U2U | DST | SRC_OWN), U2U_SITE_A);
        REQUIRE(writes.size() == 2U);
        CHECK(writes[1U].peerId == U2U_SITE_B);
        CHECK(partyFlagsOf(writes[1U].data) == 0x00U);
        CHECK(FNETestHooks::isGranted(harness.traffic, U2U_OWN));
    }
}

TEST_CASE("FNE hands a group grant request naming a group of another system to roaming group call control", "[p25][fne][roaming][grant][grpcall]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);
    harness.talkgroups.addEntry(500U, 0U, true);

    auto run = [&](const std::vector<uint8_t>& packet, uint32_t peerId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, peerId, packet);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    const uint8_t DST = ROAM_GRANT_REQ_DST;
    const uint8_t SRC_OWN = ROAM_GRANT_REQ_SRC_OWN;

    SECTION("Old_Format_Group_Request_Is_An_Ordinary_Talkgroup_Grant") {
        // bytes 4-8 zero and byte 19 zero: the request older hosts send
        const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, 500U, 0U, 0U, 0x00U), U2U_SITE_A);
        REQUIRE_FALSE(writes.empty());
        CHECK(writes[0U].peerId == U2U_SITE_A);
        CHECK((writes[0U].data[14U] & (network::NET_CTRL_GRANT_DENIAL | U2U_CTRL_MASK)) == 0x00U);
        CHECK(FNETestHooks::isGranted(harness.traffic, 500U));
        CHECK(harness.traffic.roamingGroupCall()->servingSegmentCount() == 0U);
    }

    SECTION("Group_Of_Another_System_Without_A_Registration_Is_Denied_By_Group_Call_Control") {
        // own unit 2002 asks for group $0FA1 of $DEE00.$911, which this FNE has not registered with its home
        const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U, DST | SRC_OWN),
            U2U_SITE_A);
        REQUIRE(writes.size() == 1U);
        const std::vector<uint8_t>& deny = writes[0U].data;
        CHECK(writes[0U].peerId == U2U_SITE_A);
        CHECK(deny[22U] == p25::defines::DUID::TDU);
        CHECK((deny[14U] & (network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL)) ==
            (network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL));
        CHECK((deny[14U] & U2U_CTRL_MASK) == network::NET_CTRL_DST_SUID);
        const uint32_t denySrcId = GET_UINT24(deny.data(), 5U);
        const uint32_t denyDstId = GET_UINT24(deny.data(), 8U);
        CHECK(denySrcId == U2U_OWN_2);
        CHECK(denyDstId == 0x0FA1U);
        CHECK(headerNetIdOf(deny) == 0xDEE00U);
        CHECK(headerSysIdOf(deny) == 0x911U);

        // never an ordinary grant on the same-numbered talkgroup of this system
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, 0x0FA1U));
    }

    SECTION("Group_Request_From_A_Host_Without_P25_Roaming_Is_Dropped") {
        CHECK(run(partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U, DST | SRC_OWN), U2U_PLAIN).empty());

        // a host that understands home identities would be sent the denial above had its request not been dropped
        const uint32_t HOME_ID_HOST = 1004U;
        FNETestHooks::addPeer(harness.traffic, HOME_ID_HOST, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);
        CHECK(run(partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U, DST | SRC_OWN), HOME_ID_HOST).empty());
    }

    SECTION("Group_Request_Naming_This_System_Is_An_Ordinary_Talkgroup_Grant") {
        const std::vector<FNETestHooks::PeerWrite> writes = run(partyGrantRequest(U2U_OWN_2, 500U, 0xDEE00U, 0x13BU, DST | SRC_OWN), U2U_SITE_A);
        REQUIRE_FALSE(writes.empty());
        CHECK((writes[0U].data[14U] & (network::NET_CTRL_GRANT_DENIAL | U2U_CTRL_MASK)) == 0x00U);
        CHECK(FNETestHooks::isGranted(harness.traffic, 500U));
    }
}

TEST_CASE("FNE sends a floor denial on a group homed elsewhere to the site's voice channels as well", "[p25][fne][roaming][grant][grpcall]")
{
    constexpr uint32_t VC_A = 1101U;
    constexpr uint32_t VC_A_OLD = 1102U;
    constexpr uint32_t VC_B = 1201U;

    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);

    // site A has a current voice channel and one that predates home identities; site B has a current one
    network::FNEPeerConnection& vcA = FNETestHooks::addPeer(harness.traffic, VC_A, network::NET_STAT_RUNNING, true);
    vcA.ccPeerId(U2U_SITE_A);
    vcA.p25HomeIdentity(true);
    FNETestHooks::addPeer(harness.traffic, VC_A_OLD, network::NET_STAT_RUNNING, true).ccPeerId(U2U_SITE_A);
    network::FNEPeerConnection& vcB = FNETestHooks::addPeer(harness.traffic, VC_B, network::NET_STAT_RUNNING, true);
    vcB.ccPeerId(U2U_SITE_B);
    vcB.p25HomeIdentity(true);

    // own unit 2002 at site A asks for group $0FA1 of $DEE00.$911, which this FNE has not registered: denied
    std::vector<FNETestHooks::PeerWrite> captured;
    FNETestHooks::capturePeerWriteData(harness.traffic, captured);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, U2U_SITE_A,
        partyGrantRequest(U2U_OWN_2, 0x0FA1U, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST | ROAM_GRANT_REQ_SRC_OWN));
    FNETestHooks::clearPeerWriteCapture(harness.traffic);
    const std::vector<FNETestHooks::PeerWrite> writes = p25Writes(captured);

    // the same TDU reaches the control channel and its current voice channel; the older voice channel and the other
    //  site receive nothing
    const std::vector<uint8_t> expected = { 0x50U, 0x32U, 0x35U, 0x44U, 0x00U, 0x00U, 0x07U, 0xD2U, 0x00U, 0x0FU, 0xA1U, 0x09U,
        0x11U, 0x00U, 0xC2U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U, 0x18U };
    REQUIRE(writes.size() == 2U);
    CHECK(writes[0U].peerId == U2U_SITE_A);
    CHECK(writes[1U].peerId == VC_A);
    for (const FNETestHooks::PeerWrite& write : writes) {
        REQUIRE(write.data.size() >= 24U);
        CHECK(std::vector<uint8_t>(write.data.begin(), write.data.begin() + 24U) == expected);
    }
}

TEST_CASE("FNE carries a host's group grant request to the group home on an inbound FNE link and the granted voice to the other host", "[p25][fne][roaming][grant][grpcall][hostgroup]")
{
    constexpr uint32_t SITE_A = 1001U;
    constexpr uint32_t SITE_B = 1002U;
    constexpr uint32_t HOME = 2001U;
    constexpr uint32_t GROUP = 0x0FA1U;
    const SGID sgid = { 0xDEE00U, 0x911U, GROUP };

    // this FNE serves $13B; the group home's FNE ($DEE00.$911) is an inbound peer of this FNE
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    network::FNEPeerConnection& home = FNETestHooks::addPeer(harness.traffic, HOME, network::NET_STAT_RUNNING, true);
    home.p25RoamingCapable(true);
    home.peerClass(network::PEER_CONN_CLASS_NEIGHBOR);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_B, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, HOME, false, true, 0xDEE00U, 0x911U, true);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    auto find = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunction) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::ROAMING && write.subFunction == subFunction)
                return &write;
        }
        return nullptr;
    };
    auto fromHome = [&](const GroupCallMessage& msg) {
        uint8_t bytes[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(msg, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, (network::NET_SUBFUNC::ENUM)msg.subFunc, HOME,
            std::vector<uint8_t>(bytes, bytes + length));
    };

    // both hosts report a unit affiliated to the group; the group home answers the registration with SUCCESS
    const std::vector<uint8_t> reportA = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U };
    std::vector<uint8_t> reportB = reportA;
    reportB[20U] = 0x35U;
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SITE_A, reportA);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SITE_B, reportB);
    const FNETestHooks::PeerWrite* reg = find(HOME, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    REQUIRE(reg != nullptr);
    std::vector<uint8_t> answer = { 0x01U, 0x08U, reg->data[2U], reg->data[3U], reg->data[4U], reg->data[5U], 0x0DU, 0xEEU, 0x00U, 0x09U,
        0x11U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U };
    answer.insert(answer.end(), 16U, 0x00U);
    answer.insert(answer.end(), { 0x03U, 0x00U, 0x00U });                         // g-sec both clear and protected
    REQUIRE(answer.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, HOME, answer);

    // site A's own unit $001234 asks for the group by the extended grant request; the request goes to the group home
    writes.clear();
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_A,
        partyGrantRequest(0x001234U, GROUP, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST | ROAM_GRANT_REQ_SRC_OWN));
    const FNETestHooks::PeerWrite* setupWrite = find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
    REQUIRE(setupWrite != nullptr);
    GroupCallMessage setup;
    REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, setupWrite->data.data(), (uint32_t)setupWrite->data.size(), setup) ==
        RoamDecode::OK);
    CHECK(setup.sgid == sgid);
    CHECK(p25Writes(writes).empty());                                               // no grant before the group home answers

    // the group home sets the segment up and grants the floor; site A receives a group voice grant naming the group
    GroupCallMessage result = setup;
    result.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RESULT;
    result.result = GroupCallResult::SUCCESS;
    result.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
    writes.clear();
    fromHome(result);
    const FNETestHooks::PeerWrite* pttWrite = find(HOME, network::NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
    REQUIRE(pttWrite != nullptr);
    GroupCallMessage ptt;
    REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, pttWrite->data.data(), (uint32_t)pttWrite->data.size(), ptt) ==
        RoamDecode::OK);
    CHECK(ptt.talker.unitId == 0x001234U);
    CHECK(ptt.talker.sysId == 0x13BU);

    GroupCallMessage grant = ptt;
    grant.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_GRANT;
    writes.clear();
    fromHome(grant);
    const std::vector<FNETestHooks::PeerWrite> grants = p25Writes(writes);
    REQUIRE(grants.size() == 1U);
    CHECK(grants[0U].peerId == SITE_A);
    const std::vector<uint8_t>& tsdu = grants[0U].data;
    CHECK(tsdu[22U] == p25::defines::DUID::TSDU);
    CHECK(tsdu[4U] == p25::defines::TSBKO::IOSP_GRP_VCH);
    CHECK((tsdu[14U] & U2U_CTRL_MASK) == network::NET_CTRL_DST_SUID);
    const uint32_t grantSrcId = GET_UINT24(tsdu.data(), 5U);
    const uint32_t grantDstId = GET_UINT24(tsdu.data(), 8U);
    CHECK(grantSrcId == 0x001234U);
    CHECK(grantDstId == GROUP);
    CHECK(headerNetIdOf(tsdu) == 0xDEE00U);
    CHECK(headerSysIdOf(tsdu) == 0x911U);

    // site A's voice on the group, named as the grant named it, reaches the group home and site B, never back to site A
    std::vector<uint8_t> ldu1(204U, 0x00U);
    ::memcpy(ldu1.data(), "P25D", 4U);
    SET_UINT24(0x001234U, ldu1.data(), 5U);
    SET_UINT24(GROUP, ldu1.data(), 8U);
    SET_UINT16(0x911U, ldu1.data(), 11U);
    ldu1[14U] = network::NET_CTRL_DST_SUID;
    SET_UINT24(0xDEE00U, ldu1.data(), 16U);
    ldu1[22U] = p25::defines::DUID::LDU1;
    ldu1[23U] = 0xB4U;
    writes.clear();
    FNETestHooks::processP25Frame(harness.traffic, ldu1, SITE_A, 0x5001U);
    const std::vector<FNETestHooks::PeerWrite> voice = p25Writes(writes);
    const auto toHome = std::find_if(voice.begin(), voice.end(), [&](const FNETestHooks::PeerWrite& w) { return w.peerId == HOME; });
    const auto toB = std::find_if(voice.begin(), voice.end(), [&](const FNETestHooks::PeerWrite& w) { return w.peerId == SITE_B; });
    REQUIRE(toHome != voice.end());
    REQUIRE(toB != voice.end());
    CHECK((toB->data[14U] & U2U_CTRL_MASK) == network::NET_CTRL_DST_SUID);
    const uint32_t voiceDstId = GET_UINT24(toB->data.data(), 8U);
    CHECK(voiceDstId == GROUP);
    CHECK(headerSysIdOf(toB->data) == 0x911U);
    CHECK(std::none_of(voice.begin(), voice.end(), [&](const FNETestHooks::PeerWrite& w) { return w.peerId == SITE_A; }));

    // the group home takes the floor back; site A's denial carries the home's reason (PREEMPTED) in header byte 13
    GroupCallMessage preempt = ptt;
    preempt.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_DENY;
    preempt.reason = GroupPttDeny::PREEMPTED;
    writes.clear();
    fromHome(preempt);
    const std::vector<FNETestHooks::PeerWrite> denials = p25Writes(writes);
    REQUIRE(denials.size() == 1U);
    CHECK(denials[0U].peerId == SITE_A);
    REQUIRE(denials[0U].data.size() >= 24U);
    const std::vector<uint8_t> expected = { 0x50U, 0x32U, 0x35U, 0x44U, 0x00U, 0x00U, 0x12U, 0x34U, 0x00U, 0x0FU, 0xA1U, 0x09U,
        0x11U, 0x05U, 0xC2U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x00U, 0x00U, 0x00U, 0x03U, 0x18U };
    CHECK(std::vector<uint8_t>(denials[0U].data.begin(), denials[0U].data.begin() + 24U) == expected);
}

TEST_CASE("FNE names a talker of a third system in the talker SUID field only toward hosts that carry it", "[p25][fne][roaming][grpcall][talker]")
{
    constexpr uint32_t SITE_A = 1001U;                                              // carries the field, serves the roamer
    constexpr uint32_t SITE_B = 1002U;                                              // roaming capable, without the field
    constexpr uint32_t SITE_C = 1003U;                                              // carries the field
    constexpr uint32_t HOME = 2001U;                                                // group home $DEE00.$911
    constexpr uint32_t THIRD = 3001U;                                               // roamer's home $DEE00.$912
    constexpr uint32_t GROUP = 0x0FA1U;
    const SGID sgid = { 0xDEE00U, 0x911U, GROUP };
    const SUID roamer = { 0xDEE00U, 0x912U, 77U };                                  // served at site A
    const SUID remote = { 0xDEE00U, 0x914U, 55U };                                  // talks elsewhere

    // this FNE serves $13B; the group home is an inbound FNE peer
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    network::FNEPeerConnection& siteA = FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true);
    siteA.p25RoamingCapable(true);
    siteA.p25TalkerSuid(true);
    FNETestHooks::addPeer(harness.traffic, SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    network::FNEPeerConnection& siteC = FNETestHooks::addPeer(harness.traffic, SITE_C, network::NET_STAT_RUNNING, true);
    siteC.p25RoamingCapable(true);
    siteC.p25TalkerSuid(true);
    network::FNEPeerConnection& home = FNETestHooks::addPeer(harness.traffic, HOME, network::NET_STAT_RUNNING, true);
    home.p25RoamingCapable(true);
    home.peerClass(network::PEER_CONN_CLASS_NEIGHBOR);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_B, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_C, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, HOME, false, true, 0xDEE00U, 0x911U, true);
    serveRoamer(harness.traffic, SITE_A, THIRD, roamer, 0x7001U);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    auto find = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunction) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::ROAMING && write.subFunction == subFunction)
                return &write;
        }
        return nullptr;
    };
    auto p25To = [&](uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.data.size() >= 24U && ::memcmp(write.data.data(), "P25D", 4U) == 0)
                return &write;
        }
        return nullptr;
    };
    auto fromHome = [&](const GroupCallMessage& msg) {
        uint8_t bytes[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(msg, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, (network::NET_SUBFUNC::ENUM)msg.subFunc, HOME,
            std::vector<uint8_t>(bytes, bytes + length));
    };
    // a group LDU1 of 201 bytes (193 and the packet pad), the group named by its home, with an optional talker field
    auto ldu1 = [&](uint32_t srcId, uint8_t controlByte, const SUID* talker) {
        std::vector<uint8_t> message(201U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(GROUP, message.data(), 8U);
        SET_UINT16(0x911U, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(0xDEE00U, message.data(), 16U);
        message[22U] = p25::defines::DUID::LDU1;
        message[23U] = 0xB4U;
        if (talker != nullptr) {
            REQUIRE(BaseNetwork::writeP25TalkerSuid(message.data(), (uint32_t)message.size(), *talker));
        }
        return message;
    };
    // the talker SUID field of a written P25 message, by hand: bytes 193-200 of an LDU1, 69-76 of a TSDU, 24-31 of a TDU
    auto fieldOf = [](const FNETestHooks::PeerWrite& write, uint32_t offset) {
        REQUIRE(write.data.size() >= offset + 8U);
        return std::vector<uint8_t>(write.data.begin() + offset, write.data.begin() + offset + 8U);
    };
    const std::vector<uint8_t> ZERO(8U, 0x00U);
    const std::vector<uint8_t> ROAMER_FIELD = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x12U, 0x00U, 0x00U, 0x4DU };   // $DEE00.$912.77
    const std::vector<uint8_t> REMOTE_FIELD = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x14U, 0x00U, 0x00U, 0x37U };   // $DEE00.$914.55

    // every site reports a unit affiliated to the group; the group home answers the registration with SUCCESS
    const std::vector<uint8_t> reportA = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x12U, 0x34U };
    std::vector<uint8_t> reportB = reportA;
    reportB[20U] = 0x35U;
    std::vector<uint8_t> reportC = reportA;
    reportC[20U] = 0x36U;
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SITE_A, reportA);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SITE_B, reportB);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SITE_C, reportC);
    const FNETestHooks::PeerWrite* reg = find(HOME, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    REQUIRE(reg != nullptr);
    std::vector<uint8_t> answer = { 0x01U, 0x08U, reg->data[2U], reg->data[3U], reg->data[4U], reg->data[5U], 0x0DU, 0xEEU, 0x00U, 0x09U,
        0x11U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U };
    answer.insert(answer.end(), 16U, 0x00U);
    answer.insert(answer.end(), { 0x03U, 0x00U, 0x00U });
    REQUIRE(answer.size() == MSG_ROAM_GRP_SERVING_REG_RSP_LEN);
    FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP, HOME, answer);

    SECTION("Talker_The_Group_Home_Names_Reaches_Only_Hosts_That_Carry_The_Field") {
        // the group home invites this FNE and names a talker of $914 in its PTT start
        GroupCallMessage setup;
        setup.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
        setup.segmentId = 0x00004001U;
        setup.callId = 0x00004001U;
        setup.sgid = sgid;
        setup.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        setup.origin = RfssIdentity{ 0xDEE00U, 0x911U, 0x00U };
        fromHome(setup);
        GroupCallMessage start = setup;
        start.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_START;
        start.talker = remote;
        start.streamId = 0x6001U;
        fromHome(start);

        // the voice arrives with a field the group home may not make; it is never read or passed on
        const SUID forged = { 0xDEE00U, 0x915U, 99U };
        writes.clear();
        FNETestHooks::processP25Frame(harness.traffic, ldu1(0U, network::NET_CTRL_DST_SUID, &forged), HOME, 0x6001U);
        const FNETestHooks::PeerWrite* toA = p25To(SITE_A);
        const FNETestHooks::PeerWrite* toB = p25To(SITE_B);
        const FNETestHooks::PeerWrite* toC = p25To(SITE_C);
        REQUIRE(toA != nullptr);
        REQUIRE(toB != nullptr);
        REQUIRE(toC != nullptr);
        for (const FNETestHooks::PeerWrite* write : { toA, toB, toC }) {
            const uint32_t srcId = GET_UINT24(write->data.data(), 5U);
            CHECK(srcId == 0U);
            CHECK((write->data[14U] & U2U_CTRL_MASK) == network::NET_CTRL_DST_SUID);
        }
        CHECK(fieldOf(*toA, 193U) == REMOTE_FIELD);
        CHECK(fieldOf(*toC, 193U) == REMOTE_FIELD);
        CHECK(fieldOf(*toB, 193U) == ZERO);                                         // today's bytes
        CHECK(p25To(HOME) == nullptr);
    }

    SECTION("Host_Names_Its_Roamer_And_The_Group_Home_Hears_It_In_Full") {
        // site A asks for the group for roamer $DEE00.$912.77 in a 32 byte request: Unit ID 77, destination flag alone
        std::vector<uint8_t> request = partyGrantRequest(77U, GROUP, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST);
        request.insert(request.end(), ROAMER_FIELD.begin(), ROAMER_FIELD.end());
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_A, request);
        const FNETestHooks::PeerWrite* setupWrite = find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP);
        REQUIRE(setupWrite != nullptr);
        GroupCallMessage setup;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, setupWrite->data.data(), (uint32_t)setupWrite->data.size(),
            setup) == RoamDecode::OK);

        GroupCallMessage result = setup;
        result.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RESULT;
        result.result = GroupCallResult::SUCCESS;
        result.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
        writes.clear();
        fromHome(result);
        const FNETestHooks::PeerWrite* pttWrite = find(HOME, network::NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
        REQUIRE(pttWrite != nullptr);
        GroupCallMessage ptt;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, pttWrite->data.data(), (uint32_t)pttWrite->data.size(), ptt) ==
            RoamDecode::OK);
        CHECK(ptt.talker == roamer);

        // the grant to site A names the talker in the field; the header has Unit ID 0 unflagged
        GroupCallMessage grant = ptt;
        grant.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_GRANT;
        writes.clear();
        fromHome(grant);
        const FNETestHooks::PeerWrite* tsdu = p25To(SITE_A);
        REQUIRE(tsdu != nullptr);
        CHECK(tsdu->data[22U] == p25::defines::DUID::TSDU);
        CHECK(tsdu->data[4U] == p25::defines::TSBKO::IOSP_GRP_VCH);
        const uint32_t grantSrcId = GET_UINT24(tsdu->data.data(), 5U);
        CHECK(grantSrcId == 0U);
        CHECK((tsdu->data[14U] & U2U_CTRL_MASK) == network::NET_CTRL_DST_SUID);
        CHECK(fieldOf(*tsdu, 69U) == ROAMER_FIELD);

        // site A's voice names the roamer in the field; the group home gets the voice with a zero pad, site C the field,
        //  site B a zero pad
        writes.clear();
        FNETestHooks::processP25Frame(harness.traffic, ldu1(0U, network::NET_CTRL_DST_SUID, &roamer), SITE_A, 0x5001U);
        const FNETestHooks::PeerWrite* toHome = p25To(HOME);
        const FNETestHooks::PeerWrite* toB = p25To(SITE_B);
        const FNETestHooks::PeerWrite* toC = p25To(SITE_C);
        REQUIRE(toHome != nullptr);
        REQUIRE(toB != nullptr);
        REQUIRE(toC != nullptr);
        CHECK(fieldOf(*toHome, 193U) == ZERO);
        CHECK(fieldOf(*toB, 193U) == ZERO);
        CHECK(fieldOf(*toC, 193U) == ROAMER_FIELD);
        CHECK(p25To(SITE_A) == nullptr);

        // the group home takes the floor back: site A's denial names the roamer in the field of the TDU
        GroupCallMessage preempt = ptt;
        preempt.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_DENY;
        preempt.reason = GroupPttDeny::PREEMPTED;
        writes.clear();
        fromHome(preempt);
        const FNETestHooks::PeerWrite* denial = p25To(SITE_A);
        REQUIRE(denial != nullptr);
        CHECK(denial->data[22U] == p25::defines::DUID::TDU);
        const uint32_t denySrcId = GET_UINT24(denial->data.data(), 5U);
        CHECK(denySrcId == 0U);
        CHECK(fieldOf(*denial, 24U) == ROAMER_FIELD);
    }

    SECTION("Claim_From_A_Host_That_Does_Not_Carry_The_Field_Or_Serve_The_Roamer_Is_Refused") {
        std::vector<uint8_t> request = partyGrantRequest(77U, GROUP, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST);
        request.insert(request.end(), ROAMER_FIELD.begin(), ROAMER_FIELD.end());

        // site B did not negotiate the field: the request is read as its 24 bytes, a unit of the group's system that
        //  roams behind no host here, and denied without asking the group home
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_B, request);
        CHECK(find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == nullptr);
        const FNETestHooks::PeerWrite* denialB = p25To(SITE_B);
        REQUIRE(denialB != nullptr);
        CHECK((denialB->data[14U] & network::NET_CTRL_GRANT_DENIAL) == network::NET_CTRL_GRANT_DENIAL);
        CHECK(fieldOf(*denialB, 24U) == ZERO);

        // site C carries the field but does not serve the roamer: denied, and the denial names it only to site C
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_C, request);
        CHECK(find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == nullptr);
        const FNETestHooks::PeerWrite* denialC = p25To(SITE_C);
        REQUIRE(denialC != nullptr);
        CHECK((denialC->data[14U] & network::NET_CTRL_GRANT_DENIAL) == network::NET_CTRL_GRANT_DENIAL);

        // a field naming the group home's own system, or this system, is malformed: the request is dropped
        std::vector<uint8_t> ownSystem = partyGrantRequest(77U, GROUP, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST);
        const std::vector<uint8_t> groupHomeField = { 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x00U, 0x4DU };
        ownSystem.insert(ownSystem.end(), groupHomeField.begin(), groupHomeField.end());
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_A, ownSystem);
        CHECK(p25Writes(writes).empty());
        CHECK(find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == nullptr);

        // a field whose Unit ID differs from bytes 11-13 is dropped as well
        std::vector<uint8_t> mismatch = partyGrantRequest(78U, GROUP, 0xDEE00U, 0x911U, ROAM_GRANT_REQ_DST);
        mismatch.insert(mismatch.end(), ROAMER_FIELD.begin(), ROAMER_FIELD.end());
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_A, mismatch);
        CHECK(p25Writes(writes).empty());

        // voice from site B naming the roamer in the field, and from site C that does not serve it, is not carried
        for (const uint32_t site : { SITE_B, SITE_C }) {
            writes.clear();
            FNETestHooks::processP25Frame(harness.traffic, ldu1(0U, network::NET_CTRL_DST_SUID, &roamer), site, 0x5002U + site);
            // only the talker's own site hears back: a floor denial, naming the claimed talker only to the host that
            //  carries the field and made the claim, so that it can stop it on RF
            for (const FNETestHooks::PeerWrite& write : p25Writes(writes)) {
                CHECK(write.peerId == site);
                CHECK((write.data[14U] & network::NET_CTRL_GRANT_DENIAL) == network::NET_CTRL_GRANT_DENIAL);
                CHECK(fieldOf(write, 24U) == ((site == SITE_C) ? ROAMER_FIELD : ZERO));
            }
            CHECK(find(HOME, network::NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == nullptr);
        }
    }
}

TEST_CASE("FNE drops unit-to-unit voice and blocks with a roaming party that belong to no roaming call", "[p25][fne][roaming][traffic][u2u]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);
    FNETestHooks::registerP25Unit(harness.traffic, U2U_SITE_B, U2U_OWN);
    FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_A, SUID{ 0xDEE00U, 0x911U, U2U_ROAMER });

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    auto find = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId)
                return &write;
        }
        return nullptr;
    };

    SECTION("Voice_With_A_Roaming_Party_And_No_Call_Is_Dropped_Not_Routed") {
        CHECK(run(privateLdu1(U2U_ROAMER, U2U_OWN, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID), U2U_SITE_A, 0x2001U).empty());
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN));
        CHECK(run(privateLdu1(U2U_OWN, U2U_ROAMER, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x2002U).empty());
        FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_B, SUID{ 0xDEE00U, 0x911U, U2U_ROAMER_2 });
        CHECK(run(privateLdu1(U2U_ROAMER, U2U_ROAMER_2, 0xDEE00U, 0x911U, U2U_CTRL_MASK), U2U_SITE_A, 0x2003U).empty());
        CHECK(run(privateLdu1(U2U_OWN, 0x000111U, 0xDEE00U, 0x915U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x2004U).empty());
        CHECK(run(privateLdu1(U2U_OWN, 0x000111U, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x2005U).empty());

        // unflagged private voice arriving from another system is never ours to flood either
        CHECK(run(privateLdu1(0x000111U, U2U_OWN, 0U, 0U, 0x00U), U2U_LINK_911, 0x200DU).empty());

        // the same voice between own units from the same site is routed to the called unit's site
        CHECK(find(run(privateLdu1(U2U_OWN_2, U2U_OWN, 0U, 0U, 0x00U), U2U_SITE_A, 0x200EU), U2U_SITE_B) != nullptr);
    }

    SECTION("Flagged_Destination_From_A_Host_Without_P25_Roaming_Is_Dropped") {
        // a status update to the roamer at site A (flagged voice with no call is dropped before this rule applies)
        p25::lc::tsbk::IOSP_STS_UPDT status;
        status.setStatus(0x0102U);
        status.setSrcId(U2U_OWN_2);
        status.setDstId(U2U_ROAMER);
        CHECK(run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_PLAIN, 0x2006U).empty());

        // the same block from a roaming-capable host is delivered
        CHECK(find(run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x200FU), U2U_SITE_A) != nullptr);
    }

    SECTION("Destination_Flag_On_Group_Voice_Names_A_Foreign_Group_Never_Routed_Without_Its_Registration") {
        // the flag names group $911.<dstId>; this FNE holds no registration for it, so the voice is not routed and the
        //  sending site alone hears a grant denial
        std::vector<uint8_t> message = privateLdu1(U2U_OWN, U2U_ROAMER, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID);
        message[4U] = 0x00U;
        message[14U] &= static_cast<uint8_t>(~network::NET_CTRL_U2U);
        const std::vector<FNETestHooks::PeerWrite> writes = run(message, U2U_SITE_B, 0x2007U);
        REQUIRE(writes.size() == 1U);
        CHECK(writes[0U].peerId == U2U_SITE_B);
        CHECK(writes[0U].data[22U] == 0x03U);
        CHECK((writes[0U].data[14U] & (network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL)) ==
            (network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL));
    }

    SECTION("Foreign_Unit_Id_Equal_To_An_Own_Unit_Never_Reaches_The_Own_Unit") {
        // DEE00.911.2001 roams at site A; own unit 2001 is registered at site B and disabled in the RID ACL
        FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_A, SUID{ 0xDEE00U, 0x911U, U2U_OWN });
        harness.radios.addEntry(U2U_OWN, false, "own unit");

        CHECK(run(privateLdu1(U2U_OWN_2, U2U_OWN, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x2008U).empty());
        CHECK(FNETestHooks::findUnitRoute(harness.traffic, U2U_OWN) == U2U_SITE_B);
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, U2U_OWN));

        // the own unit is still governed by its route and the RID ACL
        CHECK(run(privateLdu1(U2U_OWN_2, U2U_OWN, 0U, 0U, 0x00U), U2U_PLAIN, 0x2009U).empty());
        harness.radios.addEntry(U2U_OWN, true, "own unit");
        const std::vector<FNETestHooks::PeerWrite> own = run(privateLdu1(U2U_OWN_2, U2U_OWN, 0U, 0U, 0x00U), U2U_PLAIN, 0x200AU);
        const FNETestHooks::PeerWrite* site = find(own, U2U_SITE_B);
        REQUIRE(site != nullptr);
        CHECK(partyFlagsOf(site->data) == 0x00U);
        CHECK(find(own, U2U_SITE_A) == nullptr);
    }

    SECTION("Answer_Response_For_A_Roaming_Unit_Is_Left_To_Call_Control") {
        p25::lc::tsbk::IOSP_UU_ANS answer;
        answer.setResponse(p25::defines::ResponseCode::ANS_PROCEED);
        answer.setSrcId(U2U_OWN);
        answer.setDstId(U2U_ROAMER);
        CHECK(run(tsduMessage(answer, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID), U2U_SITE_B, 0x200BU).empty());

        // the same answer between own units is carried
        answer.setSrcId(U2U_OWN);
        answer.setDstId(U2U_OWN_2);
        CHECK_FALSE(run(tsduMessage(answer, 0U, 0U, 0x00U), U2U_SITE_B, 0x2010U).empty());
    }

    SECTION("Status_Update_From_A_Roaming_Unit_Is_Not_Recorded_As_An_Own_Unit") {
        p25::lc::tsbk::IOSP_STS_UPDT status;
        status.setStatus(0x0102U);
        status.setSrcId(U2U_ROAMER);
        status.setDstId(U2U_OWN);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID),
            U2U_SITE_A, 0x200CU);
        const FNETestHooks::PeerWrite* site = find(writes, U2U_SITE_B);
        REQUIRE(site != nullptr);
        CHECK(partyFlagsOf(site->data) == network::NET_CTRL_SRC_SUID);

        network::SubscriberOperationStore::Status recorded;
        CHECK_FALSE(harness.traffic.subscriberOperations().getP25Status(U2U_ROAMER, recorded));
    }
}

TEST_CASE("FNE forwards unit-to-unit voice of a roaming call only along the call", "[p25][fne][roaming][traffic][u2u][call]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);

    P25RoamingConfig config = configFor(0xDEE00U, 0x13BU);
    UnitProfile profile;
    profile.unitCall = RoamUnitCall::BOTH;
    config.setUnitProfile(profile);
    harness.traffic.setP25RoamingConfig(config);
    FNETestHooks::roamingLinkUp(harness.traffic, U2U_SITE_B, false, false, 0xDEE00U, 0x13BU, true);
    FNETestHooks::roamingLinkUp(harness.traffic, U2U_LINK_911, false, true, 0xDEE00U, 0x911U, true);
    FNETestHooks::registerP25Unit(harness.traffic, U2U_SITE_B, U2U_OWN);

    const P25RoamingLink siteB = { U2U_SITE_B, false };
    const P25RoamingLink link911 = { U2U_LINK_911, false };
    const SUID own = { 0xDEE00U, 0x13BU, U2U_OWN };
    const SUID away = { 0xDEE00U, 0x13BU, U2U_OWN_2 };

    // own unit 2 roamed to DEE00.911: its Serving Registration arrives over the link and this home records it
    RoamingMessage reg;
    reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
    reg.txnId = 0x00000100U;
    reg.suid = away;
    reg.serving = RfssIdentity{ 0xDEE00U, 0x911U, 0x01U };
    uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
    uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
    REQUIRE(len > 0U);
    harness.traffic.roaming()->process(link911, reg.subFunc, buffer, len, 0U);
    P25RoamingService::HomeRecord rec;
    REQUIRE(harness.traffic.roaming()->homeRecord(away, rec));

    auto control = [&](const P25RoamingLink& link, const CallMessage& msg) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        uint8_t bytes[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t length = P25RoamingCall::encode(msg, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        harness.traffic.roamingCall()->process(link, msg.subFunc, bytes, length, 0U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);

        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.function == network::NET_FUNC::ROAMING)
                out.push_back(write);
        }
        return out;
    };

    auto voice = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    // site B asks for the call; this FNE is calling serving, calling home and called home, and sets up toward the
    //  called serving over the link the home location record names
    CallMessage setup;
    setup.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
    setup.segmentId = 0x00000051U;
    setup.callId = 0xCA110001U;
    setup.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
    setup.calling = own;
    setup.called = away;
    setup.targetRole = CallRole::CALLING_SERVING;
    std::vector<FNETestHooks::PeerWrite> out = control(siteB, setup);
    REQUIRE(out.size() == 1U);
    CHECK(out[0U].peerId == U2U_LINK_911);
    REQUIRE(out[0U].subFunction == NET_SUBFUNC::ROAM_CALL_SETUP);
    CallMessage toServing;
    REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_SETUP, out[0U].data.data(), (uint32_t)out[0U].data.size(), toServing) == RoamDecode::OK);
    CHECK(toServing.targetRole == CallRole::CALLED_SERVING);
    CHECK(toServing.initialTx == CallInitialTx::CALLING);

    // voice before the call is established maps to no call
    CHECK(voice(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_SITE_B, 0x3000U).empty());

    CallMessage result = toServing;
    result.subFunc = NET_SUBFUNC::ROAM_CALL_RESULT;
    result.result = CallResult::SUCCESS;
    result.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
    result.initialTx = CallInitialTx::CALLING;
    out = control(link911, result);
    REQUIRE(out.size() == 1U);
    CHECK(out[0U].peerId == U2U_SITE_B);
    CHECK(out[0U].subFunction == NET_SUBFUNC::ROAM_CALL_RESULT);

    CallMessage confirm = setup;
    confirm.subFunc = NET_SUBFUNC::ROAM_CALL_CONFIRM;
    confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
    out = control(siteB, confirm);
    REQUIRE(out.size() == 1U);
    CHECK(out[0U].peerId == U2U_LINK_911);
    CHECK(harness.traffic.roamingCall()->connectedCount() == 1U);

    // the calling unit's voice goes to the called serving's link only, naming the own talker for system $911
    std::vector<FNETestHooks::PeerWrite> frames = voice(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_SITE_B, 0x3001U);
    REQUIRE(frames.size() == 1U);
    CHECK(frames[0U].peerId == U2U_LINK_911);
    CHECK(partyFlagsOf(frames[0U].data) == network::NET_CTRL_SRC_SUID);
    CHECK(headerSysIdOf(frames[0U].data) == 0x13BU);
    CHECK((frames[0U].data[14U] & network::NET_CTRL_U2U) == network::NET_CTRL_U2U);

    // the called unit's voice comes back to the calling site only, both parties named as own units
    frames = voice(privateLdu1(U2U_OWN_2, U2U_OWN, 0xDEE00U, 0x13BU, network::NET_CTRL_SRC_SUID), U2U_LINK_911, 0x3002U);
    REQUIRE(frames.size() == 1U);
    CHECK(frames[0U].peerId == U2U_SITE_B);
    CHECK(partyFlagsOf(frames[0U].data) == 0x00U);
    const uint8_t* header = frames[0U].data.data();
    const uint32_t talkerId = GET_UINT24(header, 5U);
    const uint32_t listenerId = GET_UINT24(header, 8U);
    CHECK(talkerId == U2U_OWN_2);
    CHECK(listenerId == U2U_OWN);

    // frames of another pair, or of the right pair from the wrong side, map to no call
    CHECK(voice(privateLdu1(U2U_ROAMER, U2U_OWN, 0U, 0U, 0x00U), U2U_LINK_911, 0x3003U).empty());
    CHECK(voice(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_LINK_911, 0x3004U).empty());

    // the calling site releases; later voice maps to no call
    CallMessage release = setup;
    release.subFunc = NET_SUBFUNC::ROAM_CALL_RELEASE;
    release.direction = CallReleaseDir::TOWARD_CALLED;
    release.reason = CallReleaseReason::NORMAL;
    out = control(siteB, release);
    REQUIRE(out.size() == 2U);
    CHECK(out[0U].peerId == siteB.peerId);
    CHECK(out[0U].subFunction == NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
    CHECK(out[1U].peerId == U2U_LINK_911);
    CHECK(out[1U].subFunction == NET_SUBFUNC::ROAM_CALL_RELEASE);
    CHECK(harness.traffic.roamingCall()->callCount() == 0U);
    CHECK(voice(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_SITE_B, 0x3005U).empty());

    // voice between own units at home keeps the existing private call path
    harness.radios.addEntry(0x0007D3U, true, "own unit 3");
    FNETestHooks::registerP25Unit(harness.traffic, U2U_SITE_A, 0x0007D3U);
    frames = voice(privateLdu1(U2U_OWN, 0x0007D3U, 0U, 0U, 0x00U), U2U_SITE_B, 0x3006U);
    CHECK_FALSE(frames.empty());
}

TEST_CASE("FNE names both parties across links to other systems", "[p25][fne][roaming][traffic][link]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);

    // flags, WACN ID and System ID after naming
    struct Named {
        bool ok;
        uint8_t flags;
        uint32_t netId;
        uint32_t sysId;
    };

    auto fromLink = [&](std::vector<uint8_t> message, bool unitDst, uint32_t fromSysId) {
        const bool ok = FNETestHooks::nameP25PartiesFromLink(harness.traffic, message, unitDst, 0xDEE00U, fromSysId);
        return Named{ ok, partyFlagsOf(message), headerNetIdOf(message), headerSysIdOf(message) };
    };
    auto forLink = [&](std::vector<uint8_t> message, uint32_t peerId, bool unitDst) {
        const bool ok = FNETestHooks::nameP25PartiesForLink(harness.traffic, message, peerId, false, unitDst);
        return Named{ ok, partyFlagsOf(message), headerNetIdOf(message), headerSysIdOf(message) };
    };

    const uint8_t SRC = network::NET_CTRL_SRC_SUID;
    const uint8_t DST = network::NET_CTRL_DST_SUID;

    SECTION("Arriving_From_The_Link_To_DEE00_911") {
        // two units of the sending system
        Named n = fromLink(privateLdu1(U2U_ROAMER, U2U_ROAMER_2, 0U, 0U, 0x00U), true, 0x911U);
        CHECK((n.ok && n.flags == (SRC | DST) && n.netId == 0xDEE00U && n.sysId == 0x911U));

        // a unit of the sending system calling one of our units
        n = fromLink(privateLdu1(U2U_ROAMER, U2U_OWN, 0xDEE00U, 0x13BU, DST), true, 0x911U);
        CHECK((n.ok && n.flags == SRC && n.sysId == 0x911U));

        // one of our units roaming there calling a unit of the sending system
        n = fromLink(privateLdu1(U2U_OWN, U2U_ROAMER, 0xDEE00U, 0x13BU, SRC), true, 0x911U);
        CHECK((n.ok && n.flags == DST && n.sysId == 0x911U));

        // two of our units, both roaming there
        n = fromLink(privateLdu1(U2U_OWN, U2U_OWN_2, 0xDEE00U, 0x13BU, SRC | DST), true, 0x911U);
        CHECK((n.ok && n.flags == 0x00U));

        // a unit of a third system roaming there calling a unit of the sending system would need two systems
        n = fromLink(privateLdu1(0x000777U, U2U_ROAMER, 0xDEE00U, 0x912U, SRC), true, 0x911U);
        CHECK_FALSE(n.ok);

        // two units of a third system keep its identity
        n = fromLink(privateLdu1(0x000777U, 0x000778U, 0xDEE00U, 0x912U, SRC | DST), true, 0x911U);
        CHECK((n.ok && n.flags == (SRC | DST) && n.sysId == 0x912U));

        // a talkgroup destination is never named
        n = fromLink(privateLdu1(U2U_ROAMER, 500U, 0U, 0U, 0x00U), false, 0x911U);
        CHECK((n.ok && n.flags == SRC && n.sysId == 0x911U));
    }

    SECTION("Arriving_From_A_Host_Of_This_System") {
        Named n = fromLink(privateLdu1(U2U_OWN, U2U_ROAMER, 0xDEE00U, 0x13BU, SRC), true, 0x13BU);
        CHECK((n.ok && n.flags == 0x00U));

        n = fromLink(privateLdu1(U2U_ROAMER, U2U_OWN, 0xDEE00U, 0x911U, SRC), true, 0x13BU);
        CHECK((n.ok && n.flags == SRC && n.sysId == 0x911U));
    }

    SECTION("Leaving_For_The_Link_To_DEE00_911") {
        // two of our units
        Named n = forLink(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_LINK_911, true);
        CHECK((n.ok && n.flags == (SRC | DST) && n.netId == 0xDEE00U && n.sysId == 0x13BU));

        // one of our units on group voice
        n = forLink(privateLdu1(U2U_OWN, 500U, 0U, 0U, 0x00U), U2U_LINK_911, false);
        CHECK((n.ok && n.flags == SRC && n.sysId == 0x13BU));

        // our unit calling a unit of the far system, and the reverse: our unit stays a unit of the sender
        n = forLink(privateLdu1(U2U_OWN, U2U_ROAMER, 0xDEE00U, 0x911U, DST), U2U_LINK_911, true);
        CHECK((n.ok && n.flags == DST && n.sysId == 0x911U));
        n = forLink(privateLdu1(U2U_ROAMER, U2U_OWN, 0xDEE00U, 0x911U, SRC), U2U_LINK_911, true);
        CHECK((n.ok && n.flags == SRC && n.sysId == 0x911U));

        // two units of a third system pass unchanged
        n = forLink(privateLdu1(0x000777U, 0x000778U, 0xDEE00U, 0x912U, SRC | DST), U2U_LINK_911, true);
        CHECK((n.ok && n.flags == (SRC | DST) && n.sysId == 0x912U));

        // our unit beside a unit of a third system would need two systems at the far end
        CHECK_FALSE(forLink(privateLdu1(U2U_OWN, 0x000777U, 0xDEE00U, 0x912U, DST), U2U_LINK_911, true).ok);
        CHECK_FALSE(forLink(privateLdu1(0x000777U, U2U_OWN, 0xDEE00U, 0x912U, SRC), U2U_LINK_911, true).ok);

        // system sources are never named
        n = forLink(privateLdu1(p25::defines::WUID_FNE, 500U, 0U, 0U, 0x00U), U2U_LINK_911, false);
        CHECK((n.ok && n.flags == 0x00U));
    }

    SECTION("Leaving_For_A_Host_Of_This_System") {
        Named n = forLink(privateLdu1(U2U_OWN, U2U_OWN_2, 0U, 0U, 0x00U), U2U_SITE_A, true);
        CHECK((n.ok && n.flags == 0x00U));
        n = forLink(privateLdu1(U2U_OWN, 0x000777U, 0xDEE00U, 0x912U, DST), U2U_SITE_A, true);
        CHECK((n.ok && n.flags == DST && n.sysId == 0x912U));
    }

    SECTION("Two_Different_Systems_Are_Dropped_On_The_Wire") {
        // a unit of DEE00.912 roaming in DEE00.911 calling a unit of DEE00.911 is not repeated here
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, privateLdu1(0x000777U, U2U_ROAMER, 0xDEE00U, 0x912U, SRC), U2U_LINK_911, 0x3001U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        CHECK(p25Writes(writes).empty());
    }
}

TEST_CASE("FNE as group home carries a group with a foreign serving only on its call segments", "[p25][fne][roaming][traffic][grpcall]")
{
    constexpr uint32_t SITE_PEER = 1001U;
    constexpr uint32_t PLAIN_PEER = 1002U;
    constexpr uint32_t NEIGHBOR_PEER = 3001U;
    constexpr uint32_t TALKGROUP = 0x0FA1U;
    constexpr uint32_t HOME_UNIT = 2001U;

    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x911U));
    FNETestHooks::addPeer(harness.traffic, SITE_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, PLAIN_PEER, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, NEIGHBOR_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_PEER, false, false, 0xDEE00U, 0x911U);
    FNETestHooks::roamingLinkUp(harness.traffic, NEIGHBOR_PEER, false, true, 0xDEE00U, 0x13BU, true);
    harness.talkgroups.addEntry(TALKGROUP, 0U, true);
    harness.radios.addEntry(HOME_UNIT, true, "home unit");

    P25RoamingGroupSystem allowed;
    allowed.netId = 0xDEE00U;
    allowed.sysId = 0x13BU;
    allowed.talkgroups = { TALKGROUP };
    harness.traffic.roaming()->setGroupSystems({ allowed });

    const P25RoamingLink neighbor = { NEIGHBOR_PEER, false };
    const SGID sgid = { 0xDEE00U, 0x911U, TALKGROUP };
    const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    auto ldu1 = [&](uint32_t srcId) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(TALKGROUP, message.data(), 8U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return writes;
    };

    auto voiceTo = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::PROTOCOL && write.data.size() >= 24U && write.data[22U] == 0x05U)
                return &write;
        }
        return nullptr;
    };

    SECTION("Without_A_Foreign_Registration_Nothing_Changes") {
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(HOME_UNIT), SITE_PEER, 0x4001U);
        CHECK(voiceTo(writes, PLAIN_PEER) != nullptr);
        CHECK(voiceTo(writes, NEIGHBOR_PEER) != nullptr);
        CHECK(harness.traffic.roamingGroupCall()->homeCallCount() == 0U);
    }

    SECTION("With_A_Foreign_Registration") {
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
        reg.txnId = 0x00000100U;
        reg.sgid = sgid;
        reg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U };
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        harness.traffic.roaming()->process(neighbor, reg.subFunc, buffer, len, now);
        REQUIRE(harness.traffic.roaming()->groupServingLinks(sgid).size() == 1U);

        // the home's sites hear the talker; the other system gets only the invitation, never ordinary routing
        std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(HOME_UNIT), SITE_PEER, 0x4001U);
        CHECK(voiceTo(writes, PLAIN_PEER) != nullptr);
        CHECK(voiceTo(writes, NEIGHBOR_PEER) == nullptr);
        const FNETestHooks::PeerWrite* invite = nullptr;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == NEIGHBOR_PEER && write.function == network::NET_FUNC::ROAMING &&
                write.subFunction == NET_SUBFUNC::ROAM_GRP_CALL_SETUP)
                invite = &write;
        }
        REQUIRE(invite != nullptr);
        GroupCallMessage setup;
        REQUIRE(P25RoamingGroupCall::decode(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, invite->data.data(), (uint32_t)invite->data.size(), setup) ==
            RoamDecode::OK);
        CHECK(setup.sgid == sgid);

        // the serving accepts; the talk spurt now reaches it on the segment, the group named by its home identity
        GroupCallMessage result = setup;
        result.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RESULT;
        result.result = GroupCallResult::SUCCESS;
        result.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
        uint8_t bytes[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(result, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        harness.traffic.roamingGroupCall()->process(neighbor, result.subFunc, bytes, length, now);
        CHECK(harness.traffic.roamingGroupCall()->homeSegmentCount(sgid) == 1U);

        writes = run(ldu1(HOME_UNIT), SITE_PEER, 0x4001U);
        const FNETestHooks::PeerWrite* seg = voiceTo(writes, NEIGHBOR_PEER);
        REQUIRE(seg != nullptr);
        CHECK((seg->data[14U] & network::NET_CTRL_DST_SUID) == network::NET_CTRL_DST_SUID);
        const uint32_t segSysId = GET_UINT16(seg->data.data(), 11U);
        const uint32_t segDstId = GET_UINT24(seg->data.data(), 8U);
        CHECK(segSysId == 0x911U);
        CHECK(segDstId == TALKGROUP);
        const FNETestHooks::PeerWrite* plain = voiceTo(writes, PLAIN_PEER);
        REQUIRE(plain != nullptr);
        CHECK((plain->data[14U] & (network::NET_CTRL_DST_SUID | network::NET_CTRL_SRC_SUID)) == 0x00U);

        // a second talker at the older host finds the floor busy; its denial is the base form, header byte 13 still 0
        const std::vector<FNETestHooks::PeerWrite> denials = p25Writes(run(ldu1(HOME_UNIT), PLAIN_PEER, 0x4003U));
        REQUIRE(denials.size() == 1U);
        CHECK(denials[0U].peerId == PLAIN_PEER);
        CHECK(denials[0U].data[22U] == p25::defines::DUID::TDU);
        CHECK(denials[0U].data[13U] == 0x00U);
        CHECK(denials[0U].data[14U] == (network::NET_CTRL_GRANT_DEMAND | network::NET_CTRL_GRANT_DENIAL));

        // voice from the other system on a stream no PTT message announced is not carried anywhere
        writes = run(ldu1(0x00235BU), NEIGHBOR_PEER, 0x4002U);
        CHECK(voiceTo(writes, PLAIN_PEER) == nullptr);
        CHECK(voiceTo(writes, SITE_PEER) == nullptr);
    }
}

TEST_CASE("FNE keeps supplementary data blocks with a roaming party off other systems' links", "[p25][fne][roaming][traffic][sd]")
{
    RoamingFNEHarness harness;
    setUpUnitToUnit(harness);
    FNETestHooks::registerP25Unit(harness.traffic, U2U_SITE_B, U2U_OWN);
    FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_A, SUID{ 0xDEE00U, 0x911U, U2U_ROAMER });

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    auto find = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId)
                return &write;
        }
        return nullptr;
    };

    p25::lc::tsbk::IOSP_STS_UPDT status;
    status.setStatus(0x0102U);

    SECTION("A_Roaming_Source_Reaches_Own_Sites_Only") {
        status.setSrcId(U2U_ROAMER);
        status.setDstId(U2U_OWN);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID),
            U2U_SITE_A, 0x2101U);
        CHECK(find(writes, U2U_SITE_B) != nullptr);
        CHECK(find(writes, U2U_LINK_911) == nullptr);
        CHECK(find(writes, U2U_LINK_912) == nullptr);
    }

    SECTION("A_Roaming_Destination_Behind_Another_System_Is_Not_Routed") {
        status.setSrcId(U2U_OWN);
        status.setDstId(U2U_ROAMER_2);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID),
            U2U_SITE_B, 0x2102U);
        CHECK(writes.empty());
    }

    SECTION("A_Roaming_Destination_At_An_Own_Site_Is_Delivered") {
        status.setSrcId(U2U_OWN);
        status.setDstId(U2U_ROAMER);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(status, 0xDEE00U, 0x911U, network::NET_CTRL_DST_SUID),
            U2U_SITE_B, 0x2103U);
        CHECK(find(writes, U2U_SITE_A) != nullptr);
        CHECK(find(writes, U2U_LINK_911) == nullptr);
    }
}

namespace {
    const uint32_t EMERG_CONSOLE = 1004U;                                           // console peer
    const uint32_t EMERG_GROUP = 0x0100U;                                           // talkgroup of DEE00.13B

    /**
     * @brief Sets up the unit-to-unit peers plus a console peer.
     * @param harness Harness to set up.
     */
    void setUpEmergency(RoamingFNEHarness& harness)
    {
        setUpUnitToUnit(harness);
        FNETestHooks::addPeer(harness.traffic, EMERG_CONSOLE, network::NET_STAT_RUNNING, true).peerClass(network::PEER_CONN_CLASS_CONSOLE);
    }

    /**
     * @brief Gets the P25 writes to one peer.
     * @param writes P25 writes.
     * @param peerId Peer ID.
     * @returns std::vector<FNETestHooks::PeerWrite> Writes to the peer.
     */
    std::vector<FNETestHooks::PeerWrite> writesTo(const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId)
    {
        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId)
                out.push_back(write);
        }
        return out;
    }

    /**
     * @brief Reads a 24-bit header field (source at 5, destination at 8) of a P25 network message.
     * @param message Message bytes.
     * @param offset Field offset.
     * @returns uint32_t Field value.
     */
    uint32_t headerIdAt(const std::vector<uint8_t>& message, uint32_t offset)
    {
        return GET_UINT24(message.data(), offset);
    }

    /**
     * @brief Decodes the trunking block of a P25 network TSDU message.
     * @param message Message bytes.
     * @returns std::unique_ptr<p25::lc::TSBK> Decoded block (REQUIREs success).
     */
    std::unique_ptr<p25::lc::TSBK> blockOf(const std::vector<uint8_t>& message)
    {
        REQUIRE(message.size() >= 24U + p25::defines::P25_TSDU_FRAME_LENGTH_BYTES);
        std::vector<uint8_t> data(message.begin() + 24U, message.begin() + 24U + p25::defines::P25_TSDU_FRAME_LENGTH_BYTES);
        std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(data.data());
        REQUIRE(tsbk != nullptr);
        return tsbk;
    }
} // namespace

TEST_CASE("FNE shows an emergency alarm with a roaming party to its own peers once and keeps it off other systems' links",
    "[p25][fne][roaming][traffic][sd][emergency]")
{
    RoamingFNEHarness harness;
    setUpEmergency(harness);
    FNETestHooks::registerSuidUnit(harness.traffic, U2U_SITE_A, SUID{ 0xDEE00U, 0x911U, U2U_ROAMER });

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    const uint8_t roamer = network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP;

    SECTION("A_Roamers_Alarm_Reaches_Each_Own_Peer_Once_By_Home_Identity") {
        p25::lc::tsbk::ISP_EMERG_ALRM_REQ alarm;
        alarm.setSpecialInfo1(0x01U);
        alarm.setSrcId(U2U_ROAMER);
        alarm.setDstId(EMERG_GROUP);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(alarm, 0xDEE00U, 0x911U, roamer), U2U_SITE_A, 0x2201U);
        for (uint32_t peerId : { U2U_SITE_B, EMERG_CONSOLE }) {
            const std::vector<FNETestHooks::PeerWrite> to = writesTo(writes, peerId);
            REQUIRE(to.size() == 1U);
            CHECK(to[0U].data[14U] == roamer);
            CHECK(headerNetIdOf(to[0U].data) == 0xDEE00U);
            CHECK(headerSysIdOf(to[0U].data) == 0x911U);
            CHECK(headerIdAt(to[0U].data, 5U) == U2U_ROAMER);
            CHECK(blockOf(to[0U].data)->getSrcId() == U2U_ROAMER);
        }

        // an older host never sees the roamer as an own unit of the same number; no other system gets the block
        CHECK(writesTo(writes, U2U_PLAIN).empty());
        CHECK(writesTo(writes, U2U_LINK_911).empty());
        CHECK(writesTo(writes, U2U_LINK_912).empty());
    }

    SECTION("A_Roamers_Alarm_Cancellation_Stays_Off_Other_Systems_Links") {
        p25::lc::tsbk::ISP_CAN_SRV_REQ cancel;
        cancel.setAIV(true);
        cancel.setService(p25::defines::TSBKO::ISP_EMERG_ALRM_REQ);
        cancel.setResponse(0U);
        cancel.setDstId(0x800000U | EMERG_GROUP);
        cancel.setSrcId(U2U_ROAMER);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(cancel, 0xDEE00U, 0x911U, roamer), U2U_SITE_A, 0x2202U);
        CHECK(writesTo(writes, U2U_SITE_B).size() == 1U);
        CHECK(writesTo(writes, EMERG_CONSOLE).size() == 1U);
        CHECK(writesTo(writes, U2U_PLAIN).empty());
        CHECK(writesTo(writes, U2U_LINK_911).empty());
        CHECK(writesTo(writes, U2U_LINK_912).empty());
    }

    SECTION("An_Own_Units_Alarm_On_A_Group_Homed_Elsewhere_Stays_Off_Other_Systems_Links") {
        // site A reports own unit 2001 ($0007D1) affiliated to group $DEE00.$911.$0FA1, which it serves on talkgroup 600
        const std::vector<uint8_t> report = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x01U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
            0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x07U, 0xD1U };
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, U2U_SITE_A, report);

        p25::lc::tsbk::ISP_EMERG_ALRM_REQ alarm;
        alarm.setSrcId(U2U_OWN);
        alarm.setDstId(600U);
        const std::vector<FNETestHooks::PeerWrite> writes = run(tsduMessage(alarm, 0xDEE00U, 0x13BU, network::NET_CTRL_ISP), U2U_SITE_A,
            0x2203U);
        CHECK(writesTo(writes, U2U_SITE_B).size() == 1U);
        CHECK(writesTo(writes, EMERG_CONSOLE).size() == 1U);
        CHECK(writesTo(writes, U2U_PLAIN).size() == 1U);
        CHECK(writesTo(writes, U2U_LINK_911).empty());
        CHECK(writesTo(writes, U2U_LINK_912).empty());

        p25::lc::tsbk::ISP_CAN_SRV_REQ cancel;
        cancel.setAIV(true);
        cancel.setService(p25::defines::TSBKO::ISP_EMERG_ALRM_REQ);
        cancel.setDstId(0x800000U | 600U);
        cancel.setSrcId(U2U_OWN);
        const std::vector<FNETestHooks::PeerWrite> cancels = run(tsduMessage(cancel, 0xDEE00U, 0x13BU, network::NET_CTRL_ISP), U2U_SITE_A,
            0x2204U);
        CHECK(writesTo(cancels, U2U_SITE_B).size() == 1U);
        CHECK(writesTo(cancels, U2U_LINK_911).empty());
        CHECK(writesTo(cancels, U2U_LINK_912).empty());
    }
}

TEST_CASE("FNE relays an own unit's emergency alarm on an own talkgroup byte for byte with roaming unconfigured",
    "[p25][fne][roaming][traffic][emergency][compat]")
{
    RoamingFNEHarness harness;
    FNETestHooks::addPeer(harness.traffic, U2U_SITE_A, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, U2U_SITE_B, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, EMERG_CONSOLE, network::NET_STAT_RUNNING, true).peerClass(network::PEER_CONN_CLASS_CONSOLE);

    p25::lc::tsbk::ISP_EMERG_ALRM_REQ alarm;
    alarm.setSpecialInfo2(0x01U);
    alarm.setSrcId(2001U);
    alarm.setDstId(EMERG_GROUP);
    const std::vector<uint8_t> message = tsduMessage(alarm, 0xBB800U, 0x001U, network::NET_CTRL_ISP);

    // the header a host has always written for an inbound emergency alarm
    const std::vector<uint8_t> header = { 0x50U, 0x32U, 0x35U, 0x44U,               // "P25D"
        0x27U,                                                                      // LCO, ISP_EMERG_ALRM_REQ
        0x00U, 0x07U, 0xD1U,                                                        // source 2001
        0x00U, 0x01U, 0x00U,                                                        // talkgroup $0100
        0x00U, 0x01U,                                                               // System ID $001
        0x00U,
        0x10U,                                                                      // NET_CTRL_ISP only
        0x00U,                                                                      // MFID standard
        0x0BU, 0xB8U, 0x00U,                                                        // WACN ID $BB800
        0x00U, 0x00U, 0x00U,
        0x07U,                                                                      // DUID TSDU
        0x2DU };                                                                    // 45 bytes
    REQUIRE(std::vector<uint8_t>(message.begin(), message.begin() + 24U) == header);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    FNETestHooks::processP25Frame(harness.traffic, message, U2U_SITE_A, 0x2301U);
    FNETestHooks::clearPeerWriteCapture(harness.traffic);
    const std::vector<FNETestHooks::PeerWrite> p25 = p25Writes(writes);

    for (uint32_t peerId : { U2U_SITE_B, EMERG_CONSOLE }) {
        const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, peerId);
        REQUIRE(to.size() == 1U);
        CHECK(std::vector<uint8_t>(to[0U].data.begin(), to[0U].data.begin() + 24U) == header);
        CHECK(to[0U].data == message);
    }
    CHECK(writesTo(p25, U2U_SITE_A).empty());
}

TEST_CASE("FNE as group home shows an emergency alarm from another system to the sites holding the group and its consoles",
    "[p25][fne][roaming][traffic][sd][emergency]")
{
    RoamingFNEHarness harness;
    setUpEmergency(harness);
    harness.talkgroups.addEntry(EMERG_GROUP, 0U, true);
    FNETestHooks::addGroupAffiliation(harness.traffic, U2U_SITE_B, U2U_OWN, EMERG_GROUP);
    FNETestHooks::addGroupAffiliation(harness.traffic, U2U_PLAIN, U2U_OWN_2, EMERG_GROUP);

    SuppDataMessage req;
    req.subFunc = network::NET_SUBFUNC::ROAM_SD_REQ;
    req.hopCount = ROAM_DEFAULT_HOP_COUNT;
    req.txnId = 0x00007701U;
    req.tagSeq = 1U;
    req.tagRfss = RfssIdentity{ 0xDEE00U, 0x911U, 0x01U };
    req.source = SUID{ 0xDEE00U, 0x911U, U2U_ROAMER };
    req.groupDest = true;
    req.destGroup = SGID{ 0xDEE00U, 0x13BU, EMERG_GROUP };
    req.function = SuppDataFunction::EMERG_ALARM;
    req.targetRole = SuppDataRole::CALLED_HOME;
    req.paramLen = 2U;
    req.params[0U] = 0x01U;
    req.params[1U] = 0x00U;

    auto deliver = [&](const SuppDataMessage& msg) {
        uint8_t bytes[MSG_ROAM_SD_MAX_LEN];
        const uint32_t length = P25RoamingSuppData::encode(msg, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, (network::NET_SUBFUNC::ENUM)msg.subFunc, U2U_LINK_911,
            std::vector<uint8_t>(bytes, bytes + length));
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return writes;
    };

    SECTION("Alarm_From_A_Roamer") {
        const std::vector<FNETestHooks::PeerWrite> writes = deliver(req);
        const std::vector<FNETestHooks::PeerWrite> p25 = p25Writes(writes);
        for (uint32_t peerId : { U2U_SITE_B, EMERG_CONSOLE }) {
            const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, peerId);
            REQUIRE(to.size() == 1U);
            CHECK(to[0U].data[14U] == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_ISP));
            CHECK(headerNetIdOf(to[0U].data) == 0xDEE00U);
            CHECK(headerSysIdOf(to[0U].data) == 0x911U);
            std::unique_ptr<p25::lc::TSBK> tsbk = blockOf(to[0U].data);
            REQUIRE(tsbk->getLCO() == p25::defines::TSBKO::ISP_EMERG_ALRM_REQ);
            CHECK(tsbk->getSrcId() == U2U_ROAMER);
            CHECK(tsbk->getDstId() == EMERG_GROUP);
            CHECK(static_cast<p25::lc::tsbk::ISP_EMERG_ALRM_REQ*>(tsbk.get())->getSpecialInfo1() == 0x01U);
        }

        // the site holding the group also gets the supplementary data delivery; an older host gets neither
        bool delivered = false;
        for (const FNETestHooks::PeerWrite& write : writes) {
            delivered |= write.peerId == U2U_SITE_B && write.function == network::NET_FUNC::ROAMING &&
                write.subFunction == network::NET_SUBFUNC::ROAM_SD_REQ;
        }
        CHECK(delivered);
        CHECK(writesTo(p25, U2U_PLAIN).empty());
        CHECK(writesTo(p25, U2U_SITE_A).empty());
        CHECK(writesTo(p25, U2U_LINK_911).empty());
        CHECK(writesTo(p25, U2U_LINK_912).empty());
    }

    SECTION("Cancellation_From_A_Roamer") {
        req.function = SuppDataFunction::EMERG_ALARM_CANCEL;
        req.paramLen = 0U;
        const std::vector<FNETestHooks::PeerWrite> p25 = p25Writes(deliver(req));
        for (uint32_t peerId : { U2U_SITE_B, EMERG_CONSOLE }) {
            const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, peerId);
            REQUIRE(to.size() == 1U);
            std::unique_ptr<p25::lc::TSBK> tsbk = blockOf(to[0U].data);
            REQUIRE(tsbk->getLCO() == p25::defines::TSBKO::ISP_CAN_SRV_REQ);
            CHECK(tsbk->getService() == p25::defines::TSBKO::ISP_EMERG_ALRM_REQ);
            CHECK(tsbk->getAIV());
            CHECK(tsbk->getDstId() == (0x800000U | EMERG_GROUP));
            CHECK(tsbk->getSrcId() == U2U_ROAMER);
        }
        CHECK(writesTo(p25, U2U_PLAIN).empty());
    }

    SECTION("Group_Emergency_Cancellation_From_A_Roamer_Is_Shown_To_The_Consoles_Only") {
        req.function = SuppDataFunction::GROUP_EMERG_CANCEL;
        req.paramLen = 0U;
        const std::vector<FNETestHooks::PeerWrite> p25 = p25Writes(deliver(req));
        const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, EMERG_CONSOLE);
        REQUIRE(to.size() == 1U);
        std::unique_ptr<p25::lc::TSBK> tsbk = blockOf(to[0U].data);
        REQUIRE(tsbk->getLCO() == p25::defines::TSBKO::ISP_CAN_SRV_REQ);
        CHECK(tsbk->getService() == p25::defines::TSBKO::IOSP_GRP_VCH);
        CHECK(tsbk->getAIV());
        CHECK(tsbk->getResponse() == 0U);
        CHECK(tsbk->getDstId() == (0x800000U | EMERG_GROUP));
        CHECK(tsbk->getSrcId() == U2U_ROAMER);

        // the site holding the group gets the supplementary data delivery only, no trunking block
        CHECK(writesTo(p25, U2U_SITE_B).empty());
        CHECK(writesTo(p25, U2U_PLAIN).empty());
    }

    SECTION("Alarm_From_An_Own_Unit_Away_Reaches_Older_Hosts_As_A_Local_Alarm") {
        // an own unit away is registered here, its home, by the serving system $911; that system asks this FNE for
        //  the calling home role (an FNE link never speaks for this system as a calling home)
        RoamingMessage reg;
        reg.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x00007801U;
        reg.suid = SUID{ 0xDEE00U, 0x13BU, U2U_OWN_2 };
        reg.serving = req.tagRfss;
        reg.presence = RoamPresence::CONFIRMED;
        uint8_t regBytes[MSG_ROAM_MAX_LEN];
        const uint32_t regLength = P25Roaming::encode(reg, regBytes, sizeof(regBytes));
        REQUIRE(regLength > 0U);
        harness.traffic.roaming()->process(P25RoamingLink{ U2U_LINK_911, false }, reg.subFunc, regBytes, regLength, 0U);
        P25RoamingService::HomeRecord home;
        REQUIRE(harness.traffic.roaming()->homeRecord(reg.suid, home));

        req.source = reg.suid;
        req.targetRole = SuppDataRole::CALLING_HOME;
        const std::vector<FNETestHooks::PeerWrite> p25 = p25Writes(deliver(req));
        for (uint32_t peerId : { U2U_SITE_B, U2U_PLAIN, EMERG_CONSOLE }) {
            const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, peerId);
            REQUIRE(to.size() == 1U);
            CHECK(to[0U].data[14U] == network::NET_CTRL_ISP);
            CHECK(blockOf(to[0U].data)->getSrcId() == U2U_OWN_2);
        }
    }

    SECTION("Alarm_Raised_At_An_Own_Site_Is_Not_Shown_Again") {
        req.tagRfss = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        CHECK(p25Writes(deliver(req)).empty());
    }
}

TEST_CASE("FNE as an interested serving names a group homed elsewhere by its home in a shown emergency alarm",
    "[p25][fne][roaming][traffic][sd][emergency]")
{
    RoamingFNEHarness harness;
    setUpEmergency(harness);

    SuppDataMessage msg;
    msg.groupDest = true;
    msg.destGroup = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
    msg.function = SuppDataFunction::EMERG_ALARM;

    auto show = [&]() {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::showGroupEmergency(harness.traffic, msg, { U2U_SITE_A });
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    };

    SECTION("Source_Of_The_Groups_System") {
        msg.source = SUID{ 0xDEE00U, 0x911U, U2U_ROAMER };
        const std::vector<FNETestHooks::PeerWrite> p25 = show();
        for (uint32_t peerId : { U2U_SITE_A, EMERG_CONSOLE }) {
            const std::vector<FNETestHooks::PeerWrite> to = writesTo(p25, peerId);
            REQUIRE(to.size() == 1U);
            CHECK(to[0U].data[14U] == (network::NET_CTRL_SRC_SUID | network::NET_CTRL_DST_SUID | network::NET_CTRL_ISP));
            CHECK(headerSysIdOf(to[0U].data) == 0x911U);
            CHECK(headerIdAt(to[0U].data, 5U) == U2U_ROAMER);
            CHECK(headerIdAt(to[0U].data, 8U) == 0x0FA1U);
        }
        CHECK(writesTo(p25, U2U_PLAIN).empty());
        CHECK(writesTo(p25, U2U_SITE_B).empty());
    }

    SECTION("Source_Of_A_Third_System_Has_No_Unit_ID_In_The_Header") {
        msg.source = SUID{ 0xDEE00U, 0x912U, 0x000005U };
        const std::vector<FNETestHooks::PeerWrite> to = writesTo(show(), EMERG_CONSOLE);
        REQUIRE(to.size() == 1U);
        CHECK(to[0U].data[14U] == (network::NET_CTRL_DST_SUID | network::NET_CTRL_ISP));
        CHECK(headerIdAt(to[0U].data, 5U) == 0U);
    }
}

// ---------------------------------------------------------------------------
//  Mixed-Version (Older Peer) Compatibility
// ---------------------------------------------------------------------------

TEST_CASE("FNE answers the login of an older host or FNE with the base configuration ACK", "[p25][fne][roaming][compat][login]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    auto login = [&](uint32_t peerId, const std::string& json) {
        writes.clear();
        FNETestHooks::addPeer(harness.traffic, peerId, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, peerId, rptcPacket(json));
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::ACK) {
                return write.data;
            }
        }
        return std::vector<uint8_t>();
    };

    // base ACK (RepeaterConfig.cpp at the base commit): peer ID (4), 2 zero bytes, payload $80, 4-byte zero trailer
    auto baseAck = [](uint32_t peerId) {
        std::vector<uint8_t> ack = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x00U, 0x00U, 0x00U, 0x00U };
        SET_UINT32(peerId, ack.data(), 0U);
        return ack;
    };

    // an older host (no p25Roaming, no p25HomeIdentity), with and without the peerClass key, and an older downstream FNE
    CHECK(login(1001U, "{\"identity\": \"OLDSITE\"}") == baseAck(1001U));
    CHECK(login(1002U, "{\"identity\": \"OLDSITE2\", \"peerClass\": 2, \"conventionalPeer\": true}") == baseAck(1002U));
    CHECK(login(3001U, "{\"identity\": \"OLDFNE\", \"externalPeer\": true}") == baseAck(3001U));
    CHECK(FNETestHooks::hasPeer(harness.traffic, 1001U));
    CHECK(FNETestHooks::hasPeer(harness.traffic, 3001U));

    // a current host without a P25 identity (conventional, DVRS, voice channel) learns that this FNE is capable
    CHECK(login(1003U, "{\"identity\": \"CONVSITE\", \"peerClass\": 2, \"p25HomeIdentity\": true}") ==
        std::vector<uint8_t>({ 0x00U, 0x00U, 0x03U, 0xEBU, 0x00U, 0x00U, 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU,
            0x01U, 0x00U, 0x00U, 0x00U, 0x00U }));
    CHECK_FALSE(FNETestHooks::peerCarriesTalkerSuid(harness.traffic, 1003U));

    // a current host that offers the talker SUID field is answered with flag bit 2 ($E4) and carries it
    CHECK(login(1004U, "{\"identity\": \"TALKSITE\", \"peerClass\": 2, \"p25HomeIdentity\": true, \"p25TalkerSuid\": true}") ==
        std::vector<uint8_t>({ 0x00U, 0x00U, 0x03U, 0xECU, 0x00U, 0x00U, 0xE4U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU,
            0x01U, 0x00U, 0x00U, 0x00U, 0x00U }));
    CHECK(FNETestHooks::peerCarriesTalkerSuid(harness.traffic, 1004U));

    // a control channel that offers unit call control, confirmed group calls and the talker SUID field is answered
    //  with bits 5, 3 and 2 ($EC)
    CHECK(login(1005U, "{\"identity\": \"CCSITE\", \"p25HomeIdentity\": true, \"p25TalkerSuid\": true, \"p25Roaming\": "
        "{\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 1, \"unitCall\": 1, \"groupCallConfirmed\": 1}}") ==
        std::vector<uint8_t>({ 0x00U, 0x00U, 0x03U, 0xEDU, 0x00U, 0x00U, 0xECU, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU,
            0x01U, 0x00U, 0x00U, 0x00U, 0x00U }));
    CHECK(FNETestHooks::peerCarriesTalkerSuid(harness.traffic, 1005U));
}

TEST_CASE("FNE never sends P25 roaming traffic to an older host or FNE and repeats own-system traffic to them unchanged", "[p25][fne][roaming][compat][traffic]")
{
    constexpr uint32_t SITE_PEER = 1001U;                                           // roaming-capable host
    constexpr uint32_t OLD_HOST = 1002U;                                            // older host
    constexpr uint32_t NEW_FNE = 3001U;                                             // FNE link to DEE00.911, negotiated
    constexpr uint32_t OLD_FNE = 3002U;                                             // older downstream FNE
    constexpr uint32_t TALKGROUP = 500U;
    constexpr uint32_t HOME_UNIT = 2001U;
    constexpr uint32_t ROAMER = 0x00235BU;

    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, SITE_PEER, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, OLD_HOST, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(harness.traffic, NEW_FNE, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, OLD_FNE, network::NET_STAT_RUNNING, true).peerClass(network::PEER_CONN_CLASS_NEIGHBOR);
    FNETestHooks::roamingLinkUp(harness.traffic, SITE_PEER, false, false, 0xDEE00U, 0x13BU);
    FNETestHooks::roamingLinkUp(harness.traffic, NEW_FNE, false, true, 0xDEE00U, 0x911U);
    harness.talkgroups.addEntry(TALKGROUP, 0U, true);
    harness.radios.addEntry(HOME_UNIT, true, "home unit");
    serveRoamer(harness.traffic, SITE_PEER, NEW_FNE, SUID{ 0xDEE00U, 0x911U, ROAMER }, 0x7001U);

    // P25 network LDU1 message in the base layout: 24-octet header, frame type in octet 180
    auto ldu1 = [&](uint32_t srcId, uint32_t netId, uint32_t sysId, uint8_t controlByte) {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(TALKGROUP, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;                                                       // DUID, LDU1
        message[23U] = 0xB4U;
        return message;
    };

    auto run = [&](const std::vector<uint8_t>& message, uint32_t peerId, uint32_t streamId) {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return writes;
    };

    auto to = [](const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId)
                return &write;
        }
        return nullptr;
    };

    SECTION("Own_System_Group_Voice_Is_Repeated_To_And_From_Older_Peers_Identical_To_The_Frame_Received") {
        // With roaming configured on this FNE and a roamer served, an own-system group LDU1 (this system's identity in
        //  the header, no party flags) is repeated to an older host and an older FNE, and from the older host to a
        //  roaming-capable site, with every byte equal to the frame received. This does not compare against what an
        //  FNE built without P25 roaming would send.
        const std::vector<uint8_t> message = ldu1(HOME_UNIT, 0xDEE00U, 0x13BU, 0x00U);
        const std::vector<FNETestHooks::PeerWrite> writes = run(message, SITE_PEER, 0x5001U);
        for (uint32_t peerId : { OLD_HOST, OLD_FNE }) {
            INFO("peer " << peerId);
            const FNETestHooks::PeerWrite* write = to(writes, peerId);
            REQUIRE(write != nullptr);
            CHECK(write->function == network::NET_FUNC::PROTOCOL);
            CHECK(write->data == message);
        }

        // the same call from the older host reaches the roaming-capable site unchanged as well
        const std::vector<FNETestHooks::PeerWrite> back = run(message, OLD_HOST, 0x5002U);
        const FNETestHooks::PeerWrite* site = to(back, SITE_PEER);
        REQUIRE(site != nullptr);
        CHECK(site->data == message);
    }

    SECTION("Older_Host_Unit_Registration_And_Grant_Request_Forms_Are_Handled_As_Before") {
        // 3 byte unit registration announcement (base form, no protocol byte) from the older host, which already
        //  holds a registration table
        FNETestHooks::registerP25Unit(harness.traffic, OLD_HOST, 1234U);
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, OLD_HOST, { 0x00U, 0x07U, 0xD1U });
        CHECK(FNETestHooks::findPeerUnitReg(harness.traffic, HOME_UNIT) == OLD_HOST);

        // base GRANT_REQ (bytes 4-8 zero) from the roaming-capable site to the unit registered at the older host
        constexpr uint32_t CALLER = 2002U;
        harness.radios.addEntry(CALLER, true, "caller");
        std::vector<uint32_t> writes;
        FNETestHooks::capturePeerWrites(harness.traffic, writes);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REQ, network::NET_SUBFUNC::NOP, SITE_PEER,
            grantRequest(CALLER, HOME_UNIT, 0U, 0U));
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        std::sort(writes.begin(), writes.end());
        CHECK(writes == std::vector<uint32_t>({ SITE_PEER, OLD_HOST }));

        // base GRANT_REL (bytes 4-8 zero) from the granting site releases it
        REQUIRE(FNETestHooks::isGranted(harness.traffic, HOME_UNIT));
        std::vector<uint8_t> rel(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(CALLER, rel.data(), 11U);
        SET_UINT24(HOME_UNIT, rel.data(), 15U);
        rel[19U] = 0x80U;                                                           // unit-to-unit
        rel[20U] = 2U;                                                              // DVM_STATE::STATE_P25
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::GRANT_REL, network::NET_SUBFUNC::NOP, SITE_PEER, rel);
        CHECK_FALSE(FNETestHooks::isGranted(harness.traffic, HOME_UNIT));
    }

    SECTION("Roamer_Group_Voice_Never_Reaches_Older_Peers") {
        const std::vector<FNETestHooks::PeerWrite> writes = run(ldu1(ROAMER, 0xDEE00U, 0x911U, network::NET_CTRL_SRC_SUID),
            SITE_PEER, 0x5003U);
        REQUIRE(to(writes, NEW_FNE) != nullptr);
        CHECK(to(writes, OLD_HOST) == nullptr);
        CHECK(to(writes, OLD_FNE) == nullptr);
    }

    SECTION("Roaming_Function_And_SUID_Announcements_Never_Reach_Older_Peers") {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);

        const std::vector<uint8_t> dereg = { 0x01U, 0x04U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
            0x0FU, 0x42U, 0x40U, 0x00U };
        const std::vector<uint8_t> suid = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
        for (uint32_t peerId : { OLD_HOST, OLD_FNE }) {
            INFO("peer " << peerId);
            CHECK_FALSE(FNETestHooks::writePeerMessage(harness.traffic, peerId, network::NET_FUNC::ROAMING,
                network::NET_SUBFUNC::ROAM_HOME_DEREG, dereg));
            CHECK_FALSE(FNETestHooks::writePeerMessage(harness.traffic, peerId, network::NET_FUNC::ANNOUNCE,
                network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, suid));
        }
        CHECK(writes.empty());

        // own-system announcements and the negotiated links are unaffected
        CHECK(FNETestHooks::writePeerMessage(harness.traffic, OLD_HOST, network::NET_FUNC::ANNOUNCE,
            network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL, { 0x00U, 0x07U, 0xD1U, 0x00U, 0x01U, 0xF4U }));
        CHECK(FNETestHooks::writePeerMessage(harness.traffic, SITE_PEER, network::NET_FUNC::ROAMING,
            network::NET_SUBFUNC::ROAM_HOME_DEREG, dereg));
        CHECK(writes.size() == 2U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
    }
}

TEST_CASE("FNE sends a party named by home identity upstream only on a link that negotiated P25 roaming", "[p25][fne][roaming][compat][upstream]")
{
    network::PeerNetwork upstream("127.0.0.1", 62041U, 0U, 888888U,
        "test-password", true, false, true, true, true, true, true, true,
        true, true, false, false);
    auto accepts = [&](network::P25_ROAMING_CONTENT::ENUM content) {
        return FNETestHooks::upstreamAcceptsP25Roaming(upstream, content);
    };

    // an older upstream FNE: 1 byte RPTC ACK payload, nothing negotiated; only own-system traffic and the 3 byte unit
    //  registration form go up
    FNETestHooks::setUpstreamP25Roaming(upstream, false, false);
    CHECK(accepts(network::P25_ROAMING_CONTENT::NONE));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::PROTOCOL_TAG));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));

    // a current upstream FNE that did not negotiate roaming with this one (for example of this system) would drop a
    //  home identity itself; it is not sent
    FNETestHooks::setUpstreamP25Roaming(upstream, false, true);
    CHECK(accepts(network::P25_ROAMING_CONTENT::PROTOCOL_TAG));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));

    // negotiated with another system
    FNETestHooks::setUpstreamP25Roaming(upstream, true, true);
    CHECK(accepts(network::P25_ROAMING_CONTENT::PROTOCOL_TAG));
    CHECK(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));
}

TEST_CASE("FNE refuses roaming to a downstream FNE claiming a pinned or held system with the base ACK", "[p25][fne][roaming][login][pin]")
{
    RoamingFNEHarness harness;
    P25RoamingConfig config;
    REQUIRE(loadFrom("systemIdentityEnforcement: true\np25NetId: DEE00\np25SysId: 13B\np25RoamingPeerSystems:\n"
        "  - peerId: 4001\n    netId: \"DEE00\"\n    sysId: \"911\"\n", config) == RoamingConfigLoad::OK);
    harness.traffic.setP25RoamingConfig(config);
    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);

    auto login = [&](uint32_t peerId, const std::string& json) {
        writes.clear();
        FNETestHooks::addPeer(harness.traffic, peerId, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, peerId, rptcPacket(json));
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::ACK) {
                return write.data;
            }
        }
        return std::vector<uint8_t>();
    };
    // peer ID (4), 2 zero bytes, payload, 4-byte zero trailer
    auto ackOf = [](uint32_t peerId, std::initializer_list<uint8_t> payload) {
        std::vector<uint8_t> ack = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
        SET_UINT32(peerId, ack.data(), 0U);
        ack.insert(ack.end(), payload);
        ack.insert(ack.end(), { 0x00U, 0x00U, 0x00U, 0x00U });
        return ack;
    };
    const std::string claim911 = "\"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 2321, \"rfssId\": 0, \"unitCall\": 1}";
    const std::string claim222 = "\"p25Roaming\": {\"version\": 2, \"netId\": 912896, \"sysId\": 546, \"rfssId\": 0, \"unitCall\": 1}";
    const P25RoamingLink link4001 = { 4001U, false };
    const P25RoamingLink link4002 = { 4002U, false };
    const P25RoamingLink link4003 = { 4003U, false };

    // a peer pinned to another system, and an unpinned peer claiming the pinned system, log in without roaming
    CHECK(login(4001U, "{\"identity\": \"FNE4001\", \"externalPeer\": true, " + claim222 + "}") == ackOf(4001U, { 0x80U }));
    CHECK(FNETestHooks::peerState(harness.traffic, 4001U) == network::NET_STAT_RUNNING);
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(link4001));
    CHECK(login(4002U, "{\"identity\": \"FNE4002\", \"externalPeer\": true, " + claim911 + "}") == ackOf(4002U, { 0x80U }));
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(link4002));

    // the pinned peer claiming its system negotiates roaming
    std::vector<uint8_t> expected = ackOf(4001U, { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U });
    CHECK(login(4001U, "{\"identity\": \"FNE4001\", \"externalPeer\": true, " + claim911 + "}") == expected);
    CHECK(harness.traffic.roaming()->isLinkCapable(link4001));

    // an unpinned system goes to the first peer that claims it (offering version 2, negotiated to 1); a second
    //  claim while that link is up gets the base ACK
    CHECK(login(4002U, "{\"identity\": \"FNE4002\", \"externalPeer\": true, " + claim222 + "}") ==
        ackOf(4002U, { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
    CHECK(harness.traffic.roaming()->linkVersion(link4002) == 1U);
    CHECK(login(4003U, "{\"identity\": \"FNE4003\", \"externalPeer\": true, " + claim222 + "}") == ackOf(4003U, { 0x80U }));
    CHECK(FNETestHooks::peerState(harness.traffic, 4003U) == network::NET_STAT_RUNNING);
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(link4003));

    // the holder logging in again keeps its claim; once it goes down the system is free
    CHECK(login(4002U, "{\"identity\": \"FNE4002\", \"externalPeer\": true, " + claim222 + "}") ==
        ackOf(4002U, { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
    harness.traffic.roaming()->linkDown(link4002);
    CHECK(login(4003U, "{\"identity\": \"FNE4003\", \"externalPeer\": true, " + claim222 + "}") ==
        ackOf(4003U, { 0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U }));
    CHECK(harness.traffic.roaming()->isLinkCapable(link4003));
}

TEST_CASE("FNE caps the foreign SUs one peer may announce at what its bulk snapshot holds", "[p25][fne][roaming][suid][announce][caps]")
{
    RoamingFNEHarness harness;
    harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
    FNETestHooks::addPeer(harness.traffic, 2001U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    FNETestHooks::addPeer(harness.traffic, 2002U, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
    auto announce = [&](uint32_t peerId, network::NET_SUBFUNC::ENUM subFunc, const std::vector<uint8_t>& payload) {
        FNETestHooks::dispatchMetadata(harness.traffic, harness.metadata, network::NET_FUNC::ANNOUNCE, subFunc, peerId, payload);
    };
    auto unitBytes = [](uint32_t unitId) {
        std::vector<uint8_t> bytes = { 0x00U, 0x00U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
        SET_UINT24(unitId, bytes.data(), 0U);
        return bytes;
    };
    auto roamer = [](uint32_t unitId) { return SUID{ 0xDEE00U, 0x911U, unitId }; };
    fne_lookups::P25ForeignAffiliationLookup::Entry entry;

    // (16384 - 4) / 8
    REQUIRE(fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER == 2047U);

    // at the cap: a full bulk snapshot
    std::vector<SuidAnnouncement> entries;
    for (uint32_t unit = 1U; unit <= fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER; unit++) {
        SuidAnnouncement a;
        a.suid = roamer(unit);
        entries.push_back(a);
    }
    const std::vector<uint8_t> bulk = P25Roaming::encodeSuidBulk(network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, entries);
    REQUIRE_FALSE(bulk.empty());
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID, bulk);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER), entry));

    // cap + 1: a new SU is dropped, by registration or by affiliation
    const uint32_t extra = fne_lookups::FOREIGN_MAX_SUIDS_PER_PEER + 1U;
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes(extra));
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(extra), entry));
    std::vector<uint8_t> affil = { 0x00U, 0x00U, 0x00U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    SET_UINT24(extra, affil.data(), 0U);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affil);
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(extra), entry));

    // an SU the peer already holds is still updated, and another peer is not affected
    SET_UINT24(1U, affil.data(), 0U);
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID, affil);
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(1U), entry));
    CHECK(entry.talkgroup == 0x0FA1U);
    announce(2002U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes(extra));
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(extra), entry));
    CHECK(entry.peerId == 2002U);

    // a deregistration frees room
    const uint32_t another = extra + 1U;
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID, unitBytes(2U));
    CHECK_FALSE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(2U), entry));
    announce(2001U, network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID, unitBytes(another));
    REQUIRE(FNETestHooks::findSuidRegistration(harness.traffic, roamer(another), entry));
    CHECK(entry.peerId == 2001U);
}

TEST_CASE("FNE admits an ISSI gateway of this system marked in the peer list and gives it its role", "[p25][fne][roaming][login][isgw]")
{
    RoamingFNEHarness harness;
    P25RoamingConfig config = configFor(0xDEE00U, 0x13BU);
    REQUIRE(config.setIssiGatewaySystems({ RfssIdentity{ 0xA4C21U, 0x2F1U, 0U } }));
    harness.traffic.setP25RoamingConfig(config);

    // peer 3001 is marked as a gateway of priority 1, peer 3002 is not marked
    lookups::PeerId marked(3001U, "GW 1", "", false);
    marked.issiGateway(true);
    marked.issiGatewayPriority(1U);
    harness.peers.addEntry(3001U, marked);
    harness.peers.addEntry(3002U, lookups::PeerId(3002U, "GW 2", "", false));

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    auto ackFor = [&](uint32_t peerId) -> const FNETestHooks::PeerWrite* {
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId && write.function == network::NET_FUNC::ACK)
                return &write;
        }
        return nullptr;
    };
    const std::string login = "{\"identity\": \"ISGW\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, "
        "\"rfssId\": 0, \"isgw\": {\"version\": 1, \"systems\": [{\"netId\": 674849, \"sysId\": 753}]}}}";

    SECTION("Marked_Gateway_Is_Admitted") {
        network::FNEPeerConnection& gateway = FNETestHooks::addPeer(harness.traffic, 3001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3001U, rptcPacket(login));
        REQUIRE(FNETestHooks::hasPeer(harness.traffic, 3001U));
        CHECK(harness.traffic.issiGateways().isGateway(3001U));

        // the ACK answers capable with the gateway bit, but the link itself carries no roaming
        const FNETestHooks::PeerWrite* ack = ackFor(3001U);
        REQUIRE(ack != nullptr);
        REQUIRE(ack->data.size() > 6U);
        CHECK((ack->data[6U] & CONFIG_ACK_ROAMING_CAPABLE) != 0U);
        CHECK((ack->data[6U] & CONFIG_ACK_ISGW) != 0U);
        CHECK_FALSE(gateway.p25RoamingCapable());
        CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(P25RoamingLink{ 3001U, false }));

        // its ready status elects it, and the role goes out at once
        writes.clear();
        uint8_t status[MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(P25Roaming::encodeIsgwStatus(ROAM_VERSION, true, RoamIsgwRole::STANDBY, 1U, status, sizeof(status)) == sizeof(status));
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_STATUS, 3001U,
            std::vector<uint8_t>(status, status + sizeof(status)));

        const FNETestHooks::PeerWrite* role = nullptr;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == 3001U && write.function == network::NET_FUNC::ROAMING && write.subFunction == network::NET_SUBFUNC::ROAM_ISGW_ROLE)
                role = &write;
        }
        REQUIRE(role != nullptr);
        uint8_t given = RoamIsgwRole::STANDBY;
        uint32_t epoch = 0U;
        REQUIRE(P25Roaming::decodeIsgwRole(role->data.data(), static_cast<uint32_t>(role->data.size()), given, epoch) == RoamDecode::OK);
        CHECK(given == RoamIsgwRole::ACTIVE);
        CHECK(epoch == 2U);

        REQUIRE(P25Roaming::encodeIsgwStatus(ROAM_VERSION, true, RoamIsgwRole::ACTIVE, 2U, status, sizeof(status)) == sizeof(status));
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_STATUS, 3001U,
            std::vector<uint8_t>(status, status + sizeof(status)));
        CHECK(harness.traffic.issiGateways().activeGateway() == 3001U);

        // a gateway that leaves loses its role
        FNETestHooks::teardownPeer(harness.traffic, 3001U);
        CHECK_FALSE(harness.traffic.issiGateways().isGateway(3001U));
        CHECK(harness.traffic.issiGateways().activeGateway() == 0U);
    }

    SECTION("Unmarked_Gateway_Is_Refused") {
        network::FNEPeerConnection& gateway = FNETestHooks::addPeer(harness.traffic, 3002U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3002U, rptcPacket(login));
        REQUIRE(FNETestHooks::hasPeer(harness.traffic, 3002U));
        CHECK_FALSE(harness.traffic.issiGateways().isGateway(3002U));
        CHECK_FALSE(gateway.p25RoamingCapable());

        // a refused gateway gets the 1 byte payload a peer without roaming gets
        const FNETestHooks::PeerWrite* ack = ackFor(3002U);
        REQUIRE(ack != nullptr);
        CHECK(ack->data.size() == 6U + 1U + 4U);
        CHECK(ack->data[6U] == CONFIG_ACK_ALT_DIAG_PORT);

        // and its gateway messages are dropped
        writes.clear();
        uint8_t status[MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(P25Roaming::encodeIsgwStatus(ROAM_VERSION, true, RoamIsgwRole::STANDBY, 1U, status, sizeof(status)) == sizeof(status));
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_STATUS, 3002U,
            std::vector<uint8_t>(status, status + sizeof(status)));
        CHECK(writes.empty());
        CHECK(harness.traffic.issiGateways().epoch() == 1U);
    }

    SECTION("Remote_System_Not_Permitted") {
        FNETestHooks::addPeer(harness.traffic, 3001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3001U,
            rptcPacket("{\"identity\": \"ISGW\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, "
                "\"rfssId\": 0, \"isgw\": {\"version\": 1, \"systems\": [{\"netId\": 674849, \"sysId\": 754}]}}}"));
        REQUIRE(FNETestHooks::hasPeer(harness.traffic, 3001U));
        CHECK_FALSE(harness.traffic.issiGateways().isGateway(3001U));
    }

    SECTION("Login_Without_Gateway_Offer_Ends_Its_Entry") {
        FNETestHooks::addPeer(harness.traffic, 3001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3001U, rptcPacket(login));
        REQUIRE(harness.traffic.issiGateways().isGateway(3001U));

        FNETestHooks::addPeer(harness.traffic, 3001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3001U,
            rptcPacket("{\"identity\": \"FNE315B\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, \"rfssId\": 0}}"));
        CHECK_FALSE(harness.traffic.issiGateways().isGateway(3001U));
    }

    SECTION("Role_From_A_Gateway_Is_Dropped") {
        FNETestHooks::addPeer(harness.traffic, 3001U, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, 3001U, rptcPacket(login));

        writes.clear();
        uint8_t role[MSG_ROAM_ISGW_ROLE_LEN];
        REQUIRE(P25Roaming::encodeIsgwRole(ROAM_VERSION, RoamIsgwRole::ACTIVE, 5U, role, sizeof(role)) == sizeof(role));
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_ROLE, 3001U,
            std::vector<uint8_t>(role, role + sizeof(role)));
        CHECK(writes.empty());
        CHECK(harness.traffic.issiGateways().epoch() == 1U);
    }
}

TEST_CASE("FNE carries a remote ISSI system's ROAMING messages over its gateway link through the active gateway", "[p25][fne][roaming][isgw]")
{
    RoamingFNEHarness harness;
    P25RoamingConfig config = configFor(0xDEE00U, 0x13BU);
    REQUIRE(config.setIssiGatewaySystems({ RfssIdentity{ 0xA4C21U, 0x2F1U, 0U } }));
    harness.traffic.setP25RoamingConfig(config);
    harness.radios.addEntry(0x001234U, true, "home unit");

    // peers 3001 and 3002 are gateways of priority 1 and 2
    lookups::PeerId first(3001U, "GW 1", "", false);
    first.issiGateway(true);
    first.issiGatewayPriority(1U);
    harness.peers.addEntry(3001U, first);
    lookups::PeerId second(3002U, "GW 2", "", false);
    second.issiGateway(true);
    second.issiGatewayPriority(2U);
    harness.peers.addEntry(3002U, second);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(harness.traffic, writes);
    const std::string login = "{\"identity\": \"ISGW\", \"peerClass\": 1, \"p25Roaming\": {\"version\": 1, \"netId\": 912896, \"sysId\": 315, "
        "\"rfssId\": 0, \"isgw\": {\"version\": 1, \"systems\": [{\"netId\": 674849, \"sysId\": 753}]}}}";
    for (uint32_t peerId : { 3001U, 3002U }) {
        FNETestHooks::addPeer(harness.traffic, peerId, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, peerId, rptcPacket(login));
        REQUIRE(harness.traffic.issiGateways().isGateway(peerId));
    }

    auto status = [&](uint32_t peerId, uint8_t role, uint32_t epoch) {
        uint8_t bytes[MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(P25Roaming::encodeIsgwStatus(ROAM_VERSION, true, role, epoch, bytes, sizeof(bytes)) == sizeof(bytes));
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_STATUS, peerId,
            std::vector<uint8_t>(bytes, bytes + sizeof(bytes)));
    };
    auto envelope = [&](uint32_t peerId, uint32_t epoch, uint32_t netId, uint32_t sysId, const RoamingMessage& msg) {
        uint8_t inner[MSG_ROAM_MAX_LEN];
        const uint32_t innerLen = P25Roaming::encode(msg, inner, sizeof(inner));
        REQUIRE(innerLen > 0U);
        IsgwEnvelope env;
        env.epoch = epoch;
        env.netId = netId;
        env.sysId = sysId;
        env.subFunc = msg.subFunc;
        env.message.assign(inner, inner + innerLen);
        uint8_t bytes[MSG_ROAM_ISGW_ENVELOPE_MAX_LEN];
        const uint32_t length = P25Roaming::encodeIsgwEnvelope(ROAM_VERSION, env, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_ISGW_ENVELOPE, peerId,
            std::vector<uint8_t>(bytes, bytes + length));
    };
    auto sent = [&](uint32_t peerId) {
        std::vector<IsgwEnvelope> envelopes;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.function != network::NET_FUNC::ROAMING || write.subFunction != network::NET_SUBFUNC::ROAM_ISGW_ENVELOPE)
                continue;
            REQUIRE(write.peerId == peerId);
            IsgwEnvelope env;
            REQUIRE(P25Roaming::decodeIsgwEnvelope(write.data.data(), static_cast<uint32_t>(write.data.size()), env) == RoamDecode::OK);
            envelopes.push_back(env);
        }
        return envelopes;
    };

    const P25RoamingLink remote = P25RoamingLink::issiGateway(0xA4C21U, 0x2F1U);
    const SUID home = { 0xDEE00U, 0x13BU, 0x001234U };
    RoamingMessage reg;
    reg.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
    reg.txnId = 0x00000100U;
    reg.suid = home;
    reg.serving = RfssIdentity{ 0xA4C21U, 0x2F1U, 0x01U };
    reg.presence = RoamPresence::CONFIRMED;

    // no link before a gateway holds the active role
    status(3001U, RoamIsgwRole::STANDBY, 1U);
    status(3002U, RoamIsgwRole::STANDBY, 1U);
    CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(remote));

    // the elected gateway confirms the role for epoch 2, and the remote system's link comes up
    status(3001U, RoamIsgwRole::ACTIVE, 2U);
    REQUIRE(harness.traffic.issiGateways().activeGateway() == 3001U);
    REQUIRE(harness.traffic.roaming()->isLinkCapable(remote));
    P25RoamingService::HomeRecord record;

    SECTION("Link_Key_Is_Distinct") {
        // the link names the system, not a peer, and round trips through its map key
        CHECK(remote.peerId == SUID::systemKey(0xA4C21U, 0x2F1U));
        CHECK(remote.upstream);
        CHECK(remote.gateway);
        CHECK(P25RoamingLink::ofKey(remote.key()) == remote);
        P25RoamingLink upstream;
        upstream.peerId = remote.peerId;
        upstream.upstream = true;
        CHECK(upstream != remote);
        CHECK(upstream.key() != remote.key());
    }

    SECTION("Envelope_From_The_Active_Gateway_Reaches_The_Home") {
        writes.clear();
        envelope(3001U, 2U, 0xA4C21U, 0x2F1U, reg);
        REQUIRE(harness.traffic.roaming()->homeRecord(home, record));
        CHECK(record.link == remote);

        // the answer goes back over the link, wrapped for the active gateway at the current epoch
        const std::vector<IsgwEnvelope> envelopes = sent(3001U);
        REQUIRE(envelopes.size() == 1U);
        CHECK(envelopes[0U].epoch == 2U);
        CHECK(envelopes[0U].netId == 0xA4C21U);
        CHECK(envelopes[0U].sysId == 0x2F1U);
        CHECK(envelopes[0U].subFunc == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        RoamingMessage rsp;
        REQUIRE(P25Roaming::decode(envelopes[0U].subFunc, envelopes[0U].message.data(), static_cast<uint32_t>(envelopes[0U].message.size()),
            rsp) == RoamDecode::OK);
        CHECK(rsp.txnId == reg.txnId);
        CHECK(rsp.suid == home);
        CHECK(rsp.result == RoamResult::SUCCESS);
    }

    SECTION("Envelope_Is_Fenced") {
        writes.clear();

        // a standby gateway, a stale epoch and a system the active gateway did not offer are all dropped
        envelope(3002U, 2U, 0xA4C21U, 0x2F1U, reg);
        envelope(3001U, 1U, 0xA4C21U, 0x2F1U, reg);
        envelope(3001U, 2U, 0xA4C21U, 0x2F2U, reg);
        CHECK_FALSE(harness.traffic.roaming()->homeRecord(home, record));
        CHECK(writes.empty());
    }

    SECTION("Failover_Keeps_The_Link_And_Its_Records") {
        envelope(3001U, 2U, 0xA4C21U, 0x2F1U, reg);
        REQUIRE(harness.traffic.roaming()->homeRecord(home, record));

        // the active gateway declines its role, which takes epoch 3; the next is elected at once for epoch 4 and confirms it
        status(3001U, RoamIsgwRole::STANDBY, 2U);
        status(3002U, RoamIsgwRole::ACTIVE, 4U);
        REQUIRE(harness.traffic.issiGateways().activeGateway() == 3002U);

        // the link and the record bound to it outlived the switch
        CHECK(harness.traffic.roaming()->isLinkCapable(remote));
        REQUIRE(harness.traffic.roaming()->homeRecord(home, record));
        CHECK(record.link == remote);

        // the deposed gateway is fenced off; the new one carries the traffic both ways
        writes.clear();
        envelope(3001U, 2U, 0xA4C21U, 0x2F1U, reg);
        CHECK(writes.empty());
        reg.txnId = 0x00000101U;
        envelope(3002U, 4U, 0xA4C21U, 0x2F1U, reg);
        const std::vector<IsgwEnvelope> envelopes = sent(3002U);
        REQUIRE(envelopes.size() == 1U);
        CHECK(envelopes[0U].epoch == 4U);
        CHECK(envelopes[0U].subFunc == network::NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    }

    SECTION("New_Active_Gateway_Gets_The_Registrations_Again") {
        // a unit of the remote system registers at site 4001; its Serving Registration goes to its home through 3001
        FNETestHooks::addPeer(harness.traffic, 4001U, network::NET_STAT_RUNNING, true);
        FNETestHooks::roamingLinkUp(harness.traffic, 4001U, false, false, 0xDEE00U, 0x13BU);
        const SUID roamer = { 0xA4C21U, 0x2F1U, 0x000055U };
        RoamingMessage visit;
        visit.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG;
        visit.txnId = 0x00000200U;
        visit.suid = roamer;
        visit.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        visit.presence = RoamPresence::CONFIRMED;
        uint8_t bytes[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(visit, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        writes.clear();
        FNETestHooks::dispatchTraffic(harness.traffic, network::NET_FUNC::ROAMING, network::NET_SUBFUNC::ROAM_SERVING_REG, 4001U,
            std::vector<uint8_t>(bytes, bytes + length));

        std::vector<IsgwEnvelope> envelopes = sent(3001U);
        REQUIRE(envelopes.size() == 1U);
        CHECK(envelopes[0U].subFunc == network::NET_SUBFUNC::ROAM_SERVING_REG);
        RoamingMessage forwarded;
        REQUIRE(P25Roaming::decode(envelopes[0U].subFunc, envelopes[0U].message.data(), static_cast<uint32_t>(envelopes[0U].message.size()),
            forwarded) == RoamDecode::OK);

        // the home accepts it through the active gateway
        RoamingMessage accepted;
        accepted.subFunc = network::NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        accepted.txnId = forwarded.txnId;
        accepted.suid = roamer;
        accepted.result = RoamResult::SUCCESS;
        accepted.expires = ROAM_DEFAULT_EXPIRES;
        accepted.access = RoamAccess::FULL;
        envelope(3001U, 2U, 0xA4C21U, 0x2F1U, accepted);
        P25RoamingService::ServingRecord serving;
        REQUIRE(harness.traffic.roaming()->servingRecord(roamer, serving));
        CHECK(serving.homeLink == remote);

        // the active gateway declines; once 3002 confirms epoch 4 the registration goes to the home again through it
        status(3001U, RoamIsgwRole::STANDBY, 2U);
        status(3002U, RoamIsgwRole::ACTIVE, 4U);
        REQUIRE(harness.traffic.issiGateways().activeGateway() == 3002U);

        writes.clear();
        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        harness.traffic.roaming()->clock(now + 1000U);
        envelopes = sent(3002U);
        REQUIRE(envelopes.size() == 1U);
        CHECK(envelopes[0U].epoch == 4U);
        CHECK(envelopes[0U].subFunc == network::NET_SUBFUNC::ROAM_SERVING_REG);
        RoamingMessage again;
        REQUIRE(P25Roaming::decode(envelopes[0U].subFunc, envelopes[0U].message.data(), static_cast<uint32_t>(envelopes[0U].message.size()),
            again) == RoamDecode::OK);
        CHECK(again.suid == roamer);

        // the home answers it through the new gateway; confirming the same epoch again then sends nothing more
        accepted.txnId = again.txnId;
        envelope(3002U, 4U, 0xA4C21U, 0x2F1U, accepted);
        writes.clear();
        status(3002U, RoamIsgwRole::ACTIVE, 4U);
        harness.traffic.roaming()->clock(now + 2000U);
        CHECK(sent(3002U).empty());
    }

    SECTION("Link_Stays_Up_With_No_Active_Gateway_And_Goes_Down_With_The_Last") {
        const uint64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();

        // while a gateway that offers the system is admitted, the link stays up, though nothing can be sent on it
        FNETestHooks::teardownPeer(harness.traffic, 3001U);
        FNETestHooks::issiGatewayClock(harness.traffic, now);
        CHECK(harness.traffic.issiGateways().activeGateway() == 0U);
        CHECK(harness.traffic.roaming()->isLinkCapable(remote));

        // once no admitted gateway offers it, the system's link goes down
        FNETestHooks::teardownPeer(harness.traffic, 3002U);
        FNETestHooks::issiGatewayClock(harness.traffic, now);
        CHECK_FALSE(harness.traffic.roaming()->isLinkCapable(remote));
    }
}
