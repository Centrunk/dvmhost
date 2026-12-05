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
#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingCallService.h"
#include "fne/network/P25RoamingGroupCallService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/RTPFNEHeader.h"
#include "common/yaml/Yaml.h"

#include <map>
#include <set>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief One message a node's services asked the node to send.
     */
    struct ServingSent {
        P25RoamingLink link;                    //!< Destination link.
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: its mobility, unit call and group call services behind one fake host that records every send and
     *  every change of a unit route.
     */
    class ServingNode : public P25RoamingServiceHost, public P25RoamingGroupCallHost {
    public:
        /**
         * @brief Initializes a node of $DEE00 and the given System ID; every home unit is authorized with unit-to-unit
         *  permission both ways.
         * @param sysId System ID.
         */
        explicit ServingNode(uint32_t sysId) : sent(), groups(), routeSets(0U), routeErases(0U), localRemovals(0U), mobility(this),
            unitCalls(&mobility, this), groupCalls(&mobility, this, this)
        {
            mobility.setIdentity(0xDEE00U, sysId, ROAM_DEFAULT_EXPIRES);
        }

        /**
         * @brief Records a send.
         * @param link Destination link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool Always true.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
        {
            ServingSent s;
            s.link = link;
            s.subFunc = subFunc;
            s.data.assign(data, data + length);
            sent.push_back(s);
            return true;
        }
        /**
         * @brief Every home unit is authorized.
         * @param unitId Home Unit ID.
         * @returns bool Always true.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { (void)unitId; return true; }
        /**
         * @brief No unit is registered on a home site.
         * @param unitId Home Unit ID.
         * @returns uint32_t Always 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override { (void)unitId; return 0U; }
        /**
         * @brief Counts the removal.
         * @param peerId Home site peer ID.
         * @param unitId Home Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override { (void)peerId; (void)unitId; ++localRemovals; }
        /**
         * @brief Counts the route change.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; ++routeSets; }
        /**
         * @brief Counts the route removal.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; ++routeErases; }
        /**
         * @brief Answers from the group table.
         * @param groupId Group ID.
         * @param[out] profile Group service profile.
         * @returns bool True if the table holds the group.
         */
        bool findHomeGroup(uint32_t groupId, GroupServiceProfile& profile) override
        {
            auto it = groups.find(groupId);
            if (it == groups.end()) {
                return false;
            }
            profile = it->second;
            return true;
        }
        /**
         * @brief Every home unit may make and take unit-to-unit calls.
         * @param unitId Home Unit ID.
         * @returns UnitProfile Unit service profile.
         */
        UnitProfile homeUnitProfile(uint32_t unitId) override
        {
            (void)unitId;
            UnitProfile profile;
            profile.unitCall = RoamUnitCall::BOTH;
            return profile;
        }
        /**
         * @brief Ignored.
         * @param peerId Host peer.
         * @param sgid Group.
         * @param talker Talker.
         * @param reason Deny reason.
         */
        void groupFloorDenied(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t reason) override
        {
            (void)peerId; (void)sgid; (void)talker; (void)reason;
        }
        /**
         * @brief Ignored.
         * @param peerId Host peer.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options.
         */
        void groupFloorGranted(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions) override
        {
            (void)peerId; (void)sgid; (void)talker; (void)serviceOptions;
        }
        /**
         * @brief Ignored.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options.
         */
        void groupHomeFloorGranted(const SGID& sgid, const SUID& talker, uint8_t serviceOptions) override
        {
            (void)sgid; (void)talker; (void)serviceOptions;
        }

        std::vector<ServingSent> sent;          //!< Captured sends.
        std::map<uint32_t, GroupServiceProfile> groups;     //!< Groups homed at this node.
        uint32_t routeSets;                     //!< Unit routes set.
        uint32_t routeErases;                   //!< Unit routes removed.
        uint32_t localRemovals;                 //!< Home-site registrations removed.
        P25RoamingService mobility;             //!< Mobility service.
        P25RoamingCallService unitCalls;        //!< Unit call service.
        P25RoamingGroupCallService groupCalls;  //!< Group call service.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;
    const P25RoamingLink HOST = { 101U, false };
    const P25RoamingLink FNE_13B = { 2001U, false };
    const P25RoamingLink FNE_222 = { 2002U, false };
    const P25RoamingLink FNE_911 = { 2003U, false };
    const P25RoamingLink UP_500 = { 3001U, true };

    const SUID SU_911 = { WACN, 0x911U, 0x000501U };
    const SUID SU_13B = { WACN, 0x13BU, 0x000701U };
    const SUID SU_222 = { WACN, 0x222U, 0x000801U };
    const SUID SU_500 = { WACN, 0x500U, 0x000901U };
    const SGID SG = { WACN, 0x911U, 0x0FA1U };
    const RfssIdentity RFSS_13B = { WACN, 0x13BU, 0x01U };
    const RfssIdentity RFSS_222 = { WACN, 0x222U, 0x01U };
    const RfssIdentity RFSS_444 = { WACN, 0x444U, 0x01U };
    const RfssIdentity RFSS_500 = { WACN, 0x500U, 0x01U };
    const RfssIdentity RFSS_911 = { WACN, 0x911U, 0x00U };

    /**
     * @brief Builds a link entry of system.p25RoamingPeerSystems.
     * @param link Link the entry names.
     * @param sysId System ID the link is pinned to.
     * @param behind System IDs behind the link.
     * @returns P25RoamingPeerSystem Entry.
     */
    P25RoamingPeerSystem entry(const P25RoamingLink& link, uint32_t sysId, const std::vector<uint32_t>& behind)
    {
        P25RoamingPeerSystem pin;
        pin.peerId = link.peerId;
        pin.netId = WACN;
        pin.sysId = sysId;
        pin.upstream = link.upstream;
        for (uint32_t other : behind) {
            pin.behind.push_back(RfssIdentity{ WACN, other, 0x00U });
        }
        return pin;
    }

    /**
     * @brief Encodes and delivers a mobility message to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     */
    void deliver(ServingNode& node, const P25RoamingLink& from, const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.mobility.process(from, msg.subFunc, buffer, length, 0U);
    }

    /**
     * @brief Encodes and delivers a unit call message to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     */
    void deliverUnitCall(ServingNode& node, const P25RoamingLink& from, const CallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t length = P25RoamingCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.unitCalls.process(from, msg.subFunc, buffer, length, 0U);
    }

    /**
     * @brief Encodes and delivers a group call message to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     */
    void deliverGroupCall(ServingNode& node, const P25RoamingLink& from, const GroupCallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.groupCalls.process(from, msg.subFunc, buffer, length, 0U);
    }

    /**
     * @brief Counts captured sends of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns size_t Count.
     */
    size_t countSent(const ServingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        size_t count = 0U;
        for (const ServingSent& s : node.sent) {
            if (s.link == link && s.subFunc == subFunc) {
                ++count;
            }
        }
        return count;
    }

    /**
     * @brief Finds the last captured send of a sub-function to a link (REQUIREs it exists).
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns ServingSent Captured send.
     */
    ServingSent lastRaw(const ServingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        for (auto it = node.sent.rbegin(); it != node.sent.rend(); ++it) {
            if (it->link == link && it->subFunc == subFunc) {
                return *it;
            }
        }
        FAIL("no matching send");
        return ServingSent();
    }

    /**
     * @brief Decodes the last captured mobility send of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Decoded message.
     */
    RoamingMessage lastSent(const ServingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        const ServingSent s = lastRaw(node, link, subFunc);
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(s.subFunc, s.data.data(), (uint32_t)s.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Decodes the last captured unit call send of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns CallMessage Decoded message.
     */
    CallMessage lastUnitCall(const ServingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        const ServingSent s = lastRaw(node, link, subFunc);
        CallMessage msg;
        REQUIRE(P25RoamingCall::decode(s.subFunc, s.data.data(), (uint32_t)s.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Decodes the last captured group call send of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns GroupCallMessage Decoded message.
     */
    GroupCallMessage lastGroupCall(const ServingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        const ServingSent s = lastRaw(node, link, subFunc);
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(s.subFunc, s.data.data(), (uint32_t)s.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Builds a unit or group mobility request naming a serving RFSS.
     * @param subFunc Request sub-function.
     * @param serving Serving RFSS the request names.
     * @param txnId Transaction ID.
     * @returns RoamingMessage Message (SU_911 and SG as subjects, presence Confirmed).
     */
    RoamingMessage request(uint8_t subFunc, const RfssIdentity& serving, uint32_t txnId)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.suid = SU_911;
        msg.sgid = SG;
        msg.serving = serving;
        msg.presence = RoamPresence::CONFIRMED;
        return msg;
    }

    /**
     * @brief Builds a unit call setup between two FNEs.
     * @param role Role asked of the receiver.
     * @param origin Calling serving RFSS.
     * @param calling Calling SU.
     * @param called Called SU.
     * @param segmentId Segment ID.
     * @returns CallMessage Message.
     */
    CallMessage unitSetup(uint8_t role, const RfssIdentity& origin, const SUID& calling, const SUID& called, uint32_t segmentId)
    {
        CallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
        msg.segmentId = segmentId;
        msg.callId = 0xCA110000U | segmentId;
        msg.origin = origin;
        msg.calling = calling;
        msg.called = called;
        msg.targetRole = role;
        return msg;
    }

    /**
     * @brief Builds a group call segment setup of SG.
     * @param serving Serving RFSS at the far end of the segment.
     * @param segmentId Segment ID.
     * @returns GroupCallMessage Message.
     */
    GroupCallMessage groupSetup(const RfssIdentity& serving, uint32_t segmentId)
    {
        GroupCallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
        msg.segmentId = segmentId;
        msg.callId = 0x00C0FFEEU;
        msg.sgid = SG;
        msg.serving = serving;
        msg.origin = serving;
        return msg;
    }

    /**
     * @brief Builds the home of SU_911 and SG ($911) with direct links to $13B and $222 (downstream) and $500 (upstream),
     *  each with unit call control, SG in its group directory and allowed to $13B and $222.
     * @param node Node.
     */
    void homeNode(ServingNode& node)
    {
        GroupServiceProfile profile;
        profile.present = ROAM_GSP_SEC;
        profile.security = ROAM_GSP_SEC_BOTH;
        node.groups[SG.groupId] = profile;

        std::vector<P25RoamingGroupSystem> allowed;
        for (uint32_t sys : { 0x13BU, 0x222U, 0x500U }) {
            P25RoamingGroupSystem system;
            system.netId = WACN;
            system.sysId = sys;
            system.talkgroups = { SG.groupId };
            allowed.push_back(system);
        }
        node.mobility.setGroupSystems(allowed);
    }

    /**
     * @brief Raises the home node's links (after any pins are set).
     * @param node Node.
     */
    void homeLinks(ServingNode& node)
    {
        REQUIRE(node.mobility.linkUp(FNE_13B, true, true, WACN, 0x13BU, true));
        REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true));
        REQUIRE(node.mobility.linkUp(UP_500, true, true, WACN, 0x500U, true));
    }

    /**
     * @brief Registers SU_911 at the home node from $13B over its own link and clears the captured sends.
     * @param node Home node.
     */
    void registeredAt13B(ServingNode& node)
    {
        deliver(node, FNE_13B, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1000U));
        REQUIRE(lastSent(node, FNE_13B, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        node.sent.clear();
        node.routeSets = 0U;
    }

    /**
     * @brief Checks that the home still records SU_911 at $13B behind its own link.
     * @param node Home node.
     */
    void stillAt13B(const ServingNode& node)
    {
        P25RoamingService::HomeRecord rec;
        REQUIRE(node.mobility.homeRecord(SU_911, rec));
        CHECK(rec.serving == RFSS_13B);
        CHECK(rec.link == FNE_13B);
        CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
        CHECK(node.routeSets == 0U);
        CHECK(node.routeErases == 0U);
    }

    /**
     * @brief Loads a roaming configuration of system $911 with the given p25RoamingPeerSystems text.
     * @param peerSystems YAML text of the key and its entries (empty for no key).
     * @param[out] config Configuration to load.
     * @returns RoamingConfigLoad::E Load result.
     */
    RoamingConfigLoad::E loadPeers(const std::string& peerSystems, P25RoamingConfig& config)
    {
        const std::string document = "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"911\"\n" + peerSystems;
        yaml::Node root;
        REQUIRE(yaml::Parse(root, document));
        return config.load(root);
    }

    /**
     * @brief Builds p25RoamingPeerSystems text: a downstream peer 2002 pinned to $222 with the given behind entries, and an
     *  upstream connection 3001 pinned to $500 with the given upstream value.
     * @param behind Behind entries, each "netId,sysId" (empty string for no behind key).
     * @param upstream Text of the upstream value of the second entry.
     * @returns std::string YAML text.
     */
    std::string peerText(const std::vector<std::string>& behind, const std::string& upstream = "true")
    {
        std::string text = "p25RoamingPeerSystems:\n  - peerId: 2002\n    netId: \"DEE00\"\n    sysId: \"222\"\n";
        if (!behind.empty()) {
            text += "    behind:\n";
            for (const std::string& item : behind) {
                const size_t comma = item.find(',');
                text += "      - netId: \"" + item.substr(0U, comma) + "\"\n        sysId: \"" + item.substr(comma + 1U) + "\"\n";
            }
        }
        text += "  - peerId: 3001\n    netId: \"DEE00\"\n    sysId: \"500\"\n    upstream: " + upstream + "\n";
        return text;
    }
} // namespace

TEST_CASE("Home takes a unit Serving Registration only for the serving system of the link it arrives on", "[p25][fne][roaming][identity][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);
    homeLinks(node);
    registeredAt13B(node);

    SECTION("a direct neighbour naming another system is refused, and nothing moves")
    {
        // the attack: $222 claims the unit is served by $13B (it is, but not through $222)
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        const RoamingMessage refused = lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK(refused.result == RoamResult::MME_SU_REG_DISALLOWED);
        CHECK(refused.txnId == 0x1001U);
        stillAt13B(node);

        // a system that is not behind it at all is refused the same way
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_444, 0x1002U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        stillAt13B(node);
    }

    SECTION("positive control: the same neighbour naming its own system moves the unit")
    {
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_222, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        P25RoamingService::HomeRecord rec;
        REQUIRE(node.mobility.homeRecord(SU_911, rec));
        CHECK(rec.serving == RFSS_222);
        CHECK(rec.link == FNE_222);
        CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
        CHECK(node.routeSets == 1U);
    }
}

TEST_CASE("The forged registration of a neighbour leaves the unit's calls with its real serving system", "[p25][fne][roaming][identity][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);
    homeLinks(node);
    registeredAt13B(node);

    // $222 forges a registration of SU_911 at $13B, then a $500 unit calls SU_911
    deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
    CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
    stillAt13B(node);

    deliverUnitCall(node, UP_500, unitSetup(CallRole::CALLED_HOME, RFSS_500, SU_500, SU_911, 0x0101U));
    CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_SETUP) == 1U);
    CHECK(countSent(node, FNE_222, NET_SUBFUNC::ROAM_CALL_SETUP) == 0U);
    CHECK(lastUnitCall(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_SETUP).targetRole == CallRole::CALLED_SERVING);
}

TEST_CASE("Home takes a relayed unit registration only with a behind entry on the link it arrives on", "[p25][fne][roaming][identity][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);

    SECTION("listed behind the arriving link: accepted")
    {
        node.mobility.setPinnedSystems({ entry(FNE_222, 0x222U, { 0x13BU }) });
        homeLinks(node);
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        P25RoamingService::HomeRecord rec;
        REQUIRE(node.mobility.homeRecord(SU_911, rec));
        CHECK(rec.link == FNE_222);
        CHECK(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x13BU));
    }

    SECTION("listed behind another link: refused")
    {
        node.mobility.setPinnedSystems({ entry(UP_500, 0x500U, { 0x13BU }) });
        homeLinks(node);
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        P25RoamingService::HomeRecord rec;
        CHECK_FALSE(node.mobility.homeRecord(SU_911, rec));
        CHECK(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x13BU));
        CHECK_FALSE(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x13BU));
    }

    SECTION("not listed anywhere: refused")
    {
        homeLinks(node);
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        P25RoamingService::HomeRecord rec;
        CHECK_FALSE(node.mobility.homeRecord(SU_911, rec));
    }

    SECTION("an entry whose link presents another system lends it nothing")
    {
        // the entry pins peer 2002 to $555, but the link presents $222 (as linkUp() is told directly here)
        node.mobility.setPinnedSystems({ entry(FNE_222, 0x555U, { 0x13BU }) });
        homeLinks(node);
        CHECK_FALSE(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x13BU));
        CHECK(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x222U));
    }
}

TEST_CASE("A link speaks for no system before its identity is known", "[p25][fne][roaming][identity][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);

    // not up: the registration is dropped unanswered and nothing is recorded
    CHECK_FALSE(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x222U));
    deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_222, 0x1001U));
    CHECK(node.sent.empty());
    P25RoamingService::HomeRecord rec;
    CHECK_FALSE(node.mobility.homeRecord(SU_911, rec));

    // up without roaming (an older peer): still nothing it may speak for
    node.mobility.linkUp(FNE_222, false, true, WACN, 0x222U);
    CHECK_FALSE(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x222U));

    // up but refused: its claim is held by another link that is up
    REQUIRE(node.mobility.linkUp(FNE_13B, true, true, WACN, 0x13BU, true));
    const P25RoamingLink second = { 2009U, false };
    CHECK_FALSE(node.mobility.linkUp(second, true, true, WACN, 0x13BU, true));
    CHECK_FALSE(node.mobility.linkMaySpeakFor(second, WACN, 0x13BU));
    CHECK(node.mobility.linkMaySpeakFor(FNE_13B, WACN, 0x13BU));

    // positive control: the same link, once up with roaming, speaks for the system it presented
    REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true));
    CHECK(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x222U));
    deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_222, 0x1002U));
    CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);

    // and after it goes down, again none
    node.mobility.linkDown(FNE_222);
    CHECK_FALSE(node.mobility.linkMaySpeakFor(FNE_222, WACN, 0x222U));
}

TEST_CASE("The link rule and the behind list apply to an upstream link as to a downstream one", "[p25][fne][roaming][identity][upstream][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);

    SECTION("no entry: only the master's own system")
    {
        homeLinks(node);
        deliver(node, UP_500, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, UP_500, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        deliver(node, UP_500, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_500, 0x1002U));
        CHECK(lastSent(node, UP_500, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("upstream entry with $13B behind: accepted")
    {
        node.mobility.setPinnedSystems({ entry(UP_500, 0x500U, { 0x13BU }) });
        homeLinks(node);
        deliver(node, UP_500, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, UP_500, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("the same entry without the upstream flag names a downstream peer 3001: the upstream link gets nothing")
    {
        // the entry pins $500 to a downstream peer, so the upstream master claiming $500 is not even roaming capable
        P25RoamingPeerSystem downstream = entry(UP_500, 0x500U, { 0x13BU });
        downstream.upstream = false;
        node.mobility.setPinnedSystems({ downstream });
        CHECK_FALSE(node.mobility.linkUp(UP_500, true, true, WACN, 0x500U, true));
        CHECK_FALSE(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x13BU));
        CHECK_FALSE(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x500U));
        deliver(node, UP_500, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(node.sent.empty());
    }

    SECTION("an upstream connection pinned to one system whose master presents another is not roaming capable")
    {
        node.mobility.setPinnedSystems({ entry(UP_500, 0x500U, { 0x13BU }) });
        CHECK_FALSE(node.mobility.linkUp(UP_500, true, true, WACN, 0x600U, true));
        CHECK_FALSE(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x600U));
        CHECK_FALSE(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x13BU));
        node.mobility.linkDown(UP_500);
        CHECK(node.mobility.linkUp(UP_500, true, true, WACN, 0x500U, true));
        CHECK(node.mobility.linkMaySpeakFor(UP_500, WACN, 0x13BU));
    }
}

TEST_CASE("A transit FNE applies the link rule on its inbound side before relaying a registration", "[p25][fne][roaming][identity][transit][servingbind]")
{
    // transit FNE of system $500 between the home of SU_911 ($911) and two neighbours ($13B, $222)
    ServingNode node(0x500U);
    REQUIRE(node.mobility.linkUp(FNE_911, true, true, WACN, 0x911U, true));
    REQUIRE(node.mobility.linkUp(FNE_13B, true, true, WACN, 0x13BU, true));
    REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true));

    SECTION("unit Serving Registration")
    {
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 0U);
        CHECK(node.mobility.pendingCount() == 0U);

        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_222, 0x1002U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(node.mobility.pendingCount() == 1U);
    }

    SECTION("unit Serving Deregistration")
    {
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_DEREG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);

        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_DEREG, RFSS_222, 0x1002U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
    }

    SECTION("group Serving Registration")
    {
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_REG_DISALLOWED);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);

        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RFSS_222, 0x1002U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    }

    SECTION("group Serving Deregistration")
    {
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, RFSS_13B, 0x1001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 0U);

        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, RFSS_222, 0x1002U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
    }

    SECTION("a behind entry at the transit lets the relayed registration through")
    {
        node.mobility.setPinnedSystems({ entry(FNE_222, 0x222U, { 0x13BU }) });
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x1001U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(countSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 0U);
    }
}

TEST_CASE("Group home takes a group Serving Registration only for the serving system of the link it arrives on", "[p25][fne][roaming][identity][group][servingbind]")
{
    ServingNode node(0x911U);
    homeNode(node);

    SECTION("direct links")
    {
        homeLinks(node);

        // $222 claims the serving RFSS $13B (an allowed system for the group)
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RFSS_13B, 0x2001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_REG_DISALLOWED);
        CHECK(node.mobility.groupHomeRecords().empty());

        // positive control: $13B naming itself
        deliver(node, FNE_13B, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RFSS_13B, 0x2002U));
        CHECK(lastSent(node, FNE_13B, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        REQUIRE(node.mobility.groupHomeRecords().size() == 1U);
        CHECK(node.mobility.groupHomeRecords()[0U].link == FNE_13B);

        // $222 cannot deregister the registration $13B holds, by the record binding or by this rule
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, RFSS_13B, 0x2003U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(node.mobility.groupHomeRecords().size() == 1U);
    }

    SECTION("relayed with a behind entry")
    {
        node.mobility.setPinnedSystems({ entry(FNE_222, 0x222U, { 0x13BU }) });
        homeLinks(node);
        deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RFSS_13B, 0x2001U));
        CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        REQUIRE(node.mobility.groupHomeRecords().size() == 1U);
        CHECK(node.mobility.groupHomeRecords()[0U].link == FNE_222);
    }
}

TEST_CASE("Unit call setups from an FNE are taken only for the system the link may speak for", "[p25][fne][roaming][identity][call][servingbind]")
{
    SECTION("calling home: the origin")
    {
        ServingNode node(0x911U);
        homeNode(node);
        homeLinks(node);
        registeredAt13B(node);

        // SU_911 at $13B calls SU_222; the setup toward the calling home names $13B as origin
        deliverUnitCall(node, FNE_222, unitSetup(CallRole::CALLING_HOME, RFSS_13B, SU_911, SU_222, 0x0201U));
        CHECK(lastUnitCall(node, FNE_222, NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(node.unitCalls.callCount() == 0U);

        deliverUnitCall(node, FNE_13B, unitSetup(CallRole::CALLING_HOME, RFSS_13B, SU_911, SU_222, 0x0202U));
        CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_RESULT) == 0U);
        CHECK(countSent(node, FNE_222, NET_SUBFUNC::ROAM_CALL_SETUP) == 1U);
        CHECK(node.unitCalls.callCount() == 1U);
    }

    SECTION("called home: the calling SU's home")
    {
        ServingNode node(0x911U);
        homeNode(node);
        homeLinks(node);
        registeredAt13B(node);

        // $222 claims to be the calling home of a $13B unit
        deliverUnitCall(node, FNE_222, unitSetup(CallRole::CALLED_HOME, RFSS_222, SU_13B, SU_911, 0x0301U));
        CHECK(lastUnitCall(node, FNE_222, NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_SETUP) == 0U);
        CHECK(node.unitCalls.callCount() == 0U);

        deliverUnitCall(node, FNE_222, unitSetup(CallRole::CALLED_HOME, RFSS_222, SU_222, SU_911, 0x0302U));
        CHECK(countSent(node, FNE_222, NET_SUBFUNC::ROAM_CALL_RESULT) == 1U);
        CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_SETUP) == 1U);
    }

    SECTION("called serving: the called SU's home")
    {
        // serving FNE $13B with a host; SU_911 registered through it with its home on FNE_911
        ServingNode node(0x13BU);
        REQUIRE(node.mobility.linkUp(HOST, true, false, WACN, 0x13BU, true));
        REQUIRE(node.mobility.linkUp(FNE_911, true, true, WACN, 0x911U, true));
        REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true));
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x3001U));
        REQUIRE(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = 0x3001U;
        rsp.suid = SU_911;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        deliver(node, FNE_911, rsp);
        P25RoamingService::ServingRecord rec;
        REQUIRE(node.mobility.servingRecord(SU_911, rec));
        node.sent.clear();

        deliverUnitCall(node, FNE_222, unitSetup(CallRole::CALLED_SERVING, RFSS_222, SU_222, SU_911, 0x0401U));
        CHECK(lastUnitCall(node, FNE_222, NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(countSent(node, HOST, NET_SUBFUNC::ROAM_CALL_SETUP) == 0U);

        deliverUnitCall(node, FNE_911, unitSetup(CallRole::CALLED_SERVING, RFSS_222, SU_222, SU_911, 0x0402U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_CALL_RESULT) == 0U);
        CHECK(countSent(node, HOST, NET_SUBFUNC::ROAM_CALL_SETUP) == 1U);
    }
}

TEST_CASE("A group call transit takes a setup toward the group home only for the serving system of the link", "[p25][fne][roaming][identity][grpcall][transit][servingbind]")
{
    // transit FNE of system $500 between the group home of SG ($911) and two neighbours ($13B, $222)
    ServingNode node(0x500U);
    REQUIRE(node.mobility.linkUp(FNE_911, true, true, WACN, 0x911U, true));
    REQUIRE(node.mobility.linkUp(FNE_13B, true, true, WACN, 0x13BU, true));
    REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true));

    deliverGroupCall(node, FNE_222, groupSetup(RFSS_13B, 0x5001U));
    CHECK(lastGroupCall(node, FNE_222, NET_SUBFUNC::ROAM_GRP_CALL_RESULT).result == GroupCallResult::VCE_SG_NOT_REG);
    CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 0U);

    deliverGroupCall(node, FNE_13B, groupSetup(RFSS_13B, 0x5002U));
    CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 0U);
    CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 1U);
}

TEST_CASE("p25RoamingPeerSystems loads the upstream flag and the behind list", "[p25][fne][roaming][config][servingbind]")
{
    P25RoamingConfig config;

    // an old configuration without either key: a downstream pin with nothing behind it
    REQUIRE(loadPeers("p25RoamingPeerSystems:\n  - peerId: 2002\n    netId: \"DEE00\"\n    sysId: \"222\"\n", config) == RoamingConfigLoad::OK);
    REQUIRE(config.peerSystems().size() == 1U);
    CHECK_FALSE(config.peerSystems()[0U].upstream);
    CHECK(config.peerSystems()[0U].behind.empty());
    REQUIRE(loadPeers("", config) == RoamingConfigLoad::OK);
    CHECK(config.peerSystems().empty());

    // valid: two systems behind the downstream peer, and an upstream connection
    REQUIRE(loadPeers(peerText({ "DEE00,13B", "DEE00,444" }), config) == RoamingConfigLoad::OK);
    REQUIRE(config.peerSystems().size() == 2U);
    CHECK_FALSE(config.peerSystems()[0U].upstream);
    REQUIRE(config.peerSystems()[0U].behind.size() == 2U);
    CHECK(config.peerSystems()[0U].behind[0U].sysId == 0x13BU);
    CHECK(config.peerSystems()[0U].behind[1U].sysId == 0x444U);
    CHECK(config.peerSystems()[1U].upstream);
    CHECK(config.peerSystems()[1U].peerId == 3001U);

    // an upstream entry does not pin a downstream peer of the same ID, but its system stays pinned
    uint32_t netId = 0U, sysId = 0U;
    CHECK_FALSE(config.peerPin(3001U, netId, sysId));
    CHECK(config.peerPin(2002U, netId, sysId));
    CHECK(config.systemPinned(WACN, 0x500U));

    // out of range: 21-bit WACN, 13-bit System ID, zero WACN, zero System ID
    CHECK(loadPeers(peerText({ "100000,13B" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "DEE00,1000" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "0,13B" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "DEE00,0" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "FFFFF,FFF" }), config) == RoamingConfigLoad::OK);

    // the protected range and this system's own identity are refused behind a link as everywhere else
    CHECK(loadPeers(peerText({ "BEE00,13B" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "BEEFF,13B" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "BEF00,13B" }), config) == RoamingConfigLoad::OK);
    CHECK(loadPeers(peerText({ "DEE00,911" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);

    // a system listed twice behind one link is refused; the link's own system is redundant and accepted
    CHECK(loadPeers(peerText({ "DEE00,13B", "DEE00,13B" }), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers(peerText({ "DEE00,13B", "DEE00,222" }), config) == RoamingConfigLoad::OK);

    // the upstream flag is true or false only
    CHECK(loadPeers(peerText({ "DEE00,13B" }, "yes"), config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    REQUIRE(loadPeers(peerText({ "DEE00,13B" }, "false"), config) == RoamingConfigLoad::OK);
    CHECK_FALSE(config.peerSystems()[1U].upstream);

    // malformed lists
    CHECK(loadPeers("p25RoamingPeerSystems:\n  - peerId: 2002\n    netId: \"DEE00\"\n    sysId: \"222\"\n    behind: \"13B\"\n", config) ==
        RoamingConfigLoad::INVALID_PEER_SYSTEMS);
    CHECK(loadPeers("p25RoamingPeerSystems:\n  - peerId: 2002\n    netId: \"DEE00\"\n    sysId: \"222\"\n    behind:\n      - \"13B\"\n", config) ==
        RoamingConfigLoad::INVALID_PEER_SYSTEMS);

    // a peer ID once per direction; twice in one direction is a duplicate
    const std::string twice = "p25RoamingPeerSystems:\n  - peerId: 3001\n    netId: \"DEE00\"\n    sysId: \"222\"\n"
        "  - peerId: 3001\n    netId: \"DEE00\"\n    sysId: \"500\"\n    upstream: ";
    CHECK(loadPeers(twice + "true\n", config) == RoamingConfigLoad::OK);
    CHECK(loadPeers(twice + "false\n", config) == RoamingConfigLoad::INVALID_PEER_SYSTEMS);

    // the direct setter applies the same validation
    REQUIRE(config.set(WACN, 0x911U, ROAM_DEFAULT_EXPIRES));
    P25RoamingPeerSystem pin = entry(FNE_222, 0x222U, { 0x13BU });
    CHECK(config.setPeerSystems({ pin }));
    pin.behind.push_back(RfssIdentity{ 0xBEE10U, 0x13BU, 0x00U });
    CHECK_FALSE(config.setPeerSystems({ pin }));
    REQUIRE(config.peerSystems().size() == 1U);
    CHECK(config.peerSystems()[0U].behind.size() == 1U);
}

TEST_CASE("A site host names only the RFSS it logged in as in the messages it originates", "[p25][fne][roaming][identity][rfssbind]")
{
    // serving FNE $13B; its site host logged in as RFSS $02 of $13B, the home of SU_911 on FNE_911
    const RfssIdentity own = { WACN, 0x13BU, 0x02U };
    const RfssIdentity otherSite = { WACN, 0x13BU, 0x01U };
    const RfssIdentity groupServing = { WACN, 0x13BU, 0x00U };
    ServingNode node(0x13BU);
    REQUIRE(node.mobility.linkUp(HOST, true, false, WACN, 0x13BU, true, ROAM_VERSION, false, false, own.rfssId));
    REQUIRE(node.mobility.linkUp(FNE_911, true, true, WACN, 0x911U, true));

    SECTION("unit Serving Registration: another site's RFSS or the group serving RFSS is disallowed, nothing is relayed")
    {
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, otherSite, 0x5001U));
        CHECK(lastSent(node, HOST, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, groupServing, 0x5002U));
        CHECK(lastSent(node, HOST, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 0U);
        CHECK(node.mobility.pendingCount() == 0U);
        P25RoamingService::ServingRecord rec;
        CHECK_FALSE(node.mobility.servingRecord(SU_911, rec));

        // positive control: its own RFSS is relayed toward the home unchanged
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, own, 0x5003U));
        REQUIRE(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
        CHECK(lastSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG).serving == own);
    }

    SECTION("unit Serving Deregistration: another site's RFSS is answered as not registered there, the roamer stays")
    {
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, own, 0x5101U));
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = 0x5101U;
        rsp.suid = SU_911;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        deliver(node, FNE_911, rsp);
        P25RoamingService::ServingRecord rec;
        REQUIRE(node.mobility.servingRecord(SU_911, rec));
        node.sent.clear();

        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_DEREG, otherSite, 0x5102U));
        CHECK(lastSent(node, HOST, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_DEREG) == 0U);
        REQUIRE(node.mobility.servingRecord(SU_911, rec));
        CHECK(rec.serving == own);

        // positive control
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_DEREG, own, 0x5103U));
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_DEREG) == 1U);
        CHECK_FALSE(node.mobility.servingRecord(SU_911, rec));
    }

    SECTION("unit call setup: another site's RFSS as origin (half of the call key) is unsupported, no call is created")
    {
        deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, own, 0x5201U));
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = 0x5201U;
        rsp.suid = SU_911;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        deliver(node, FNE_911, rsp);
        node.sent.clear();

        // without the binding this would fail later as calling SU not registered; the RFSS check answers first
        deliverUnitCall(node, HOST, unitSetup(CallRole::CALLING_SERVING, otherSite, SU_911, SU_222, 0x0501U));
        CHECK(lastUnitCall(node, HOST, NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_CALL_SETUP) == 0U);
        CHECK(node.unitCalls.callCount() == 0U);

        // positive control: its own RFSS sets the call up toward the calling home
        deliverUnitCall(node, HOST, unitSetup(CallRole::CALLING_SERVING, own, SU_911, SU_222, 0x0502U));
        CHECK(countSent(node, HOST, NET_SUBFUNC::ROAM_CALL_RESULT) == 1U);
        CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_CALL_SETUP) == 1U);
        CHECK(node.unitCalls.callCount() == 1U);
    }
}

TEST_CASE("A host logged in with the default RFSS ID is held to it as well", "[p25][fne][roaming][identity][rfssbind]")
{
    // linkUp() without an RFSS ID records RFSS $01, a host's configuration default
    ServingNode node(0x13BU);
    REQUIRE(node.mobility.linkUp(HOST, true, false, WACN, 0x13BU, true));
    REQUIRE(node.mobility.linkUp(FNE_911, true, true, WACN, 0x911U, true));

    deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, RfssIdentity{ WACN, 0x13BU, 0x02U }, 0x5301U));
    CHECK(lastSent(node, HOST, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
    deliver(node, HOST, request(NET_SUBFUNC::ROAM_SERVING_REG, RFSS_13B, 0x5302U));
    CHECK(countSent(node, FNE_911, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);
}

TEST_CASE("Another system's FNE speaks for every RFSS of its system and of the systems behind it", "[p25][fne][roaming][identity][rfssbind]")
{
    // home $911: $13B is a multi-RFSS system on FNE_13B; $222 relays $500 (behind) and logged in naming an RFSS ID
    //  of its own, which binds nothing on an FNE link
    ServingNode node(0x911U);
    homeNode(node);
    node.mobility.setPinnedSystems({ entry(FNE_222, 0x222U, { 0x500U }) });
    REQUIRE(node.mobility.linkUp(FNE_13B, true, true, WACN, 0x13BU, true));
    REQUIRE(node.mobility.linkUp(FNE_222, true, true, WACN, 0x222U, true, ROAM_VERSION, false, false, 0x07U));

    // the unit moves between RFSSs of $13B, every one accepted with the default configuration
    for (uint8_t rfssId : { 0x01U, 0x05U, 0xFEU }) {
        const RfssIdentity serving = { WACN, 0x13BU, rfssId };
        deliver(node, FNE_13B, request(NET_SUBFUNC::ROAM_SERVING_REG, serving, 0x5400U | rfssId));
        CHECK(lastSent(node, FNE_13B, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        P25RoamingService::HomeRecord rec;
        REQUIRE(node.mobility.homeRecord(SU_911, rec));
        CHECK(rec.serving == serving);
    }

    // its group serving function (RFSS ID 0) registers the group
    deliver(node, FNE_13B, request(NET_SUBFUNC::ROAM_GRP_SERVING_REG, RfssIdentity{ WACN, 0x13BU, 0x00U }, 0x5410U));
    CHECK(lastSent(node, FNE_13B, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::SUCCESS);

    // a unit call setup from the RFSS the unit is registered at is taken
    deliverUnitCall(node, FNE_13B, unitSetup(CallRole::CALLING_HOME, RfssIdentity{ WACN, 0x13BU, 0xFEU }, SU_911, SU_222, 0x0601U));
    CHECK(countSent(node, FNE_13B, NET_SUBFUNC::ROAM_CALL_RESULT) == 0U);
    CHECK(node.unitCalls.callCount() == 1U);

    // a transit FNE relays any RFSS of a system behind it, and of its own, whatever RFSS ID it logged in with
    deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RfssIdentity{ WACN, 0x500U, 0x09U }, 0x5420U));
    CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    deliver(node, FNE_222, request(NET_SUBFUNC::ROAM_SERVING_REG, RfssIdentity{ WACN, 0x222U, 0x03U }, 0x5421U));
    CHECK(lastSent(node, FNE_222, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
}
