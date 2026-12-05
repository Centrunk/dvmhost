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
#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingGroupCallService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "fne/network/PeerNetwork.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"

#include <map>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief One message a node's services asked the node to send.
     */
    struct BindingSent {
        P25RoamingLink link;                    //!< Destination link.
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: its mobility, group call and supplementary data services behind one fake host that records every
     *  send and answers group directory lookups from a table.
     */
    class BindingNode : public P25RoamingServiceHost, public P25RoamingGroupCallHost, public P25RoamingSuppDataHost {
    public:
        /**
         * @brief Initializes a node of $DEE00 and the given System ID.
         * @param sysId System ID.
         */
        explicit BindingNode(uint32_t sysId) : sent(), groups(), mobility(this), calls(&mobility, this, this), sd(&mobility, this, this)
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
            BindingSent s;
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
         * @brief Ignored.
         * @param peerId Home site peer ID.
         * @param unitId Home Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override { (void)peerId; (void)unitId; }
        /**
         * @brief Ignored.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Ignored.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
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
        /**
         * @brief No unit is affiliated at a host of this node.
         * @param peerId Host peer.
         * @param suid Unit.
         * @param own Flag indicating the unit is of this system.
         * @returns uint32_t Always 0.
         */
        uint32_t localGroupAffiliation(uint32_t peerId, const SUID& suid, bool own) override { (void)peerId; (void)suid; (void)own; return 0U; }
        /**
         * @brief No host of this node holds an affiliation to a group of this system.
         * @param groupId Group ID.
         * @returns std::vector<uint32_t> Always empty.
         */
        std::vector<uint32_t> localGroupPeers(uint32_t groupId) override { (void)groupId; return std::vector<uint32_t>(); }
        /**
         * @brief Ignored.
         * @param msg Emergency alarm.
         * @param hostPeers Host peers.
         */
        void groupEmergency(const SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override { (void)msg; (void)hostPeers; }

        std::vector<BindingSent> sent;          //!< Captured sends.
        std::map<uint32_t, GroupServiceProfile> groups;     //!< Groups homed at this node.
        P25RoamingService mobility;             //!< Mobility service.
        P25RoamingGroupCallService calls;       //!< Group call service.
        P25RoamingSuppDataService sd;           //!< Supplementary data service.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    const uint32_t WACN = 0xDEE00U;
    const P25RoamingLink HOST = { 101U, false };
    const P25RoamingLink FNE_H = { 2001U, false };
    const P25RoamingLink FNE_S = { 2002U, false };
    const P25RoamingLink FNE_D = { 2004U, false };
    const P25RoamingLink FNE_X = { 2005U, false };
    const P25RoamingLink UPSTREAM = { 3001U, true };

    const SGID SG = { WACN, 0x911U, 0x0FA1U };
    const SUID SU_911 = { WACN, 0x911U, 0x000501U };
    const RfssIdentity RFSS_911 = { WACN, 0x911U, 0x00U };
    const RfssIdentity SERVING_13B = { WACN, 0x13BU, 0x00U };
    const RfssIdentity SERVING_222 = { WACN, 0x222U, 0x01U };
    const RfssIdentity SITE_500 = { WACN, 0x500U, 0x01U };

    /**
     * @brief Encodes and delivers a mobility message to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     * @param nowMs Current time in milliseconds.
     */
    void deliver(BindingNode& node, const P25RoamingLink& from, const RoamingMessage& msg, uint64_t nowMs)
    {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.mobility.process(from, msg.subFunc, buffer, length, nowMs);
    }

    /**
     * @brief Encodes and delivers a group call message to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     * @param nowMs Current time in milliseconds.
     */
    void deliverCall(BindingNode& node, const P25RoamingLink& from, const GroupCallMessage& msg, uint64_t nowMs)
    {
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t length = P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.calls.process(from, msg.subFunc, buffer, length, nowMs);
    }

    /**
     * @brief Encodes and delivers a supplementary data request or response to a node.
     * @param node Receiving node.
     * @param from Ingress link.
     * @param msg Message.
     * @param nowMs Current time in milliseconds.
     */
    void deliverSd(BindingNode& node, const P25RoamingLink& from, const SuppDataMessage& msg, uint64_t nowMs)
    {
        uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
        const uint32_t length = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        node.sd.process(from, msg.subFunc, buffer, length, nowMs);
    }

    /**
     * @brief Counts captured sends of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns size_t Count.
     */
    size_t countSent(const BindingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        size_t count = 0U;
        for (const BindingSent& s : node.sent) {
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
     * @returns BindingSent Captured send.
     */
    BindingSent lastRaw(const BindingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        for (auto it = node.sent.rbegin(); it != node.sent.rend(); ++it) {
            if (it->link == link && it->subFunc == subFunc) {
                return *it;
            }
        }
        FAIL("no matching send");
        return BindingSent();
    }

    /**
     * @brief Decodes the last captured mobility send of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Decoded message.
     */
    RoamingMessage lastSent(const BindingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        const BindingSent s = lastRaw(node, link, subFunc);
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(s.subFunc, s.data.data(), (uint32_t)s.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Decodes the last captured group call send of a sub-function to a link.
     * @param node Sending node.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns GroupCallMessage Decoded message.
     */
    GroupCallMessage lastCall(const BindingNode& node, const P25RoamingLink& link, uint8_t subFunc)
    {
        const BindingSent s = lastRaw(node, link, subFunc);
        GroupCallMessage msg;
        REQUIRE(P25RoamingGroupCall::decode(s.subFunc, s.data.data(), (uint32_t)s.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Builds a group mobility request addressed to a serving RFSS.
     * @param subFunc Group request sub-function.
     * @param serving Serving RFSS.
     * @param txnId Transaction ID.
     * @param value Query type or qualifier.
     * @returns RoamingMessage Message.
     */
    RoamingMessage groupRequest(uint8_t subFunc, const RfssIdentity& serving, uint32_t txnId, uint8_t value)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.sgid = SG;
        msg.serving = serving;
        msg.queryType = value;
        msg.qualifier = value;
        return msg;
    }

    /**
     * @brief Answers SUCCESS, on the link it went out on, to the last group Serving Registration of SG a node sent there.
     * @param node Serving node.
     * @param link Link the registration went out on.
     * @param nowMs Current time in milliseconds.
     */
    void acceptRegistration(BindingNode& node, const P25RoamingLink& link, uint64_t nowMs)
    {
        const RoamingMessage reg = lastSent(node, link, NET_SUBFUNC::ROAM_GRP_SERVING_REG);
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP;
        rsp.txnId = reg.txnId;
        rsp.sgid = reg.sgid;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        deliver(node, link, rsp, nowMs);
    }

    /**
     * @brief Gets the group home link a serving node holds for SG (an invalid link when it holds no record).
     * @param node Serving node.
     * @returns P25RoamingLink Group home link.
     */
    P25RoamingLink homeLinkOf(const BindingNode& node)
    {
        P25RoamingService::GroupServingRecord rec;
        return node.mobility.groupRegistration(SG, rec) ? rec.homeLink : P25RoamingLink();
    }

    /**
     * @brief Gets the registration state of SG at a serving node, or 0xFF when it holds no record.
     * @param node Serving node.
     * @returns uint8_t GroupRegState::E value or 0xFF.
     */
    uint8_t stateOf(const BindingNode& node)
    {
        P25RoamingService::GroupServingRecord rec;
        return node.mobility.groupRegistration(SG, rec) ? rec.state : 0xFFU;
    }

    /**
     * @brief Builds a group call message of SG.
     * @param subFunc Group call sub-function.
     * @param segmentId Segment ID.
     * @param serving Serving RFSS at the far end of the segment.
     * @param origin Originating RFSS.
     * @returns GroupCallMessage Message.
     */
    GroupCallMessage groupCall(uint8_t subFunc, uint32_t segmentId, const RfssIdentity& serving, const RfssIdentity& origin)
    {
        GroupCallMessage msg;
        msg.subFunc = subFunc;
        msg.segmentId = segmentId;
        msg.callId = 0x00C0FFEEU;
        msg.sgid = SG;
        msg.serving = serving;
        msg.origin = origin;
        if (subFunc == NET_SUBFUNC::ROAM_GRP_PTT_REQUEST || subFunc == NET_SUBFUNC::ROAM_GRP_PTT_GRANT) {
            msg.talker = SU_911;
            msg.streamId = 0x13572468U;
        }
        return msg;
    }

    /**
     * @brief Builds a serving node of $DEE00.$13B that reaches the group home of SG through an upstream FNE of system
     *  $500 (a transit system) and also has a link to an unrelated FNE of system $222, with SG registered and the group
     *  home's answer accepted on the upstream link.
     * @param node Serving node.
     */
    void servingRegistered(BindingNode& node)
    {
        REQUIRE(node.mobility.linkUp(UPSTREAM, true, true, WACN, 0x500U, true));
        REQUIRE(node.mobility.linkUp(FNE_X, true, true, WACN, 0x222U, true));
        REQUIRE(node.mobility.linkUp(HOST, true, false, WACN, 0x13BU));
        REQUIRE(node.mobility.groupAffiliation(SG, HOST.peerId, 0x001234U, 0U));
        acceptRegistration(node, UPSTREAM, 0U);
        REQUIRE(stateOf(node) == GroupRegState::REGISTERED);
        node.sent.clear();
    }
} // namespace

TEST_CASE("Serving FNE takes the group home's requests only on the link the group home's answer was accepted on", "[p25][fne][roaming][group][binding]")
{
    BindingNode node(0x13BU);
    REQUIRE(node.mobility.linkUp(UPSTREAM, true, true, WACN, 0x500U, true));
    REQUIRE(node.mobility.linkUp(FNE_X, true, true, WACN, 0x222U, true));
    REQUIRE(node.mobility.groupAffiliation(SG, 101U, 0x001234U, 0U));
    REQUIRE(countSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);

    // before an answer is accepted the record names no group home link, and the group home's requests are not taken
    CHECK_FALSE(homeLinkOf(node).valid());
    deliver(node, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SERVING_13B, 0x0400U, RoamQueryType::NORMAL_HOME), 0U);
    CHECK(lastSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::MME_SG_UNKNOWN);

    // the answer is relayed by the transit system on the upstream link: that link is bound
    acceptRegistration(node, UPSTREAM, 0U);
    REQUIRE(stateOf(node) == GroupRegState::REGISTERED);
    CHECK(homeLinkOf(node) == UPSTREAM);
    node.sent.clear();

    SECTION("Home Query")
    {
        // a Forced query from another link would be a registration trigger; it is answered as for an unknown group
        deliver(node, FNE_X, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SERVING_13B, 0x0401U, RoamQueryType::FORCED), 1000U);
        const RoamingMessage refused = lastSent(node, FNE_X, NET_SUBFUNC::ROAM_GRP_QUERY_RSP);
        CHECK(refused.result == RoamResult::MME_SG_UNKNOWN);
        CHECK(refused.txnId == 0x0401U);
        CHECK(countSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);
        CHECK(countSent(node, FNE_X, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);

        deliver(node, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SERVING_13B, 0x0402U, RoamQueryType::NORMAL_HOME), 1000U);
        CHECK(lastSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("Home Deregistration")
    {
        deliver(node, FNE_X, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SERVING_13B, 0x0501U, RoamQualifier::NON_ROAMED), 1000U);
        CHECK(lastSent(node, FNE_X, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::MME_SG_UNKNOWN);
        CHECK(stateOf(node) == GroupRegState::REGISTERED);

        deliver(node, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SERVING_13B, 0x0502U, RoamQualifier::NON_ROAMED), 1000U);
        CHECK(lastSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK(stateOf(node) == GroupRegState::HOME_DEREGISTERED);
    }

    SECTION("the binding follows a registration accepted over another link")
    {
        // a neighbour FNE of the group home's system now routes toward it; the refresh goes there
        REQUIRE(node.mobility.linkUp(FNE_D, true, true, WACN, 0x911U, true));
        P25RoamingService::GroupServingRecord rec;
        REQUIRE(node.mobility.groupRegistration(SG, rec));
        node.mobility.clock(rec.refreshAtMs);
        REQUIRE(countSent(node, FNE_D, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);

        // until the new answer is accepted the old link stays bound
        deliver(node, FNE_D, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SERVING_13B, 0x0601U, RoamQueryType::NORMAL_HOME), rec.refreshAtMs);
        CHECK(lastSent(node, FNE_D, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::MME_SG_UNKNOWN);
        CHECK(homeLinkOf(node) == UPSTREAM);

        acceptRegistration(node, FNE_D, rec.refreshAtMs);
        CHECK(homeLinkOf(node) == FNE_D);

        deliver(node, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SERVING_13B, 0x0602U, RoamQualifier::ROAMED), rec.refreshAtMs);
        CHECK(lastSent(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::MME_SG_UNKNOWN);
        CHECK(stateOf(node) == GroupRegState::REGISTERED);

        deliver(node, FNE_D, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SERVING_13B, 0x0603U, RoamQualifier::ROAMED), rec.refreshAtMs);
        CHECK(lastSent(node, FNE_D, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK(stateOf(node) == GroupRegState::HOME_DEREGISTERED);
    }
}

TEST_CASE("Serving FNE takes a group call invitation only on the link the group home's answer was accepted on", "[p25][fne][roaming][grpcall][binding]")
{
    BindingNode node(0x13BU);
    servingRegistered(node);

    deliverCall(node, FNE_X, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, 0x1001U, SERVING_13B, RFSS_911), 1000U);
    const GroupCallMessage refused = lastCall(node, FNE_X, NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
    CHECK(refused.result == GroupCallResult::VCE_SG_UNKNOWN);
    CHECK(refused.segmentId == 0x1001U);

    deliverCall(node, UPSTREAM, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, 0x1002U, SERVING_13B, RFSS_911), 1000U);
    const GroupCallMessage accepted = lastCall(node, UPSTREAM, NET_SUBFUNC::ROAM_GRP_CALL_RESULT);
    CHECK(accepted.result == GroupCallResult::SUCCESS);
    CHECK(accepted.segmentId == 0x1002U);
}

TEST_CASE("Serving FNE delivers group supplementary data only from the link the group home's interest answer was accepted on", "[p25][fne][roaming][sd][binding]")
{
    BindingNode node(0x13BU);
    servingRegistered(node);

    // the registered group with a member triggers the Group SD interest registration toward the group home
    node.sd.clock(1000U);
    const BindingSent regRaw = lastRaw(node, UPSTREAM, NET_SUBFUNC::ROAM_SD_INTEREST_REG);
    SuppDataInterestMessage reg;
    REQUIRE(P25RoamingSuppData::decodeInterest(regRaw.subFunc, regRaw.data.data(), (uint32_t)regRaw.data.size(), reg) == RoamDecode::OK);

    SuppDataInterestMessage rsp;
    rsp.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP;
    rsp.txnId = reg.txnId;
    rsp.sgid = SG;
    rsp.serving = SERVING_13B;
    rsp.result = SuppDataInterestResult::SUCCESS;
    rsp.expires = ROAM_DEFAULT_EXPIRES;
    uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
    const uint32_t len = P25RoamingSuppData::encodeInterest(rsp, buffer, sizeof(buffer));
    REQUIRE(len > 0U);
    node.sd.process(UPSTREAM, rsp.subFunc, buffer, len, 1000U);
    node.sent.clear();

    SuppDataMessage req;
    req.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
    req.txnId = 0x0051U;
    req.tagSeq = 7U;
    req.tagRfss = RFSS_911;
    req.source = SU_911;
    req.groupDest = true;
    req.destGroup = SG;
    req.function = SuppDataFunction::EMERG_ALARM;
    req.targetRole = SuppDataRole::CALLED_SERVING;
    req.serving = SERVING_13B;

    deliverSd(node, FNE_X, req, 2000U);
    const BindingSent refusedRaw = lastRaw(node, FNE_X, NET_SUBFUNC::ROAM_SD_RSP);
    SuppDataMessage refused;
    REQUIRE(P25RoamingSuppData::decode(refusedRaw.subFunc, refusedRaw.data.data(), (uint32_t)refusedRaw.data.size(), refused) == RoamDecode::OK);
    CHECK(refused.result == SuppDataResult::SDE_GROUP_UNKNOWN);
    CHECK(countSent(node, HOST, NET_SUBFUNC::ROAM_SD_REQ) == 0U);

    // the group home $911 is configured behind the upstream link (system.p25RoamingPeerSystems behind)
    P25RoamingPeerSystem relay;
    relay.peerId = UPSTREAM.peerId;
    relay.netId = WACN;
    relay.sysId = 0x500U;
    relay.upstream = true;
    relay.behind = { RfssIdentity{ WACN, 0x911U, 0x00U } };
    node.mobility.setPinnedSystems({ relay });

    req.txnId = 0x0052U;
    req.tagSeq = 8U;
    deliverSd(node, UPSTREAM, req, 2000U);
    CHECK(countSent(node, UPSTREAM, NET_SUBFUNC::ROAM_SD_RSP) == 0U);
    CHECK(countSent(node, HOST, NET_SUBFUNC::ROAM_SD_REQ) == 1U);
}

TEST_CASE("Transit FNE relays a group call answer only from the side the request was relayed to", "[p25][fne][roaming][grpcall][transit][binding]")
{
    // transit FNE of system $500 between the group home ($911, on FNE_H) and a serving FNE ($13B, on FNE_S)
    BindingNode node(0x500U);
    REQUIRE(node.mobility.linkUp(FNE_H, true, true, WACN, 0x911U, true));
    REQUIRE(node.mobility.linkUp(FNE_S, true, true, WACN, 0x13BU, true));

    SECTION("a setup from the serving side is answered from the group home side")
    {
        deliverCall(node, FNE_S, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, 0x3001U, SERVING_13B, SERVING_13B), 1000U);
        REQUIRE(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 1U);

        deliverCall(node, FNE_S, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, 0x3001U, SERVING_13B, SERVING_13B), 1000U);
        CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 0U);

        deliverCall(node, FNE_H, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, 0x3001U, SERVING_13B, SERVING_13B), 1000U);
        CHECK(countSent(node, FNE_S, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 1U);

        // the floor request goes toward the group home, and only the group home grants it
        deliverCall(node, FNE_S, groupCall(NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, 0x3001U, SERVING_13B, SERVING_13B), 1100U);
        CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST) == 1U);
        deliverCall(node, FNE_S, groupCall(NET_SUBFUNC::ROAM_GRP_PTT_GRANT, 0x3001U, SERVING_13B, SERVING_13B), 1100U);
        CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
        deliverCall(node, FNE_H, groupCall(NET_SUBFUNC::ROAM_GRP_PTT_GRANT, 0x3001U, SERVING_13B, SERVING_13B), 1100U);
        CHECK(countSent(node, FNE_S, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 1U);
    }

    SECTION("an invitation from the group home is answered from the serving side")
    {
        // the serving FNE's group registration relayed here and accepted by the group home
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
        reg.txnId = 0x0700U;
        reg.sgid = SG;
        reg.serving = SERVING_13B;
        deliver(node, FNE_S, reg, 0U);
        REQUIRE(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP;
        rsp.txnId = 0x0700U;
        rsp.sgid = SG;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        deliver(node, FNE_H, rsp, 0U);
        REQUIRE(countSent(node, FNE_S, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP) == 1U);

        deliverCall(node, FNE_H, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_SETUP, 0x5001U, SERVING_13B, RFSS_911), 1000U);
        REQUIRE(countSent(node, FNE_S, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 1U);

        deliverCall(node, FNE_H, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, 0x5001U, SERVING_13B, RFSS_911), 1000U);
        CHECK(countSent(node, FNE_S, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 0U);

        deliverCall(node, FNE_S, groupCall(NET_SUBFUNC::ROAM_GRP_CALL_RESULT, 0x5001U, SERVING_13B, RFSS_911), 1000U);
        CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 1U);
    }
}

TEST_CASE("A host link claims only this system while a relaying FNE may name another serving system", "[p25][fne][roaming][identity][binding]")
{
    // FNE of system $500 with a site host, the home of SU_911 on FNE_H and a neighbour of system $13B on FNE_S
    BindingNode node(0x500U);
    REQUIRE(node.mobility.linkUp(HOST, true, false, WACN, 0x500U));
    REQUIRE(node.mobility.linkUp(FNE_H, true, true, WACN, 0x911U));
    REQUIRE(node.mobility.linkUp(FNE_S, true, true, WACN, 0x13BU));

    // system $222 is configured behind FNE_S (system.p25RoamingPeerSystems behind)
    P25RoamingPeerSystem relay;
    relay.peerId = FNE_S.peerId;
    relay.netId = WACN;
    relay.sysId = 0x13BU;
    relay.behind = { SERVING_222 };
    node.mobility.setPinnedSystems({ relay });

    RoamingMessage msg;
    msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
    msg.suid = SU_911;
    msg.presence = RoamPresence::CONFIRMED;

    // a site host is an RFSS of this system: naming another system as the serving RFSS is dropped for every unit
    //  mobility request it may send
    msg.txnId = 0x0801U;
    msg.serving = SERVING_222;
    deliver(node, HOST, msg, 0U);
    RoamingMessage dereg = msg;
    dereg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
    dereg.txnId = 0x0802U;
    deliver(node, HOST, dereg, 0U);
    CHECK(node.sent.empty());

    // the same host naming an RFSS of this system is relayed toward the home
    msg.txnId = 0x0803U;
    msg.serving = SITE_500;
    deliver(node, HOST, msg, 0U);
    CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_SERVING_REG) == 1U);

    // An FNE relays registrations of systems behind it, so a registration from FNE_S naming $222 as the serving RFSS
    //  is transit and is still relayed. The hop count proves nothing about who originated it (every FNE sets it, a
    //  relay only lowers it by one), so a relayed registration carrying the initial hop count is relayed the same way.
    msg.txnId = 0x0804U;
    msg.serving = SERVING_222;
    msg.hopCount = ROAM_DEFAULT_HOP_COUNT - 1U;
    deliver(node, FNE_S, msg, 0U);
    msg.txnId = 0x0805U;
    msg.hopCount = ROAM_DEFAULT_HOP_COUNT;
    deliver(node, FNE_S, msg, 0U);
    CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_SERVING_REG) == 3U);

    // an FNE link naming this system as the serving RFSS is a loop or a forgery
    msg.txnId = 0x0806U;
    msg.serving = SITE_500;
    deliver(node, FNE_S, msg, 0U);
    CHECK(countSent(node, FNE_H, NET_SUBFUNC::ROAM_SERVING_REG) == 3U);
}

TEST_CASE("An upstream link the mobility service refused carries no P25 roaming content in either direction", "[p25][fne][roaming][upstream][binding]")
{
    // a downstream FNE holds $911; the upstream master then claims the same system and is refused
    BindingNode node(0x13BU);
    REQUIRE(node.mobility.linkUp(FNE_H, true, true, WACN, 0x911U, true));
    CHECK_FALSE(node.mobility.linkUp(UPSTREAM, true, true, WACN, 0x911U, true));
    CHECK_FALSE(node.mobility.isLinkCapable(UPSTREAM));
    uint32_t netId = 0U, sysId = 0U;
    CHECK_FALSE(node.mobility.foreignSystem(UPSTREAM, netId, sysId));

    // inbound: a ROAMING message from the refused link is dropped
    RoamingMessage query = groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SERVING_13B, 0x0901U, RoamQueryType::NORMAL_HOME);
    deliver(node, UPSTREAM, query, 0U);
    CHECK(node.sent.empty());

    // outbound: the PeerNetwork still holds P25 roaming as negotiated with its master
    network::PeerNetwork upstream("127.0.0.1", 62041U, 0U, 888888U,
        "test-password", true, false, true, true, true, true, true, true,
        true, true, false, false);
    FNETestHooks::setUpstreamP25Roaming(upstream, true, true);
    auto accepts = [&](network::P25_ROAMING_CONTENT::ENUM content) {
        return FNETestHooks::upstreamAcceptsP25Roaming(upstream, content);
    };

    // before: without the mobility service's decision the negotiated state alone lets every roaming content up
    CHECK(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));

    // after: the refused link carries no party named by home identity, no ROAMING message and no SUID announcement;
    //  the protocol byte of a unit registration announcement, which any current master reads, still goes up
    upstream.setP25RoamingAdmissionCallback([&node]() { return node.mobility.isLinkCapable(UPSTREAM); });
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));
    CHECK(accepts(network::P25_ROAMING_CONTENT::PROTOCOL_TAG));
    CHECK(accepts(network::P25_ROAMING_CONTENT::NONE));

    // the holder goes away and the upstream link logs in again: accepted, the content flows
    node.mobility.linkDown(FNE_H);
    node.mobility.linkDown(UPSTREAM);
    REQUIRE(node.mobility.linkUp(UPSTREAM, true, true, WACN, 0x911U, true));
    CHECK(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));

    // and stops again once the link is down at the mobility service
    node.mobility.linkDown(UPSTREAM);
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::HOME_IDENTITY));
    CHECK_FALSE(accepts(network::P25_ROAMING_CONTENT::NEGOTIATED));
}
