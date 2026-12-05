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

#include "fne/network/P25RoamingService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/RTPFNEHeader.h"

#include <algorithm>
#include <map>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief One message a P25RoamingService asked its host to send.
     */
    struct GroupSent {
        P25RoamingLink link;                       //!< Destination link.
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Records the sends of a P25RoamingService and answers group directory lookups from a table.
     */
    class GroupFakeHost : public P25RoamingServiceHost {
    public:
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
            GroupSent s;
            s.link = link;
            s.subFunc = subFunc;
            s.data.assign(data, data + length);
            sent.push_back(s);
            return true;
        }
        /**
         * @brief No unit is authorized (unit mobility is not exercised here).
         * @param unitId Home Unit ID.
         * @returns bool Always false.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { (void)unitId; return false; }
        /**
         * @brief No unit is registered locally.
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

        std::vector<GroupSent> sent;
        std::map<uint32_t, GroupServiceProfile> groups;
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    const P25RoamingLink HOST_LINK = { 1001U, false };
    const P25RoamingLink FNE_A = { 2001U, false };
    const P25RoamingLink FNE_B = { 2002U, false };
    const P25RoamingLink UPSTREAM = { 3001U, true };

    const SGID SG = { 0xDEE00U, 0x911U, 0x0FA1U };
    const SGID SG_AGROUP = { 0xDEE00U, 0x911U, 0x0FA2U };
    const SGID SG_NOT_HOMED = { 0xDEE00U, 0x911U, 0x0FA3U };
    const RfssIdentity SERVING_13B = { 0xDEE00U, 0x13BU, 0x00U };
    const RfssIdentity SERVING_222 = { 0xDEE00U, 0x222U, 0x00U };

    /**
     * @brief Encodes a message (REQUIREs success).
     * @param msg Message.
     * @returns std::vector<uint8_t> Encoded bytes.
     */
    std::vector<uint8_t> encode(const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_ANY_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        return std::vector<uint8_t>(buffer, buffer + length);
    }

    /**
     * @brief Encodes and delivers a message to a service.
     * @param service Roaming service.
     * @param from Ingress link.
     * @param msg Message.
     * @param nowMs Current time in milliseconds.
     */
    void deliver(P25RoamingService& service, const P25RoamingLink& from, const RoamingMessage& msg, uint64_t nowMs)
    {
        const std::vector<uint8_t> bytes = encode(msg);
        service.process(from, msg.subFunc, bytes.data(), (uint32_t)bytes.size(), nowMs);
    }

    /**
     * @brief Counts captured sends of a sub-function to a link.
     * @param host Fake host.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns size_t Count.
     */
    size_t countSent(const GroupFakeHost& host, const P25RoamingLink& link, uint8_t subFunc)
    {
        size_t count = 0U;
        for (const GroupSent& s : host.sent) {
            if (s.link == link && s.subFunc == subFunc) {
                ++count;
            }
        }
        return count;
    }

    /**
     * @brief Finds and decodes the last captured send of a sub-function to a link (REQUIREs it exists).
     * @param host Fake host.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Decoded message.
     */
    RoamingMessage lastSent(const GroupFakeHost& host, const P25RoamingLink& link, uint8_t subFunc)
    {
        for (auto it = host.sent.rbegin(); it != host.sent.rend(); ++it) {
            if (it->link == link && it->subFunc == subFunc) {
                RoamingMessage msg;
                REQUIRE(P25Roaming::decode(it->subFunc, it->data.data(), (uint32_t)it->data.size(), msg) == RoamDecode::OK);
                return msg;
            }
        }
        FAIL("no matching send");
        return RoamingMessage();
    }

    /**
     * @brief Delivers, in capture order, every send a fake host made on one link to another service, removing them from
     *  the capture.
     * @param from Fake host whose captured sends are delivered.
     * @param egress Link the sends were made on.
     * @param to Receiving service.
     * @param ingress Link on which the receiving service sees them arrive.
     * @param nowMs Current time in milliseconds.
     * @returns size_t Number of messages delivered.
     */
    size_t pump(GroupFakeHost& from, const P25RoamingLink& egress, P25RoamingService& to, const P25RoamingLink& ingress, uint64_t nowMs)
    {
        std::vector<GroupSent> moving;
        for (auto it = from.sent.begin(); it != from.sent.end();) {
            if (it->link == egress) {
                moving.push_back(*it);
                it = from.sent.erase(it);
            }
            else {
                ++it;
            }
        }

        for (const GroupSent& s : moving) {
            to.process(ingress, s.subFunc, s.data.data(), (uint32_t)s.data.size(), nowMs);
        }
        return moving.size();
    }

    /**
     * @brief Builds a group request.
     * @param subFunc Group request sub-function.
     * @param sgid Group.
     * @param serving Serving RFSS.
     * @param txnId Transaction ID.
     * @param value Query type or qualifier.
     * @returns RoamingMessage Message.
     */
    RoamingMessage groupRequest(uint8_t subFunc, const SGID& sgid, const RfssIdentity& serving, uint32_t txnId, uint8_t value = 0U)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.sgid = sgid;
        msg.serving = serving;
        msg.queryType = value;
        msg.qualifier = value;
        return msg;
    }

    /**
     * @brief Gets the registration state of a group at a serving FNE, or 0xFF when it holds no record.
     * @param service Serving FNE.
     * @param sgid Group.
     * @returns uint8_t GroupRegState::E value or 0xFF.
     */
    uint8_t stateOf(const P25RoamingService& service, const SGID& sgid)
    {
        P25RoamingService::GroupServingRecord rec;
        return service.groupRegistration(sgid, rec) ? rec.state : 0xFFU;
    }

    /**
     * @brief Secure-only group service profile (g-sec present and 2).
     * @returns GroupServiceProfile Profile.
     */
    GroupServiceProfile secureProfile()
    {
        GroupServiceProfile profile;
        profile.present = ROAM_GSP_SEC;
        profile.security = ROAM_GSP_SEC_SECURE;
        return profile;
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Group home FNE of $DEE00.$911 and serving FNE of $DEE00.$13B joined by one link: the serving FNE reaches
     *  the group home on its UPSTREAM link, the group home sees the serving FNE on FNE_A.
     */
    struct GroupPair {
        GroupFakeHost homeHost;                 //!< Group home host.
        GroupFakeHost servingHost;              //!< Serving host.
        P25RoamingService home;                    //!< Group home FNE.
        P25RoamingService serving;                 //!< Serving FNE.

        /**
         * @brief Initializes the pair with SG homed (secure only) and $13B allowed to register SG and SG_AGROUP.
         */
        GroupPair() : homeHost(), servingHost(), home(&homeHost), serving(&servingHost)
        {
            home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
            serving.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
            homeHost.groups[SG.groupId] = secureProfile();
            homeHost.groups[SG_AGROUP.groupId] = GroupServiceProfile();

            P25RoamingGroupSystem allowed;
            allowed.netId = 0xDEE00U;
            allowed.sysId = 0x13BU;
            allowed.talkgroups = { SG.groupId, SG_AGROUP.groupId, SG_NOT_HOMED.groupId };
            home.setGroupSystems({ allowed });

            home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
            serving.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U);
        }

        /**
         * @brief Delivers the serving FNE's sends to the group home.
         * @param nowMs Current time in milliseconds.
         * @returns size_t Number delivered.
         */
        size_t toHome(uint64_t nowMs) { return pump(servingHost, UPSTREAM, home, FNE_A, nowMs); }
        /**
         * @brief Delivers the group home's sends to the serving FNE.
         * @param nowMs Current time in milliseconds.
         * @returns size_t Number delivered.
         */
        size_t toServing(uint64_t nowMs) { return pump(homeHost, FNE_A, serving, UPSTREAM, nowMs); }
    };
} // namespace

TEST_CASE("Group home answers a group Serving Registration with the known-answer profile bytes", "[p25][fne][roaming][group][home]")
{
    GroupPair pair;

    // GRP_SERVING_REG $DEE00.$911.$0FA1 from $DEE00.$13B RFSS 0, txnId $12345678
    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U };
    // SUCCESS, expires 18000 s, presence $0100 (g-sec only), g-sec 2; every absent attribute zero on the wire
    const std::vector<uint8_t> rsp = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x00U, 0x00U, 0x00U, 0x46U, 0x50U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U };

    pair.home.process(FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_REG, reg.data(), (uint32_t)reg.size(), 1000U);
    REQUIRE(pair.homeHost.sent.size() == 1U);
    CHECK(pair.homeHost.sent[0U].link == FNE_A);
    CHECK(pair.homeHost.sent[0U].subFunc == NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP);
    CHECK(pair.homeHost.sent[0U].data == rsp);

    const std::vector<P25RoamingService::GroupHomeRecord> links = pair.home.groupServingLinks(SG);
    REQUIRE(links.size() == 1U);
    CHECK(links[0U].serving == SERVING_13B);
    CHECK(links[0U].link == FNE_A);
    CHECK(links[0U].expiresAtMs == 1000U + 18000000U);
    CHECK(pair.home.groupServingLinks(SG_AGROUP).empty());

    // a group request from a host link is never processed
    pair.homeHost.sent.clear();
    pair.home.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x911U);
    pair.home.process(HOST_LINK, NET_SUBFUNC::ROAM_GRP_SERVING_REG, reg.data(), (uint32_t)reg.size(), 1000U);
    CHECK(pair.homeHost.sent.empty());
}

TEST_CASE("Serving FNE registers a group on first affiliation and stores the returned profile", "[p25][fne][roaming][group][serving]")
{
    GroupPair pair;

    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    REQUIRE(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    const RoamingMessage reg = lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    CHECK(reg.sgid == SG);
    CHECK(reg.serving == SERVING_13B);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERING);

    REQUIRE(pair.toHome(0U) == 1U);
    REQUIRE(pair.toServing(0U) == 1U);

    P25RoamingService::GroupServingRecord rec;
    REQUIRE(pair.serving.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::REGISTERED);
    CHECK(rec.link == UPSTREAM);
    CHECK(rec.profile.has(ROAM_GSP_SEC));
    CHECK(rec.profile.security == ROAM_GSP_SEC_SECURE);
    CHECK_FALSE(rec.profile.has(ROAM_GSP_ACCESS));
    CHECK(rec.profile.access == 1U);                                                    // absent: default
    CHECK(rec.expiresAtMs == 18000000U);
    CHECK(rec.refreshAtMs == 14400000U);

    // a group of this system itself, or an invalid one, is never registered
    CHECK_FALSE(pair.serving.groupAffiliation(SGID{ 0xDEE00U, 0x13BU, 0x0FA1U }, 101U, 0x001235U, 0U));
    CHECK_FALSE(pair.serving.groupAffiliation(SGID{ 0xDEE00U, 0x911U, 0x0000U }, 101U, 0x001235U, 0U));
    CHECK(pair.servingHost.sent.empty());
}

TEST_CASE("Group home answers MME_SG_REG_DISALLOWED to a serving system not allowed for the group", "[p25][fne][roaming][group][home]")
{
    GroupPair pair;
    pair.home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);

    // $222 is not configured at all
    deliver(pair.home, FNE_B, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_REG, SG, SERVING_222, 0x0101U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_B, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_REG_DISALLOWED);

    // $222 configured, but for another talkgroup only
    P25RoamingGroupSystem other;
    other.netId = 0xDEE00U;
    other.sysId = 0x222U;
    other.talkgroups = { 0x0FA9U };
    pair.home.setGroupSystems({ other });
    deliver(pair.home, FNE_B, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_REG, SG, SERVING_222, 0x0102U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_B, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_REG_DISALLOWED);
    CHECK(pair.home.groupHomeRecords().empty());

    // the serving side stops until a new trigger
    pair.homeHost.sent.clear();
    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    pair.toServing(0U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::DISALLOWED);

    CHECK(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 1000U));                  // same unit again: no trigger
    pair.serving.clock(60000U);
    CHECK(pair.servingHost.sent.empty());

    CHECK(pair.serving.groupAffiliation(SG, 102U, 0x001236U, 2000U));                  // a new affiliation is a new trigger
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERING);
}

TEST_CASE("Group home answers MME_SG_UNKNOWN for a group it does not home and the serving FNE stops trying", "[p25][fne][roaming][group][home]")
{
    GroupPair pair;

    REQUIRE(pair.serving.groupAffiliation(SG_NOT_HOMED, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_UNKNOWN);
    pair.toServing(0U);
    CHECK(stateOf(pair.serving, SG_NOT_HOMED) == GroupRegState::UNKNOWN);
    CHECK(pair.home.groupHomeRecords().empty());

    // neither a new affiliation nor time brings another attempt while interest lasts
    CHECK(pair.serving.groupAffiliation(SG_NOT_HOMED, 102U, 0x001236U, 1000U));
    pair.serving.clock(100000U);
    CHECK(pair.servingHost.sent.empty());

    // an inactive group (the directory answers a profile that is not valid) is not homed either
    GroupServiceProfile bad;
    bad.present = ROAM_GSP_AGROUP;
    pair.homeHost.groups[0x0FA4U] = bad;
    deliver(pair.home, FNE_A, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_REG, SGID{ 0xDEE00U, 0x911U, 0x0FA4U }, SERVING_13B, 0x0201U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_REG_RSP).result == RoamResult::MME_SG_UNKNOWN);
}

TEST_CASE("Serving FNE counts affiliations across peers and deregisters on the last one", "[p25][fne][roaming][group][serving]")
{
    GroupPair pair;

    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    REQUIRE(pair.serving.groupAffiliation(SG, 102U, 0x001234U, 0U));                   // same Unit ID at another peer
    REQUIRE(pair.serving.groupAffiliation(SG, 102U, 0x001234U, 0U));                   // duplicate
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);

    P25RoamingService::GroupServingRecord rec;
    REQUIRE(pair.serving.groupRegistration(SG, rec));
    CHECK(rec.members.size() == 2U);

    CHECK(pair.serving.groupDeaffiliation(SG, 101U, 0x001234U, 1000U));
    CHECK_FALSE(pair.serving.groupDeaffiliation(SG, 101U, 0x001234U, 1000U));          // not held
    CHECK(pair.servingHost.sent.empty());
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);

    // the unit at peer 102 moves to another group: SG has no interest left
    REQUIRE(pair.serving.groupAffiliation(SG_AGROUP, 102U, 0x001234U, 2000U));
    CHECK(stateOf(pair.serving, SG) == 0xFFU);
    REQUIRE(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
    const RoamingMessage dereg = lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG);
    CHECK(dereg.sgid == SG);
    CHECK(dereg.serving == SERVING_13B);

    pair.toHome(2000U);
    CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::SUCCESS);
    CHECK(pair.home.groupServingLinks(SG).empty());
    CHECK(pair.home.groupServingLinks(SG_AGROUP).size() == 1U);

    // the site going away removes its affiliations
    pair.toServing(2000U);
    REQUIRE(stateOf(pair.serving, SG_AGROUP) == GroupRegState::REGISTERED);
    P25RoamingLink site102 = { 102U, false };
    pair.serving.linkDown(site102);
    CHECK(stateOf(pair.serving, SG_AGROUP) == 0xFFU);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
}

TEST_CASE("Serving FNE refreshes a group registration before expiry and the group home expires it otherwise", "[p25][fne][roaming][group][timers]")
{
    GroupPair pair;

    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    pair.toServing(0U);

    pair.serving.clock(14399999U);
    CHECK(pair.servingHost.sent.empty());
    pair.serving.clock(14400000U);
    REQUIRE(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);                     // in force while refreshing
    pair.toHome(14400000U);
    pair.toServing(14400000U);

    P25RoamingService::GroupServingRecord rec;
    REQUIRE(pair.serving.groupRegistration(SG, rec));
    CHECK(rec.expiresAtMs == 14400000U + 18000000U);
    REQUIRE(pair.home.groupHomeRecords().size() == 1U);
    CHECK(pair.home.groupHomeRecords()[0U].expiresAtMs == 14400000U + 18000000U);

    // without a further refresh the group home drops the serving RFSS at expires
    pair.home.clock(14400000U + 17999999U);
    CHECK(pair.home.groupHomeRecords().size() == 1U);
    pair.home.clock(14400000U + 18000000U);
    CHECK(pair.home.groupHomeRecords().empty());
}

TEST_CASE("Group home answers a group Serving Deregistration from an RFSS that holds no registration", "[p25][fne][roaming][group][home]")
{
    GroupPair pair;
    pair.home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);

    deliver(pair.home, FNE_A, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, SG, SERVING_13B, 0x0301U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);

    // registered behind FNE_A: the same identity arriving on another link is not trusted
    deliver(pair.home, FNE_A, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_REG, SG, SERVING_13B, 0x0302U), 0U);
    REQUIRE(pair.home.groupHomeRecords().size() == 1U);
    deliver(pair.home, FNE_B, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, SG, SERVING_13B, 0x0303U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_B, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
    CHECK(pair.home.groupHomeRecords().size() == 1U);

    deliver(pair.home, FNE_A, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_DEREG, SG, SERVING_13B, 0x0304U), 0U);
    CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG_RSP).result == RoamResult::SUCCESS);
    CHECK(pair.home.groupHomeRecords().empty());
}

TEST_CASE("Group Home Query variants are answered from the serving FNE's affiliations", "[p25][fne][roaming][group][query]")
{
    GroupPair pair;
    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    pair.toServing(0U);

    SECTION("Normal and Confirmed queries answer SUCCESS while interest lasts")
    {
        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0400U, RoamQueryType::NORMAL_HOME), 1000U);
        const RoamingMessage rsp = lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.txnId == 0x0400U);
        CHECK(rsp.sgid == SG);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);

        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0402U, RoamQueryType::CONFIRMED), 2000U);
        CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::SUCCESS);
    }

    SECTION("a Forced query answers SUCCESS and re-registers")
    {
        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0400U, RoamQueryType::FORCED), 1000U);
        CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::SUCCESS);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
        pair.toHome(1000U);
        pair.toServing(1000U);
        P25RoamingService::GroupServingRecord rec;
        REQUIRE(pair.serving.groupRegistration(SG, rec));
        CHECK(rec.state == GroupRegState::REGISTERED);
        CHECK(rec.expiresAtMs == 1000U + 18000000U);
    }

    SECTION("a serving FNE without interest answers MME_SG_UNKNOWN")
    {
        // the Serving Deregistration is lost on the way
        REQUIRE(pair.serving.groupDeaffiliation(SG, 101U, 0x001234U, 1000U));
        pair.servingHost.sent.clear();

        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0400U, RoamQueryType::NORMAL_HOME), 2000U);
        CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::MME_SG_UNKNOWN);
    }

    SECTION("a Serving query never applies to a group")
    {
        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0401U, RoamQueryType::SERVING), 1000U);
        CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::GEN_PROC_UNSUPPORTED);
    }
}

TEST_CASE("Group home deregisters a serving RFSS, and the serving FNE waits for a new trigger", "[p25][fne][roaming][group][homedereg]")
{
    GroupPair pair;
    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    pair.toServing(0U);

    SECTION("local policy")
    {
        REQUIRE(pair.home.groupHomeDeregistration(SG, SERVING_13B, 1000U));
        CHECK(pair.home.groupServingLinks(SG).empty());
        CHECK(lastSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_HOME_DEREG).qualifier == RoamQualifier::NON_ROAMED);
        CHECK_FALSE(pair.home.groupHomeDeregistration(SG, SERVING_13B, 1000U));
    }

    SECTION("the group leaves the group directory")
    {
        pair.homeHost.groups.erase(SG.groupId);
        pair.home.revalidateHomeRecords(1000U);
        CHECK(pair.home.groupServingLinks(SG).empty());
        CHECK(countSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_HOME_DEREG) == 1U);
    }

    SECTION("the serving system is no longer allowed")
    {
        pair.home.setGroupSystems({});
        pair.home.revalidateHomeRecords(1000U);
        CHECK(pair.home.groupServingLinks(SG).empty());
        CHECK(countSent(pair.homeHost, FNE_A, NET_SUBFUNC::ROAM_GRP_HOME_DEREG) == 1U);
    }

    pair.toServing(1000U);
    CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::HOME_DEREGISTERED);
    pair.toHome(1000U);
    CHECK(pair.home.pendingCount() == 0U);

    pair.serving.clock(20000000U);
    CHECK(pair.servingHost.sent.empty());

    // a group Home Deregistration for a group without interest is still answered success (BACA 5.5.5(2b), (3))
    deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SG_AGROUP, SERVING_13B, 0x0501U), 20000000U);
    CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::SUCCESS);
    pair.servingHost.sent.clear();

    REQUIRE(pair.serving.groupAffiliation(SG, 102U, 0x001236U, 20000000U));
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
}

TEST_CASE("Serving FNE registers the announcement group its group's profile names", "[p25][fne][roaming][group][announcement]")
{
    GroupPair pair;
    GroupServiceProfile withAgroup;
    withAgroup.present = ROAM_GSP_AGROUP;
    withAgroup.announcementGroup = SG_AGROUP;
    pair.homeHost.groups[SG.groupId] = withAgroup;

    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);

    // the announcement group follows without any affiliation of its own
    REQUIRE(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    CHECK(lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG).sgid == SG_AGROUP);
    pair.toHome(0U);
    pair.toServing(0U);
    P25RoamingService::GroupServingRecord agroup;
    REQUIRE(pair.serving.groupRegistration(SG_AGROUP, agroup));
    CHECK(agroup.state == GroupRegState::REGISTERED);
    CHECK(agroup.members.empty());
    CHECK(agroup.announcedBy.count(SG.pack()) == 1U);
    CHECK(pair.home.groupServingLinks(SG_AGROUP).size() == 1U);

    SECTION("the last affiliation releases both")
    {
        REQUIRE(pair.serving.groupDeaffiliation(SG, 101U, 0x001234U, 1000U));
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 2U);
        CHECK(pair.serving.groupServingRecords().empty());
        pair.toHome(1000U);
        CHECK(pair.home.groupHomeRecords().empty());
    }

    SECTION("an announcement cycle ends when the last affiliation does")
    {
        // the announcement group's own refresh now names SG as its announcement group
        GroupServiceProfile back;
        back.present = ROAM_GSP_AGROUP;
        back.announcementGroup = SG;
        pair.homeHost.groups[SG_AGROUP.groupId] = back;
        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG_AGROUP, SERVING_13B, 0x0400U, RoamQueryType::FORCED), 1000U);
        pair.toHome(1000U);
        pair.toServing(1000U);
        P25RoamingService::GroupServingRecord sg;
        REQUIRE(pair.serving.groupRegistration(SG, sg));
        CHECK(sg.announcedBy.count(SG_AGROUP.pack()) == 1U);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);   // SG already registered

        REQUIRE(pair.serving.groupDeaffiliation(SG, 101U, 0x001234U, 2000U));
        CHECK(pair.serving.groupServingRecords().empty());
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 2U);
    }

    SECTION("an announcement group of this system is not registered")
    {
        GroupServiceProfile own;
        own.present = ROAM_GSP_AGROUP;
        own.announcementGroup = SGID{ 0xDEE00U, 0x13BU, 0x0001U };
        pair.homeHost.groups[SG.groupId] = own;
        deliver(pair.serving, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0400U, RoamQueryType::FORCED), 1000U);
        pair.toHome(1000U);
        pair.toServing(1000U);

        // SG no longer names SG_AGROUP, which loses its only interest and is deregistered
        CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
        CHECK(stateOf(pair.serving, SG_AGROUP) == 0xFFU);
        CHECK(stateOf(pair.serving, own.announcementGroup) == 0xFFU);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);
    }
}

TEST_CASE("Serving FNE treats an unreachable group home as a timeout and retries no sooner than RetryTime", "[p25][fne][roaming][group][retry]")
{
    GroupFakeHost host;
    P25RoamingService serving(&host);
    serving.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);

    // no link toward the group home at all
    REQUIRE(serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    CHECK(host.sent.empty());
    P25RoamingService::GroupServingRecord rec;
    REQUIRE(serving.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::UNREACHABLE);
    CHECK(rec.retryAtMs == ROAM_RETRY_TIME_MS);

    serving.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U);
    serving.clock(ROAM_RETRY_TIME_MS - 1U);
    CHECK(host.sent.empty());
    serving.clock(ROAM_RETRY_TIME_MS);
    REQUIRE(countSent(host, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);

    // no answer within the transaction timeout
    host.sent.clear();
    serving.clock(ROAM_RETRY_TIME_MS + ROAM_FNE_PENDING_TIMEOUT_MS);
    REQUIRE(serving.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::UNREACHABLE);
    const uint64_t retryAt = ROAM_RETRY_TIME_MS + ROAM_FNE_PENDING_TIMEOUT_MS + ROAM_RETRY_TIME_MS;
    CHECK(rec.retryAtMs == retryAt);
    serving.clock(retryAt - 1U);
    CHECK(host.sent.empty());
    serving.clock(retryAt);
    REQUIRE(countSent(host, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);

    // the link toward the group home dropping mid-transaction is a timeout as well
    host.sent.clear();
    serving.linkDown(UPSTREAM);
    REQUIRE(serving.groupRegistration(SG, rec));
    CHECK(rec.state == GroupRegState::UNREACHABLE);
    CHECK(serving.pendingCount() == 0U);
    CHECK(host.sent.empty());
}

TEST_CASE("Serving FNE stops on GEN_PROC_UNSUPPORTED from a link without group mobility", "[p25][fne][roaming][group][capability]")
{
    GroupPair pair;

    REQUIRE(pair.serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    const RoamingMessage reg = lastSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG);
    pair.servingHost.sent.clear();

    // what a peer whose ROAMING function predates group mobility answers an unknown request sub-function
    RoamingMessage gen;
    gen.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
    gen.txnId = reg.txnId;
    gen.rejectedSubFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
    gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
    deliver(pair.serving, UPSTREAM, gen, 0U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::UNSUPPORTED);
    CHECK(pair.serving.pendingCount() == 0U);

    pair.serving.clock(100000U);
    CHECK(pair.servingHost.sent.empty());
    REQUIRE(pair.serving.groupAffiliation(SG, 102U, 0x001236U, 100000U));                 // new trigger
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
}

TEST_CASE("Transit FNE relays group mobility and routes the group home's requests back to the serving RFSS", "[p25][fne][roaming][group][transit]")
{
    // serving $13B --UPSTREAM/FNE_A-- transit $555 --UPSTREAM/FNE_B-- group home $911
    GroupFakeHost servingHost;
    GroupFakeHost transitHost;
    GroupFakeHost homeHost;
    P25RoamingService serving(&servingHost);
    P25RoamingService transit(&transitHost);
    P25RoamingService home(&homeHost);
    serving.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    transit.setIdentity(0xDEE00U, 0x555U, ROAM_DEFAULT_EXPIRES);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    homeHost.groups[SG.groupId] = secureProfile();
    P25RoamingGroupSystem allowed;
    allowed.netId = 0xDEE00U;
    allowed.sysId = 0x13BU;
    allowed.talkgroups = { SG.groupId };
    home.setGroupSystems({ allowed });
    // the serving system $13B is configured behind the transit link at the group home
    P25RoamingPeerSystem relay;
    relay.peerId = FNE_B.peerId;
    relay.netId = 0xDEE00U;
    relay.sysId = 0x555U;
    relay.behind = { RfssIdentity{ 0xDEE00U, 0x13BU, 0x00U } };
    home.setPinnedSystems({ relay });

    serving.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x555U);
    transit.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
    transit.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U);
    home.linkUp(FNE_B, true, true, 0xDEE00U, 0x555U);

    auto up = [&](uint64_t now) {
        pump(servingHost, UPSTREAM, transit, FNE_A, now);
        pump(transitHost, UPSTREAM, home, FNE_B, now);
    };
    auto down = [&](uint64_t now) {
        pump(homeHost, FNE_B, transit, UPSTREAM, now);
        pump(transitHost, FNE_A, serving, UPSTREAM, now);
    };

    REQUIRE(serving.groupAffiliation(SG, 101U, 0x001234U, 0U));
    up(0U);
    down(0U);
    CHECK(stateOf(serving, SG) == GroupRegState::REGISTERED);
    REQUIRE(transit.groupTransitRecords().size() == 1U);
    CHECK(transit.groupTransitRecords()[0U].serving == SERVING_13B);
    CHECK(transit.groupTransitRecords()[0U].link == FNE_A);
    CHECK(transit.groupTransitRecords()[0U].homeLink == UPSTREAM);
    const std::vector<P25RoamingService::GroupHomeRecord> links = home.groupServingLinks(SG);
    CHECK(std::any_of(links.begin(), links.end(), [](const P25RoamingService::GroupHomeRecord& rec) { return rec.link == FNE_B; }));
    CHECK(transit.groupServingRecords().empty());                                       // transit holds no interest

    // a group home's Home Query is routed through the transit FNE to the serving RFSS, and its answer back
    deliver(transit, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_13B, 0x0600U, RoamQueryType::NORMAL_HOME), 1000U);
    REQUIRE(pump(transitHost, FNE_A, serving, UPSTREAM, 1000U) == 1U);
    REQUIRE(pump(servingHost, UPSTREAM, transit, FNE_A, 1000U) == 1U);
    CHECK(transit.pendingCount() == 0U);
    const RoamingMessage queryRsp = lastSent(transitHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP);
    CHECK(queryRsp.txnId == 0x0600U);
    CHECK(queryRsp.result == RoamResult::SUCCESS);
    CHECK(transit.groupTransitRecords().size() == 1U);
    transitHost.sent.clear();

    // a request for a serving RFSS the transit FNE never relayed is answered MME_SG_UNKNOWN
    deliver(transit, UPSTREAM, groupRequest(NET_SUBFUNC::ROAM_GRP_QUERY, SG, SERVING_222, 0x0601U), 1000U);
    CHECK(lastSent(transitHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_QUERY_RSP).result == RoamResult::MME_SG_UNKNOWN);
    transitHost.sent.clear();

    SECTION("Home Deregistration releases the transit record")
    {
        REQUIRE(home.groupHomeDeregistration(SG, SERVING_13B, 2000U));
        down(2000U);
        CHECK(stateOf(serving, SG) == GroupRegState::HOME_DEREGISTERED);
        up(2000U);
        CHECK(transit.groupTransitRecords().empty());
    }

    SECTION("Serving Deregistration releases the transit record")
    {
        REQUIRE(serving.groupDeaffiliation(SG, 101U, 0x001234U, 2000U));
        up(2000U);
        CHECK(transit.groupTransitRecords().empty());
        CHECK(home.groupHomeRecords().empty());
        down(2000U);
        CHECK(transit.pendingCount() == 0U);
    }

    SECTION("the transit record expires with the relayed registration")
    {
        transit.clock(18000000U - 1U);
        CHECK(transit.groupTransitRecords().size() == 1U);
        transit.clock(18000000U);
        CHECK(transit.groupTransitRecords().empty());
    }

    SECTION("a group home request on a link the registration was not forwarded on is refused")
    {
        // another system's FNE asks for the serving RFSS whose registration went toward the group home over UPSTREAM
        transit.linkUp(FNE_B, true, true, 0xDEE00U, 0x777U);
        deliver(transit, FNE_B, groupRequest(NET_SUBFUNC::ROAM_GRP_HOME_DEREG, SG, SERVING_13B, 0x0603U, RoamQualifier::NON_ROAMED), 3000U);
        CHECK(lastSent(transitHost, FNE_B, NET_SUBFUNC::ROAM_GRP_HOME_DEREG_RSP).result == RoamResult::MME_SG_UNKNOWN);
        CHECK(transit.pendingCount() == 0U);
        CHECK(transit.groupTransitRecords().size() == 1U);
        CHECK(stateOf(serving, SG) == GroupRegState::REGISTERED);
    }

    SECTION("a group request naming this system as its serving RFSS is dropped")
    {
        // $13B names this transit system's own identity as serving: a forgery or a loop
        deliver(transit, FNE_A, groupRequest(NET_SUBFUNC::ROAM_GRP_SERVING_REG, SG, RfssIdentity{ 0xDEE00U, 0x555U, 0x00U }, 0x0602U), 3000U);
        CHECK(transitHost.sent.empty());
    }
}

namespace {
    const P25RoamingLink HOST_LINK_2 = { 1002U, false };
    const SUID UNIT_A = { 0xDEE00U, 0x13BU, 0x001234U };
    const SUID UNIT_B = { 0xDEE00U, 0x13BU, 0x001235U };

    /**
     * @brief Builds a site host's group affiliation report or its removal.
     * @param subFunc ROAM_HOST_GRP_AFFIL or ROAM_HOST_GRP_UNAFFIL.
     * @param sgid Group.
     * @param suid Unit, by registration identity.
     * @param txnId Transaction ID.
     * @returns RoamingMessage Message.
     */
    RoamingMessage hostReport(uint8_t subFunc, const SGID& sgid, const SUID& suid, uint32_t txnId)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.sgid = sgid;
        msg.suid = suid;
        return msg;
    }

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Group pair whose serving FNE also has two roaming-capable site host links.
     */
    struct HostGroupPair : public GroupPair {
        /**
         * @brief Initializes the pair and logs both host links in.
         */
        HostGroupPair() : GroupPair()
        {
            serving.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
            serving.linkUp(HOST_LINK_2, true, false, 0xDEE00U, 0x13BU);
        }
    };
} // namespace

TEST_CASE("Serving FNE registers a group a site host reports and pushes the outcome", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;

    // the first report triggers the Serving Registration and is answered with the in-flight status
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    const RoamingMessage first = lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP);
    CHECK(first.txnId == 0x0101U);
    CHECK(first.sgid == SG);
    CHECK(first.groupStatus == RoamGroupStatus::REGISTERING);
    CHECK(first.profile.present == 0U);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);

    const std::vector<P25RoamingService::HostGroupReport> reports = pair.serving.hostGroupReports();
    REQUIRE(reports.size() == 1U);
    CHECK(reports[0U].peerId == HOST_LINK.peerId);
    CHECK(reports[0U].suid == UNIT_A);
    CHECK(reports[0U].member > ROAM_MAX_UNIT_ID);

    // the group home's answer is pushed with the profile, once
    pair.toHome(0U);
    pair.servingHost.sent.clear();
    pair.toServing(0U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
    const RoamingMessage push = lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_STATUS);
    CHECK(push.txnId == 0U);
    CHECK(push.groupStatus == RoamGroupStatus::REGISTERED);
    CHECK(push.profile.present == ROAM_GSP_SEC);
    CHECK(push.profile.security == ROAM_GSP_SEC_SECURE);
    CHECK(countSent(pair.servingHost, HOST_LINK_2, NET_SUBFUNC::ROAM_HOST_GRP_STATUS) == 0U);
    pair.servingHost.sent.clear();
    pair.serving.clock(1000U);
    CHECK(pair.servingHost.sent.empty());

    // a group already registered is answered at once, without another registration
    deliver(pair.serving, HOST_LINK_2, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_B, 0x0201U), 1000U);
    const RoamingMessage fast = lastSent(pair.servingHost, HOST_LINK_2, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP);
    CHECK(fast.txnId == 0x0201U);
    CHECK(fast.groupStatus == RoamGroupStatus::REGISTERED);
    CHECK(fast.profile.security == ROAM_GSP_SEC_SECURE);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);
    CHECK(countSent(pair.servingHost, HOST_LINK_2, NET_SUBFUNC::ROAM_HOST_GRP_STATUS) == 0U);

    // a group home deregistration is pushed to both host links
    pair.servingHost.sent.clear();
    REQUIRE(pair.home.groupHomeDeregistration(SG, SERVING_13B, 2000U));
    pair.toServing(2000U);
    CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_STATUS).groupStatus == RoamGroupStatus::HOME_DEREGISTERED);
    const RoamingMessage dereg = lastSent(pair.servingHost, HOST_LINK_2, NET_SUBFUNC::ROAM_HOST_GRP_STATUS);
    CHECK(dereg.groupStatus == RoamGroupStatus::HOME_DEREGISTERED);
    CHECK(dereg.profile.present == 0U);
}

TEST_CASE("Serving FNE counts host-reported affiliations across host peers", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    deliver(pair.serving, HOST_LINK_2, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_B, 0x0201U), 0U);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
    pair.servingHost.sent.clear();

    // a removal naming another group, or a unit never reported on that link, changes nothing
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, SG_AGROUP, UNIT_A, 0x0102U), 100U);
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, SG, UNIT_B, 0x0103U), 100U);
    CHECK(pair.serving.hostGroupReports().size() == 2U);
    CHECK(pair.servingHost.sent.empty());

    // one host's unit leaving keeps the registration; a removal is not answered
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, SG, UNIT_A, 0x0104U), 200U);
    CHECK(pair.serving.hostGroupReports().size() == 1U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
    CHECK(pair.servingHost.sent.empty());

    // the last one deregisters the serving RFSS with the group home
    deliver(pair.serving, HOST_LINK_2, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, SG, UNIT_B, 0x0202U), 300U);
    CHECK(pair.serving.hostGroupReports().empty());
    CHECK(stateOf(pair.serving, SG) == 0xFFU);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
    CHECK(countSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP) == 0U);
}

TEST_CASE("Serving FNE moves a host-reported unit to the group it reports next", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
    const uint32_t member = pair.serving.hostGroupReports()[0U].member;
    pair.servingHost.sent.clear();

    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG_AGROUP, UNIT_A, 0x0102U), 100U);
    const std::vector<P25RoamingService::HostGroupReport> reports = pair.serving.hostGroupReports();
    REQUIRE(reports.size() == 1U);
    CHECK(reports[0U].sgid == SG_AGROUP);
    CHECK(reports[0U].member == member);
    CHECK(stateOf(pair.serving, SG) == 0xFFU);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP).sgid == SG_AGROUP);
}

TEST_CASE("Serving FNE expires host group reports that are not repeated", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);

    // a refresh is the same report again and restarts the expiry
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0102U), ROAM_HOST_GRP_REFRESH_MS);
    CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP).groupStatus == RoamGroupStatus::REGISTERED);
    pair.servingHost.sent.clear();
    pair.serving.clock(ROAM_HOST_GRP_EXPIRY_MS);
    CHECK(pair.serving.hostGroupReports().size() == 1U);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);

    pair.serving.clock(ROAM_HOST_GRP_REFRESH_MS + ROAM_HOST_GRP_EXPIRY_MS - 1U);
    CHECK(pair.serving.hostGroupReports().size() == 1U);
    pair.serving.clock(ROAM_HOST_GRP_REFRESH_MS + ROAM_HOST_GRP_EXPIRY_MS);
    CHECK(pair.serving.hostGroupReports().empty());
    CHECK(stateOf(pair.serving, SG) == 0xFFU);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
}

TEST_CASE("Serving FNE drops a host's group reports when the host logs in again or goes away", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    pair.toHome(0U);
    pair.toServing(0U);
    REQUIRE(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
    pair.servingHost.sent.clear();

    SECTION("host restart")
    {
        // the host comes back with no affiliations and reports again what its units hold
        pair.serving.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
        CHECK(pair.serving.hostGroupReports().empty());
        CHECK(stateOf(pair.serving, SG) == 0xFFU);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);

        deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0001U), 1000U);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
        CHECK(pair.serving.hostGroupReports().size() == 1U);
    }

    SECTION("host link down")
    {
        pair.serving.linkDown(HOST_LINK);
        CHECK(pair.serving.hostGroupReports().empty());
        CHECK(stateOf(pair.serving, SG) == 0xFFU);
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_DEREG) == 1U);
    }

    SECTION("another host logging in leaves this host's reports")
    {
        pair.serving.linkUp(HOST_LINK_2, true, false, 0xDEE00U, 0x13BU);
        CHECK(pair.serving.hostGroupReports().size() == 1U);
        CHECK(stateOf(pair.serving, SG) == GroupRegState::REGISTERED);
        CHECK(pair.servingHost.sent.empty());
    }
}

TEST_CASE("Serving FNE refuses host group exchanges it cannot serve", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;

    SECTION("a group of this system or an invalid group or unit")
    {
        const SGID own = { 0xDEE00U, 0x13BU, 0x0FA1U };
        deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, own, UNIT_A, 0x0101U), 0U);
        CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP).groupStatus == RoamGroupStatus::REJECTED);

        const SGID zero = { 0xDEE00U, 0x911U, 0x0000U };
        deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, zero, UNIT_A, 0x0102U), 0U);
        CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP).groupStatus == RoamGroupStatus::REJECTED);

        CHECK(pair.serving.hostGroupReports().empty());
        CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);
    }

    SECTION("an FNE link never carries the host exchange, and the FNE never accepts the host's answers")
    {
        pair.servingHost.sent.clear();
        deliver(pair.serving, UPSTREAM, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);

        RoamingMessage status;
        status.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_STATUS;
        status.sgid = SG;
        status.groupStatus = RoamGroupStatus::REGISTERED;
        deliver(pair.serving, HOST_LINK, status, 0U);
        status.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP;
        deliver(pair.serving, HOST_LINK, status, 0U);

        CHECK(pair.servingHost.sent.empty());
        CHECK(pair.serving.hostGroupReports().empty());
        CHECK(stateOf(pair.serving, SG) == 0xFFU);
    }
}

TEST_CASE("Serving FNE pushes an unreachable group home and holds the next registration for RetryTime", "[p25][fne][roaming][group][hostgroup]")
{
    HostGroupPair pair;
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0101U), 0U);
    REQUIRE(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
    pair.servingHost.sent.clear();

    // no answer within the transaction timeout
    pair.serving.clock(ROAM_FNE_PENDING_TIMEOUT_MS);
    CHECK(stateOf(pair.serving, SG) == GroupRegState::UNREACHABLE);
    CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_STATUS).groupStatus == RoamGroupStatus::UNREACHABLE);

    // the unit leaves and comes back inside RetryTime: no new registration until RetryTime passes
    pair.servingHost.sent.clear();
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL, SG, UNIT_A, 0x0102U), ROAM_FNE_PENDING_TIMEOUT_MS + 1U);
    CHECK(stateOf(pair.serving, SG) == 0xFFU);
    deliver(pair.serving, HOST_LINK, hostReport(NET_SUBFUNC::ROAM_HOST_GRP_AFFIL, SG, UNIT_A, 0x0103U), ROAM_FNE_PENDING_TIMEOUT_MS + 2U);
    CHECK(lastSent(pair.servingHost, HOST_LINK, NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP).groupStatus == RoamGroupStatus::UNREACHABLE);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);

    pair.serving.clock(ROAM_FNE_PENDING_TIMEOUT_MS + ROAM_RETRY_TIME_MS - 1U);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 0U);
    pair.serving.clock(ROAM_FNE_PENDING_TIMEOUT_MS + ROAM_RETRY_TIME_MS);
    CHECK(countSent(pair.servingHost, UPSTREAM, NET_SUBFUNC::ROAM_GRP_SERVING_REG) == 1U);
}
