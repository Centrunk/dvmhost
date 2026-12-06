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

#include <cstring>
#include <functional>
#include <mutex>
#include <set>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /**
     * @brief One message the P25RoamingService asked its host to send.
     */
    struct SentMessage {
        P25RoamingLink link;                       //!< Destination link.
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Records everything the P25RoamingService asks of its host.
     */
    class FakeRoamingHost : public P25RoamingServiceHost {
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
            SentMessage sentMessage;
            sentMessage.link = link;
            sentMessage.subFunc = subFunc;
            sentMessage.data.assign(data, data + length);
            sent.push_back(sentMessage);
            return true;
        }
        /**
         * @brief Runs the in-window hook, then answers from the authorized set.
         * @param unitId Home Unit ID.
         * @returns bool True if authorized.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override
        {
            if (inAuthorize) {
                inAuthorize(unitId);
            }

            return authorized.count(unitId) > 0U;
        }
        /**
         * @brief Answers from the local registration map.
         * @param unitId Home Unit ID.
         * @returns uint32_t Home site peer ID or 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override
        {
            auto it = localPeers.find(unitId);
            return (it == localPeers.end()) ? 0U : it->second;
        }
        /**
         * @brief Records a local registration removal.
         * @param peerId Home site peer ID.
         * @param unitId Home Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override
        {
            removedLocal.push_back(std::make_pair(peerId, unitId));
            localPeers.erase(unitId);
        }
        /**
         * @brief Runs the in-window hook, then answers the configured profile (the default profile unless a test sets
         *  one).
         * @param unitId Home Unit ID.
         * @returns UnitProfile Configured profile.
         */
        UnitProfile homeUnitProfile(uint32_t unitId) override
        {
            if (inProfile) {
                inProfile(unitId);
            }

            return unitProfile;
        }
        /**
         * @brief Records a route.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { routes[suid.pack()] = link; }
        /**
         * @brief Removes a route owned by the link.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override
        {
            auto it = routes.find(suid.pack());
            if (it != routes.end() && it->second == link) {
                routes.erase(it);
            }
        }

        std::vector<SentMessage> sent;
        std::set<uint32_t> authorized;
        std::unordered_map<uint32_t, uint32_t> localPeers;
        std::vector<std::pair<uint32_t, uint32_t>> removedLocal;
        std::unordered_map<uint64_t, P25RoamingLink> routes;
        //! Profile homeUnitProfile() answers for every home unit.
        UnitProfile unitProfile;
        //! Called with the Unit ID from isHomeUnitAuthorized(), which the service calls without its lock.
        std::function<void(uint32_t)> inAuthorize;
        //! Called with the Unit ID from homeUnitProfile(), after findLocalUnitPeer() and without the service lock.
        std::function<void(uint32_t)> inProfile;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Host for calls from several threads: authorizes every unit, keeps only the routes and guards them with its
     *  own mutex (a leaf, as the service calls the route methods with its mutex held).
     */
    class ThreadSafeRoamingHost : public P25RoamingServiceHost {
    public:
        /**
         * @brief Discards a send.
         * @param link Destination link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool Always true.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
        {
            (void)link;
            (void)subFunc;
            (void)data;
            (void)length;
            return true;
        }
        /**
         * @brief Authorizes every unit.
         * @param unitId Home Unit ID.
         * @returns bool Always true.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { (void)unitId; return true; }
        /**
         * @brief Answers no home site registration.
         * @param unitId Home Unit ID.
         * @returns uint32_t Always 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override { (void)unitId; return 0U; }
        /**
         * @brief Ignores a local registration removal.
         * @param peerId Home site peer ID.
         * @param unitId Home Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override { (void)peerId; (void)unitId; }
        /**
         * @brief Records a route.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_routes[suid.pack()] = link;
        }
        /**
         * @brief Removes a route owned by the link.
         * @param suid Subscriber SUID.
         * @param link Next-hop link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_routes.find(suid.pack());
            if (it != m_routes.end() && it->second == link) {
                m_routes.erase(it);
            }
        }
        /**
         * @brief Gets the route of a SUID.
         * @param suid Subscriber SUID.
         * @param[out] link Next-hop link.
         * @returns bool True if a route exists; otherwise, false.
         */
        bool route(const SUID& suid, P25RoamingLink& link)
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_routes.find(suid.pack());
            if (it == m_routes.end()) {
                return false;
            }

            link = it->second;
            return true;
        }

    private:
        std::mutex m_mutex;
        std::unordered_map<uint64_t, P25RoamingLink> m_routes;
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    const P25RoamingLink HOST_LINK = { 1001U, false };
    const P25RoamingLink FNE_A = { 2001U, false };
    const P25RoamingLink FNE_B = { 2002U, false };
    const P25RoamingLink UPSTREAM = { 3001U, true };
    const P25RoamingLink HOME_SITE = { 501U, false };
    const SUID ROAMER = { 0xDEE00U, 0x911U, 0x0F4240U };
    const RfssIdentity SERVING_13B = { 0xDEE00U, 0x13BU, 0x01U };
    const RfssIdentity SERVING_222 = { 0xDEE00U, 0x222U, 0x01U };

    /**
     * @brief Encodes a message (REQUIREs success).
     * @param msg Message.
     * @returns std::vector<uint8_t> Encoded bytes.
     */
    std::vector<uint8_t> encode(const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        return std::vector<uint8_t>(buffer, buffer + length);
    }

    /**
     * @brief Decodes a captured send (REQUIREs success).
     * @param sent Captured send.
     * @returns RoamingMessage Decoded message.
     */
    RoamingMessage decodeSent(const SentMessage& sent)
    {
        RoamingMessage msg;
        REQUIRE(P25Roaming::decode(sent.subFunc, sent.data.data(), (uint32_t)sent.data.size(), msg) == RoamDecode::OK);
        return msg;
    }

    /**
     * @brief Builds a ROAM_SERVING_REG.
     * @param suid Roaming SUID.
     * @param serving Serving RFSS.
     * @param txnId Transaction ID.
     * @param hopCount Hop count.
     * @returns RoamingMessage Message.
     */
    RoamingMessage servingReg(const SUID& suid, const RfssIdentity& serving, uint32_t txnId, uint8_t hopCount = ROAM_DEFAULT_HOP_COUNT)
    {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        msg.hopCount = hopCount;
        msg.txnId = txnId;
        msg.suid = suid;
        msg.serving = serving;
        msg.presence = RoamPresence::CONFIRMED;
        return msg;
    }

    /**
     * @brief Builds a ROAM_SERVING_DEREG.
     * @param suid Roaming SUID.
     * @param serving Serving RFSS.
     * @param txnId Transaction ID.
     * @returns RoamingMessage Message.
     */
    RoamingMessage servingDereg(const SUID& suid, const RfssIdentity& serving, uint32_t txnId)
    {
        RoamingMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_SERVING_DEREG;
        msg.txnId = txnId;
        msg.suid = suid;
        msg.serving = serving;
        return msg;
    }

    /**
     * @brief Builds a response or a home-side request carrying a result/qualifier/type byte.
     * @param subFunc ROAMING sub-function.
     * @param suid Subject SUID.
     * @param txnId Transaction ID.
     * @param value Result (responses), qualifier (HOME_DEREG) or query type (QUERY).
     * @returns RoamingMessage Message.
     */
    RoamingMessage simple(uint8_t subFunc, const SUID& suid, uint32_t txnId, uint8_t value)
    {
        RoamingMessage msg;
        msg.subFunc = subFunc;
        msg.txnId = txnId;
        msg.suid = suid;
        msg.result = value;
        msg.qualifier = value;
        msg.queryType = value;
        if (subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP && value == RoamResult::SUCCESS) {
            msg.expires = ROAM_DEFAULT_EXPIRES;
            msg.access = RoamAccess::FULL;
        }
        return msg;
    }

    /**
     * @brief Encodes and delivers a message to the service.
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
    size_t countSent(const FakeRoamingHost& host, const P25RoamingLink& link, uint8_t subFunc)
    {
        size_t count = 0U;
        for (const SentMessage& sent : host.sent) {
            if (sent.link == link && sent.subFunc == subFunc) {
                ++count;
            }
        }
        return count;
    }

    /**
     * @brief Finds the last captured send of a sub-function to a link (REQUIREs it exists).
     * @param host Fake host.
     * @param link Destination link.
     * @param subFunc ROAMING sub-function.
     * @returns RoamingMessage Decoded message.
     */
    RoamingMessage lastSent(const FakeRoamingHost& host, const P25RoamingLink& link, uint8_t subFunc)
    {
        for (auto it = host.sent.rbegin(); it != host.sent.rend(); ++it) {
            if (it->link == link && it->subFunc == subFunc) {
                return decodeSent(*it);
            }
        }
        FAIL("no matching send");
        return RoamingMessage();
    }

    /**
     * @brief Delivers, in capture order, every send a fake host made on one link to another service and removes those
     *  sends from the capture.
     * @param from Fake host whose captured sends are delivered.
     * @param egress Link the sends were made on.
     * @param to Receiving service.
     * @param ingress Link on which the receiving service sees them arrive.
     * @param nowMs Current time in milliseconds.
     * @returns size_t Number of messages delivered.
     */
    size_t pump(FakeRoamingHost& from, const P25RoamingLink& egress, P25RoamingService& to, const P25RoamingLink& ingress, uint64_t nowMs)
    {
        std::vector<SentMessage> moving;
        for (auto it = from.sent.begin(); it != from.sent.end();) {
            if (it->link == egress) {
                moving.push_back(*it);
                it = from.sent.erase(it);
            }
            else {
                ++it;
            }
        }

        for (const SentMessage& sent : moving) {
            to.process(ingress, sent.subFunc, sent.data.data(), (uint32_t)sent.data.size(), nowMs);
        }

        return moving.size();
    }
} // namespace

TEST_CASE("P25RoamingService treats an FNE link carrying this system's own identity as not roaming capable", "[p25][fne][roaming][service][link]")
{
    // exactly one FNE per system holds the identity; a second FNE of the same system on either side of a link is ignored
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    host.authorized.insert(0x0F4240U);

    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);
    CHECK_FALSE(service.isLinkCapable(UPSTREAM));
    CHECK_FALSE(service.isLinkCapable(FNE_A));

    deliver(service, FNE_A, servingReg(ROAMER, SERVING_13B, 0x5001U), 0U);
    CHECK(host.sent.empty());
    CHECK(service.homeRecords().empty());

    // a host of this system is not an FNE and stays capable
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x911U);
    CHECK(service.isLinkCapable(HOST_LINK));
}

TEST_CASE("P25RoamingService names the link toward another system as a home request would be forwarded", "[p25][fne][roaming][service][routing]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    P25RoamingLink link;

    // no identity, no system links
    CHECK_FALSE(service.systemLink(0xDEE00U, 0x911U, link));

    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);
    CHECK_FALSE(service.systemLink(0xDEE00U, 0x500U, link));

    // the FNE that announced the system, never this system's own identity or a host
    REQUIRE(service.systemLink(0xDEE00U, 0x911U, link));
    CHECK(link == FNE_A);
    CHECK_FALSE(service.systemLink(0xDEE00U, 0x13BU, link));
    CHECK_FALSE(service.systemLink(0U, 0U, link));

    // any other system goes to the default upstream link
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);
    REQUIRE(service.systemLink(0xDEE00U, 0x222U, link));
    CHECK(link == UPSTREAM);
    REQUIRE(service.systemLink(0xDEE00U, 0x911U, link));
    CHECK(link == FNE_A);

    service.linkDown(FNE_A);
    REQUIRE(service.systemLink(0xDEE00U, 0x911U, link));
    CHECK(link == UPSTREAM);
    service.linkDown(UPSTREAM);
    CHECK_FALSE(service.systemLink(0xDEE00U, 0x911U, link));
}

TEST_CASE("P25RoamingService routes Serving Registration toward the home system", "[p25][fne][roaming][service][routing]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    // system $222 is configured behind the upstream link (system.p25RoamingPeerSystems behind)
    P25RoamingPeerSystem relay;
    relay.peerId = UPSTREAM.peerId;
    relay.netId = 0xDEE00U;
    relay.sysId = 0x500U;
    relay.upstream = true;
    relay.behind = { SERVING_222 };
    service.setPinnedSystems({ relay });
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);
    const SUID other = { 0xDEE00U, 0x777U, 5U };

    SECTION("Known_System_Is_Forwarded_With_A_Decremented_Hop_Count") {
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1001U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        const RoamingMessage fwd = decodeSent(host.sent[0U]);
        CHECK(fwd.hopCount == 7U);
        CHECK(fwd.txnId == 0x1001U);
        CHECK(fwd.suid == ROAMER);
        CHECK(fwd.serving == SERVING_13B);
        CHECK(service.pendingCount() == 1U);
    }

    SECTION("Unknown_System_Uses_The_Upstream_Default") {
        deliver(service, HOST_LINK, servingReg(other, SERVING_13B, 0x1002U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == UPSTREAM);
    }

    SECTION("Never_Forwarded_Out_The_Ingress_Link") {
        // an FNE link relays registrations of other serving systems only; with no other route the home cannot be
        //  reached, which is not answered (never as an unknown SU), so the originator times out
        deliver(service, UPSTREAM, servingReg(other, SERVING_222, 0x1003U), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Hop_Count_Limit") {
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1004U, 1U), 0U);
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1005U, 0U), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Links_That_Did_Not_Negotiate_Roaming_Are_Ignored") {
        const P25RoamingLink oldHost = { 1002U, false };
        service.linkUp(oldHost, false, false, 0U, 0U);
        deliver(service, oldHost, servingReg(ROAMER, SERVING_13B, 0x1006U), 0U);
        const P25RoamingLink unknown = { 1003U, false };
        deliver(service, unknown, servingReg(ROAMER, SERVING_13B, 0x1007U), 0U);
        CHECK(host.sent.empty());
    }

    SECTION("No_Route_From_A_Host_Completes_As_FAILED_Without_A_Reply") {
        service.linkDown(UPSTREAM);
        deliver(service, HOST_LINK, servingReg(other, SERVING_13B, 0x1008U), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Disabled_Service_Drops_Everything") {
        service.setIdentity(0U, 0U, ROAM_DEFAULT_EXPIRES);
        CHECK_FALSE(service.enabled());
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1009U), 0U);
        CHECK(host.sent.empty());
    }
}

TEST_CASE("P25RoamingService relays responses and records served roamers", "[p25][fne][roaming][service][routing]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);

    deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1101U), 0U);
    REQUIRE(host.sent.size() == 1U);

    SECTION("Success_Is_Relayed_And_Recorded") {
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1101U, RoamResult::SUCCESS), 0U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(host.sent[1U].link == HOST_LINK);
        const RoamingMessage rsp = decodeSent(host.sent[1U]);
        CHECK(rsp.hopCount == 7U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.expires == ROAM_DEFAULT_EXPIRES);
        REQUIRE(service.servingRecords().size() == 1U);
        CHECK(service.servingRecords()[0U].link == HOST_LINK);
        CHECK(service.pendingCount() == 0U);

        // a repeated response is stale
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1101U, RoamResult::SUCCESS), 0U);
        CHECK(host.sent.size() == 2U);
    }

    SECTION("Failure_Is_Relayed_Without_A_Served_Record") {
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1101U, RoamResult::MME_SU_UNKNOWN), 0U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(decodeSent(host.sent[1U]).result == RoamResult::MME_SU_UNKNOWN);
        CHECK(service.servingRecords().empty());
    }

    SECTION("Response_From_Another_Link_Or_With_Another_Transaction_Is_Dropped") {
        deliver(service, UPSTREAM, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1101U, RoamResult::SUCCESS), 0U);
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x9999U, RoamResult::SUCCESS), 0U);
        CHECK(host.sent.size() == 1U);
        CHECK(service.pendingCount() == 1U);
    }

    SECTION("General_Response_Naming_The_Request_Is_Relayed") {
        RoamingMessage gen;
        gen.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
        gen.txnId = 0x1101U;
        gen.rejectedSubFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
        deliver(service, FNE_A, gen, 0U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(host.sent[1U].link == HOST_LINK);
        CHECK(host.sent[1U].subFunc == NET_SUBFUNC::ROAM_GEN_RSP);
    }

    SECTION("Response_With_An_Exhausted_Hop_Count_Is_Not_Relayed_Or_Recorded") {
        RoamingMessage rsp = simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1101U, RoamResult::SUCCESS);
        rsp.hopCount = 1U;
        deliver(service, FNE_A, rsp, 0U);
        CHECK(host.sent.size() == 1U);
        CHECK(service.servingRecords().empty());
        CHECK(service.pendingCount() == 0U);
    }
}

TEST_CASE("P25RoamingService answers unknown requests and drops malformed messages", "[p25][fne][roaming][service][malformed]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);

    const uint8_t header[6U] = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U };
    service.process(FNE_A, 0x1EU, header, sizeof(header), 0U);
    REQUIRE(host.sent.size() == 1U);
    const RoamingMessage gen = decodeSent(host.sent[0U]);
    CHECK(gen.subFunc == NET_SUBFUNC::ROAM_GEN_RSP);
    CHECK(gen.txnId == 0x12345678U);
    CHECK(gen.rejectedSubFunc == 0x1EU);
    CHECK(gen.result == RoamResult::GEN_PROC_UNSUPPORTED);

    // an unknown response, a truncated request, an out-of-range WACN and a bad version are dropped
    service.process(FNE_A, 0x1FU, header, sizeof(header), 0U);
    std::vector<uint8_t> reg = encode(servingReg(ROAMER, SERVING_13B, 0x1201U));
    service.process(FNE_A, NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size() - 1U, 0U);
    std::vector<uint8_t> badWacn = reg;
    badWacn[6U] = 0x10U;
    service.process(FNE_A, NET_SUBFUNC::ROAM_SERVING_REG, badWacn.data(), (uint32_t)badWacn.size(), 0U);
    CHECK(host.sent.size() == 1U);

    // a request stating a version this build does not implement is answered GEN_PROC_UNSUPPORTED, a response dropped
    std::vector<uint8_t> badVersion = reg;
    badVersion[0U] = 0x02U;
    service.process(FNE_A, NET_SUBFUNC::ROAM_SERVING_REG, badVersion.data(), (uint32_t)badVersion.size(), 0U);
    REQUIRE(host.sent.size() == 2U);
    CHECK(host.sent[1U].link == FNE_A);
    CHECK(host.sent[1U].data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x12U, 0x01U, 0x00U, 0x1CU }));
    std::vector<uint8_t> badVersionRsp = encode(simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1202U, RoamResult::SUCCESS));
    badVersionRsp[0U] = 0x02U;
    service.process(FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP, badVersionRsp.data(), (uint32_t)badVersionRsp.size(), 0U);
    CHECK(host.sent.size() == 2U);
    CHECK(service.pendingCount() == 0U);
}

TEST_CASE("P25RoamingService home procedures", "[p25][fne][roaming][service][home]")
{
    FakeRoamingHost host;
    P25RoamingService home(&host);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
    home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);
    home.linkUp(HOME_SITE, true, false, 0xDEE00U, 0x911U);
    host.authorized.insert(0x0F4240U);

    SECTION("Authorized_Unit_Is_Accepted_And_Routed") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2001U), 1000U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        const RoamingMessage rsp = decodeSent(host.sent[0U]);
        CHECK(rsp.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK(rsp.hopCount == ROAM_DEFAULT_HOP_COUNT);
        CHECK(rsp.txnId == 0x2001U);
        CHECK(rsp.result == RoamResult::SUCCESS);
        CHECK(rsp.expires == 18000U);
        CHECK(rsp.access == RoamAccess::FULL);
        CHECK(rsp.flags == 0x00U);
        REQUIRE(host.routes.count(ROAMER.pack()) == 1U);
        CHECK(host.routes[ROAMER.pack()] == FNE_A);
        REQUIRE(home.homeRecords().size() == 1U);
        CHECK(home.homeRecords()[0U].serving == SERVING_13B);
        CHECK(home.homeRecords()[0U].expiresAtMs == 1000U + 18000000U);
    }

    SECTION("Unknown_Or_Disabled_Unit_Is_MME_SU_UNKNOWN") {
        const SUID unknown = { 0xDEE00U, 0x911U, 99U };
        deliver(home, FNE_A, servingReg(unknown, SERVING_13B, 0x2002U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(decodeSent(host.sent[0U]).result == RoamResult::MME_SU_UNKNOWN);
        CHECK(home.homeRecords().empty());
        CHECK(host.routes.empty());
    }

    SECTION("Duplicate_Request_Is_Idempotent") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2003U), 0U);
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2003U), 10U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(host.sent[0U].data == host.sent[1U].data);
        CHECK(home.homeRecords().size() == 1U);
        CHECK(home.homeRecords()[0U].expiresAtMs == 18000000U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    }

    SECTION("Refresh_From_The_Same_Serving_RFSS_Sends_No_Home_Deregistration") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2004U), 0U);
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2005U), 5000U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 2U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
        CHECK(home.homeRecords()[0U].expiresAtMs == 5000U + 18000000U);
    }

    SECTION("Move_Sends_Roamed_Home_Deregistration_To_The_Previous_Serving_RFSS") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2006U), 0U);
        deliver(home, FNE_B, servingReg(ROAMER, SERVING_222, 0x2007U), 0U);
        CHECK(countSent(host, FNE_B, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);
        const RoamingMessage dereg = lastSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG);
        CHECK(dereg.qualifier == RoamQualifier::ROAMED);
        CHECK(dereg.suid == ROAMER);
        CHECK(host.routes[ROAMER.pack()] == FNE_B);
        CHECK(home.pendingCount() == 1U);

        // the serving side's answer completes the home-originated transaction
        deliver(home, FNE_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, dereg.txnId, RoamResult::SUCCESS), 0U);
        CHECK(home.pendingCount() == 0U);
    }

    SECTION("Move_Behind_The_Same_Link_Leaves_The_Home_Deregistration_To_The_Serving_FNE") {
        const RfssIdentity serving13B2 = { 0xDEE00U, 0x13BU, 0x02U };
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2012U), 0U);
        deliver(home, FNE_A, servingReg(ROAMER, serving13B2, 0x2013U), 0U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 2U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
        CHECK(home.pendingCount() == 0U);
        REQUIRE(home.homeRecords().size() == 1U);
        CHECK(home.homeRecords()[0U].serving == serving13B2);
        CHECK(host.routes[ROAMER.pack()] == FNE_A);
    }

    SECTION("Home_Site_Registration_Is_Released_Silently") {
        host.localPeers[0x0F4240U] = HOME_SITE.peerId;
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2008U), 0U);
        CHECK(lastSent(host, HOME_SITE, NET_SUBFUNC::ROAM_HOME_DEREG).qualifier == RoamQualifier::ROAMED);
        REQUIRE(host.removedLocal.size() == 1U);
        CHECK(host.removedLocal[0U] == std::make_pair(HOME_SITE.peerId, 0x0F4240U));
    }

    SECTION("Serving_Deregistration_Only_From_The_Current_Serving_RFSS") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2009U), 0U);
        deliver(home, FNE_A, servingDereg(ROAMER, SERVING_222, 0x200AU), 0U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(home.homeRecords().size() == 1U);

        deliver(home, FNE_A, servingDereg(ROAMER, SERVING_13B, 0x200BU), 0U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK(home.homeRecords().empty());
        CHECK(host.routes.empty());

        deliver(home, FNE_A, servingDereg(ROAMER, SERVING_13B, 0x200CU), 0U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
    }

    SECTION("Non_Roamed_Home_Deregistration_On_RID_ACL_Removal") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x200DU), 0U);
        home.revalidateHomeRecords(100U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);

        host.authorized.clear();
        home.revalidateHomeRecords(200U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG).qualifier == RoamQualifier::NON_ROAMED);
        CHECK(home.homeRecords().empty());
        CHECK(host.routes.empty());
    }

    SECTION("Forced_Query_On_Operator_Request") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x200EU), 0U);
        REQUIRE(home.forcedQuery(ROAMER, 0U));
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_QUERY).queryType == RoamQueryType::FORCED);
        CHECK_FALSE(home.forcedQuery(SUID{ 0xDEE00U, 0x911U, 99U }, 0U));
    }

    SECTION("Records_Expire") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x200FU), 0U);
        home.clock(18000000U - 1U);
        CHECK(home.homeRecords().size() == 1U);
        home.clock(18000000U);
        CHECK(home.homeRecords().empty());
        CHECK(host.routes.empty());
    }

    SECTION("Home_Site_Registration_Deregisters_The_Serving_RFSS") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2010U), 0U);
        home.localRegistration(0x0F4240U, 10U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG).qualifier == RoamQualifier::ROAMED);
        CHECK(home.homeRecords().empty());
        home.localRegistration(0x0F4240U, 20U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
    }

    SECTION("Not_Confirmed_Presence_From_Another_Serving_RFSS_Must_Be_Confirmed") {
        // a lost Home Deregistration leaves the old serving RFSS refreshing with presence Not Confirmed (BACA 5.5.1(2b))
        deliver(home, FNE_B, servingReg(ROAMER, SERVING_222, 0x2014U), 0U);
        RoamingMessage stale = servingReg(ROAMER, SERVING_13B, 0x2015U);
        stale.presence = RoamPresence::NOT_CONFIRMED;
        deliver(home, FNE_A, stale, 1000U);

        const RoamingMessage rsp = lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK(rsp.txnId == 0x2015U);
        CHECK(rsp.result == RoamResult::MME_MUST_CONFIRM_SU_PRESENCE);
        CHECK(countSent(host, FNE_B, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
        REQUIRE(home.homeRecords().size() == 1U);
        CHECK(home.homeRecords()[0U].serving == SERVING_222);
        CHECK(home.homeRecords()[0U].link == FNE_B);
        CHECK(home.homeRecords()[0U].expiresAtMs == 18000000U);
        CHECK(host.routes[ROAMER.pack()] == FNE_B);

        // a confirmed presence from the same RFSS moves the SU as usual
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2016U), 2000U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        CHECK(countSent(host, FNE_B, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
        CHECK(home.homeRecords()[0U].serving == SERVING_13B);
    }

    SECTION("Not_Confirmed_Presence_From_The_Current_Serving_RFSS_Or_Without_A_Record_Is_Accepted") {
        RoamingMessage first = servingReg(ROAMER, SERVING_13B, 0x2017U);
        first.presence = RoamPresence::NOT_CONFIRMED;
        deliver(home, FNE_A, first, 0U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);

        RoamingMessage refresh = servingReg(ROAMER, SERVING_13B, 0x2018U);
        refresh.presence = RoamPresence::NOT_CONFIRMED;
        deliver(home, FNE_A, refresh, 5000U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
        CHECK(home.homeRecords()[0U].expiresAtMs == 5000U + 18000000U);
    }

    SECTION("Serving_Deregistration_Only_From_The_Link_Holding_The_Record") {
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2019U), 0U);

        // a forged Serving Deregistration naming the right serving RFSS but arriving on another link changes nothing
        deliver(home, FNE_B, servingDereg(ROAMER, SERVING_13B, 0x201AU), 0U);
        CHECK(lastSent(host, FNE_B, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::MME_OBJ_NOT_REG_AT_SERV);
        REQUIRE(home.homeRecords().size() == 1U);
        CHECK(home.homeRecords()[0U].link == FNE_A);
        CHECK(host.routes[ROAMER.pack()] == FNE_A);

        deliver(home, FNE_A, servingDereg(ROAMER, SERVING_13B, 0x201BU), 0U);
        CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_DEREG_RSP).result == RoamResult::SUCCESS);
        CHECK(home.homeRecords().empty());
    }

    SECTION("Non_Home_System_Without_A_Route_Is_Not_Answered") {
        const SUID other = { 0xDEE00U, 0x777U, 5U };
        deliver(home, FNE_A, servingReg(other, SERVING_13B, 0x2011U), 0U);
        CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 0U);
    }
}

TEST_CASE("P25RoamingService forwards Home Deregistration and Query to the serving host", "[p25][fne][roaming][service][serving]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);

    deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x3001U), 0U);
    deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x3001U, RoamResult::SUCCESS), 0U);
    REQUIRE(service.servingRecords().size() == 1U);
    host.sent.clear();

    SECTION("Home_Deregistration_Round_Trip") {
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x3002U, RoamQualifier::ROAMED), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == HOST_LINK);
        CHECK(decodeSent(host.sent[0U]).hopCount == 7U);

        deliver(service, HOST_LINK, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, 0x3002U, RoamResult::SUCCESS), 0U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(host.sent[1U].link == FNE_A);
        CHECK(service.servingRecords().empty());
    }

    SECTION("Home_Deregistration_And_Query_From_A_Host_Link_Are_Dropped") {
        // only links facing the home (FNE links) carry Home Deregistration and Query toward a serving host
        const P25RoamingLink otherHost = { 1002U, false };
        service.linkUp(otherHost, true, false, 0xDEE00U, 0x13BU);
        deliver(service, otherHost, simple(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x3005U, RoamQualifier::NON_ROAMED), 0U);
        deliver(service, otherHost, simple(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x3006U, RoamQueryType::FORCED), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);
        CHECK(service.servingRecords().size() == 1U);
    }

    SECTION("Home_Deregistration_For_An_Unknown_SUID_Is_Answered_Success") {
        // BACA 5.5.5(2b), (3): a Home Deregistration is not refused merely because the SU is not present
        const SUID unknown = { 0xDEE00U, 0x911U, 99U };
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG, unknown, 0x3003U, RoamQualifier::ROAMED), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        CHECK(decodeSent(host.sent[0U]).result == RoamResult::SUCCESS);
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Query_Round_Trip") {
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x3004U, RoamQueryType::NORMAL_HOME), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == HOST_LINK);

        RoamingMessage qrsp = simple(NET_SUBFUNC::ROAM_QUERY_RSP, ROAMER, 0x3004U, RoamResult::SUCCESS);
        qrsp.interested = 1U;
        deliver(service, HOST_LINK, qrsp, 0U);
        REQUIRE(host.sent.size() == 2U);
        CHECK(host.sent[1U].link == FNE_A);
        CHECK(decodeSent(host.sent[1U]).interested == 1U);
        CHECK(service.servingRecords().size() == 1U);
    }

    SECTION("Serving_Deregistration_From_The_Host_Clears_The_Served_Record") {
        deliver(service, HOST_LINK, servingDereg(ROAMER, SERVING_13B, 0x3005U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        CHECK(service.servingRecords().empty());
    }
}

TEST_CASE("P25RoamingService completes a dropped link's transactions as FAILED", "[p25][fne][roaming][service][link]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);

    deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x4001U), 0U);
    REQUIRE(service.pendingCount() == 1U);

    SECTION("Link_Drop") {
        service.linkDown(FNE_A);
        CHECK(service.pendingCount() == 0U);
        CHECK_FALSE(service.isLinkCapable(FNE_A));
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x4001U, RoamResult::SUCCESS), 0U);
        CHECK(host.sent.size() == 1U);

        // with the system link gone and no upstream, a new request cannot be routed
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x4002U), 0U);
        CHECK(host.sent.size() == 1U);
    }

    SECTION("Pending_Transactions_Expire") {
        service.clock(ROAM_FNE_PENDING_TIMEOUT_MS - 1U);
        CHECK(service.pendingCount() == 1U);
        service.clock(ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Pending_Transactions_Expire_On_Time_With_The_FNE_Tick") {
        // the FNE clocks the service every 100 ms with the wall clock, out of phase with the request; the timeout is
        //  measured from the request, so it is seen on the first tick at or after it and never earlier
        uint64_t now = 50U;
        for (; now < ROAM_FNE_PENDING_TIMEOUT_MS; now += 100U) {
            service.clock(now);
            REQUIRE(service.pendingCount() == 1U);
        }

        service.clock(now);
        CHECK(now - ROAM_FNE_PENDING_TIMEOUT_MS < 100U);
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("Host_Link_Drop_Clears_Served_Records") {
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x4001U, RoamResult::SUCCESS), 0U);
        REQUIRE(service.servingRecords().size() == 1U);
        service.linkDown(HOST_LINK);
        CHECK(service.servingRecords().empty());
    }

    SECTION("Upstream_Default_Is_Dropped_When_The_Link_Reconnects_Without_Roaming") {
        service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);
        service.linkUp(UPSTREAM, false, true, 0U, 0U);
        const SUID other = { 0xDEE00U, 0x777U, 5U };
        deliver(service, HOST_LINK, servingReg(other, SERVING_13B, 0x4003U), 0U);
        CHECK(host.sent.size() == 1U);
        CHECK(service.pendingCount() == 1U);
    }
}

TEST_CASE("P25RoamingService serving FNE deregisters a previous serving RFSS behind the same home link", "[p25][fne][roaming][service][chain]")
{
    // home H ($911) reaches serving FNE U ($13B) over one link; U serves hosts A and B, two RFSSs of system $13B
    const P25RoamingLink H_TO_U = { 2001U, false };
    const P25RoamingLink U_TO_H = { 3001U, true };
    const P25RoamingLink HOST_A = { 1001U, false };
    const P25RoamingLink HOST_B = { 1002U, false };
    const RfssIdentity RFSS_A = { 0xDEE00U, 0x13BU, 0x01U };
    const RfssIdentity RFSS_B = { 0xDEE00U, 0x13BU, 0x02U };

    FakeRoamingHost homeHost;
    P25RoamingService home(&homeHost);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(H_TO_U, true, true, 0xDEE00U, 0x13BU);
    homeHost.authorized.insert(0x0F4240U);

    FakeRoamingHost servingHost;
    P25RoamingService serving(&servingHost);
    serving.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    serving.linkUp(U_TO_H, true, true, 0xDEE00U, 0x911U);
    serving.linkUp(HOST_A, true, false, 0xDEE00U, 0x13BU);
    serving.linkUp(HOST_B, true, false, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, RFSS_B.rfssId);

    // the roamer registers through host A
    deliver(serving, HOST_A, servingReg(ROAMER, RFSS_A, 0x5001U), 0U);
    REQUIRE(pump(servingHost, U_TO_H, home, H_TO_U, 0U) == 1U);
    REQUIRE(pump(homeHost, H_TO_U, serving, U_TO_H, 0U) == 1U);
    REQUIRE(lastSent(servingHost, HOST_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    servingHost.sent.clear();

    // then through host B
    deliver(serving, HOST_B, servingReg(ROAMER, RFSS_B, 0x5002U), 1000U);
    REQUIRE(pump(servingHost, U_TO_H, home, H_TO_U, 1000U) == 1U);

    // the home answers only the success on the shared link, so nothing depends on delivery order
    REQUIRE(homeHost.sent.size() == 1U);
    CHECK(homeHost.sent[0U].subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    REQUIRE(pump(homeHost, H_TO_U, serving, U_TO_H, 1000U) == 1U);

    CHECK(lastSent(servingHost, HOST_B, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    CHECK(countSent(servingHost, HOST_B, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    const RoamingMessage dereg = lastSent(servingHost, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG);
    CHECK(dereg.qualifier == RoamQualifier::ROAMED);
    CHECK(dereg.suid == ROAMER);
    CHECK(dereg.hopCount == ROAM_DEFAULT_HOP_COUNT);
    REQUIRE(serving.servingRecords().size() == 1U);
    CHECK(serving.servingRecords()[0U].link == HOST_B);
    REQUIRE(home.homeRecords().size() == 1U);
    CHECK(home.homeRecords()[0U].serving == RFSS_B);
    CHECK(home.homeRecords()[0U].link == H_TO_U);
    CHECK(serving.pendingCount() == 1U);

    // host A's answer completes U's own transaction, never reaches the home and leaves B's record in place
    deliver(serving, HOST_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, dereg.txnId, RoamResult::SUCCESS), 1100U);
    CHECK(serving.pendingCount() == 0U);
    CHECK(countSent(servingHost, U_TO_H, NET_SUBFUNC::ROAM_HOME_DEREG_RSP) == 0U);
    REQUIRE(serving.servingRecords().size() == 1U);
    CHECK(serving.servingRecords()[0U].link == HOST_B);
}

TEST_CASE("P25RoamingService serving FNE keeps the later of two in-flight Serving Registrations when the answers arrive reversed", "[p25][fne][roaming][service][chain]")
{
    // serving FNE U ($13B) reaches the home ($911) upstream; hosts A and B both register the roamer before either
    // answer returns
    const P25RoamingLink U_TO_H = { 3001U, true };
    const P25RoamingLink HOST_A = { 1001U, false };
    const P25RoamingLink HOST_B = { 1002U, false };
    const RfssIdentity RFSS_A = { 0xDEE00U, 0x13BU, 0x01U };
    const RfssIdentity RFSS_B = { 0xDEE00U, 0x13BU, 0x02U };

    FakeRoamingHost servingHost;
    P25RoamingService serving(&servingHost);
    serving.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    serving.linkUp(U_TO_H, true, true, 0xDEE00U, 0x911U);
    serving.linkUp(HOST_A, true, false, 0xDEE00U, 0x13BU);
    serving.linkUp(HOST_B, true, false, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, RFSS_B.rfssId);

    deliver(serving, HOST_A, servingReg(ROAMER, RFSS_A, 0x5001U), 0U);
    deliver(serving, HOST_B, servingReg(ROAMER, RFSS_B, 0x5002U), 10U);
    REQUIRE(servingHost.sent.size() == 2U);
    REQUIRE(servingHost.sent[0U].link == U_TO_H);
    REQUIRE(servingHost.sent[1U].link == U_TO_H);
    const RoamingMessage fwdA = decodeSent(servingHost.sent[0U]);
    const RoamingMessage fwdB = decodeSent(servingHost.sent[1U]);
    servingHost.sent.clear();

    auto success = [](const RoamingMessage& request) {
        RoamingMessage rsp = simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, request.suid, request.txnId, RoamResult::SUCCESS);
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        return rsp;
    };

    // the later request is answered first
    deliver(serving, U_TO_H, success(fwdB), 20U);
    REQUIRE(serving.servingRecords().size() == 1U);
    CHECK(serving.servingRecords()[0U].link == HOST_B);
    CHECK(countSent(servingHost, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    servingHost.sent.clear();

    // the earlier request's answer is relayed, then that host is deregistered; the record stays with the later host
    deliver(serving, U_TO_H, success(fwdA), 30U);
    REQUIRE(servingHost.sent.size() == 2U);
    CHECK(servingHost.sent[0U].link == HOST_A);
    CHECK(servingHost.sent[0U].subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP);
    CHECK(servingHost.sent[1U].link == HOST_A);
    CHECK(servingHost.sent[1U].subFunc == NET_SUBFUNC::ROAM_HOME_DEREG);
    CHECK(decodeSent(servingHost.sent[1U]).qualifier == RoamQualifier::ROAMED);
    CHECK(countSent(servingHost, HOST_B, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    REQUIRE(serving.servingRecords().size() == 1U);
    CHECK(serving.servingRecords()[0U].link == HOST_B);
}

TEST_CASE("P25RoamingService home deregisters a previous serving RFSS behind another link in either delivery order", "[p25][fne][roaming][service][chain]")
{
    // home H ($911) reaches serving FNE U1 ($13B, host A) and serving FNE U2 ($222, host B) on separate links
    const P25RoamingLink H_TO_U1 = { 2001U, false };
    const P25RoamingLink H_TO_U2 = { 2002U, false };
    const P25RoamingLink U_TO_H = { 3001U, true };
    const P25RoamingLink HOST_A = { 1001U, false };
    const P25RoamingLink HOST_B = { 1002U, false };

    FakeRoamingHost homeHost;
    P25RoamingService home(&homeHost);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(H_TO_U1, true, true, 0xDEE00U, 0x13BU);
    home.linkUp(H_TO_U2, true, true, 0xDEE00U, 0x222U);
    homeHost.authorized.insert(0x0F4240U);

    FakeRoamingHost u1Host;
    P25RoamingService u1(&u1Host);
    u1.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    u1.linkUp(U_TO_H, true, true, 0xDEE00U, 0x911U);
    u1.linkUp(HOST_A, true, false, 0xDEE00U, 0x13BU);

    FakeRoamingHost u2Host;
    P25RoamingService u2(&u2Host);
    u2.setIdentity(0xDEE00U, 0x222U, ROAM_DEFAULT_EXPIRES);
    u2.linkUp(U_TO_H, true, true, 0xDEE00U, 0x911U);
    u2.linkUp(HOST_B, true, false, 0xDEE00U, 0x222U);

    deliver(u1, HOST_A, servingReg(ROAMER, SERVING_13B, 0x5101U), 0U);
    REQUIRE(pump(u1Host, U_TO_H, home, H_TO_U1, 0U) == 1U);
    REQUIRE(pump(homeHost, H_TO_U1, u1, U_TO_H, 0U) == 1U);
    REQUIRE(u1.servingRecords().size() == 1U);
    u1Host.sent.clear();

    deliver(u2, HOST_B, servingReg(ROAMER, SERVING_222, 0x5102U), 1000U);
    REQUIRE(pump(u2Host, U_TO_H, home, H_TO_U2, 1000U) == 1U);
    REQUIRE(countSent(homeHost, H_TO_U2, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);
    REQUIRE(countSent(homeHost, H_TO_U1, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);

    SECTION("Success_Delivered_First") {
        REQUIRE(pump(homeHost, H_TO_U2, u2, U_TO_H, 1000U) == 1U);
        REQUIRE(pump(homeHost, H_TO_U1, u1, U_TO_H, 1000U) == 1U);
    }

    SECTION("Home_Deregistration_Delivered_First") {
        REQUIRE(pump(homeHost, H_TO_U1, u1, U_TO_H, 1000U) == 1U);
        REQUIRE(pump(homeHost, H_TO_U2, u2, U_TO_H, 1000U) == 1U);
    }

    CHECK(lastSent(u2Host, HOST_B, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::SUCCESS);
    CHECK(countSent(u2Host, HOST_B, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    REQUIRE(u2.servingRecords().size() == 1U);
    CHECK(u2.servingRecords()[0U].link == HOST_B);
    REQUIRE(home.homeRecords().size() == 1U);
    CHECK(home.homeRecords()[0U].serving == SERVING_222);
    CHECK(home.homeRecords()[0U].link == H_TO_U2);

    // U1 relays the Home Deregistration to host A, and host A's answer back to the home
    const RoamingMessage dereg = lastSent(u1Host, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG);
    CHECK(dereg.qualifier == RoamQualifier::ROAMED);
    CHECK(dereg.hopCount == 7U);
    deliver(u1, HOST_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, dereg.txnId, RoamResult::SUCCESS), 1100U);
    CHECK(u1.servingRecords().empty());
    REQUIRE(pump(u1Host, U_TO_H, home, H_TO_U1, 1100U) == 1U);
    CHECK(home.pendingCount() == 0U);
    CHECK(homeHost.sent.empty());
}

TEST_CASE("P25RoamingService late Home Deregistration Response does not release a moved roamer", "[p25][fne][roaming][service][chain]")
{
    const P25RoamingLink HOST_A = { 1001U, false };
    const P25RoamingLink HOST_B = { 1002U, false };
    const RfssIdentity RFSS_A = { 0xDEE00U, 0x13BU, 0x01U };
    const RfssIdentity RFSS_B = { 0xDEE00U, 0x13BU, 0x02U };

    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U);
    service.linkUp(HOST_A, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(HOST_B, true, false, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, RFSS_B.rfssId);

    deliver(service, HOST_A, servingReg(ROAMER, RFSS_A, 0x6001U), 0U);
    deliver(service, UPSTREAM, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x6001U, RoamResult::SUCCESS), 0U);
    REQUIRE(service.servingRecords().size() == 1U);

    // a home-originated Home Deregistration is relayed toward host A and is still open
    deliver(service, UPSTREAM, simple(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x6002U, RoamQualifier::ROAMED), 0U);
    REQUIRE(countSent(host, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);

    // the roamer moves to host B behind the same home link; U deregisters host A itself
    deliver(service, HOST_B, servingReg(ROAMER, RFSS_B, 0x6003U), 10U);
    deliver(service, UPSTREAM, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x6003U, RoamResult::SUCCESS), 10U);
    REQUIRE(countSent(host, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG) == 2U);
    const RoamingMessage ownDereg = lastSent(host, HOST_A, NET_SUBFUNC::ROAM_HOME_DEREG);
    REQUIRE(service.servingRecords().size() == 1U);
    REQUIRE(service.servingRecords()[0U].link == HOST_B);

    // host A's late answer to the home's request is relayed upstream without releasing B's record
    deliver(service, HOST_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, 0x6002U, RoamResult::SUCCESS), 20U);
    CHECK(countSent(host, UPSTREAM, NET_SUBFUNC::ROAM_HOME_DEREG_RSP) == 1U);
    REQUIRE(service.servingRecords().size() == 1U);
    CHECK(service.servingRecords()[0U].link == HOST_B);

    // host A's answer to U's own request is consumed, also without releasing B's record
    deliver(service, HOST_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG_RSP, ROAMER, ownDereg.txnId, RoamResult::SUCCESS), 30U);
    CHECK(countSent(host, UPSTREAM, NET_SUBFUNC::ROAM_HOME_DEREG_RSP) == 1U);
    REQUIRE(service.servingRecords().size() == 1U);
    CHECK(service.servingRecords()[0U].link == HOST_B);
    CHECK(service.pendingCount() == 0U);
}

TEST_CASE("P25RoamingService creates no home record for a link that went down while the home lookups ran", "[p25][fne][roaming][service][link]")
{
    FakeRoamingHost host;
    P25RoamingService home(&host);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
    home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);
    host.authorized.insert(0x0F4240U);

    // the link drops between the unlocked capability check and the locked block that would record the roamer
    host.inAuthorize = [&](uint32_t) { home.linkDown(FNE_A); };
    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2101U), 1000U);
    CHECK(home.homeRecords().empty());
    CHECK(host.routes.empty());
    CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 0U);

    // a link still up records the roamer as before
    host.inAuthorize = nullptr;
    deliver(home, FNE_B, servingReg(ROAMER, SERVING_222, 0x2102U), 1000U);
    REQUIRE(home.homeRecords().size() == 1U);
    CHECK(home.homeRecords()[0U].link == FNE_B);
    REQUIRE(host.routes.count(ROAMER.pack()) == 1U);
    CHECK(host.routes[ROAMER.pack()] == FNE_B);
}

TEST_CASE("P25RoamingService keeps a home site registration made while a Serving Registration looked the unit up", "[p25][fne][roaming][service][home]")
{
    FakeRoamingHost host;
    P25RoamingService home(&host);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
    home.linkUp(HOME_SITE, true, false, 0xDEE00U, 0x911U);
    host.authorized.insert(0x0F4240U);
    host.localPeers[0x0F4240U] = HOME_SITE.peerId;

    // the unit registers afresh at its home site after the lookup found its old registration there
    host.inProfile = [&](uint32_t unitId) {
        home.localRegistration(unitId, 1000U);
        host.localPeers[unitId] = HOME_SITE.peerId;
    };
    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2201U), 1000U);
    CHECK(host.removedLocal.empty());
    CHECK(countSent(host, HOME_SITE, NET_SUBFUNC::ROAM_HOME_DEREG) == 0U);
    CHECK(host.localPeers.count(0x0F4240U) == 1U);
    CHECK(countSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP) == 1U);

    // without a registration in the window, a later Serving Registration releases the home site registration as before
    host.inProfile = nullptr;
    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2202U), 2000U);
    REQUIRE(host.removedLocal.size() == 1U);
    CHECK(host.removedLocal[0U].first == HOME_SITE.peerId);
    CHECK(countSent(host, HOME_SITE, NET_SUBFUNC::ROAM_HOME_DEREG) == 1U);
}

TEST_CASE("P25RoamingService keeps a home SU's route on the link of its home record after each change", "[p25][fne][roaming][service][routing]")
{
    FakeRoamingHost host;
    P25RoamingService home(&host);
    home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
    home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
    home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);
    host.authorized.insert(0x0F4240U);

    auto agrees = [&]() {
        P25RoamingService::HomeRecord rec;
        if (!home.homeRecord(ROAMER, rec)) {
            CHECK(host.routes.count(ROAMER.pack()) == 0U);
            return;
        }

        REQUIRE(host.routes.count(ROAMER.pack()) == 1U);
        CHECK(host.routes[ROAMER.pack()] == rec.link);
    };

    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2301U), 0U);
    agrees();
    CHECK(host.routes[ROAMER.pack()] == FNE_A);

    deliver(home, FNE_B, servingReg(ROAMER, SERVING_222, 0x2302U), 0U);
    agrees();
    CHECK(host.routes[ROAMER.pack()] == FNE_B);

    deliver(home, FNE_B, servingDereg(ROAMER, SERVING_222, 0x2303U), 0U);
    agrees();
    CHECK(host.routes.empty());

    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2304U), 0U);
    agrees();
    home.localRegistration(ROAMER.unitId, 0U);
    agrees();
    CHECK(host.routes.empty());

    deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x2305U), 0U);
    agrees();
    home.clock(ROAM_DEFAULT_EXPIRES * 1000U + 1U);
    agrees();
    CHECK(host.routes.empty());
}

TEST_CASE("P25RoamingService keeps a home SU's route on the link of its home record when two links register it at once", "[p25][fne][roaming][service][routing][concurrency]")
{
    const uint32_t ROUNDS = 20U;
    const uint32_t ITERATIONS = 200U;

    // encoded here, as Catch2 assertions are not made from the worker threads
    std::vector<std::vector<uint8_t>> fromA;
    std::vector<std::vector<uint8_t>> fromB;
    for (uint32_t i = 0U; i < ITERATIONS; ++i) {
        fromA.push_back(encode(servingReg(ROAMER, SERVING_13B, 0x10000U + i)));
        fromB.push_back(encode(servingReg(ROAMER, SERVING_222, 0x20000U + i)));
    }

    for (uint32_t round = 0U; round < ROUNDS; ++round) {
        ThreadSafeRoamingHost host;
        P25RoamingService home(&host);
        home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
        home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU);
        home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);

        auto run = [&home](const P25RoamingLink& link, const std::vector<std::vector<uint8_t>>& msgs) {
            for (const std::vector<uint8_t>& bytes : msgs) {
                home.process(link, NET_SUBFUNC::ROAM_SERVING_REG, bytes.data(), (uint32_t)bytes.size(), 0U);
            }
        };
        std::thread a(run, FNE_A, std::cref(fromA));
        std::thread b(run, FNE_B, std::cref(fromB));
        a.join();
        b.join();

        // whichever link won, the route names the link of the home record
        INFO("round " << round);
        P25RoamingService::HomeRecord rec;
        REQUIRE(home.homeRecord(ROAMER, rec));
        P25RoamingLink route;
        REQUIRE(host.route(ROAMER, route));
        CHECK(route == rec.link);
    }
}

TEST_CASE("P25RoamingService gives a system to the first link that claims it", "[p25][fne][roaming][service][identity]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    P25RoamingLink link;

    // first claim wins; a second link claiming the same system is recorded as not roaming capable
    CHECK(service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U));
    CHECK_FALSE(service.linkUp(FNE_B, true, true, 0xDEE00U, 0x911U));
    CHECK_FALSE(service.isLinkCapable(FNE_B));
    REQUIRE(service.systemLink(0xDEE00U, 0x911U, link));
    CHECK(link == FNE_A);

    // the same peer logging in again replaces its own claim
    CHECK(service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U));
    CHECK(service.isLinkCapable(FNE_A));
    CHECK(service.linkUp(FNE_A, true, true, 0xDEE00U, 0x222U));
    CHECK_FALSE(service.systemLink(0xDEE00U, 0x911U, link));
    CHECK(service.linkUp(FNE_B, true, true, 0xDEE00U, 0x911U));

    // the claim is released when its link goes down
    service.linkDown(FNE_A);
    CHECK(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x222U));
    REQUIRE(service.systemLink(0xDEE00U, 0x222U, link));
    CHECK(link == UPSTREAM);

    // an upstream master is held to the same rule
    service.linkDown(UPSTREAM);
    CHECK_FALSE(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U));
    CHECK_FALSE(service.isLinkCapable(UPSTREAM));

    // a host link carries this system's identity and is never refused as a duplicate
    CHECK(service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU));
    CHECK(service.linkUp(P25RoamingLink{ 1002U, false }, true, false, 0xDEE00U, 0x13BU));
}

TEST_CASE("P25RoamingService keeps a pinned system off an upstream link", "[p25][fne][roaming][service][identity][pin]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);

    P25RoamingPeerSystem pin;
    pin.peerId = FNE_A.peerId;
    pin.netId = 0xDEE00U;
    pin.sysId = 0x911U;
    service.setPinnedSystems({ pin });

    CHECK_FALSE(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U));
    CHECK(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U));
    CHECK(service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U));

    // without pins the upstream claim is taken
    service.setPinnedSystems({});
    service.linkDown(FNE_A);
    CHECK(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x911U));
}

TEST_CASE("P25RoamingService stores the negotiated version per link", "[p25][fne][roaming][service][version]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U, true, 1U);
    service.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U, true, 9U);
    CHECK(service.linkVersion(FNE_A) == 1U);
    CHECK(service.linkVersion(FNE_B) == ROAM_VERSION);
    CHECK(service.linkVersion(UPSTREAM) == ROAM_VERSION);

    // every message is sent in the link's version
    deliver(service, FNE_B, servingReg(ROAMER, SERVING_222, 0x1301U), 0U);
    REQUIRE(host.sent.size() == 1U);
    CHECK(host.sent[0U].link == FNE_A);
    CHECK(host.sent[0U].data[0U] == 0x01U);
}

TEST_CASE("P25RoamingService binds mobility messages to the links they can arrive on", "[p25][fne][roaming][service][binding]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);                         // toward the roamer's home
    service.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);                         // a serving system beyond this one
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);

    SECTION("A_Host_Names_This_System_As_Serving") {
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_222, 0x1401U), 0U);
        deliver(service, HOST_LINK, servingDereg(ROAMER, SERVING_222, 0x1402U), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);

        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x1403U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
    }

    SECTION("An_FNE_Never_Names_This_System_As_Serving") {
        deliver(service, FNE_B, servingReg(ROAMER, SERVING_13B, 0x1411U), 0U);
        deliver(service, FNE_B, servingDereg(ROAMER, SERVING_13B, 0x1412U), 0U);
        CHECK(host.sent.empty());
        CHECK(service.pendingCount() == 0U);
    }

    SECTION("The_Home_Requests_Retrace_The_Accepted_Registration") {
        // transit: the registration of a roamer served beyond FNE_B goes toward its home over FNE_A
        deliver(service, FNE_B, servingReg(ROAMER, SERVING_222, 0x1421U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x1421U, RoamResult::SUCCESS), 0U);
        P25RoamingService::ServingRecord record;
        REQUIRE(service.servingRecord(ROAMER, record));
        CHECK(record.link == FNE_B);
        CHECK(record.homeLink == FNE_A);
        host.sent.clear();

        // the home's query on the registration's path is relayed (the transit case)
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_QUERY, ROAMER, 0x1422U, RoamQueryType::NORMAL_HOME), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_B);
        host.sent.clear();

        // the same request from any other link did not come from the home and is answered Not Found
        deliver(service, UPSTREAM, simple(NET_SUBFUNC::ROAM_HOME_DEREG, ROAMER, 0x1423U, RoamQualifier::NON_ROAMED), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == UPSTREAM);
        const RoamingMessage rsp = decodeSent(host.sent[0U]);
        CHECK(rsp.subFunc == NET_SUBFUNC::ROAM_HOME_DEREG_RSP);
        CHECK(rsp.result == RoamResult::MME_SU_UNKNOWN);
        REQUIRE(service.servingRecord(ROAMER, record));
        CHECK(record.link == FNE_B);
    }
}

TEST_CASE("P25RoamingService caps what one link can make it hold", "[p25][fne][roaming][service][caps]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U);
    service.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);
    service.setLinkRecordCap(2U);
    CHECK(ROAM_MAX_LINK_RECORDS == 16384U);
    auto roamer = [](uint32_t unitId) { return SUID{ 0xDEE00U, 0x911U, unitId }; };

    SECTION("Open_Forwarded_Transactions") {
        // at the cap
        deliver(service, FNE_B, servingReg(roamer(1U), SERVING_222, 0x1501U), 0U);
        deliver(service, FNE_B, servingReg(roamer(2U), SERVING_222, 0x1502U), 0U);
        CHECK(service.pendingCount() == 2U);
        REQUIRE(host.sent.size() == 2U);
        host.sent.clear();

        // cap + 1 is treated as one without a route would be: not answered, so the originator times out
        deliver(service, FNE_B, servingReg(roamer(3U), SERVING_222, 0x1503U), 0U);
        CHECK(service.pendingCount() == 2U);
        CHECK(host.sent.empty());

        // another link is not affected, and an answer frees room
        deliver(service, HOST_LINK, servingReg(roamer(4U), SERVING_13B, 0x1504U), 0U);
        CHECK(service.pendingCount() == 3U);
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, roamer(1U), 0x1501U, RoamResult::MME_SU_REG_DISALLOWED), 0U);
        CHECK(service.pendingCount() == 2U);
        host.sent.clear();
        deliver(service, FNE_B, servingReg(roamer(3U), SERVING_222, 0x1505U), 0U);
        CHECK(service.pendingCount() == 3U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
    }

    SECTION("Served_Roamer_Records") {
        for (uint32_t unit = 1U; unit <= 2U; unit++) {
            deliver(service, FNE_B, servingReg(roamer(unit), SERVING_222, 0x1510U + unit), 0U);
            deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, roamer(unit), 0x1510U + unit, RoamResult::SUCCESS), 0U);
        }
        CHECK(service.servingRecords().size() == 2U);
        CHECK(service.pendingCount() == 0U);
        host.sent.clear();

        // a new roamer past the cap is not forwarded nor answered; a refresh of one already held is forwarded
        deliver(service, FNE_B, servingReg(roamer(3U), SERVING_222, 0x1521U), 0U);
        CHECK(host.sent.empty());
        deliver(service, FNE_B, servingReg(roamer(1U), SERVING_222, 0x1522U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, roamer(1U), 0x1522U, RoamResult::SUCCESS), 0U);
        host.sent.clear();

        // a deregistration frees room
        deliver(service, FNE_B, servingDereg(roamer(2U), SERVING_222, 0x1523U), 0U);
        deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_SERVING_DEREG_RSP, roamer(2U), 0x1523U, RoamResult::SUCCESS), 0U);
        CHECK(service.servingRecords().size() == 1U);
        host.sent.clear();
        deliver(service, FNE_B, servingReg(roamer(3U), SERVING_222, 0x1524U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
    }

    SECTION("Host_Group_Reports") {
        auto report = [&](uint32_t unitId, uint32_t txnId) {
            RoamingMessage msg;
            msg.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_AFFIL;
            msg.txnId = txnId;
            msg.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
            msg.suid = SUID{ 0xDEE00U, 0x13BU, unitId };
            host.sent.clear();
            deliver(service, HOST_LINK, msg, 0U);
            for (const SentMessage& sent : host.sent) {
                if (sent.link == HOST_LINK && sent.subFunc == NET_SUBFUNC::ROAM_HOST_GRP_AFFIL_RSP) {
                    return decodeSent(sent).groupStatus;
                }
            }
            return (uint8_t)0xFFU;
        };

        CHECK(report(1U, 0x1531U) != RoamGroupStatus::REJECTED);
        CHECK(report(2U, 0x1532U) != RoamGroupStatus::REJECTED);
        CHECK(report(3U, 0x1533U) == RoamGroupStatus::REJECTED);
        // a repeat of a held report is never refused
        CHECK(report(1U, 0x1534U) != RoamGroupStatus::REJECTED);

        // a removal frees room
        RoamingMessage unaffil;
        unaffil.subFunc = NET_SUBFUNC::ROAM_HOST_GRP_UNAFFIL;
        unaffil.txnId = 0x1535U;
        unaffil.sgid = SGID{ 0xDEE00U, 0x911U, 0x0FA1U };
        unaffil.suid = SUID{ 0xDEE00U, 0x13BU, 2U };
        deliver(service, HOST_LINK, unaffil, 0U);
        CHECK(report(3U, 0x1536U) != RoamGroupStatus::REJECTED);
    }
}

TEST_CASE("P25RoamingService serves systems of another WACN and refuses every WACN in BEE00 - BEEFF", "[p25][fne][roaming][service][wacn]")
{
    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
    service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
    // FNE_A presents a system of another WACN; the upstream default would take any system it does not know
    service.linkUp(FNE_A, true, true, 0x12345U, 0x911U);
    service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x500U);
    host.authorized.insert(0x000100U);

    const SUID crossRoamer = { 0x12345U, 0x911U, 0x0F4240U };
    const RfssIdentity crossServing = { 0x12345U, 0x911U, 0x00U };

    SECTION("Another_WACN_Is_Routed_Like_Another_System") {
        P25RoamingLink link;
        REQUIRE(service.systemLink(0x12345U, 0x911U, link));
        CHECK(link == FNE_A);
        // the same System ID in this WACN is another system, reached by the upstream default
        REQUIRE(service.systemLink(0xDEE00U, 0x911U, link));
        CHECK(link == UPSTREAM);

        deliver(service, HOST_LINK, servingReg(crossRoamer, SERVING_13B, 0x2001U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].link == FNE_A);
        CHECK(decodeSent(host.sent[0U]).suid == crossRoamer);
        CHECK(service.pendingCount() == 1U);
    }

    SECTION("A_Serving_System_Of_Another_WACN_Registers_A_Unit_Of_This_System") {
        const SUID own = { 0xDEE00U, 0x13BU, 0x000100U };
        deliver(service, FNE_A, servingReg(own, crossServing, 0x2002U), 0U);
        const RoamingMessage rsp = lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP);
        CHECK(rsp.result == RoamResult::SUCCESS);
        P25RoamingService::HomeRecord record;
        REQUIRE(service.homeRecord(own, record));
        CHECK(record.serving == crossServing);
    }

    for (uint32_t netId : { 0xBEE00U, 0xBEE5AU, 0xBEEFFU }) {
        DYNAMIC_SECTION("Protected_WACN_Refused_" << std::hex << netId) {
            P25RoamingLink link;
            CHECK_FALSE(service.systemLink(netId, 0x911U, link));
            CHECK_FALSE(service.systemLink(netId, 0x13BU, link));

            // a unit of the range: refused as disallowed, never relayed toward the upstream default
            const SUID unit = { netId, 0x911U, 0x0F4240U };
            deliver(service, HOST_LINK, servingReg(unit, SERVING_13B, 0x2010U), 0U);
            REQUIRE(host.sent.size() == 1U);
            CHECK(host.sent[0U].link == HOST_LINK);
            CHECK(decodeSent(host.sent[0U]).result == RoamResult::MME_SU_REG_DISALLOWED);
            CHECK(service.pendingCount() == 0U);
            P25RoamingService::ServingRecord serving;
            CHECK_FALSE(service.servingRecord(unit, serving));
            host.sent.clear();

            // a serving RFSS of the range registering a unit of this system: refused, no home record
            const SUID own = { 0xDEE00U, 0x13BU, 0x000100U };
            deliver(service, FNE_A, servingReg(own, RfssIdentity{ netId, 0x911U, 0x00U }, 0x2011U), 0U);
            CHECK(lastSent(host, FNE_A, NET_SUBFUNC::ROAM_SERVING_REG_RSP).result == RoamResult::MME_SU_REG_DISALLOWED);
            P25RoamingService::HomeRecord record;
            CHECK_FALSE(service.homeRecord(own, record));
            host.sent.clear();

            // a group of the range: refused as disallowed, never relayed
            RoamingMessage group;
            group.subFunc = NET_SUBFUNC::ROAM_GRP_SERVING_REG;
            group.txnId = 0x2012U;
            group.sgid = SGID{ netId, 0x911U, 0x0FA1U };
            group.serving = crossServing;
            deliver(service, FNE_A, group, 0U);
            REQUIRE(host.sent.size() == 1U);
            CHECK(host.sent[0U].link == FNE_A);
            CHECK(decodeSent(host.sent[0U]).result == RoamResult::MME_SG_REG_DISALLOWED);
            host.sent.clear();

            // deregistration and home requests of the range are dropped
            deliver(service, HOST_LINK, servingDereg(unit, SERVING_13B, 0x2013U), 0U);
            deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_HOME_DEREG, unit, 0x2014U, RoamQualifier::ROAMED), 0U);
            deliver(service, FNE_A, simple(NET_SUBFUNC::ROAM_QUERY, unit, 0x2015U, RoamQueryType::NORMAL_HOME), 0U);
            CHECK(host.sent.empty());
            CHECK(service.pendingCount() == 0U);
        }
    }
}

TEST_CASE("P25RoamingService states the group call permission only toward links that negotiated it", "[p25][fne][roaming][service][gcall]")
{
    // flags octet of a successful SERVING_REG_RSP (byte 20 of the 21-byte form)
    const uint32_t FLAGS_OFFSET = 20U;

    SECTION("Home_States_Its_Configured_Permission") {
        FakeRoamingHost host;
        host.unitProfile.groupCall = RoamGroupCall::EMERGENCY;
        P25RoamingService home(&host);
        home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
        home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, 1U, true);
        home.linkUp(FNE_B, true, true, 0xDEE00U, 0x222U);
        host.authorized.insert(0x0F4240U);

        // a negotiated link gets bit 6 (no non-emergency group calls) for u-gcall 2
        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x6001U), 0U);
        REQUIRE(host.sent.size() == 1U);
        REQUIRE(host.sent[0U].data.size() == MSG_ROAM_SERVING_REG_RSP_LEN);
        CHECK(host.sent[0U].data[FLAGS_OFFSET] == 0x40U);
        CHECK(P25Roaming::groupCallPermission(decodeSent(host.sent[0U]).flags) == RoamGroupCall::EMERGENCY);

        // a link without it (an older peer, which would reject the bit) gets the octet it always got
        deliver(home, FNE_B, servingReg(ROAMER, SERVING_222, 0x6002U), 10U);
        const SentMessage* older = nullptr;
        for (const SentMessage& sent : host.sent) {
            if (sent.link == FNE_B && sent.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP) {
                older = &sent;
            }
        }
        REQUIRE(older != nullptr);
        REQUIRE(older->data.size() == MSG_ROAM_SERVING_REG_RSP_LEN);
        CHECK(older->data[FLAGS_OFFSET] == 0x00U);
    }

    SECTION("Default_Permission_Leaves_The_Octet_Unchanged") {
        FakeRoamingHost host;
        P25RoamingService home(&host);
        home.setIdentity(0xDEE00U, 0x911U, ROAM_DEFAULT_EXPIRES);
        home.linkUp(FNE_A, true, true, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, 1U, true);
        host.authorized.insert(0x0F4240U);

        deliver(home, FNE_A, servingReg(ROAMER, SERVING_13B, 0x6003U), 0U);
        REQUIRE(host.sent.size() == 1U);
        CHECK(host.sent[0U].data[FLAGS_OFFSET] == 0x00U);
    }

    SECTION("Relay_Strips_The_Bits_Toward_A_Link_Without_Them") {
        FakeRoamingHost host;
        P25RoamingService service(&host);
        service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);
        const P25RoamingLink NEW_HOST = { 1002U, false };
        service.linkUp(HOST_LINK, true, false, 0xDEE00U, 0x13BU);
        service.linkUp(NEW_HOST, true, false, 0xDEE00U, 0x13BU, false, ROAM_VERSION, false, false, 1U, true);
        service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U, false, ROAM_VERSION, false, false, 1U, true);

        const SUID other = { 0xDEE00U, 0x911U, 0x0F4241U };
        deliver(service, HOST_LINK, servingReg(ROAMER, SERVING_13B, 0x6101U), 0U);
        deliver(service, NEW_HOST, servingReg(other, SERVING_13B, 0x6102U), 0U);
        REQUIRE(host.sent.size() == 2U);

        // the home answers both with radio inhibited and no group call permission at all
        RoamingMessage rsp = simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, ROAMER, 0x6101U, RoamResult::SUCCESS);
        rsp.flags = ROAM_FLAG_RADIO_INHIBITED | P25Roaming::groupCallFlags(RoamGroupCall::NONE);
        deliver(service, FNE_A, rsp, 0U);
        RoamingMessage rsp2 = simple(NET_SUBFUNC::ROAM_SERVING_REG_RSP, other, 0x6102U, RoamResult::SUCCESS);
        rsp2.flags = ROAM_FLAG_RADIO_INHIBITED | P25Roaming::groupCallFlags(RoamGroupCall::NONE);
        deliver(service, FNE_A, rsp2, 0U);
        REQUIRE(host.sent.size() == 4U);

        // the older host keeps radio inhibited but reads both permissions, as for an absent u-gcall
        CHECK(host.sent[2U].link == HOST_LINK);
        CHECK(host.sent[2U].data[FLAGS_OFFSET] == 0x80U);
        // the host that negotiated the bits gets them
        CHECK(host.sent[3U].link == NEW_HOST);
        CHECK(host.sent[3U].data[FLAGS_OFFSET] == 0xE0U);
    }
}

TEST_CASE("P25RoamingService sends the roaming WUID ranges of the system to its site hosts that take them", "[p25][fne][roaming][service][wuidranges]")
{
    const P25RoamingLink SITE_A = { 1101U, false };
    const P25RoamingLink SITE_B = { 1102U, false };
    const P25RoamingLink SITE_OLD = { 1103U, false };
    const P25RoamingLink SITE_PLAIN = { 1104U, false };

    FakeRoamingHost host;
    P25RoamingService service(&host);
    service.setIdentity(0xDEE00U, 0x13BU, ROAM_DEFAULT_EXPIRES);

    // the ROAM_HOST_WUID_RANGES sent on a link, in send order
    auto rangesTo = [&host](const P25RoamingLink& link) {
        std::vector<std::vector<uint8_t>> out;
        for (const SentMessage& m : host.sent) {
            if (m.link == link && m.subFunc == NET_SUBFUNC::ROAM_HOST_WUID_RANGES) {
                out.push_back(m.data);
            }
        }
        return out;
    };

    // hand-built: version 1, hop count 8, transaction ID 0, count, then each range's first and last WUID (3 octets each)
    const std::vector<uint8_t> systemPoolOnly = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U,
        0x89U, 0x54U, 0x40U, 0x89U, 0x54U, 0x4AU };                                 // 9000000 - 9000010
    const std::vector<uint8_t> systemPoolAndSiteB = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x02U,
        0x89U, 0x54U, 0x40U, 0x89U, 0x54U, 0x4AU,                                   // 9000000 - 9000010
        0x8AU, 0xDAU, 0xE0U, 0x8AU, 0xDAU, 0xEAU };                                 // 9100000 - 9100010
    const std::vector<uint8_t> none = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };

    SECTION("Sent_At_Login_With_The_System_Pool") {
        service.setWuidPool(9000000U, 9000010U);
        REQUIRE(service.linkUp(SITE_A, true, false, 0xDEE00U, 0x13BU, true, 1U, true));
        CHECK(rangesTo(SITE_A).empty());                                            // nothing before the ACK

        // a site whose pool holds the system pool adds nothing to it
        service.hostWuidRanges(SITE_A, true, 9000000U, 9000010U);
        REQUIRE(rangesTo(SITE_A).size() == 1U);
        CHECK(rangesTo(SITE_A)[0U] == systemPoolOnly);
    }

    SECTION("Not_Sent_To_A_Host_That_Did_Not_Ask_Or_Did_Not_Negotiate_Roaming_Or_To_An_FNE") {
        service.setWuidPool(9000000U, 9000010U);

        // a roaming host built before the ranges does not ask for them
        REQUIRE(service.linkUp(SITE_OLD, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_OLD, false, 0U, 0U);
        // a host without roaming
        CHECK_FALSE(service.linkUp(SITE_PLAIN, false, false, 0U, 0U));
        service.hostWuidRanges(SITE_PLAIN, true, 9300000U, 9300010U);
        // an FNE link and an upstream link, whatever they offered
        REQUIRE(service.linkUp(FNE_A, true, true, 0xDEE00U, 0x911U, true, 1U));
        service.hostWuidRanges(FNE_A, true, 9400000U, 9400010U);
        REQUIRE(service.linkUp(UPSTREAM, true, true, 0xDEE00U, 0x222U, true, 1U));
        service.hostWuidRanges(UPSTREAM, true, 9400000U, 9400010U);

        CHECK(host.sent.empty());
        // none of their pools counts
        REQUIRE(service.wuidRanges().size() == 1U);
        CHECK(service.wuidRanges()[0U].start == 9000000U);
        CHECK(service.wuidRanges()[0U].end == 9000010U);
    }

    SECTION("No_Ranges_Known_Sends_Nothing") {
        REQUIRE(service.linkUp(SITE_A, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_A, true, 0U, 0U);
        CHECK(host.sent.empty());

        // an invalid pool a host states is not reported
        REQUIRE(service.linkUp(SITE_B, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_B, true, 9100010U, 9100000U);
        service.hostWuidRanges(SITE_B, true, 9100000U, 0xFFFFFCU);
        CHECK(host.sent.empty());
        CHECK(service.wuidRanges().empty());
    }

    SECTION("Refreshed_While_The_Link_Is_Up_As_Other_Sites_Come_And_Go") {
        service.setWuidPool(9000000U, 9000010U);
        REQUIRE(service.linkUp(SITE_A, true, false, 0xDEE00U, 0x13BU, true, 1U, true));
        service.hostWuidRanges(SITE_A, true, 9000000U, 9000010U);
        REQUIRE(rangesTo(SITE_A).size() == 1U);

        // a site with a pool of its own outside the system pool logs in: both sites hear of both ranges
        REQUIRE(service.linkUp(SITE_B, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_B, true, 9100000U, 9100010U);
        REQUIRE(rangesTo(SITE_A).size() == 2U);
        CHECK(rangesTo(SITE_A)[1U] == systemPoolAndSiteB);
        REQUIRE(rangesTo(SITE_B).size() == 1U);
        CHECK(rangesTo(SITE_B)[0U] == systemPoolAndSiteB);

        // logging in again with the same pool changes nothing for the others
        REQUIRE(service.linkUp(SITE_B, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_B, true, 9100000U, 9100010U);
        CHECK(rangesTo(SITE_A).size() == 2U);
        REQUIRE(rangesTo(SITE_B).size() == 2U);
        CHECK(rangesTo(SITE_B)[1U] == systemPoolAndSiteB);

        // the site leaves: the other is told its pool is gone
        service.linkDown(SITE_B);
        REQUIRE(rangesTo(SITE_A).size() == 3U);
        CHECK(rangesTo(SITE_A)[2U] == systemPoolOnly);
        CHECK(rangesTo(SITE_B).size() == 2U);

        // a site logging in again without roaming ends its pool as well
        REQUIRE(service.linkUp(SITE_B, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_B, true, 9100000U, 9100010U);
        REQUIRE(rangesTo(SITE_A).size() == 4U);
        CHECK_FALSE(service.linkUp(SITE_B, false, false, 0U, 0U));
        service.hostWuidRanges(SITE_B, false, 0U, 0U);
        REQUIRE(rangesTo(SITE_A).size() == 5U);
        CHECK(rangesTo(SITE_A)[4U] == systemPoolOnly);
    }

    SECTION("Last_Range_Withdrawn_With_An_Empty_Message") {
        REQUIRE(service.linkUp(SITE_A, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_A, true, 0U, 0U);
        REQUIRE(service.linkUp(SITE_B, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_B, true, 9100000U, 9100010U);
        REQUIRE(rangesTo(SITE_A).size() == 1U);

        service.linkDown(SITE_B);
        REQUIRE(rangesTo(SITE_A).size() == 2U);
        CHECK(rangesTo(SITE_A)[1U] == none);
    }

    SECTION("At_Most_Sixteen_Ranges") {
        REQUIRE(service.linkUp(SITE_A, true, false, 0xDEE00U, 0x13BU, true, 1U));
        service.hostWuidRanges(SITE_A, true, 0U, 0U);
        for (uint32_t i = 0U; i < ROAM_HOST_WUID_RANGES_MAX + 1U; i++) {
            const P25RoamingLink site = { 1200U + i, false };
            REQUIRE(service.linkUp(site, true, false, 0xDEE00U, 0x13BU, true, 1U));
            service.hostWuidRanges(site, false, 100000U + i * 100U, 100000U + i * 100U + 10U);
        }

        // the lowest sixteen are carried
        const std::vector<WuidRange> ranges = service.wuidRanges();
        REQUIRE(ranges.size() == ROAM_HOST_WUID_RANGES_MAX);
        CHECK(ranges.front().start == 100000U);
        CHECK(ranges.back().start == 100000U + (ROAM_HOST_WUID_RANGES_MAX - 1U) * 100U);
        const std::vector<std::vector<uint8_t>> sent = rangesTo(SITE_A);
        REQUIRE_FALSE(sent.empty());
        CHECK(sent.back().size() == MSG_ROAM_HOST_WUID_RANGES_MAX_LEN);
    }
}
