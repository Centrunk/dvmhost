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
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/P25RoamingService.h"
#include "fne/network/P25RoamingSuppDataService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"

#include <functional>
#include <map>
#include <set>
#include <vector>

using namespace network;
using namespace network::roaming;

// The link rule of P25 roaming applied to supplementary data: a request or Group SD interest registration from another
//  FNE names the one system it speaks for (the calling serving RFSS for the calling home role, the source's home for
//  the called home role, the destination's home for the called serving role, the serving RFSS for an interest
//  registration), and is accepted only from the link of that system or a link system.p25RoamingPeerSystems lists the
//  system behind.

namespace {
    /** @brief Shared harness clock in milliseconds. */
    uint64_t g_now = 1000U;
    /** @brief Next transaction ID and tag sequence of an injected message. */
    uint32_t g_seq = 0x3000U;

    /** @brief Delivery function for one link. */
    typedef std::function<void(uint8_t, const uint8_t*, uint32_t)> Delivery;

    /** @brief WACN ID of every system in these tests. */
    const uint32_t WACN = 0xDEE00U;
    /** @brief System ID of the FNE under test. */
    const uint32_t NODE_SYS = 0x500U;
    /** @brief SU X of system $911. */
    const SUID X = { WACN, 0x911U, 0x0F4240U };
    /** @brief SU Y of system $222, roaming at the FNE under test in the serving tests. */
    const SUID Y = { WACN, 0x222U, 0x00002AU };
    /** @brief SU Z of the system under test, at its home site. */
    const SUID Z = { WACN, NODE_SYS, 0x00002BU };
    /** @brief SU Z2 of the system under test, at its home site. */
    const SUID Z2 = { WACN, NODE_SYS, 0x00002CU };
    /** @brief Group G of system $222. */
    const SGID G = { WACN, 0x222U, 0x0100U };
    /** @brief Calling serving RFSS of system $13B. */
    const RfssIdentity SERVING_13B = { WACN, 0x13BU, 1U };
    /** @brief Serving RFSS of system $333 interested in G. */
    const RfssIdentity SERVING_333 = { WACN, 0x333U, 1U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One message a fake endpoint received.
     */
    struct Received {
        uint8_t subFunc;                                //!< ROAMING sub-function.
        std::vector<uint8_t> data;                      //!< Message bytes.
    };

    /**
     * @brief Decodes the supplementary data messages of one sub-function from a capture.
     * @param rx Capture.
     * @param subFunc Sub-function.
     * @returns std::vector<SuppDataMessage> Messages.
     */
    std::vector<SuppDataMessage> decodeAll(const std::vector<Received>& rx, uint8_t subFunc)
    {
        std::vector<SuppDataMessage> out;
        for (const Received& r : rx) {
            SuppDataMessage msg;
            if (r.subFunc == subFunc && P25RoamingSuppData::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), msg) == RoamDecode::OK)
                out.push_back(msg);
        }
        return out;
    }

    /**
     * @brief Decodes the Group SD interest messages of one sub-function from a capture.
     * @param rx Capture.
     * @param subFunc Sub-function.
     * @returns std::vector<SuppDataInterestMessage> Messages.
     */
    std::vector<SuppDataInterestMessage> decodeInterestAll(const std::vector<Received>& rx, uint8_t subFunc)
    {
        std::vector<SuppDataInterestMessage> out;
        for (const Received& r : rx) {
            SuppDataInterestMessage msg;
            if (r.subFunc == subFunc &&
                P25RoamingSuppData::decodeInterest(r.subFunc, r.data.data(), (uint32_t)r.data.size(), msg) == RoamDecode::OK)
                out.push_back(msg);
        }
        return out;
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief The FNE under test: production mobility and supplementary data services whose sends are delivered to the
     *  fake endpoints wired to its links.
     */
    class SdFne : public P25RoamingServiceHost, public P25RoamingSuppDataHost {
    public:
        /**
         * @brief Initializes a new instance of the SdFne class.
         * @param net System WACN ID.
         * @param sys System ID.
         */
        SdFne(uint32_t net, uint32_t sys) :
            netId(net),
            sysId(sys),
            mobility(this),
            sd(&mobility, this, this),
            authorized(),
            localPeers(),
            links(),
            warnings(0U)
        {
            mobility.setIdentity(net, sys, ROAM_DEFAULT_EXPIRES);
        }
        SdFne(const SdFne&) = delete;
        SdFne& operator=(const SdFne&) = delete;

        /**
         * @brief Delivers a send to the endpoint wired to the link.
         * @param link Link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool True if the link is wired.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override
        {
            auto it = links.find(link.key());
            if (it == links.end()) {
                return false;
            }

            it->second(subFunc, data, length);
            return true;
        }
        /**
         * @brief Answers from the authorized set.
         * @param unitId Unit ID.
         * @returns bool True if authorized.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { return authorized.count(unitId) > 0U; }
        /**
         * @brief Answers from the home-site registration map.
         * @param unitId Unit ID.
         * @returns uint32_t Home site peer ID or 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override
        {
            auto it = localPeers.find(unitId);
            return (it == localPeers.end()) ? 0U : it->second;
        }
        /**
         * @brief Removes a home-site registration.
         * @param peerId Home site peer ID.
         * @param unitId Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override
        {
            (void)peerId;
            localPeers.erase(unitId);
        }
        /**
         * @brief Ignores SUID routes.
         * @param suid SUID.
         * @param link Link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Ignores SUID routes.
         * @param suid SUID.
         * @param link Link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Homes no group.
         * @param groupId Group ID.
         * @param profile Profile (left at defaults).
         * @returns bool False.
         */
        bool findHomeGroup(uint32_t groupId, GroupServiceProfile& profile) override
        {
            (void)groupId;
            (void)profile;
            return false;
        }
        /**
         * @brief Counts the rate-limiter calls (every warning is logged).
         * @param peerId Peer ID.
         * @param suppressed Suppressed count (always 0).
         * @returns bool True.
         */
        bool ingressDropWarn(uint32_t peerId, uint32_t& suppressed) override
        {
            (void)peerId;
            suppressed = 0U;
            warnings++;
            return true;
        }
        /**
         * @brief Holds no local affiliation.
         * @param peerId Host peer ID.
         * @param suid Unit.
         * @param own Flag indicating an own unit.
         * @returns uint32_t 0.
         */
        uint32_t localGroupAffiliation(uint32_t peerId, const SUID& suid, bool own) override
        {
            (void)peerId;
            (void)suid;
            (void)own;
            return 0U;
        }
        /**
         * @brief Holds no local group peer.
         * @param groupId Talkgroup.
         * @returns std::vector<uint32_t> Empty.
         */
        std::vector<uint32_t> localGroupPeers(uint32_t groupId) override
        {
            (void)groupId;
            return std::vector<uint32_t>();
        }
        /**
         * @brief Ignores group emergencies.
         * @param msg Request.
         * @param hostPeers Host peers holding the group.
         */
        void groupEmergency(const SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override
        {
            (void)msg;
            (void)hostPeers;
        }

        /**
         * @brief Dispatches a received ROAMING message as the FNE does.
         * @param link Ingress link.
         * @param subFunc ROAMING sub-function.
         * @param data Message bytes.
         * @param length Message length.
         */
        void receive(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
        {
            if (P25RoamingSuppData::isSuppDataMessage(subFunc, data, length))
                sd.process(link, subFunc, data, length, g_now);
            else
                mobility.process(link, subFunc, data, length, g_now);
        }

        uint32_t netId;
        uint32_t sysId;
        P25RoamingService mobility;
        P25RoamingSuppDataService sd;
        std::set<uint32_t> authorized;
        std::map<uint32_t, uint32_t> localPeers;
        std::map<uint64_t, Delivery> links;
        uint32_t warnings;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One link of the FNE under test, to a site host of its own system or to an FNE of another system, that
     *  records what the FNE sends on it and sends what a test tells it to.
     */
    class Endpoint {
    public:
        /**
         * @brief Initializes a new instance of the Endpoint class and brings its link up.
         * @param owner FNE under test.
         * @param peerId Link peer ID.
         * @param fneLink Flag indicating the far end is an FNE of another system.
         * @param net WACN ID the far end presents.
         * @param sys System ID the far end presents.
         * @param upstream Flag indicating the link is the FNE's upstream master connection.
         */
        Endpoint(SdFne& owner, uint32_t peerId, bool fneLink, uint32_t net, uint32_t sys, bool upstream = false) :
            fne(owner),
            link({ peerId, upstream }),
            netId(net),
            sysId(sys),
            rx()
        {
            fne.mobility.linkUp(link, true, fneLink, net, sys, false);
            fne.links[link.key()] = [this](uint8_t s, const uint8_t* d, uint32_t l) { rx.push_back({ s, std::vector<uint8_t>(d, d + l) }); };
        }
        Endpoint(const Endpoint&) = delete;
        Endpoint& operator=(const Endpoint&) = delete;

        /**
         * @brief Sends a supplementary data message to the FNE.
         * @param msg Message.
         */
        void send(const SuppDataMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
            const uint32_t len = P25RoamingSuppData::encode(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            fne.receive(link, msg.subFunc, buffer, len);
        }
        /**
         * @brief Sends a Group SD interest message to the FNE.
         * @param msg Message.
         */
        void send(const SuppDataInterestMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
            const uint32_t len = P25RoamingSuppData::encodeInterest(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            fne.receive(link, msg.subFunc, buffer, len);
        }
        /**
         * @brief Sends a mobility message to the FNE.
         * @param msg Message.
         */
        void send(const RoamingMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            fne.receive(link, msg.subFunc, buffer, len);
        }
        /**
         * @brief Gets the supplementary data messages of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns std::vector<SuppDataMessage> Messages.
         */
        std::vector<SuppDataMessage> received(uint8_t subFunc) const { return decodeAll(rx, subFunc); }
        /**
         * @brief Gets the Group SD interest messages of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns std::vector<SuppDataInterestMessage> Messages.
         */
        std::vector<SuppDataInterestMessage> receivedInterest(uint8_t subFunc) const { return decodeInterestAll(rx, subFunc); }
        /**
         * @brief Gets the result of the single SD_RSP received so far.
         * @returns uint8_t Result (REQUIREs exactly one SD_RSP).
         */
        uint8_t onlyResult() const
        {
            const std::vector<SuppDataMessage> rsp = received(NET_SUBFUNC::ROAM_SD_RSP);
            REQUIRE(rsp.size() == 1U);
            return rsp[0U].result;
        }

        SdFne& fne;
        P25RoamingLink link;
        uint32_t netId;
        uint32_t sysId;
        std::vector<Received> rx;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief The FNE under test ($500) with one site host of its own and FNE links to systems $13B (calling serving of
     *  X), $911 (home of X), $222 (home of Y and G), $333 (a serving interested in G) and $444 (a neighbour that is none
     *  of those). Z and Z2 are units of $500 at the site host.
     */
    class Node {
    public:
        /**
         * @brief Initializes a new instance of the Node class.
         */
        Node() :
            fne(WACN, NODE_SYS),
            host(fne, 1001U, false, WACN, NODE_SYS),
            s(fne, 6001U, true, WACN, 0x13BU),
            h1(fne, 6002U, true, WACN, 0x911U),
            h2(fne, 6003U, true, WACN, 0x222U),
            s2(fne, 6004U, true, WACN, 0x333U),
            w(fne, 6005U, true, WACN, 0x444U)
        {
            fne.authorized.insert(Z.unitId);
            fne.authorized.insert(Z2.unitId);
            fne.localPeers[Z.unitId] = host.link.peerId;
            fne.localPeers[Z2.unitId] = host.link.peerId;
        }

        /**
         * @brief Configures one system.p25RoamingPeerSystems entry (replacing any other) for an FNE link, pinned to the
         *  system the link presents, with the given systems behind it.
         * @param on FNE link.
         * @param systems Systems behind the link.
         */
        void behind(const Endpoint& on, const std::vector<RfssIdentity>& systems)
        {
            P25RoamingPeerSystem entry;
            entry.peerId = on.link.peerId;
            entry.netId = on.netId;
            entry.sysId = on.sysId;
            entry.behind = systems;
            fne.mobility.setPinnedSystems({ entry });
        }
        /**
         * @brief Clears every endpoint's received messages and the warning count.
         */
        void clear()
        {
            for (Endpoint* e : { &host, &s, &h1, &h2, &s2, &w }) {
                e->rx.clear();
            }
            fne.warnings = 0U;
        }
        /**
         * @brief Gets the number of open supplementary data transactions.
         * @returns size_t Transaction count.
         */
        size_t transactions() const { return FNETestHooks::sdTransactionCount(fne.sd); }
        /**
         * @brief Registers Y at the site host: the Serving Registration goes to $222 over h2, which accepts it.
         */
        void serveY()
        {
            RoamingMessage reg;
            reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
            reg.txnId = ++g_seq;
            reg.suid = Y;
            reg.serving = { WACN, NODE_SYS, 1U };
            reg.presence = RoamPresence::CONFIRMED;
            host.send(reg);

            RoamingMessage fwd;
            bool found = false;
            for (const Received& r : h2.rx) {
                if (r.subFunc == NET_SUBFUNC::ROAM_SERVING_REG &&
                    P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), fwd) == RoamDecode::OK) {
                    found = true;
                }
            }
            REQUIRE(found);

            RoamingMessage rsp;
            rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
            rsp.txnId = fwd.txnId;
            rsp.suid = Y;
            rsp.result = RoamResult::SUCCESS;
            rsp.expires = ROAM_DEFAULT_EXPIRES;
            rsp.access = RoamAccess::FULL;
            h2.send(rsp);

            P25RoamingService::ServingRecord rec;
            REQUIRE(fne.mobility.servingRecord(Y, rec));
            REQUIRE(rec.homeLink == h2.link);
            clear();
        }
        /**
         * @brief Relays the Group SD interest registration of SERVING_333 in G from s2 to h2 and lets h2 accept it, so
         *  that a group request from $222 naming SERVING_333 is relayed to s2.
         */
        void relayInterest()
        {
            s2.send(interest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, SERVING_333));
            const std::vector<SuppDataInterestMessage> fwd = h2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG);
            REQUIRE(fwd.size() == 1U);

            SuppDataInterestMessage rsp = fwd[0U];
            rsp.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP;
            rsp.result = SuppDataInterestResult::SUCCESS;
            rsp.expires = ROAM_DEFAULT_EXPIRES;
            h2.send(rsp);

            const std::vector<SuppDataInterestMessage> answered = s2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
            REQUIRE(answered.size() == 1U);
            REQUIRE(answered[0U].result == SuppDataInterestResult::SUCCESS);
            clear();
        }

        /**
         * @brief Builds a unit-addressed SD_REQ from another FNE asking for a role, tagged by SERVING_13B.
         * @param function Function.
         * @param role Target role.
         * @param source Source SU.
         * @param dest Destination SU.
         * @returns SuppDataMessage Request.
         */
        static SuppDataMessage unitRequest(uint8_t function, uint8_t role, const SUID& source, const SUID& dest)
        {
            SuppDataMessage msg;
            msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
            msg.txnId = ++g_seq;
            msg.tagSeq = g_seq;
            msg.tagRfss = SERVING_13B;
            msg.source = source;
            msg.destUnit = dest;
            msg.function = function;
            msg.targetRole = role;
            return msg;
        }
        /**
         * @brief Builds a group-addressed SD_REQ from the group home toward SERVING_333 (destination serving role).
         * @returns SuppDataMessage Request.
         */
        static SuppDataMessage groupRequest()
        {
            SuppDataMessage msg = unitRequest(SuppDataFunction::EMERG_ALARM_CANCEL, SuppDataRole::CALLED_SERVING, X, SUID());
            msg.groupDest = true;
            msg.destGroup = G;
            msg.serving = SERVING_333;
            return msg;
        }
        /**
         * @brief Builds a Group SD interest registration or deregistration for G.
         * @param subFunc ROAM_SD_INTEREST_REG or ROAM_SD_INTEREST_DEREG.
         * @param serving Serving RFSS named.
         * @returns SuppDataInterestMessage Message.
         */
        static SuppDataInterestMessage interest(uint8_t subFunc, const RfssIdentity& serving)
        {
            SuppDataInterestMessage msg;
            msg.subFunc = subFunc;
            msg.txnId = ++g_seq;
            msg.sgid = G;
            msg.serving = serving;
            return msg;
        }

        SdFne fne;
        Endpoint host;
        Endpoint s;
        Endpoint h1;
        Endpoint h2;
        Endpoint s2;
        Endpoint w;
    };
} // namespace

TEST_CASE("P25 roaming SD binding: the calling home role is taken at a transit FNE only from a link of the calling serving system",
    "[p25][fne][roaming][sd][binding]")
{
    Node node;

    // X ($911) at $13B: the calling serving asks for the calling home role; this FNE is in transit toward $911
    SECTION("Refused from a neighbour of another system, accepted from the calling serving") {
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLING_HOME, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_CALLING_NR);
        CHECK(node.h1.rx.empty());
        CHECK(node.transactions() == 0U);
        CHECK(node.fne.warnings == 1U);

        // positive control, differing only in the arrival link
        node.s.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLING_HOME, X, Y));
        CHECK(node.s.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        REQUIRE(node.h1.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.h1.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].targetRole == SuppDataRole::CALLING_HOME);
        CHECK(node.transactions() == 1U);
    }

    SECTION("Accepted with the calling serving behind the link, refused with the entry on another link") {
        node.behind(node.h1, { RfssIdentity{ WACN, 0x13BU, 0x00U } });
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLING_HOME, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_CALLING_NR);
        CHECK(node.h1.rx.empty());
        CHECK(node.transactions() == 0U);

        node.behind(node.w, { RfssIdentity{ WACN, 0x13BU, 0x00U } });
        node.clear();
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLING_HOME, X, Y));
        CHECK(node.w.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        CHECK(node.h1.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.fne.warnings == 0U);
    }
}

TEST_CASE("P25 roaming SD binding: the called home role is taken only from a link of the source's home system",
    "[p25][fne][roaming][sd][binding]")
{
    Node node;

    SECTION("Transit: refused from a neighbour of another system, accepted from the source's home") {
        node.w.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(node.h2.rx.empty());
        CHECK(node.transactions() == 0U);
        CHECK(node.fne.warnings == 1U);

        // positive control, differing only in the arrival link
        node.h1.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Y));
        CHECK(node.h1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        REQUIRE(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].targetRole == SuppDataRole::CALLED_HOME);
    }

    SECTION("Transit: accepted with the source's home behind the link, refused with the entry on another link") {
        node.behind(node.s, { RfssIdentity{ WACN, 0x911U, 0x00U } });
        node.w.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(node.h2.rx.empty());

        node.behind(node.w, { RfssIdentity{ WACN, 0x911U, 0x00U } });
        node.clear();
        node.w.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Y));
        CHECK(node.w.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        CHECK(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    }

    SECTION("Destination home: refused from a neighbour of another system, delivered from the source's home") {
        node.w.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Z));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(node.host.rx.empty());
        CHECK(node.transactions() == 0U);

        // positive control, differing only in the arrival link
        node.h1.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, X, Z));
        REQUIRE(node.host.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.host.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].destUnit == Z);
    }

    SECTION("A unit of this system named as the source is refused from any FNE link, and goes out from its own site") {
        node.h1.send(Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLED_HOME, Z2, Y));
        CHECK(node.h1.onlyResult() == SuppDataResult::SDE_CALLED_NOT_AUTH);
        CHECK(node.h2.rx.empty());
        CHECK(node.transactions() == 0U);

        // positive control: the same unit's request from its own site passes this FNE as calling home toward $222
        SuppDataMessage own = Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLING_SERVING, Z2, Y);
        own.tagRfss = { WACN, NODE_SYS, 1U };
        node.host.send(own);
        REQUIRE(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].source == Z2);
    }
}

TEST_CASE("P25 roaming SD binding: a serving FNE delivers to a roamer only from a link of the roamer's home system",
    "[p25][fne][roaming][sd][binding]")
{
    Node node;
    node.serveY();

    SECTION("Refused from a neighbour of another system, delivered from the roamer's home") {
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK(node.host.rx.empty());
        CHECK(node.transactions() == 0U);
        CHECK(node.fne.warnings == 1U);

        // positive control, differing only in the arrival link
        node.h2.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y));
        REQUIRE(node.host.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.host.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].destUnit == Y);
    }

    SECTION("Accepted with the roamer's home behind the link, refused with the entry on another link") {
        node.behind(node.s, { RfssIdentity{ WACN, 0x222U, 0x00U } });
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK(node.host.rx.empty());

        node.behind(node.w, { RfssIdentity{ WACN, 0x222U, 0x00U } });
        node.clear();
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, Y));
        CHECK(node.w.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        CHECK(node.host.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);

        // radio inhibit stays bound to the link the roamer's Serving Registration went out on (h2), which the link
        //  rule alone does not require
        node.clear();
        node.w.send(Node::unitRequest(SuppDataFunction::RADIO_INHIBIT, SuppDataRole::CALLED_SERVING, X, Y));
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK(node.host.rx.empty());
    }
}

TEST_CASE("P25 roaming SD binding: a transit FNE relays a group request only from a link of the group home",
    "[p25][fne][roaming][sd][binding]")
{
    Node node;
    node.relayInterest();

    SECTION("Refused from a neighbour of another system, relayed from the group home") {
        node.w.send(Node::groupRequest());
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_GROUP_UNKNOWN);
        CHECK(node.s2.rx.empty());
        CHECK(node.transactions() == 0U);
        CHECK(node.fne.warnings == 1U);

        // positive control, differing only in the arrival link
        node.h2.send(Node::groupRequest());
        CHECK(node.h2.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        REQUIRE(node.s2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        CHECK(node.s2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].destGroup == G);
    }

    SECTION("Accepted with the group home behind the link, refused with the entry on another link") {
        node.behind(node.s2, { RfssIdentity{ WACN, 0x222U, 0x00U } });
        node.w.send(Node::groupRequest());
        CHECK(node.w.onlyResult() == SuppDataResult::SDE_GROUP_UNKNOWN);
        CHECK(node.s2.rx.empty());

        node.behind(node.w, { RfssIdentity{ WACN, 0x222U, 0x00U } });
        node.clear();
        node.w.send(Node::groupRequest());
        CHECK(node.w.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        CHECK(node.s2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    }
}

TEST_CASE("P25 roaming SD binding: a transit FNE relays a Group SD interest registration only from a link of the serving system",
    "[p25][fne][roaming][sd][binding]")
{
    Node node;

    SECTION("Registration: refused from a neighbour of another system, relayed from the serving system") {
        node.w.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, SERVING_333));
        const std::vector<SuppDataInterestMessage> refused = node.w.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result == SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED);
        CHECK(node.h2.rx.empty());
        CHECK(node.fne.warnings == 1U);

        // positive control, differing only in the arrival link
        node.s2.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, SERVING_333));
        CHECK(node.s2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP).empty());
        CHECK(node.h2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG).size() == 1U);
    }

    SECTION("Registration: accepted with the serving system behind the link, refused with the entry on another link") {
        node.behind(node.h2, { RfssIdentity{ WACN, 0x333U, 0x00U } });
        node.w.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, SERVING_333));
        const std::vector<SuppDataInterestMessage> refused = node.w.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result == SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED);
        CHECK(node.h2.rx.empty());

        node.behind(node.w, { RfssIdentity{ WACN, 0x333U, 0x00U } });
        node.clear();
        node.w.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_REG, SERVING_333));
        CHECK(node.w.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG_RSP).empty());
        CHECK(node.h2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_REG).size() == 1U);
    }

    SECTION("Deregistration: refused from a neighbour of another system with the transit record kept, accepted from the serving system") {
        node.relayInterest();

        node.w.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG, SERVING_333));
        const std::vector<SuppDataInterestMessage> refused = node.w.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP);
        REQUIRE(refused.size() == 1U);
        CHECK(refused[0U].result == SuppDataInterestResult::MME_OBJ_NOT_REG_AT_SERV);
        CHECK(node.h2.rx.empty());
        CHECK(node.fne.warnings == 1U);

        // the transit record survives: a group request from the group home is still relayed to the serving system
        node.h2.send(Node::groupRequest());
        CHECK(node.s2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);

        // positive control, differing only in the arrival link: the deregistration is relayed and the record removed
        node.clear();
        node.s2.send(Node::interest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG, SERVING_333));
        CHECK(node.s2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG_RSP).empty());
        CHECK(node.h2.receivedInterest(NET_SUBFUNC::ROAM_SD_INTEREST_DEREG).size() == 1U);
        node.h2.send(Node::groupRequest());
        CHECK(node.h2.onlyResult() == SuppDataResult::SDE_GROUP_UNKNOWN);
        CHECK(node.s2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
    }
}

TEST_CASE("P25 roaming SD binding: supplementary data relayed through a middle FNE needs the far systems behind its link",
    "[p25][fne][roaming][sd][binding]")
{
    // negative twin of the SuppData Chain fixture: a serving FNE ($333) whose upstream master is an FNE of $222, without
    //  $911 configured behind that link, refuses a roamer delivery from X's home $911 relayed through it, and takes it
    //  once configured
    for (bool configured : { false, true }) {
        SdFne serving(WACN, 0x333U);
        Endpoint middle(serving, 7001U, true, WACN, 0x222U, true);
        Endpoint site(serving, 7002U, false, WACN, 0x333U);
        if (configured) {
            P25RoamingPeerSystem entry;
            entry.peerId = middle.link.peerId;
            entry.netId = WACN;
            entry.sysId = 0x222U;
            entry.upstream = true;
            entry.behind = { RfssIdentity{ WACN, 0x911U, 0x00U } };
            serving.mobility.setPinnedSystems({ entry });
        }

        // X2, a unit of $911, roams at the site; its Serving Registration goes toward $911 through the middle FNE
        const SUID x2 = { WACN, 0x911U, 0x0F4241U };
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = ++g_seq;
        reg.suid = x2;
        reg.serving = { WACN, 0x333U, 1U };
        reg.presence = RoamPresence::CONFIRMED;
        site.send(reg);
        RoamingMessage fwd;
        bool found = false;
        for (const Received& r : middle.rx) {
            if (r.subFunc == NET_SUBFUNC::ROAM_SERVING_REG &&
                P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), fwd) == RoamDecode::OK) {
                found = true;
            }
        }
        REQUIRE(found);
        RoamingMessage rsp;
        rsp.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        rsp.txnId = fwd.txnId;
        rsp.suid = x2;
        rsp.result = RoamResult::SUCCESS;
        rsp.expires = ROAM_DEFAULT_EXPIRES;
        rsp.access = RoamAccess::FULL;
        middle.send(rsp);
        middle.rx.clear();
        site.rx.clear();

        middle.send(Node::unitRequest(SuppDataFunction::RADIO_CHECK, SuppDataRole::CALLED_SERVING, X, x2));
        if (configured) {
            CHECK(middle.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
            CHECK(site.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        }
        else {
            CHECK(middle.onlyResult() == SuppDataResult::SDE_SU_NR_AT_SERVING);
            CHECK(site.rx.empty());
            CHECK(FNETestHooks::sdTransactionCount(serving.sd) == 0U);
        }
    }
}

TEST_CASE("P25 roaming SD binding: a site host tags a request only with the RFSS it logged in as",
    "[p25][fne][roaming][sd][binding][rfssbind]")
{
    // the site host logged in as RFSS $01 (linkUp()'s default); its tag keys the request at every FNE it reaches
    Node node;

    SuppDataMessage forged = Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLING_SERVING, Z2, Y);
    forged.tagRfss = { WACN, NODE_SYS, 2U };
    node.host.send(forged);
    CHECK(node.host.rx.empty());
    CHECK(node.h2.rx.empty());
    CHECK(node.transactions() == 0U);
    CHECK(node.fne.warnings == 1U);

    // positive control, differing only in the RFSS ID of the tag
    SuppDataMessage own = Node::unitRequest(SuppDataFunction::CALL_ALERT, SuppDataRole::CALLING_SERVING, Z2, Y);
    own.tagRfss = { WACN, NODE_SYS, 1U };
    node.host.send(own);
    REQUIRE(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    CHECK(node.h2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U].tagRfss == own.tagRfss);
}
