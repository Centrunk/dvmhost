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
#include "fne/network/P25RoamingSuppDataService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"

#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    /** @brief Shared harness clock in milliseconds. */
    uint64_t g_now = 0U;
    /** @brief Next Serving Registration transaction ID. */
    uint32_t g_txnId = 0x1000U;

    /** @brief Delivery function for one link direction. */
    typedef std::function<void(uint8_t, const uint8_t*, uint32_t)> Delivery;

    /** @brief WACN ID of every system in these tests. */
    const uint32_t WACN = 0xDEE00U;
    /** @brief Roaming SU X of system $911. */
    const SUID X = { WACN, 0x911U, 0x0F4240U };
    /** @brief Second SU of system $911. */
    const SUID X2 = { WACN, 0x911U, 0x0F4241U };
    /** @brief Roaming SU Y of system $222. */
    const SUID Y = { WACN, 0x222U, 0x00002AU };
    /** @brief SU Z of system $222, at its home. */
    const SUID Z = { WACN, 0x222U, 0x00002BU };
    /** @brief Group G of system $222. */
    const SGID G = { WACN, 0x222U, 0x0100U };
    /** @brief Serving RFSS identity of the $13B FNE. */
    const RfssIdentity SERVING_13B = { WACN, 0x13BU, 0x00U };
    /** @brief Serving RFSS identity of the $333 FNE. */
    const RfssIdentity SERVING_333 = { WACN, 0x333U, 0x00U };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One message a fake host received.
     */
    struct Received {
        uint8_t subFunc;                                //!< ROAMING sub-function.
        std::vector<uint8_t> data;                      //!< Message bytes.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: production mobility and supplementary data services whose sends are delivered synchronously.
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
            homeGroups(),
            groupPeers(),
            localAff(),
            links(),
            shown(),
            inAuthorize(),
            drop()
        {
            mobility.setIdentity(net, sys, ROAM_DEFAULT_EXPIRES);
        }
        SdFne(const SdFne&) = delete;
        SdFne& operator=(const SdFne&) = delete;

        /**
         * @brief Delivers a send to the far end of the link.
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

            // a datagram lost on the way
            if (drop && drop(link, subFunc)) {
                return true;
            }

            it->second(subFunc, data, length);
            return true;
        }
        /**
         * @brief Runs the in-window hook, then answers from the authorized set.
         * @param unitId Unit ID.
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
         * @brief Answers from the homed group set.
         * @param groupId Group ID.
         * @param profile Profile (left at defaults).
         * @returns bool True if homed here.
         */
        bool findHomeGroup(uint32_t groupId, GroupServiceProfile& profile) override
        {
            (void)profile;
            return homeGroups.count(groupId) > 0U;
        }
        /**
         * @brief Answers from the local affiliation map.
         * @param peerId Host peer ID.
         * @param suid Unit.
         * @param own Flag indicating an own unit.
         * @returns uint32_t Talkgroup or 0.
         */
        uint32_t localGroupAffiliation(uint32_t peerId, const SUID& suid, bool own) override
        {
            (void)own;
            auto it = localAff.find(std::make_pair(peerId, suid.unitId));
            return (it == localAff.end()) ? 0U : it->second;
        }
        /**
         * @brief Answers from the local group peer map.
         * @param groupId Talkgroup.
         * @returns std::vector<uint32_t> Host peers.
         */
        std::vector<uint32_t> localGroupPeers(uint32_t groupId) override
        {
            auto it = groupPeers.find(groupId);
            return (it == groupPeers.end()) ? std::vector<uint32_t>() : it->second;
        }
        /**
         * @brief Records an emergency alarm or cancellation shown to this FNE's own peers.
         * @param msg Request.
         * @param hostPeers Host peers holding the group.
         */
        void groupEmergency(const SuppDataMessage& msg, const std::vector<uint32_t>& hostPeers) override
        {
            shown.push_back(std::make_pair(msg, hostPeers));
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
        /**
         * @brief Runs both services' clocks.
         */
        void clock()
        {
            mobility.clock(g_now);
            sd.clock(g_now);
        }

        uint32_t netId;
        uint32_t sysId;
        P25RoamingService mobility;
        P25RoamingSuppDataService sd;
        std::set<uint32_t> authorized;
        std::map<uint32_t, uint32_t> localPeers;
        std::set<uint32_t> homeGroups;
        std::map<uint32_t, std::vector<uint32_t>> groupPeers;
        std::map<std::pair<uint32_t, uint32_t>, uint32_t> localAff;
        std::map<uint64_t, Delivery> links;
        std::vector<std::pair<SuppDataMessage, std::vector<uint32_t>>> shown;
        //! Called with the Unit ID from isHomeUnitAuthorized(), which supplementary data calls without its lock.
        std::function<void(uint32_t)> inAuthorize;
        //! Returns true for a send to be lost (link, sub-function).
        std::function<bool(const P25RoamingLink&, uint8_t)> drop;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One dvmhost site seen from its FNE: it records what the FNE sends and sends what a test tells it to.
     */
    class FakeHost {
    public:
        /**
         * @brief Initializes a new instance of the FakeHost class.
         * @param owner FNE the host logs in to.
         * @param peerId Host peer ID.
         * @param rfssId Host RFSS ID.
         */
        FakeHost(SdFne& owner, uint32_t peerId, uint8_t rfssId) :
            fne(owner),
            link({ peerId, false }),
            rfss({ owner.netId, owner.sysId, rfssId }),
            rx(),
            seq(0U)
        {
            fne.mobility.linkUp(link, true, false, fne.netId, fne.sysId, false);
            fne.links[link.key()] = [this](uint8_t s, const uint8_t* d, uint32_t l) { rx.push_back({ s, std::vector<uint8_t>(d, d + l) }); };
        }
        FakeHost(const FakeHost&) = delete;
        FakeHost& operator=(const FakeHost&) = delete;

        /**
         * @brief Registers a roamer with its home through the FNE.
         * @param suid Roamer.
         * @returns bool True if the home answered success.
         */
        bool registerRoamer(const SUID& suid)
        {
            RoamingMessage reg;
            reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
            reg.txnId = ++g_txnId;
            reg.suid = suid;
            reg.serving = rfss;
            reg.presence = RoamPresence::CONFIRMED;
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
            rx.clear();
            fne.receive(link, reg.subFunc, buffer, len);

            bool ok = false;
            for (const Received& r : rx) {
                RoamingMessage rsp;
                if (r.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP &&
                    P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), rsp) == RoamDecode::OK) {
                    ok = rsp.result == RoamResult::SUCCESS;
                }
            }

            rx.clear();
            return ok;
        }
        /**
         * @brief Builds a calling serving request from this host.
         * @param function Function.
         * @param source Source SU.
         * @param destUnit Destination SU.
         * @returns SuppDataMessage Request.
         */
        SuppDataMessage request(uint8_t function, const SUID& source, const SUID& destUnit)
        {
            SuppDataMessage msg;
            msg.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
            msg.txnId = 0x500U + (++seq);
            msg.tagSeq = seq;
            msg.tagRfss = rfss;
            msg.source = source;
            msg.destUnit = destUnit;
            msg.function = function;
            msg.targetRole = SuppDataRole::CALLING_SERVING;
            return msg;
        }
        /**
         * @brief Builds a calling serving group request from this host.
         * @param function Function.
         * @param source Source SU.
         * @param group Destination group.
         * @returns SuppDataMessage Request.
         */
        SuppDataMessage groupRequest(uint8_t function, const SUID& source, const SGID& group)
        {
            SuppDataMessage msg = request(function, source, SUID());
            msg.groupDest = true;
            msg.destUnit = SUID();
            msg.destGroup = group;
            return msg;
        }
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
         * @brief Answers a request this host received.
         * @param req Received request.
         * @param result Result.
         * @param params Response parameter octets.
         */
        void answer(const SuppDataMessage& req, uint8_t result, const std::vector<uint8_t>& params = std::vector<uint8_t>())
        {
            SuppDataMessage rsp = req;
            rsp.subFunc = NET_SUBFUNC::ROAM_SD_RSP;
            rsp.targetRole = 0U;
            rsp.serving = RfssIdentity();
            rsp.result = result;
            rsp.paramLen = (uint8_t)params.size();
            if (!params.empty()) {
                ::memcpy(rsp.params, params.data(), params.size());
            }
            send(rsp);
        }
        /**
         * @brief Gets the supplementary data messages of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns std::vector<SuppDataMessage> Messages.
         */
        std::vector<SuppDataMessage> received(uint8_t subFunc) const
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
         * @brief Gets the messages of one sub-function received so far, as received.
         * @param subFunc Sub-function.
         * @returns std::vector<Received> Messages.
         */
        std::vector<Received> raw(uint8_t subFunc) const
        {
            std::vector<Received> out;
            for (const Received& r : rx) {
                if (r.subFunc == subFunc)
                    out.push_back(r);
            }
            return out;
        }
        /**
         * @brief Gets the single message of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns SuppDataMessage Message (REQUIREs exactly one).
         */
        SuppDataMessage only(uint8_t subFunc) const
        {
            const std::vector<SuppDataMessage> msgs = received(subFunc);
            REQUIRE(msgs.size() == 1U);
            return msgs[0U];
        }

        SdFne& fne;
        P25RoamingLink link;
        RfssIdentity rfss;
        std::vector<Received> rx;
        uint32_t seq;
    };

    /**
     * @brief Wires an FNE link: the master sees the other side as a downstream (inbound) FNE peer, the other side sees an
     *  upstream link.
     * @param master Master FNE.
     * @param peer Peer FNE.
     * @param peerId Peer ID of the link.
     */
    void connect(SdFne& master, SdFne& peer, uint32_t peerId)
    {
        const P25RoamingLink down = { peerId, false };
        const P25RoamingLink up = { peerId, true };
        master.mobility.linkUp(down, true, true, peer.netId, peer.sysId, false);
        peer.mobility.linkUp(up, true, true, master.netId, master.sysId, false);
        master.links[down.key()] = [&peer, up](uint8_t s, const uint8_t* d, uint32_t l) { peer.receive(up, s, d, l); };
        peer.links[up.key()] = [&master, down](uint8_t s, const uint8_t* d, uint32_t l) { master.receive(down, s, d, l); };
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Four systems in a line: S1 ($13B, serving X) - H1 ($911, home of X) - H2 ($222, home of Y, Z and G) - S2
     *  ($333, serving Y). H1 is the master of S1 and H2 (so S1 and H2 reach it over inbound FNE links); H2 is the master
     *  of S2.
     */
    class Chain {
    public:
        /**
         * @brief Initializes a new instance of the Chain class.
         */
        Chain() :
            s1(WACN, 0x13BU),
            h1(WACN, 0x911U),
            h2(WACN, 0x222U),
            s2(WACN, 0x333U),
            hostS1(s1, 1001U, 1U),
            hostH1(h1, 2001U, 1U),
            hostH2(h2, 3001U, 1U),
            hostS2(s2, 4001U, 1U)
        {
            g_now = 1000U;
            // each home relays for the serving system behind the other: S2 behind H2 at H1, S1 behind H1 at H2
            P25RoamingPeerSystem h1Relay;
            h1Relay.peerId = 5002U;
            h1Relay.netId = WACN;
            h1Relay.sysId = 0x222U;
            h1Relay.behind = { RfssIdentity{ WACN, 0x333U, 0x00U } };
            h1.mobility.setPinnedSystems({ h1Relay });
            P25RoamingPeerSystem h2Relay;
            h2Relay.peerId = 5002U;
            h2Relay.netId = WACN;
            h2Relay.sysId = 0x911U;
            h2Relay.upstream = true;
            h2Relay.behind = { RfssIdentity{ WACN, 0x13BU, 0x00U } };
            h2.mobility.setPinnedSystems({ h2Relay });
            // each serving takes the far home's supplementary data over its one upstream link: $222 behind H1 at S1,
            //  $911 behind H2 at S2
            P25RoamingPeerSystem s1Relay;
            s1Relay.peerId = 5001U;
            s1Relay.netId = WACN;
            s1Relay.sysId = 0x911U;
            s1Relay.upstream = true;
            s1Relay.behind = { RfssIdentity{ WACN, 0x222U, 0x00U } };
            s1.mobility.setPinnedSystems({ s1Relay });
            P25RoamingPeerSystem s2Relay;
            s2Relay.peerId = 5003U;
            s2Relay.netId = WACN;
            s2Relay.sysId = 0x222U;
            s2Relay.upstream = true;
            s2Relay.behind = { RfssIdentity{ WACN, 0x911U, 0x00U } };
            s2.mobility.setPinnedSystems({ s2Relay });
            connect(h1, s1, 5001U);
            connect(h1, h2, 5002U);
            connect(h2, s2, 5003U);
            h1.authorized.insert(X.unitId);
            h1.authorized.insert(X2.unitId);
            h2.authorized.insert(Y.unitId);
            h2.authorized.insert(Z.unitId);
            h2.homeGroups.insert(G.groupId);

            P25RoamingGroupSystem s1Allowed;
            s1Allowed.netId = WACN;
            s1Allowed.sysId = 0x13BU;
            s1Allowed.talkgroups = { G.groupId };
            P25RoamingGroupSystem s2Allowed;
            s2Allowed.netId = WACN;
            s2Allowed.sysId = 0x333U;
            s2Allowed.talkgroups = { G.groupId };
            h2.mobility.setGroupSystems({ s1Allowed, s2Allowed });
        }

        /**
         * @brief Gets the number of transactions across the chain.
         * @returns size_t Transaction count.
         */
        size_t transactions() const
        {
            return FNETestHooks::sdTransactionCount(s1.sd) + FNETestHooks::sdTransactionCount(h1.sd) +
                FNETestHooks::sdTransactionCount(h2.sd) + FNETestHooks::sdTransactionCount(s2.sd);
        }
        /**
         * @brief Advances the clock and runs every FNE clock.
         * @param ms Milliseconds to advance.
         */
        void advance(uint64_t ms)
        {
            g_now += ms;
            s1.clock();
            h1.clock();
            h2.clock();
            s2.clock();
        }
        /**
         * @brief Clears every host's received messages.
         */
        void clear()
        {
            hostS1.rx.clear();
            hostH1.rx.clear();
            hostH2.rx.clear();
            hostS2.rx.clear();
        }
        /**
         * @brief Registers X at S1 and Y at S2.
         */
        void registerRoamers()
        {
            REQUIRE(hostS1.registerRoamer(X));
            REQUIRE(hostS2.registerRoamer(Y));
        }
        /**
         * @brief Affiliates units at S1 and S2 to G, registers the group at H2 and lets both servings register Group SD
         *  interest; H2's own site 3001 holds G too.
         */
        void groupSetup()
        {
            REQUIRE(s1.mobility.groupAffiliation(G, hostS1.link.peerId, 0x000101U, g_now));
            REQUIRE(s2.mobility.groupAffiliation(G, hostS2.link.peerId, 0x000201U, g_now));
            h2.groupPeers[G.groupId] = { hostH2.link.peerId };
            advance(10U);

            uint8_t state = 0xFFU;
            REQUIRE(FNETestHooks::sdInterestState(s1.sd, G, state));
            REQUIRE(state == SdInterestState::REGISTERED);
            REQUIRE(FNETestHooks::sdInterestState(s2.sd, G, state));
            REQUIRE(state == SdInterestState::REGISTERED);
            REQUIRE(FNETestHooks::sdInterestRegistered(h2.sd, G, SERVING_13B));
            REQUIRE(FNETestHooks::sdInterestRegistered(h2.sd, G, SERVING_333));
        }

        SdFne s1;
        SdFne h1;
        SdFne h2;
        SdFne s2;
        FakeHost hostS1;
        FakeHost hostH1;
        FakeHost hostH2;
        FakeHost hostS2;
    };

    /**
     * @brief Gets the parameter octets of a message.
     * @param msg Message.
     * @returns std::vector<uint8_t> Parameter octets.
     */
    std::vector<uint8_t> paramsOf(const SuppDataMessage& msg)
    {
        return std::vector<uint8_t>(msg.params, msg.params + msg.paramLen);
    }

    /**
     * @brief Sets the parameter octets of a message.
     * @param msg Message.
     * @param params Parameter octets.
     */
    void setParams(SuppDataMessage& msg, const std::vector<uint8_t>& params)
    {
        msg.paramLen = (uint8_t)params.size();
        if (!params.empty()) {
            ::memcpy(msg.params, params.data(), params.size());
        }
    }
} // namespace

TEST_CASE("Roaming supplementary data carries every unit service over two homes and two servings and an inbound FNE link",
    "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();

    // individual regroup from another system is one of the functions p25RoamingInhibitSystems gates: X's home is listed
    //  at Y's home so the request is delivered (tests/fne/P25RoamingInhibit_Tests.cpp holds the refusals)
    P25RoamingInhibitSystem xSystem;
    xSystem.netId = X.netId;
    xSystem.sysId = X.sysId;
    chain.h2.sd.setInhibitSystems({ xSystem });

    // the relay is function-agnostic, so one function per parameter shape: none, request parameters only, response
    //  parameters only, and both (BACD Table 9 / B-2); per-function parameter lengths are the codec's
    //  (tests/network/P25RoamingSuppData_Tests.cpp)
    struct Case {
        uint8_t function;
        std::vector<uint8_t> req;
        std::vector<uint8_t> rsp;
    };
    const std::vector<Case> cases = {
        { SuppDataFunction::CALL_ALERT, {}, {} },
        { SuppDataFunction::SHORT_MESSAGE, { 0x12U, 0x34U }, {} },
        { SuppDataFunction::STATUS_QUERY, {}, { 0x05U, 0x06U } },
        { SuppDataFunction::INDIV_REGROUP, { 0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x01U }, { 0x0DU, 0xEEU, 0x00U, 0x02U, 0x22U, 0x01U } }
    };

    for (const Case& c : cases) {
        chain.clear();
        SuppDataMessage req = chain.hostS1.request(c.function, X, Y);
        setParams(req, c.req);
        chain.hostS1.send(req);

        // the destination serving host receives the request as sent, with its target role
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.function == c.function);
        CHECK(delivered.targetRole == SuppDataRole::CALLED_SERVING);
        CHECK(delivered.source == X);
        CHECK(delivered.destUnit == Y);
        CHECK(delivered.tagRfss == chain.hostS1.rfss);
        CHECK(delivered.tagSeq == req.tagSeq);
        CHECK(paramsOf(delivered) == c.req);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());

        // the SU's acknowledgement returns hop by hop to the calling host, response parameters included
        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, c.rsp);
        const SuppDataMessage rsp = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.txnId == req.txnId);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        CHECK(rsp.function == c.function);
        CHECK(paramsOf(rsp) == c.rsp);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_SRSP).empty());
    }

    // answered transactions linger only to answer repeats, then go
    chain.advance(ROAM_SD_LINGER_MS + 1U);
    CHECK(chain.transactions() == 0U);
}

TEST_CASE("Roaming supplementary data collapses roles where a home is also a serving or both homes are one",
    "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();

    SECTION("destination home is also its serving: Z at its home site") {
        chain.h2.localPeers[Z.unitId] = chain.hostH2.link.peerId;
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Z));
        const SuppDataMessage delivered = chain.hostH2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.targetRole == SuppDataRole::CALLED_SERVING);
        chain.hostH2.answer(delivered, SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    }

    SECTION("source home and destination home are one, through a transit FNE") {
        // X2 roams to S2; its Serving Registration and this request both pass H2 in transit
        REQUIRE(chain.hostS2.registerRoamer(X2));
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::RADIO_CHECK, X, X2));
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
        CHECK(delivered.destUnit == X2);
        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(FNETestHooks::sdTransactionCount(chain.h2.sd) == 1U);
    }
}

TEST_CASE("Roaming supplementary data from a unit at its home site reaches a roamer", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();
    chain.h1.localPeers[X2.unitId] = chain.hostH1.link.peerId;

    SuppDataMessage req = chain.hostH1.request(SuppDataFunction::SHORT_MESSAGE, X2, Y);
    setParams(req, { 0x00U, 0x2AU });
    chain.hostH1.send(req);
    const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(paramsOf(delivered) == std::vector<uint8_t>({ 0x00U, 0x2AU }));
    chain.hostS2.answer(delivered, SuppDataResult::SUCCESS);
    CHECK(chain.hostH1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
}

TEST_CASE("Roaming supplementary data returns each home and serving check failure", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;

    SECTION("SDE_CALLING_NR: the calling serving holds no registration of the source") {
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_NR);
        CHECK(chain.transactions() == 0U);
    }

    SECTION("SDE_CALLING_UNKNOWN, SDE_CALLED_UNKNOWN, SDE_CALLED_NR, SDE_SU_NR_AT_SERVING") {
        chain.registerRoamers();

        chain.h1.authorized.erase(X.unitId);
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLING_UNKNOWN);
        chain.h1.authorized.insert(X.unitId);

        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, SUID{ WACN, 0x222U, 0x000077U }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_UNKNOWN);

        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Z));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_NR);

        // the destination serving host answers that the SU is not at its site: the destination home reports a transport
        //  failure (the serving refused the request rather than answering it)
        chain.clear();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        chain.hostS2.answer(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SDE_SU_NR_AT_SERVING);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_TRANSPORT_FAILURE);
    }

    SECTION("General FNE destinations and unassigned sub-functions are refused") {
        chain.registerRoamers();
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, SUID{ WACN, 0x222U, 0xFFFFFCU }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_CALLED_UNKNOWN);

        chain.clear();
        uint8_t unknown[ROAM_HEADER_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x42U };
        chain.s1.receive(chain.hostS1.link, 0x68U, unknown, sizeof(unknown));
        REQUIRE(chain.hostS1.rx.size() == 1U);
        CHECK(chain.hostS1.rx[0U].subFunc == NET_SUBFUNC::ROAM_GEN_RSP);
        CHECK(chain.hostS1.rx[0U].data[6U] == 0x68U);
        CHECK(chain.hostS1.rx[0U].data[7U] == RoamResult::GEN_PROC_UNSUPPORTED);
    }
}

TEST_CASE("Roaming supplementary data times out at the destination serving, the destination home and end to end",
    "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();

    SECTION("SDE_UNSUCCESSFUL_FWD: the destination host never answers, the secondary settles it") {
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);

        chain.advance(ROAM_SD_LOCAL_TIMEOUT_MS - 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        chain.advance(1U);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_SRSP).result == SuppDataResult::SDE_UNSUCCESSFUL_FWD);

        // a late answer changes nothing
        chain.clear();
        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS);
        CHECK(chain.hostS1.rx.empty());
    }

    SECTION("SDE_RESPONSE_TIMEOUT: the destination serving FNE never answers") {
        chain.h2.links[P25RoamingLink({ 5003U, false }).key()] = [](uint8_t, const uint8_t*, uint32_t) {};
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));

        chain.advance(ROAM_SD_CALLED_HOME_TIMEOUT_MS - 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        chain.advance(1U);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_RESPONSE_TIMEOUT);
    }

    SECTION("SDE_DOWNSTREAM_TIMEOUT: SD_End2End_Timeout at the calling serving FNE") {
        chain.s1.links[P25RoamingLink({ 5001U, true }).key()] = [](uint8_t, const uint8_t*, uint32_t) {};
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));

        chain.advance(ROAM_SD_END2END_TIMEOUT_MS - 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());
        chain.advance(1U);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_DOWNSTREAM_TIMEOUT);
    }

    SECTION("a link going down fails the request toward the source") {
        chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
        REQUIRE(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
        chain.h2.sd.linkDown(P25RoamingLink({ 5003U, false }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_DOWNSTREAM_TIMEOUT);
    }
}

TEST_CASE("Roaming supplementary data answers a repeated request once and drops a duplicate tag", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();

    const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
    chain.hostS1.send(req);
    chain.hostS1.send(req);

    // a retransmission while the request is open goes on, unchanged, along the same legs; the destination host answers
    //  a copy of a delivery it holds without delivering it again
    const std::vector<Received> deliveries = chain.hostS2.raw(NET_SUBFUNC::ROAM_SD_REQ);
    REQUIRE(deliveries.size() == 2U);
    CHECK(deliveries[1U].data == deliveries[0U].data);
    const SuppDataMessage delivered = chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ)[0U];

    // the same tag on a new transaction ID is the same request, not a new one
    SuppDataMessage copy = req;
    copy.txnId = req.txnId + 0x100U;
    chain.hostS1.send(copy);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 2U);

    chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, { 0x01U, 0x02U });
    REQUIRE(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).size() == 1U);

    // repeated after the answer: the same answer again, with nothing sent onward
    chain.hostS1.send(req);
    const std::vector<SuppDataMessage> rsps = chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(rsps.size() == 2U);
    CHECK(rsps[1U].result == SuppDataResult::SUCCESS);
    CHECK(paramsOf(rsps[1U]) == std::vector<uint8_t>({ 0x01U, 0x02U }));
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 2U);
}

TEST_CASE("Roaming Group SD interest registration follows the group Serving Registration", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;

    // no group Serving Registration: no interest
    chain.advance(10U);
    uint8_t state = 0xFFU;
    CHECK_FALSE(FNETestHooks::sdInterestState(chain.s1.sd, G, state));

    chain.groupSetup();

    // the group home drops the interest when the serving's group registration is gone, and the serving deregisters it
    //  when its last member leaves
    REQUIRE(chain.s2.mobility.groupDeaffiliation(G, chain.hostS2.link.peerId, 0x000201U, g_now));
    chain.advance(10U);
    CHECK_FALSE(FNETestHooks::sdInterestState(chain.s2.sd, G, state));
    CHECK_FALSE(FNETestHooks::sdInterestRegistered(chain.h2.sd, G, SERVING_333));
    CHECK(FNETestHooks::sdInterestRegistered(chain.h2.sd, G, SERVING_13B));

    SECTION("a group homed nowhere it is sent is unknown, and a group without voice registration is disallowed") {
        // a forged interest registration from S2 without a group Serving Registration
        SuppDataInterestMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SD_INTEREST_REG;
        reg.txnId = 0x77U;
        reg.sgid = G;
        reg.serving = SERVING_333;
        uint8_t buffer[MSG_ROAM_SD_INTEREST_REG_RSP_LEN];
        uint32_t len = P25RoamingSuppData::encodeInterest(reg, buffer, sizeof(buffer));

        // capture the group home's answers toward S2
        std::vector<Received> back;
        chain.h2.links[P25RoamingLink({ 5003U, false }).key()] = [&back](uint8_t s, const uint8_t* d, uint32_t l) {
            back.push_back({ s, std::vector<uint8_t>(d, d + l) });
        };
        chain.h2.receive(P25RoamingLink({ 5003U, false }), reg.subFunc, buffer, len);

        SuppDataInterestMessage rsp;
        REQUIRE(back.size() == 1U);
        REQUIRE(P25RoamingSuppData::decodeInterest(back[0U].subFunc, back[0U].data.data(), (uint32_t)back[0U].data.size(), rsp) ==
            RoamDecode::OK);
        CHECK(rsp.result == SuppDataInterestResult::MME_OBJECT_REG_DISALLOWED);
        CHECK(rsp.txnId == 0x77U);
        CHECK_FALSE(FNETestHooks::sdInterestRegistered(chain.h2.sd, G, SERVING_333));

        reg.sgid = SGID{ WACN, 0x222U, 0x0999U };
        len = P25RoamingSuppData::encodeInterest(reg, buffer, sizeof(buffer));
        chain.h2.receive(P25RoamingLink({ 5003U, false }), reg.subFunc, buffer, len);
        REQUIRE(back.size() == 2U);
        REQUIRE(P25RoamingSuppData::decodeInterest(back[1U].subFunc, back[1U].data.data(), (uint32_t)back[1U].data.size(), rsp) ==
            RoamDecode::OK);
        CHECK(rsp.result == SuppDataInterestResult::MME_OBJECT_UNKNOWN);
        CHECK_FALSE(FNETestHooks::sdInterestRegistered(chain.h2.sd, reg.sgid, SERVING_333));
    }
}

TEST_CASE("Roaming emergency alarm from a roamer reaches the group home, its sites and every interested serving",
    "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();
    chain.groupSetup();
    chain.clear();

    // X roams at S1, affiliated there to G of system $222; the alarm carries Man-Down special information
    SuppDataMessage alarm = chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM, X, G);
    alarm.affGroup = G;
    setParams(alarm, { 0x81U, 0x81U });
    chain.hostS1.send(alarm);

    // the group home's own site, the other interested serving and the source's own serving all receive it, bit-exact
    const SuppDataMessage atH2 = chain.hostH2.only(NET_SUBFUNC::ROAM_SD_REQ);
    const SuppDataMessage atS2 = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
    const SuppDataMessage atS1 = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_REQ);
    for (const SuppDataMessage& m : { atH2, atS2, atS1 }) {
        CHECK(m.function == SuppDataFunction::EMERG_ALARM);
        CHECK(m.groupDest);
        CHECK(m.destGroup == G);
        CHECK(m.affGroup == G);
        CHECK(m.source == X);
        CHECK(m.targetRole == SuppDataRole::CALLED_SERVING);
        CHECK(paramsOf(m) == std::vector<uint8_t>({ 0x81U, 0x81U }));
    }
    CHECK(chain.hostH1.rx.empty());

    // the first success is returned; every other serving is settled by a secondary response
    chain.hostS2.answer(atS2, SuppDataResult::SUCCESS);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_SRSP).result == SuppDataResult::SUCCESS);
    CHECK(chain.hostH2.only(NET_SUBFUNC::ROAM_SD_SRSP).result == SuppDataResult::SUCCESS);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_SRSP).empty());

    // a later success is not returned again
    chain.hostH2.answer(atH2, SuppDataResult::SUCCESS);
    CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).size() == 1U);

    SECTION("emergency alarm cancel and group emergency cancel take the same path") {
        for (uint8_t function : { (uint8_t)SuppDataFunction::EMERG_ALARM_CANCEL, (uint8_t)SuppDataFunction::GROUP_EMERG_CANCEL }) {
            chain.clear();
            SuppDataMessage cancel = chain.hostS1.groupRequest(function, X, G);
            chain.hostS1.send(cancel);
            const SuppDataMessage at = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
            CHECK(at.function == function);
            CHECK(chain.hostH2.only(NET_SUBFUNC::ROAM_SD_REQ).function == function);
            chain.hostH2.answer(chain.hostH2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SUCCESS);
            CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
            CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_SRSP).result == SuppDataResult::SUCCESS);
        }
    }

    SECTION("SDE_GROUP_UNKNOWN: a group not homed at its home") {
        chain.clear();
        chain.hostS1.send(chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM, X, SGID{ WACN, 0x222U, 0x0999U }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_GROUP_UNKNOWN);
    }

    SECTION("SDE_NULL_TARGET: a group with no interested serving and no local site") {
        chain.clear();
        chain.h2.homeGroups.insert(0x0200U);
        chain.hostS1.send(chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM, X, SGID{ WACN, 0x222U, 0x0200U }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_NULL_TARGET);
    }
}

TEST_CASE("Roaming emergency alarm from another system is shown once to the own peers of the group home and of every interested serving",
    "[p25][fne][roaming][sd][harness][emergency]")
{
    Chain chain;
    chain.registerRoamers();
    chain.groupSetup();
    chain.clear();

    SuppDataMessage alarm = chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM, X, G);
    setParams(alarm, { 0x81U, 0x81U });
    chain.hostS1.send(alarm);

    // the group home with the sites holding the group, and the other interested serving with its member sites
    REQUIRE(chain.h2.shown.size() == 1U);
    CHECK(chain.h2.shown[0U].first.function == SuppDataFunction::EMERG_ALARM);
    CHECK(chain.h2.shown[0U].first.source == X);
    CHECK(chain.h2.shown[0U].first.destGroup == G);
    CHECK(paramsOf(chain.h2.shown[0U].first) == std::vector<uint8_t>({ 0x81U, 0x81U }));
    CHECK(chain.h2.shown[0U].second == std::vector<uint32_t>({ chain.hostH2.link.peerId }));
    REQUIRE(chain.s2.shown.size() == 1U);
    CHECK(chain.s2.shown[0U].second == std::vector<uint32_t>({ chain.hostS2.link.peerId }));

    // the originating system showed it by the trunking block its site sent; the transit home of the source shows nothing
    CHECK(chain.s1.shown.empty());
    CHECK(chain.h1.shown.empty());

    SECTION("an emergency alarm cancel and a group emergency cancel are shown the same way") {
        chain.h2.shown.clear();
        chain.s2.shown.clear();
        chain.hostS1.send(chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM_CANCEL, X, G));
        REQUIRE(chain.h2.shown.size() == 1U);
        CHECK(chain.h2.shown[0U].first.function == SuppDataFunction::EMERG_ALARM_CANCEL);
        REQUIRE(chain.s2.shown.size() == 1U);

        chain.h2.shown.clear();
        chain.s2.shown.clear();
        chain.hostS1.send(chain.hostS1.groupRequest(SuppDataFunction::GROUP_EMERG_CANCEL, X, G));
        REQUIRE(chain.h2.shown.size() == 1U);
        CHECK(chain.h2.shown[0U].first.function == SuppDataFunction::GROUP_EMERG_CANCEL);
        CHECK(chain.h2.shown[0U].first.source == X);
        CHECK(chain.h2.shown[0U].first.destGroup == G);
        REQUIRE(chain.s2.shown.size() == 1U);
        CHECK(chain.s2.shown[0U].first.function == SuppDataFunction::GROUP_EMERG_CANCEL);

        // it has no trunking block, so the originating serving system shows it too when the group home sends it back
        //  for the interest it registered; the transit home of the source shows nothing
        REQUIRE(chain.s1.shown.size() == 1U);
        CHECK(chain.s1.shown[0U].first.function == SuppDataFunction::GROUP_EMERG_CANCEL);
        CHECK(chain.h1.shown.empty());
    }

    SECTION("a group home with no site holding the group still shows it to its consoles") {
        chain.h2.shown.clear();
        chain.h2.homeGroups.insert(0x0200U);
        chain.hostS1.send(chain.hostS1.groupRequest(SuppDataFunction::EMERG_ALARM, X, SGID{ WACN, 0x222U, 0x0200U }));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_NULL_TARGET);
        REQUIRE(chain.h2.shown.size() == 1U);
        CHECK(chain.h2.shown[0U].second.empty());
    }
}

TEST_CASE("Roaming group request to a serving without Group SD interest is refused with SDE_GROUP_UNKNOWN", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;

    SuppDataMessage req;
    req.subFunc = NET_SUBFUNC::ROAM_SD_REQ;
    req.txnId = 0x9001U;
    req.tagSeq = 1U;
    req.tagRfss = RfssIdentity{ WACN, 0x222U, 0x01U };
    req.source = Z;
    req.groupDest = true;
    req.destGroup = G;
    req.function = SuppDataFunction::EMERG_ALARM;
    req.targetRole = SuppDataRole::CALLED_SERVING;
    req.serving = SERVING_333;

    // capture S2's answer toward H2
    std::vector<Received> back;
    uint8_t buffer[MSG_ROAM_SD_MAX_LEN];
    const uint32_t len = P25RoamingSuppData::encode(req, buffer, sizeof(buffer));
    chain.s2.links[P25RoamingLink({ 5003U, true }).key()] = [&back](uint8_t s, const uint8_t* d, uint32_t l) {
        back.push_back({ s, std::vector<uint8_t>(d, d + l) });
    };
    chain.s2.receive(P25RoamingLink({ 5003U, true }), req.subFunc, buffer, len);

    REQUIRE(back.size() == 1U);
    SuppDataMessage rsp;
    REQUIRE(P25RoamingSuppData::decode(back[0U].subFunc, back[0U].data.data(), (uint32_t)back[0U].data.size(), rsp) == RoamDecode::OK);
    CHECK(rsp.result == SuppDataResult::SDE_GROUP_UNKNOWN);
    CHECK(chain.hostS2.rx.empty());
}

TEST_CASE("Roaming calling serving fills the affiliated group from the local affiliation", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();
    chain.s1.localAff[std::make_pair(chain.hostS1.link.peerId, X.unitId)] = 0x0042U;

    chain.hostS1.send(chain.hostS1.request(SuppDataFunction::CALL_ALERT, X, Y));
    const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(delivered.affGroup == SGID{ WACN, 0x13BU, 0x0042U });
}

TEST_CASE("Roaming supplementary data creates no transaction for a link that went down while the unit lookups ran", "[p25][fne][roaming][sd][harness]")
{
    Chain chain;
    chain.registerRoamers();
    chain.h1.localPeers[X2.unitId] = chain.hostH1.link.peerId;

    // the requesting host's link drops between the unlocked capability check and the locked block that would store the
    //  transaction
    const P25RoamingLink requester = chain.hostH1.link;
    bool dropped = false;
    chain.h1.inAuthorize = [&chain, &dropped, requester](uint32_t) {
        if (!dropped) {
            dropped = true;
            chain.h1.mobility.linkDown(requester);
            chain.h1.sd.linkDown(requester);
        }
    };

    SuppDataMessage req = chain.hostH1.request(SuppDataFunction::SHORT_MESSAGE, X2, Y);
    setParams(req, { 0x00U, 0x2AU });
    chain.hostH1.send(req);
    REQUIRE(dropped);
    CHECK(FNETestHooks::sdTransactionCount(chain.h1.sd) == 0U);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
}

// ---------------------------------------------------------------------------
//  Retransmission
// ---------------------------------------------------------------------------

namespace {
    /**
     * @brief Makes a loss rule that drops the first sends of one sub-function on one link.
     * @param link Link.
     * @param subFunc Sub-function.
     * @param count Number of sends lost (UINT32_MAX for every send).
     * @returns std::function Loss rule.
     */
    std::function<bool(const P25RoamingLink&, uint8_t)> sdDropFirst(const P25RoamingLink& link, uint8_t subFunc, uint32_t count)
    {
        std::shared_ptr<uint32_t> left = std::make_shared<uint32_t>(count);
        const uint64_t key = link.key();
        return [left, key, subFunc](const P25RoamingLink& l, uint8_t s) {
            if (l.key() != key || s != subFunc || *left == 0U)
                return false;
            if (*left != UINT32_MAX)
                (*left)--;
            return true;
        };
    }
} // namespace

TEST_CASE("Roaming supplementary data: an SD_REQ lost at any hop is retransmitted and delivered once", "[p25][fne][roaming][sd][retransmit]")
{
    // the hops of the request: S1 to H1, H1 to H2, H2 to S2, S2 to the destination host
    for (uint32_t hop = 0U; hop < 4U; hop++) {
        INFO("hop " << hop);
        Chain chain;
        chain.registerRoamers();
        SdFne* fnes[4U] = { &chain.s1, &chain.h1, &chain.h2, &chain.s2 };
        const P25RoamingLink links[4U] = { { 5001U, true }, { 5002U, false }, { 5003U, false }, chain.hostS2.link };
        fnes[hop]->drop = sdDropFirst(links[hop], NET_SUBFUNC::ROAM_SD_REQ, 1U);

        const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
        chain.hostS1.send(req);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());

        // the requesting host retransmits the same bytes; each FNE with the transaction open sends its leg on again
        chain.advance(ROAM_RETRANSMIT_T1_MS);
        chain.hostS1.send(req);
        const SuppDataMessage delivered = chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ);

        chain.hostS2.answer(delivered, SuppDataResult::SUCCESS, { 0x01U, 0x02U });
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SUCCESS);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    }
}

TEST_CASE("Roaming supplementary data: an SD_RSP lost at any hop is answered again for the retransmitted request", "[p25][fne][roaming][sd][retransmit]")
{
    // the hops of the response: S2 to H2, H2 to H1, H1 to S1, S1 to the requesting host
    for (uint32_t hop = 0U; hop < 4U; hop++) {
        INFO("hop " << hop);
        Chain chain;
        chain.registerRoamers();
        SdFne* fnes[4U] = { &chain.s2, &chain.h2, &chain.h1, &chain.s1 };
        const P25RoamingLink links[4U] = { { 5003U, true }, { 5002U, true }, { 5001U, false }, chain.hostS1.link };
        fnes[hop]->drop = sdDropFirst(links[hop], NET_SUBFUNC::ROAM_SD_RSP, 1U);

        const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
        chain.hostS1.send(req);
        chain.hostS2.answer(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SUCCESS, { 0x03U, 0x04U });
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());

        chain.advance(ROAM_RETRANSMIT_T1_MS);
        chain.hostS1.send(req);
        const SuppDataMessage rsp = chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP);
        CHECK(rsp.result == SuppDataResult::SUCCESS);
        CHECK(rsp.txnId == req.txnId);

        // the destination host was not asked a second time, unless its own answer was the one lost
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    }
}

TEST_CASE("Roaming supplementary data answers a late retransmission from the kept answer, after the transaction is gone",
    "[p25][fne][roaming][sd][retransmit]")
{
    Chain chain;
    chain.registerRoamers();
    const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
    chain.hostS1.send(req);
    chain.hostS2.answer(chain.hostS2.only(NET_SUBFUNC::ROAM_SD_REQ), SuppDataResult::SUCCESS, { 0x05U, 0x06U });
    REQUIRE(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).size() == 1U);

    // past the linger time every transaction is gone; the answer is still kept at the first FNE
    chain.advance(ROAM_SD_GUARD_MS + 100U);
    CHECK(chain.transactions() == 0U);
    chain.hostS1.send(req);
    const std::vector<SuppDataMessage> rsps = chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP);
    REQUIRE(rsps.size() == 2U);
    CHECK(rsps[1U].result == SuppDataResult::SUCCESS);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
    CHECK(chain.transactions() == 0U);

    // once the kept answer expires the same bytes are a new request
    chain.advance(ROAM_ANSWER_HOLD_MS);
    chain.hostS1.send(req);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 2U);
}

TEST_CASE("Roaming supplementary data times out as before when every copy of an SD_REQ is lost", "[p25][fne][roaming][sd][retransmit]")
{
    Chain chain;
    chain.registerRoamers();
    chain.h1.drop = sdDropFirst({ 5002U, false }, NET_SUBFUNC::ROAM_SD_REQ, UINT32_MAX);

    const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
    chain.hostS1.send(req);
    for (uint64_t step : { 500U, 1000U, 2000U }) {
        chain.advance(step);
        chain.hostS1.send(req);
    }
    CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_SD_RSP).empty());

    chain.advance(ROAM_SD_END2END_TIMEOUT_MS - 3500U);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_SD_RSP).result == SuppDataResult::SDE_DOWNSTREAM_TIMEOUT);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).empty());
}

TEST_CASE("Roaming supplementary data does not take a copy of an SD_REQ from another link as a retransmission", "[p25][fne][roaming][sd][retransmit]")
{
    Chain chain;
    chain.registerRoamers();
    const SuppDataMessage req = chain.hostS1.request(SuppDataFunction::STATUS_QUERY, X, Y);
    chain.hostS1.send(req);
    REQUIRE(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);

    // the same bytes from H1's own host are a new request there, held to the checks of any new request
    chain.hostH1.send(req);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_SD_REQ).size() == 1U);
}
