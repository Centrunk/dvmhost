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
#include "fne/network/P25RoamingCallService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"
#include "common/network/RTPFNEHeader.h"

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
    /** @brief Roaming SU Y of system $222. */
    const SUID Y = { WACN, 0x222U, 0x00002AU };
    /** @brief Roaming SU Z of system $222. */
    const SUID Z = { WACN, 0x222U, 0x00002BU };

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
     * @brief One FNE: production mobility and call control services whose sends are delivered synchronously.
     */
    class CallFne : public P25RoamingServiceHost {
    public:
        /**
         * @brief Initializes a new instance of the CallFne class.
         * @param net System WACN ID.
         * @param sys System ID.
         */
        CallFne(uint32_t net, uint32_t sys) :
            netId(net),
            sysId(sys),
            mobility(this),
            calls(&mobility, this),
            authorized(),
            disabled(),
            localPeers(),
            profile(),
            profiles(),
            links(),
            inAuthorize(),
            drop(),
            sent()
        {
            mobility.setIdentity(net, sys, ROAM_DEFAULT_EXPIRES);
            profile.unitCall = RoamUnitCall::BOTH;
        }
        CallFne(const CallFne&) = delete;
        CallFne& operator=(const CallFne&) = delete;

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

            sent.push_back(std::make_pair(link.key(), Received{ subFunc, std::vector<uint8_t>(data, data + length) }));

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
         * @brief Answers from the authorized and disabled sets (every unit the RID ACL lists), without the hook.
         * @param unitId Unit ID.
         * @returns bool True if listed.
         */
        bool isHomeUnitKnown(uint32_t unitId) override { return authorized.count(unitId) > 0U || disabled.count(unitId) > 0U; }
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
         * @brief Answers the per-unit profile, otherwise the FNE profile.
         * @param unitId Unit ID.
         * @returns UnitProfile Profile.
         */
        UnitProfile homeUnitProfile(uint32_t unitId) override
        {
            auto it = profiles.find(unitId);
            return (it == profiles.end()) ? profile : it->second;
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
            if (P25RoamingCall::isCallMessage(subFunc, data, length))
                calls.process(link, subFunc, data, length, g_now);
            else
                mobility.process(link, subFunc, data, length, g_now);
        }
        /**
         * @brief Runs both services' clocks.
         */
        void clock()
        {
            mobility.clock(g_now);
            calls.clock(g_now);
        }

        uint32_t netId;
        uint32_t sysId;
        P25RoamingService mobility;
        P25RoamingCallService calls;
        std::set<uint32_t> authorized;
        std::set<uint32_t> disabled;
        std::map<uint32_t, uint32_t> localPeers;
        UnitProfile profile;
        std::map<uint32_t, UnitProfile> profiles;
        std::map<uint64_t, Delivery> links;
        //! Called with the Unit ID from isHomeUnitAuthorized(), which call control calls without its lock.
        std::function<void(uint32_t)> inAuthorize;
        //! Returns true for a send to be lost (link, sub-function).
        std::function<bool(const P25RoamingLink&, uint8_t)> drop;
        //! Every send on a wired link, lost or not: (link key, message).
        std::vector<std::pair<uint64_t, Received>> sent;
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
        FakeHost(CallFne& owner, uint32_t peerId, uint8_t rfssId) :
            fne(owner),
            link({ peerId, false }),
            rfss({ owner.netId, owner.sysId, rfssId }),
            rx(),
            ackReleases(false)
        {
            fne.mobility.linkUp(link, true, false, fne.netId, fne.sysId, true);
            fne.links[link.key()] = [this](uint8_t s, const uint8_t* d, uint32_t l) {
                rx.push_back({ s, std::vector<uint8_t>(d, d + l) });
                if (ackReleases && s == NET_SUBFUNC::ROAM_CALL_RELEASE)
                    fne.receive(link, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, d, l);
            };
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
            reg.presence = RoamPresence::CONFIRMED;                                 // as on an SU registration on air
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
            rx.clear();
            fne.receive(link, reg.subFunc, buffer, len);

            for (const Received& r : rx) {
                RoamingMessage rsp;
                if (r.subFunc == NET_SUBFUNC::ROAM_SERVING_REG_RSP &&
                    P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), rsp) == RoamDecode::OK) {
                    rx.clear();
                    return rsp.result == RoamResult::SUCCESS;
                }
            }

            rx.clear();
            return false;
        }
        /**
         * @brief Answers every Home Deregistration received so far with success, as a host does.
         */
        void answerHomeDeregs()
        {
            const std::vector<Received> pending = rx;
            for (const Received& r : pending) {
                RoamingMessage dereg;
                if (r.subFunc != NET_SUBFUNC::ROAM_HOME_DEREG ||
                    P25Roaming::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), dereg) != RoamDecode::OK)
                    continue;

                RoamingMessage rsp;
                rsp.subFunc = NET_SUBFUNC::ROAM_HOME_DEREG_RSP;
                rsp.txnId = dereg.txnId;
                rsp.suid = dereg.suid;
                rsp.result = RoamResult::SUCCESS;
                uint8_t buffer[MSG_ROAM_MAX_LEN];
                const uint32_t len = P25Roaming::encode(rsp, buffer, sizeof(buffer));
                REQUIRE(len > 0U);
                fne.receive(link, rsp.subFunc, buffer, len);
            }
        }
        /**
         * @brief Sends a call control message to the FNE.
         * @param msg Message.
         */
        void send(const CallMessage& msg)
        {
            uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
            const uint32_t len = P25RoamingCall::encode(msg, buffer, sizeof(buffer));
            REQUIRE(len > 0U);
            fne.receive(link, msg.subFunc, buffer, len);
        }
        /**
         * @brief Gets the call control messages of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns std::vector<CallMessage> Messages.
         */
        std::vector<CallMessage> received(uint8_t subFunc) const
        {
            std::vector<CallMessage> out;
            for (const Received& r : rx) {
                CallMessage msg;
                if (r.subFunc == subFunc && P25RoamingCall::decode(r.subFunc, r.data.data(), (uint32_t)r.data.size(), msg) == RoamDecode::OK)
                    out.push_back(msg);
            }
            return out;
        }
        /**
         * @brief Gets the messages of one sub-function received so far, as received.
         * @param subFunc Sub-function.
         * @returns std::vector<std::vector<uint8_t>> Message bytes.
         */
        std::vector<std::vector<uint8_t>> raw(uint8_t subFunc) const
        {
            std::vector<std::vector<uint8_t>> out;
            for (const Received& r : rx) {
                if (r.subFunc == subFunc)
                    out.push_back(r.data);
            }
            return out;
        }
        /**
         * @brief Gets the single message of one sub-function received so far.
         * @param subFunc Sub-function.
         * @returns CallMessage Message (REQUIREs exactly one).
         */
        CallMessage only(uint8_t subFunc) const
        {
            const std::vector<CallMessage> msgs = received(subFunc);
            REQUIRE(msgs.size() == 1U);
            return msgs[0U];
        }

        CallFne& fne;
        P25RoamingLink link;
        RfssIdentity rfss;
        std::vector<Received> rx;
        //! Flag indicating the host acknowledges every CALL_RELEASE, as a host of this revision does.
        bool ackReleases;
    };

    /**
     * @brief Wires an FNE link: the master sees the other side as a downstream FNE peer, the other side sees an upstream link.
     * @param master Master FNE.
     * @param peer Peer FNE.
     * @param peerId Peer ID of the link.
     * @param unitCall Flag indicating unit call control is negotiated.
     */
    void connect(CallFne& master, CallFne& peer, uint32_t peerId, bool unitCall = true)
    {
        const P25RoamingLink down = { peerId, false };
        const P25RoamingLink up = { peerId, true };
        master.mobility.linkUp(down, true, true, peer.netId, peer.sysId, unitCall);
        peer.mobility.linkUp(up, true, true, master.netId, master.sysId, unitCall);
        master.links[down.key()] = [&peer, up](uint8_t s, const uint8_t* d, uint32_t l) { peer.receive(up, s, d, l); };
        peer.links[up.key()] = [&master, down](uint8_t s, const uint8_t* d, uint32_t l) { master.receive(down, s, d, l); };
    }

    /**
     * @brief Builds the CALL_SETUP a calling host sends.
     * @param host Calling host.
     * @param calling Calling SU.
     * @param called Called SU.
     * @param flags Request flags.
     * @param segmentId Host segment ID.
     * @returns CallMessage Message.
     */
    CallMessage hostSetup(const FakeHost& host, const SUID& calling, const SUID& called, uint8_t flags = 0U, uint32_t segmentId = 0x51U)
    {
        CallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
        msg.segmentId = segmentId;
        msg.callId = 0xCA110000U | segmentId;
        msg.origin = host.rfss;
        msg.calling = calling;
        msg.called = called;
        msg.targetRole = CallRole::CALLING_SERVING;
        msg.flags = flags;
        return msg;
    }

    /**
     * @brief Builds a host answer on the segment of a received message.
     * @param on Received message naming the segment and the call.
     * @param subFunc Answer sub-function.
     * @returns CallMessage Message.
     */
    CallMessage answer(const CallMessage& on, uint8_t subFunc)
    {
        CallMessage msg;
        msg.subFunc = subFunc;
        msg.segmentId = on.segmentId;
        msg.callId = on.callId;
        msg.origin = on.origin;
        msg.calling = on.calling;
        msg.called = on.called;
        return msg;
    }

    /**
     * @brief Builds a successful CALL_RESULT from the called host.
     * @param setup CALL_SETUP the called host received.
     * @returns CallMessage Message.
     */
    CallMessage success(const CallMessage& setup)
    {
        CallMessage msg = answer(setup, NET_SUBFUNC::ROAM_CALL_RESULT);
        msg.result = CallResult::SUCCESS;
        msg.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        msg.initialTx = setup.initialTx;
        return msg;
    }

    /**
     * @brief Builds a failed CALL_RESULT from the called host.
     * @param setup CALL_SETUP the called host received.
     * @param result Failure code.
     * @returns CallMessage Message.
     */
    CallMessage failure(const CallMessage& setup, uint8_t result)
    {
        CallMessage msg = answer(setup, NET_SUBFUNC::ROAM_CALL_RESULT);
        msg.result = result;
        return msg;
    }

    /**
     * @brief Builds a CALL_RELEASE on the segment of a message.
     * @param on Message naming the segment and the call.
     * @param direction Release direction.
     * @param reason Release reason.
     * @returns CallMessage Message.
     */
    CallMessage release(const CallMessage& on, uint8_t direction, uint8_t reason)
    {
        CallMessage msg = answer(on, NET_SUBFUNC::ROAM_CALL_RELEASE);
        msg.direction = direction;
        msg.reason = reason;
        return msg;
    }

    /**
     * @brief Builds a CALL_CONFIRM from the calling host.
     * @param setup CALL_SETUP the calling host sent.
     * @returns CallMessage Message.
     */
    CallMessage confirm(const CallMessage& setup)
    {
        CallMessage msg = answer(setup, NET_SUBFUNC::ROAM_CALL_CONFIRM);
        msg.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        return msg;
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Four systems in a line: S1 ($13B, serving X) - H1 ($911, home of X) - H2 ($222, home of Y) - S2 ($333,
     *  serving Y). H1 is the master of S1 and H2; H2 is the master of S2.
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
            g_now = 0U;
            connect(h1, s1, 5001U);
            connect(h1, h2, 5002U);
            connect(h2, s2, 5003U);
            h1.authorized.insert(X.unitId);
            h2.authorized.insert(Y.unitId);
            h2.authorized.insert(Z.unitId);
        }

        /**
         * @brief Gets the number of call records across the chain.
         * @returns size_t Record count.
         */
        size_t records() const { return s1.calls.callCount() + h1.calls.callCount() + h2.calls.callCount() + s2.calls.callCount(); }
        /**
         * @brief Runs every FNE clock.
         */
        void clock()
        {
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

        CallFne s1;
        CallFne h1;
        CallFne h2;
        CallFne s2;
        FakeHost hostS1;
        FakeHost hostH1;
        FakeHost hostH2;
        FakeHost hostS2;
    };

    /**
     * @brief Sets up X (at S1) calling Y (at S2) to the point the called host answered; returns the called host's setup.
     * @param chain Chain.
     * @param setup Calling host's CALL_SETUP.
     * @returns CallMessage CALL_SETUP received by the called host.
     */
    CallMessage reachCalled(Chain& chain, const CallMessage& setup)
    {
        REQUIRE(chain.hostS1.registerRoamer(X));
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.hostS1.send(setup);
        return chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    }

    /**
     * @brief Establishes X (at S1) calling Y (at S2) and clears every host's messages; returns the called host's setup.
     * @param chain Chain.
     * @param setup Calling host's CALL_SETUP.
     * @returns CallMessage CALL_SETUP received by the called host.
     */
    CallMessage establish(Chain& chain, const CallMessage& setup)
    {
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        REQUIRE(chain.s1.calls.connectedCount() == 1U);
        REQUIRE(chain.h1.calls.connectedCount() == 1U);
        REQUIRE(chain.h2.calls.connectedCount() == 1U);
        REQUIRE(chain.s2.calls.connectedCount() == 1U);
        chain.clear();
        return atCalled;
    }

    /**
     * @brief Maps one voice frame at an FNE.
     * @param fne FNE.
     * @param ingress Link the frame arrives on.
     * @param src Talking SU.
     * @param dst Listening SU.
     * @param[out] hop Next hop.
     * @returns CallVoiceRoute::E Route decision.
     */
    CallVoiceRoute::E voice(CallFne& fne, const P25RoamingLink& ingress, const SUID& src, const SUID& dst, CallVoiceHop& hop)
    {
        return fne.calls.routeVoice(ingress, src.unitId, dst.unitId, true, true, src.netId, src.sysId, 0x77U, g_now, hop);
    }

    /**
     * @brief Makes a loss rule that drops the first sends of one sub-function on one link.
     * @param link Link.
     * @param subFunc Sub-function.
     * @param count Number of sends lost (UINT32_MAX for every send).
     * @param[out] lost Optional counter of sends lost.
     * @returns std::function Loss rule.
     */
    std::function<bool(const P25RoamingLink&, uint8_t)> dropFirst(const P25RoamingLink& link, uint8_t subFunc, uint32_t count,
        std::shared_ptr<uint32_t> lost = nullptr)
    {
        std::shared_ptr<uint32_t> left = std::make_shared<uint32_t>(count);
        const uint64_t key = link.key();
        return [left, key, subFunc, lost](const P25RoamingLink& l, uint8_t s) {
            if (l.key() != key || s != subFunc || *left == 0U)
                return false;
            if (*left != UINT32_MAX)
                (*left)--;
            if (lost != nullptr)
                (*lost)++;
            return true;
        };
    }

    /**
     * @brief Gets an FNE's sends of one sub-function on one link, lost ones included, as encoded.
     * @param fne FNE.
     * @param link Link.
     * @param subFunc Sub-function.
     * @returns std::vector<std::vector<uint8_t>> Message bytes.
     */
    std::vector<std::vector<uint8_t>> sentOn(const CallFne& fne, const P25RoamingLink& link, uint8_t subFunc)
    {
        std::vector<std::vector<uint8_t>> out;
        for (const auto& s : fne.sent) {
            if (s.first == link.key() && s.second.subFunc == subFunc)
                out.push_back(s.second.data);
        }
        return out;
    }

    /**
     * @brief Encodes a call control message as a host sends it.
     * @param msg Message.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> encoded(const CallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t len = P25RoamingCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        return std::vector<uint8_t>(buffer, buffer + len);
    }

    /**
     * @brief Advances the harness clock in 100 ms steps, running every FNE clock.
     * @param chain Chain.
     * @param untilMs Time to stop at in milliseconds.
     */
    void runUntil(Chain& chain, uint64_t untilMs)
    {
        while (g_now < untilMs) {
            g_now += 100U;
            chain.clock();
        }
    }
} // namespace

TEST_CASE("Roaming call control carries a call over four FNEs with an availability check", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_FULL_DUPLEX);
    const CallMessage atCalled = reachCalled(chain, setup);

    // the called host is asked for its called serving role, with the called home's choices
    CHECK(atCalled.targetRole == CallRole::CALLED_SERVING);
    CHECK(atCalled.callId == setup.callId);
    CHECK(atCalled.origin == setup.origin);
    CHECK(atCalled.initialTx == CallInitialTx::CALLING);
    CHECK((atCalled.flags & ROAM_CALL_FLAG_DIRECT) == 0U);
    CHECK((atCalled.flags & ROAM_CALL_FLAG_FULL_DUPLEX) == 0U);                     // u-dup absent: half duplex
    CHECK(chain.records() == 4U);

    // ringing travels back to the calling host on its own segment
    CallMessage ringing = answer(atCalled, NET_SUBFUNC::ROAM_CALL_PROGRESS);
    ringing.progress = CallProgress::RINGING;
    chain.hostS2.send(ringing);
    const CallMessage progress = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_PROGRESS);
    CHECK(progress.segmentId == setup.segmentId);
    CHECK(progress.progress == CallProgress::RINGING);

    chain.hostS2.send(success(atCalled));
    const CallMessage result = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT);
    CHECK(result.result == CallResult::SUCCESS);
    CHECK(result.initialTx == CallInitialTx::CALLING);
    CHECK((result.flags & ROAM_CALL_FLAG_RF_AVAILABLE) != 0U);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).empty());

    // the called host grants only on the confirmation the calling host sends once it holds RF
    chain.hostS1.send(confirm(setup));
    const CallMessage confirmed = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_CONFIRM);
    CHECK(confirmed.segmentId == atCalled.segmentId);
    CHECK(chain.s1.calls.connectedCount() == 1U);
    CHECK(chain.h1.calls.connectedCount() == 1U);
    CHECK(chain.h2.calls.connectedCount() == 1U);
    CHECK(chain.s2.calls.connectedCount() == 1U);

    // a confirm without RF available is not a confirmation
    Chain other;
    const CallMessage setup2 = hostSetup(other.hostS1, X, Y);
    const CallMessage atCalled2 = reachCalled(other, setup2);
    other.hostS2.send(success(atCalled2));
    CallMessage noRf = confirm(setup2);
    noRf.flags = 0U;
    other.hostS1.send(noRf);
    CHECK(other.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::POLICY);
    CHECK(other.records() == 0U);
}

TEST_CASE("Roaming call control lets the called home choose direct call, duplex and protection", "[p25][fne][roaming][call][harness]")
{
    SECTION("Direct_Call_Kept_When_The_Called_SU_Supports_It") {
        Chain chain;
        const CallMessage atCalled = reachCalled(chain, hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_DIRECT));
        CHECK((atCalled.flags & ROAM_CALL_FLAG_DIRECT) != 0U);
    }

    SECTION("Direct_Call_Changed_To_Availability_Check") {
        Chain chain;
        UnitProfile availOnly = chain.h2.profile;
        availOnly.availCheck = RoamAvailCheck::AVAILABILITY_ONLY;
        chain.h2.profiles[Y.unitId] = availOnly;
        const CallMessage atCalled = reachCalled(chain, hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_DIRECT));
        CHECK((atCalled.flags & ROAM_CALL_FLAG_DIRECT) == 0U);
    }

    SECTION("Availability_Check_Changed_To_Direct_Call") {
        Chain chain;
        UnitProfile directOnly = chain.h2.profile;
        directOnly.availCheck = RoamAvailCheck::DIRECT_ONLY;
        chain.h2.profiles[Y.unitId] = directOnly;
        const CallMessage atCalled = reachCalled(chain, hostSetup(chain.hostS1, X, Y));
        CHECK((atCalled.flags & ROAM_CALL_FLAG_DIRECT) != 0U);
    }

    SECTION("Full_Duplex_Only_When_Both_Ask") {
        Chain chain;
        UnitProfile full = chain.h2.profile;
        full.fullDuplex = true;
        chain.h2.profiles[Y.unitId] = full;
        const CallMessage atCalled = reachCalled(chain, hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_FULL_DUPLEX));
        CHECK((atCalled.flags & ROAM_CALL_FLAG_FULL_DUPLEX) != 0U);

        // the success the calling host sees carries the called home's duplex, whatever the called host said
        CallMessage ok = success(atCalled);
        chain.hostS2.send(ok);
        CHECK((chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).flags & ROAM_CALL_FLAG_FULL_DUPLEX) != 0U);
    }

    SECTION("Protected_Audio_To_An_SU_Without_Secure_Capability") {
        Chain chain;
        REQUIRE(chain.hostS1.registerRoamer(X));
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.hostS1.send(hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_PROTECTED));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CANNOT_PROTECT_AUDIO);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
        CHECK(chain.records() == 0U);

        UnitProfile secure = chain.h2.profile;
        secure.secure = true;
        chain.h2.profiles[Y.unitId] = secure;
        chain.clear();
        chain.hostS1.send(hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_PROTECTED, 0x52U));
        CHECK((chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_SETUP).flags & ROAM_CALL_FLAG_PROTECTED) != 0U);
    }
}

TEST_CASE("Roaming call control delivers each home check failure to the calling host", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    auto attempt = [&](const SUID& calling, const SUID& called, uint32_t segmentId) {
        chain.clear();
        chain.hostS1.send(hostSetup(chain.hostS1, calling, called, 0U, segmentId));
        const std::vector<CallMessage> results = chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(results.size() == 1U);
        CHECK(results[0U].segmentId == segmentId);
        CHECK(chain.records() == 0U);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
        return results[0U].result;
    };

    SECTION("Calling_Serving_Has_Not_Registered_The_Calling_SU") {
        // an unverified roamer (no home registration) has no unit-to-unit service
        CHECK(attempt(X, Y, 0x61U) == CallResult::VCE_CALLING_SU_NOT_REG);
    }

    REQUIRE(chain.hostS1.registerRoamer(X));

    SECTION("Called_Home_Unknown") {
        CHECK(attempt(X, SUID{ WACN, 0x777U, 0x000001U }, 0x62U) == CallResult::VCE_CALLED_HOME_UNKNOWN);
    }

    SECTION("Calling_SU_Unknown") {
        chain.h1.authorized.erase(X.unitId);
        CHECK(attempt(X, Y, 0x63U) == CallResult::VCE_CALLING_SU_UNKNOWN);
    }

    SECTION("Calling_SU_Not_Authorized") {
        chain.h1.profile.unitCall = RoamUnitCall::RECEIVE;
        CHECK(attempt(X, Y, 0x64U) == CallResult::VCE_CALLING_SU_NOT_AUTHOR);
    }

    SECTION("Calling_SU_Without_A_Stated_Permission") {
        // u-ucall absent means no unit-to-unit permission
        chain.h1.profile = UnitProfile();
        CHECK(attempt(X, Y, 0x65U) == CallResult::VCE_CALLING_SU_NOT_AUTHOR);
    }

    SECTION("Called_SU_Not_Registered") {
        CHECK(attempt(X, Y, 0x66U) == CallResult::VCE_CALLED_SU_NOT_REG);
    }

    SECTION("Called_SU_Not_Authorized") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.profile.unitCall = RoamUnitCall::INITIATE;
        CHECK(attempt(X, Y, 0x67U) == CallResult::VCE_CALLED_SU_NOT_AUTHOR);
    }

    SECTION("Called_SU_Unknown") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.authorized.erase(Y.unitId);
        CHECK(attempt(X, Y, 0x68U) == CallResult::VCE_CALLED_SU_UNKNOWN);
    }

    SECTION("Calling_SU_Inhibited") {
        // radio inhibited is what an inhibit command made the unit, recorded at its home
        chain.h1.mobility.recordRadioInhibit(X.unitId);
        CHECK(attempt(X, Y, 0x69U) == CallResult::VCE_CALLING_SU_INHIBITED);
    }

    SECTION("Called_SU_Inhibited") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.mobility.recordRadioInhibit(Y.unitId);
        CHECK(attempt(X, Y, 0x6AU) == CallResult::VCE_CALLED_SU_INHIBITED);

        // an acknowledged uninhibit makes it a normal unit again: the setup reaches its serving site
        chain.h2.mobility.recordRadioUninhibit(Y.unitId);
        chain.clear();
        chain.hostS1.send(hostSetup(chain.hostS1, X, Y, 0U, 0x6CU));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).empty());
    }

    SECTION("Calling_SU_Disabled_While_Registered_Is_Not_Authorized") {
        // a RID ACL entry that is disabled is a known unit that is not authorized, never radio inhibited
        chain.h1.authorized.erase(X.unitId);
        chain.h1.disabled.insert(X.unitId);
        CHECK(attempt(X, Y, 0x6DU) == CallResult::VCE_CALLING_SU_NOT_AUTHOR);
        CHECK_FALSE(chain.h1.mobility.isHomeUnitInhibited(X.unitId));
    }

    SECTION("Called_SU_Disabled_While_Registered_Is_Not_Authorized") {
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.h2.authorized.erase(Y.unitId);
        chain.h2.disabled.insert(Y.unitId);
        CHECK(attempt(X, Y, 0x6EU) == CallResult::VCE_CALLED_SU_NOT_AUTHOR);
    }

    SECTION("Called_SU_Disabled_Before_It_Registers_Is_Not_Registered") {
        // its home disallows its registration, so it is registered nowhere and a call to it is refused as such
        chain.h2.authorized.erase(Y.unitId);
        chain.h2.disabled.insert(Y.unitId);
        REQUIRE_FALSE(chain.hostS2.registerRoamer(Y));
        CHECK(attempt(X, Y, 0x6BU) == CallResult::VCE_CALLED_SU_NOT_REG);
    }
}

TEST_CASE("Roaming homes act on a party found radio inhibited during a call", "[p25][fne][roaming][call][harness]")
{
    SECTION("Called_SU_Inhibited_During_Setup") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.h2.mobility.recordRadioInhibit(Y.unitId);
        g_now = 1000U;
        chain.clock();

        // the called home cancels its setup and fails the call back with the inhibited code
        const CallMessage result = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.result == CallResult::VCE_CALLED_SU_INHIBITED);
        CHECK(result.segmentId == setup.segmentId);
        const CallMessage cancel = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(cancel.segmentId == atCalled.segmentId);
        CHECK(cancel.reason == CallReleaseReason::CANCEL);
        CHECK(chain.records() == 0U);
    }

    SECTION("Calling_SU_Inhibited_During_Setup") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        reachCalled(chain, setup);
        chain.h1.mobility.recordRadioInhibit(X.unitId);
        g_now = 1000U;
        chain.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLING_SU_INHIBITED);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::CANCEL);
        CHECK(chain.records() == 0U);
    }

    SECTION("Inhibited_During_An_Established_Call") {
        Chain chain;
        establish(chain, hostSetup(chain.hostS1, X, Y));
        chain.h2.mobility.recordRadioInhibit(Y.unitId);
        g_now = 1000U;
        chain.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::POLICY);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::POLICY);
        CHECK(chain.records() == 0U);
    }
}

TEST_CASE("Roaming calling home checks that the calling serving holds the registration", "[p25][fne][roaming][call][harness]")
{
    g_now = 0U;
    CallFne home(WACN, 0x911U);
    home.authorized.insert(X.unitId);
    const P25RoamingLink probe = { 5001U, false };
    home.mobility.linkUp(probe, true, true, WACN, 0x13BU, true);
    std::vector<Received> sent;
    home.links[probe.key()] = [&](uint8_t s, const uint8_t* d, uint32_t l) { sent.push_back({ s, std::vector<uint8_t>(d, d + l) }); };

    // X registers through the probe link from RFSS 1 of $13B
    RoamingMessage reg;
    reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
    reg.txnId = 0x77U;
    reg.suid = X;
    reg.serving = RfssIdentity{ WACN, 0x13BU, 0x01U };
    uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
    uint32_t len = P25Roaming::encode(reg, buffer, sizeof(buffer));
    home.receive(probe, reg.subFunc, buffer, len);
    REQUIRE(home.mobility.homeRecords().size() == 1U);

    // a setup naming another RFSS as the calling serving is answered VCE_CALLING_SU_NOT_REG
    CallMessage setup;
    setup.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
    setup.segmentId = 0x900U;
    setup.callId = 0x1U;
    setup.origin = RfssIdentity{ WACN, 0x13BU, 0x02U };
    setup.calling = X;
    setup.called = SUID{ WACN, 0x911U, 0x000005U };
    setup.targetRole = CallRole::CALLING_HOME;
    sent.clear();
    len = P25RoamingCall::encode(setup, buffer, sizeof(buffer));
    home.receive(probe, setup.subFunc, buffer, len);
    REQUIRE(sent.size() == 1U);
    CallMessage rsp;
    REQUIRE(P25RoamingCall::decode(sent[0U].subFunc, sent[0U].data.data(), (uint32_t)sent[0U].data.size(), rsp) == RoamDecode::OK);
    CHECK(rsp.subFunc == NET_SUBFUNC::ROAM_CALL_RESULT);
    CHECK(rsp.segmentId == 0x900U);
    CHECK(rsp.result == CallResult::VCE_CALLING_SU_NOT_REG);

    // an FNE never asks for the calling serving role, and a hop count of 0 cannot be forwarded
    setup.origin = reg.serving;
    setup.targetRole = CallRole::CALLING_SERVING;
    setup.segmentId = 0x901U;
    sent.clear();
    len = P25RoamingCall::encode(setup, buffer, sizeof(buffer));
    home.receive(probe, setup.subFunc, buffer, len);
    REQUIRE(sent.size() == 1U);
    REQUIRE(P25RoamingCall::decode(sent[0U].subFunc, sent[0U].data.data(), (uint32_t)sent[0U].data.size(), rsp) == RoamDecode::OK);
    CHECK(rsp.result == CallResult::GEN_PROC_UNSUPPORTED);
    CHECK(home.calls.callCount() == 0U);
}

TEST_CASE("Roaming called serving answers for registrations it does not hold", "[p25][fne][roaming][call][harness]")
{
    Chain chain;

    SECTION("No_Served_Roamer_Record") {
        // the called home sends to S2 for a unit S2 never registered (a stale home record is simulated by a probe)
        std::vector<Received> sent;
        const P25RoamingLink probe = { 6001U, false };
        // the probe claims a system no other link holds (the link toward system 222 holds that one, S2 is 333); the
        //  called home's system 222 is configured behind it, so it may speak for that home
        P25RoamingPeerSystem probePin;
        probePin.peerId = probe.peerId;
        probePin.netId = WACN;
        probePin.sysId = 0x777U;
        probePin.behind = { RfssIdentity{ WACN, 0x222U, 0x00U } };
        chain.s2.mobility.setPinnedSystems({ probePin });
        chain.s2.mobility.linkUp(probe, true, true, WACN, 0x777U, true);
        chain.s2.links[probe.key()] = [&](uint8_t s, const uint8_t* d, uint32_t l) { sent.push_back({ s, std::vector<uint8_t>(d, d + l) }); };

        CallMessage setup;
        setup.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
        setup.segmentId = 0x700U;
        setup.callId = 0x2U;
        setup.origin = RfssIdentity{ WACN, 0x13BU, 0x01U };
        setup.calling = X;
        setup.called = Y;
        setup.targetRole = CallRole::CALLED_SERVING;
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t len = P25RoamingCall::encode(setup, buffer, sizeof(buffer));
        chain.s2.receive(probe, setup.subFunc, buffer, len);
        REQUIRE(sent.size() == 1U);
        CallMessage rsp;
        REQUIRE(P25RoamingCall::decode(sent[0U].subFunc, sent[0U].data.data(), (uint32_t)sent[0U].data.size(), rsp) == RoamDecode::OK);
        CHECK(rsp.result == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        CHECK(chain.hostS2.rx.empty());
    }

    SECTION("Called_Host_Answers_Not_Registered") {
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(failure(atCalled, CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
        CHECK(chain.records() == 0U);
    }
}

TEST_CASE("Roaming call control relays a failure from the called host and turns a success without RF into no RF", "[p25][fne][roaming][call][harness]")
{
    // every failure code takes the same relay path; busy stands for them all
    {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);

        // RF temporarily unavailable at the called site is provisional
        CallMessage noRf = answer(atCalled, NET_SUBFUNC::ROAM_CALL_PROGRESS);
        noRf.progress = CallProgress::NO_RF_AT_CALLED_SERV;
        chain.hostS2.send(noRf);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_PROGRESS).progress == CallProgress::NO_RF_AT_CALLED_SERV);

        chain.hostS2.send(failure(atCalled, CallResult::VCE_CALLED_SU_BUSY));
        const CallMessage result = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(result.result == CallResult::VCE_CALLED_SU_BUSY);
        CHECK(result.segmentId == setup.segmentId);
        CHECK(chain.records() == 0U);
    }

    // a success without RF available is turned into VCE_NO_RF and the called side is released
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atCalled = reachCalled(chain, setup);
    CallMessage noRfSuccess = success(atCalled);
    noRfSuccess.flags = 0U;
    chain.hostS2.send(noRfSuccess);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_NO_RF);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).direction == CallReleaseDir::TOWARD_CALLED);
    CHECK(chain.records() == 0U);
}

TEST_CASE("Roaming call control cancels a setup and releases from each role", "[p25][fne][roaming][call][harness]")
{
    SECTION("Cancel_During_Setup") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS1.send(release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::CANCEL));
        const CallMessage cancel = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(cancel.reason == CallReleaseReason::CANCEL);
        CHECK(cancel.segmentId == atCalled.segmentId);
        CHECK(chain.records() == 0U);

        // a late answer from the called host finds no call
        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).empty());
    }

    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atCalled = reachCalled(chain, setup);
    chain.hostS2.send(success(atCalled));
    chain.hostS1.send(confirm(setup));
    REQUIRE(chain.s2.calls.connectedCount() == 1U);
    chain.clear();

    SECTION("Calling_Serving_Releases") {
        chain.hostS1.send(release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL));
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NORMAL);
        CHECK(chain.records() == 0U);
    }

    SECTION("Called_Serving_Releases") {
        chain.hostS2.send(release(atCalled, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::NORMAL));
        const CallMessage rel = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(rel.direction == CallReleaseDir::TOWARD_CALLING);
        CHECK(rel.segmentId == setup.segmentId);
        CHECK(chain.records() == 0U);
    }

    SECTION("Calling_Home_Loses_Its_Link_To_The_Called_Home") {
        chain.h1.calls.linkDown(P25RoamingLink{ 5002U, false });
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::LINK_DOWN);
        CHECK(chain.s1.calls.callCount() == 0U);
        CHECK(chain.h1.calls.callCount() == 0U);
        chain.h2.calls.linkDown(P25RoamingLink{ 5002U, true });
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::LINK_DOWN);
        CHECK(chain.records() == 0U);
    }

    SECTION("Called_Home_Hang_Time_Expires") {
        // voice at the called home restarts Tu2uhangtime
        g_now = 20000U;
        CallVoiceHop hop;
        REQUIRE(chain.h2.calls.routeVoice(P25RoamingLink{ 5002U, true }, X.unitId, Y.unitId, true, false, X.netId, X.sysId, 0x10U, g_now, hop) ==
            CallVoiceRoute::FORWARD);
        g_now = 49999U;
        chain.h2.clock();
        CHECK(chain.records() == 4U);
        g_now = 50000U;
        chain.h2.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::HANG_TIME);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::HANG_TIME);
        CHECK(chain.records() == 0U);
    }

    SECTION("Hang_Time_Without_Voice") {
        g_now = 29999U;
        chain.clock();
        CHECK(chain.records() == 4U);
        g_now = 30000U;
        chain.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::HANG_TIME);
        CHECK(chain.records() == 0U);
    }
}

TEST_CASE("Roaming call control resolves colliding calls by priority, then calling SUID", "[p25][fne][roaming][call][harness]")
{
    SECTION("Equal_Priority_Greater_Calling_SUID_Wins") {
        Chain chain;
        const CallMessage xToY = hostSetup(chain.hostS1, X, Y, 0U, 0x81U);
        const CallMessage atY = reachCalled(chain, xToY);
        chain.clear();

        // Y calls X while X's call to Y is still being set up; X's SUID ($911) is greater, so Y's call loses
        chain.hostS2.send(hostSetup(chain.hostS2, Y, X, 0U, 0x82U));
        const CallMessage lost = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(lost.result == CallResult::VCE_COLLIDING_CALL);
        CHECK(lost.segmentId == 0x82U);
        CHECK(chain.records() == 4U);

        chain.hostS2.send(success(atY));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    }

    SECTION("Emergency_Wins_Over_The_Greater_Calling_SUID") {
        Chain chain;
        const CallMessage xToY = hostSetup(chain.hostS1, X, Y, 0U, 0x81U);
        const CallMessage atY = reachCalled(chain, xToY);
        chain.clear();

        chain.hostS2.send(hostSetup(chain.hostS2, Y, X, ROAM_CALL_FLAG_EMERGENCY, 0x82U));

        // the call in setup is failed back to X's host and cancelled toward Y's host; Y's call reaches X's host
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_COLLIDING_CALL);
        const CallMessage cancel = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
        CHECK(cancel.segmentId == atY.segmentId);
        CHECK(cancel.reason == CallReleaseReason::CANCEL);
        const CallMessage atX = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(atX.calling == Y);
        CHECK(atX.targetRole == CallRole::CALLED_SERVING);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_RESULT).empty());
        CHECK(chain.records() == 4U);
    }
}

TEST_CASE("Roaming call control serves two roamers of different homes at one serving FNE", "[p25][fne][roaming][call][harness]")
{
    // S1 serves X (home $911) and Z (home $222); the call still passes through both homes and back to S1
    g_now = 0U;
    CallFne s1(WACN, 0x13BU);
    CallFne h1(WACN, 0x911U);
    CallFne h2(WACN, 0x222U);
    FakeHost host(s1, 1001U, 1U);
    connect(h1, s1, 5001U);
    connect(h1, h2, 5002U);
    connect(h2, s1, 5004U);
    h1.authorized.insert(X.unitId);
    h2.authorized.insert(Z.unitId);
    REQUIRE(host.registerRoamer(X));
    REQUIRE(host.registerRoamer(Z));

    const CallMessage setup = hostSetup(host, X, Z);
    host.send(setup);
    const CallMessage atCalled = host.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(atCalled.targetRole == CallRole::CALLED_SERVING);
    CHECK(atCalled.segmentId != setup.segmentId);
    CHECK(s1.calls.callCount() == 2U);
    CHECK(h1.calls.callCount() == 1U);
    CHECK(h2.calls.callCount() == 1U);

    host.send(success(atCalled));
    CHECK(host.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    host.send(confirm(setup));
    CHECK(host.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == atCalled.segmentId);
    CHECK(s1.calls.connectedCount() == 2U);

    // X's voice leaves S1 toward X's home, crosses to Z's home, and returns to S1's host
    CallVoiceHop hop;
    REQUIRE(s1.calls.routeVoice(host.link, X.unitId, Z.unitId, true, false, X.netId, X.sysId, 0x20U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5001U, true }));
    CHECK(hop.linkIsFne);
    REQUIRE(h1.calls.routeVoice(P25RoamingLink{ 5001U, false }, X.unitId, Z.unitId, true, false, X.netId, X.sysId, 0x20U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5002U, false }));
    REQUIRE(h2.calls.routeVoice(P25RoamingLink{ 5002U, true }, X.unitId, Z.unitId, true, false, X.netId, X.sysId, 0x20U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5004U, false }));
    REQUIRE(s1.calls.routeVoice(P25RoamingLink{ 5004U, true }, X.unitId, Z.unitId, true, false, X.netId, X.sysId, 0x20U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == host.link);
    CHECK(hop.talker == X);
    CHECK(hop.listener == Z);
    CHECK_FALSE(hop.linkIsFne);
}

TEST_CASE("Roaming call control collapses co-located roles", "[p25][fne][roaming][call][harness]")
{
    SECTION("Caller_At_Home") {
        Chain chain;
        chain.h1.localPeers[X.unitId] = chain.hostH1.link.peerId;
        REQUIRE(chain.hostS2.registerRoamer(Y));
        const CallMessage setup = hostSetup(chain.hostH1, X, Y);
        chain.hostH1.send(setup);
        const CallMessage atCalled = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(chain.s1.calls.callCount() == 0U);
        CHECK(chain.h1.calls.callCount() == 1U);
        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostH1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);

        // a host may not ask for a call of a unit registered elsewhere
        chain.clear();
        chain.hostH1.send(hostSetup(chain.hostH1, SUID{ WACN, 0x911U, 0x000999U }, Y, 0U, 0x55U));
        CHECK(chain.hostH1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::VCE_CALLING_SU_NOT_REG);
    }

    SECTION("Called_At_Home") {
        Chain chain;
        chain.h2.localPeers[Y.unitId] = chain.hostH2.link.peerId;
        REQUIRE(chain.hostS1.registerRoamer(X));
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        chain.hostS1.send(setup);
        const CallMessage atCalled = chain.hostH2.only(NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(atCalled.targetRole == CallRole::CALLED_SERVING);
        CHECK(chain.s2.calls.callCount() == 0U);
        chain.hostH2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        CHECK(chain.hostH2.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == atCalled.segmentId);
    }

    SECTION("Everything_In_One_FNE") {
        Chain chain;
        FakeHost second(chain.h1, 2002U, 2U);
        const SUID x2 = { WACN, 0x911U, 0x0F4241U };
        chain.h1.authorized.insert(x2.unitId);
        chain.h1.localPeers[X.unitId] = chain.hostH1.link.peerId;
        chain.h1.localPeers[x2.unitId] = second.link.peerId;
        const CallMessage setup = hostSetup(chain.hostH1, X, x2);
        chain.hostH1.send(setup);
        const CallMessage atCalled = second.only(NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(chain.h1.calls.callCount() == 1U);
        second.send(success(atCalled));
        chain.hostH1.send(confirm(setup));
        CHECK(second.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == atCalled.segmentId);
        CHECK(chain.records() == 1U);
    }
}

TEST_CASE("Roaming call control passes a transit FNE in the middle", "[p25][fne][roaming][call][harness]")
{
    // S1 reaches X's home $911 only through T ($500), which forwards toward the home system
    g_now = 0U;
    CallFne s1(WACN, 0x13BU);
    CallFne t(WACN, 0x500U);
    CallFne h1(WACN, 0x911U);
    FakeHost hostS1(s1, 1001U, 1U);
    FakeHost hostH1(h1, 2001U, 1U);
    // S1 is configured behind H1's upstream link to T
    P25RoamingPeerSystem relay;
    relay.peerId = 5002U;
    relay.netId = WACN;
    relay.sysId = 0x500U;
    relay.upstream = true;
    relay.behind = { RfssIdentity{ WACN, 0x13BU, 0x00U } };
    h1.mobility.setPinnedSystems({ relay });
    connect(t, s1, 5001U);
    connect(t, h1, 5002U);
    h1.authorized.insert(X.unitId);
    const SUID x2 = { WACN, 0x911U, 0x0F4241U };
    h1.authorized.insert(x2.unitId);
    h1.localPeers[x2.unitId] = hostH1.link.peerId;
    REQUIRE(hostS1.registerRoamer(X));

    const CallMessage setup = hostSetup(hostS1, X, x2);
    hostS1.send(setup);
    const CallMessage atCalled = hostH1.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(t.calls.callCount() == 1U);
    hostH1.send(success(atCalled));
    CHECK(hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    hostS1.send(confirm(setup));
    CHECK(t.calls.connectedCount() == 1U);

    // the called party's voice goes back through the transit hop
    CallVoiceHop hop;
    REQUIRE(t.calls.routeVoice(P25RoamingLink{ 5002U, false }, x2.unitId, X.unitId, false, false, 0U, 0U, 0x30U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5001U, false }));
}

TEST_CASE("Roaming call control gives up on a neighbour that never answers", "[p25][fne][roaming][call][harness]")
{
    SECTION("Setup_Timeout") {
        Chain chain;
        REQUIRE(chain.hostS1.registerRoamer(X));
        REQUIRE(chain.hostS2.registerRoamer(Y));
        chain.s2.links.erase(chain.hostS2.link.key());                              // the called host is silent
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        chain.hostS1.send(setup);
        CHECK(chain.records() == 4U);

        g_now = ROAM_CALL_SETUP_TIMEOUT_MS - 1U;
        chain.clock();
        CHECK(chain.records() == 4U);
        g_now = ROAM_CALL_SETUP_TIMEOUT_MS;
        chain.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NO_RESPONSE);
        CHECK(chain.records() == 0U);
    }

    SECTION("Progress_Restarts_The_Setup_Timer") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        g_now = 20000U;
        CallMessage ringing = answer(atCalled, NET_SUBFUNC::ROAM_CALL_PROGRESS);
        ringing.progress = CallProgress::RINGING;
        chain.hostS2.send(ringing);
        g_now = 40000U;
        chain.clock();
        CHECK(chain.records() == 4U);
        g_now = 52000U;
        chain.clock();
        CHECK(chain.records() == 0U);
    }

    SECTION("Confirm_Timeout") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        g_now = ROAM_CALL_CONFIRM_TIMEOUT_MS;
        chain.clock();
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NO_RESPONSE);
        CHECK(chain.records() == 0U);
    }

    SECTION("Neighbour_Without_Unit_Call_Control") {
        g_now = 0U;
        CallFne s1(WACN, 0x13BU);
        CallFne h1(WACN, 0x911U);
        FakeHost host(s1, 1001U, 1U);
        connect(h1, s1, 5001U, false);
        h1.authorized.insert(X.unitId);
        REQUIRE(host.registerRoamer(X));
        host.send(hostSetup(host, X, Y));
        CHECK(host.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(s1.calls.callCount() == 0U);
    }

    SECTION("Neighbour_Rejects_The_Sub_Function") {
        Chain chain;
        REQUIRE(chain.hostS1.registerRoamer(X));
        REQUIRE(chain.hostS2.registerRoamer(Y));

        // H1 answers every call message toward H2 with a general response, as an older FNE would
        chain.h1.links[P25RoamingLink{ 5002U, false }.key()] = [&](uint8_t s, const uint8_t* d, uint32_t l) {
            RoamingMessage gen;
            gen.subFunc = NET_SUBFUNC::ROAM_GEN_RSP;
            gen.txnId = GET_UINT32(d, 2U);
            gen.rejectedSubFunc = s;
            gen.result = RoamResult::GEN_PROC_UNSUPPORTED;
            uint8_t buffer[MSG_ROAM_MAX_LEN];
            const uint32_t len = P25Roaming::encode(gen, buffer, sizeof(buffer));
            (void)l;
            chain.h1.receive(P25RoamingLink{ 5002U, false }, gen.subFunc, buffer, len);
        };
        chain.hostS1.send(hostSetup(chain.hostS1, X, Y));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
        CHECK(chain.records() == 0U);
    }
}

TEST_CASE("Roaming call control forwards voice only along the call and drops voice with no call", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atCalled = reachCalled(chain, setup);
    chain.hostS2.send(success(atCalled));

    // a call that is not yet established carries nothing; once it is, voice (a terminator included, which has no
    //  unit-to-unit flag to tell it from a group call's) is the call's only from either party's own side
    CHECK_FALSE(chain.s1.calls.carries(chain.hostS1.link, X.unitId, Y.unitId));
    chain.hostS1.send(confirm(setup));
    CHECK(chain.s1.calls.carries(chain.hostS1.link, X.unitId, Y.unitId));
    CHECK(chain.s2.calls.carries(chain.hostS2.link, Y.unitId, X.unitId));
    CHECK_FALSE(chain.s2.calls.carries(chain.hostS2.link, X.unitId, Y.unitId));
    CHECK_FALSE(chain.s1.calls.carries(chain.hostS1.link, X.unitId, 0x000123U));
    CHECK_FALSE(chain.s1.calls.carries(P25RoamingLink{ 5001U, true }, X.unitId, Y.unitId));

    CallVoiceHop hop;
    // the calling party's voice from its site goes toward its home
    REQUIRE(chain.s1.calls.routeVoice(chain.hostS1.link, X.unitId, Y.unitId, true, true, X.netId, X.sysId, 0x40U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5001U, true }));
    // the called party's voice from its site goes toward its home
    REQUIRE(chain.s2.calls.routeVoice(chain.hostS2.link, Y.unitId, X.unitId, true, true, Y.netId, Y.sysId, 0x41U, g_now, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5003U, true }));
    CHECK(hop.talker == Y);

    // the calling party's voice may not enter from the called side
    CHECK(chain.s2.calls.routeVoice(chain.hostS2.link, X.unitId, Y.unitId, true, true, X.netId, X.sysId, 0x42U, g_now, hop) == CallVoiceRoute::DROP);
    // a pair with no call, named by home identity, is dropped; so is any private voice from another system
    CHECK(chain.s1.calls.routeVoice(chain.hostS1.link, X.unitId, 0x000123U, true, false, X.netId, X.sysId, 0x43U, g_now, hop) == CallVoiceRoute::DROP);
    CHECK(chain.h1.calls.routeVoice(P25RoamingLink{ 5002U, false }, 0x000123U, 0x000124U, false, false, 0U, 0U, 0x44U, g_now, hop) == CallVoiceRoute::DROP);
    // a unit of this system served elsewhere is away from home
    CHECK(chain.h1.calls.routeVoice(chain.hostH1.link, 0x000001U, X.unitId, false, false, 0U, 0U, 0x45U, g_now, hop) == CallVoiceRoute::DROP);
    // own units at home are not call controlled
    CHECK(chain.h1.calls.routeVoice(chain.hostH1.link, 0x000001U, 0x000002U, false, false, 0U, 0U, 0x46U, g_now, hop) == CallVoiceRoute::NOT_CALL_CONTROLLED);
}

TEST_CASE("Roaming in-call roaming moves the call to the called SU's new serving FNE", "[p25][fne][roaming][call][harness]")
{
    // S3 ($444) is the master of H2, so the called home is an inbound FNE link at the new serving FNE
    Chain chain;
    CallFne s3(WACN, 0x444U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(s3, chain.h2, 5005U);
    const P25RoamingLink h2ToS3 = { 5005U, true };
    const P25RoamingLink s3ToH2 = { 5005U, false };
    const P25RoamingLink h2ToH1 = { 5002U, true };
    const P25RoamingLink h2ToS2 = { 5003U, false };

    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    establish(chain, setup);
    REQUIRE(hostS3.registerRoamer(Y));

    // from the registration on, the called home sends nothing toward the previous serving FNE
    CallVoiceHop hop;
    CHECK(voice(chain.h2, h2ToH1, X, Y, hop) == CallVoiceRoute::DROP);

    SECTION("Home_Notices_First") {
        g_now = 1000U;
        chain.h2.clock();
    }

    SECTION("Previous_Serving_Tears_Down_First") {
        // S2's host answers the Roamed Home Deregistration, so S2 tears its segment down before the home's own check
        chain.hostS2.answerHomeDeregs();
        g_now = 1000U;
        chain.s2.clock();
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
        CHECK(chain.s2.calls.callCount() == 0U);
    }

    // the called home sets up the new segment marked as in-call roaming, with its initial transmitter choice
    const CallMessage atS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(atS3.targetRole == CallRole::CALLED_SERVING);
    CHECK((atS3.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U);
    CHECK(atS3.callId == setup.callId);
    CHECK(atS3.origin == setup.origin);
    CHECK(atS3.calling == X);
    CHECK(atS3.called == Y);
    CHECK(atS3.initialTx == CallInitialTx::CALLING);
    CHECK(chain.hostS1.rx.empty());
    CHECK(chain.h2.calls.callCount() == 1U);

    // once the new serving host can grant, the home confirms, then tears down the previous segment
    hostS3.send(success(atS3));
    CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == atS3.segmentId);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(chain.hostS1.rx.empty());
    CHECK(chain.s2.calls.callCount() == 0U);
    CHECK(s3.calls.connectedCount() == 1U);
    CHECK(chain.s1.calls.connectedCount() == 1U);
    CHECK(chain.h1.calls.connectedCount() == 1U);
    CHECK(chain.h2.calls.connectedCount() == 1U);

    // voice runs along the new segment and never along the previous one
    REQUIRE(voice(chain.h2, h2ToH1, X, Y, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == h2ToS3);
    REQUIRE(voice(s3, s3ToH2, X, Y, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == hostS3.link);
    CHECK_FALSE(hop.linkIsFne);
    REQUIRE(voice(s3, hostS3.link, Y, X, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == s3ToH2);
    REQUIRE(voice(chain.h2, h2ToS3, Y, X, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == h2ToH1);
    CHECK(voice(chain.h2, h2ToS2, Y, X, hop) == CallVoiceRoute::DROP);

    // the new serving host ends the call as any called host does
    hostS3.send(release(atS3, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::NORMAL));
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NORMAL);
    CHECK(chain.records() == 0U);
    CHECK(s3.calls.callCount() == 0U);
}

TEST_CASE("Roaming in-call roaming moves the call to the calling SU's new serving FNE", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    CallFne s3(WACN, 0x444U);
    CallFne t(WACN, 0x500U);
    FakeHost hostS3(s3, 7001U, 1U);
    const P25RoamingLink h1ToS1 = { 5001U, false };
    const P25RoamingLink h1ToH2 = { 5002U, false };
    P25RoamingLink h1ToNew;
    P25RoamingLink s3ToHome;
    bool transit = false;

    SECTION("Direct") {
        connect(chain.h1, s3, 5006U);
        h1ToNew = P25RoamingLink{ 5006U, false };
        s3ToHome = P25RoamingLink{ 5006U, true };
    }

    SECTION("Through_A_Transit_FNE") {
        // S3 is configured behind H1's link to T, and H1 behind S3's upstream link to T
        P25RoamingPeerSystem atHome;
        atHome.peerId = 5007U;
        atHome.netId = WACN;
        atHome.sysId = 0x500U;
        atHome.behind = { RfssIdentity{ WACN, 0x444U, 0x00U } };
        chain.h1.mobility.setPinnedSystems({ atHome });
        P25RoamingPeerSystem atServing;
        atServing.peerId = 5008U;
        atServing.netId = WACN;
        atServing.sysId = 0x500U;
        atServing.upstream = true;
        atServing.behind = { RfssIdentity{ WACN, 0x911U, 0x00U } };
        s3.mobility.setPinnedSystems({ atServing });
        connect(chain.h1, t, 5007U);
        connect(t, s3, 5008U);
        h1ToNew = P25RoamingLink{ 5007U, false };
        s3ToHome = P25RoamingLink{ 5008U, true };
        transit = true;
    }

    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    establish(chain, setup);
    REQUIRE(hostS3.registerRoamer(X));
    g_now = 1000U;
    chain.h1.clock();

    // the calling home sets up the new segment from its side; the new serving FNE asks its host for the calling
    //  serving role
    const CallMessage atS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(atS3.targetRole == CallRole::CALLING_SERVING);
    CHECK((atS3.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U);
    CHECK(atS3.callId == setup.callId);
    CHECK(atS3.origin == setup.origin);
    CHECK(atS3.initialTx == CallInitialTx::CALLING);
    CHECK(chain.hostS2.rx.empty());

    hostS3.send(success(atS3));
    CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == atS3.segmentId);

    // the previous calling serving host is told the party roamed; the called side sees nothing
    const CallMessage gone = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
    CHECK(gone.reason == CallReleaseReason::ROAMED);
    CHECK(gone.direction == CallReleaseDir::TOWARD_CALLING);
    CHECK(gone.segmentId == setup.segmentId);
    CHECK(chain.hostS2.rx.empty());
    CHECK(chain.s1.calls.callCount() == 0U);
    CHECK(s3.calls.connectedCount() == 1U);
    CHECK(t.calls.connectedCount() == (transit ? 1U : 0U));

    CallVoiceHop hop;
    REQUIRE(voice(s3, hostS3.link, X, Y, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == s3ToHome);
    CHECK(hop.linkIsFne);
    REQUIRE(voice(chain.h1, h1ToNew, X, Y, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == h1ToH2);
    REQUIRE(voice(chain.h1, h1ToH2, Y, X, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == h1ToNew);
    CHECK(voice(chain.h1, h1ToS1, X, Y, hop) == CallVoiceRoute::DROP);

    // the new calling host releases toward the called side
    hostS3.send(release(atS3, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL));
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NORMAL);
    CHECK(chain.records() == 0U);
    CHECK(s3.calls.callCount() == 0U);
    CHECK(t.calls.callCount() == 0U);
}

TEST_CASE("Roaming in-call roaming with one home for both parties", "[p25][fne][roaming][call][harness]")
{
    g_now = 0U;
    const SUID x2 = { WACN, 0x911U, 0x0F4241U };
    CallFne s1(WACN, 0x13BU);
    CallFne h1(WACN, 0x911U);
    CallFne s2(WACN, 0x333U);
    CallFne s3(WACN, 0x444U);
    FakeHost hostS1(s1, 1001U, 1U);
    FakeHost hostS2(s2, 4001U, 1U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(h1, s1, 5001U);
    connect(h1, s2, 5003U);
    connect(h1, s3, 5006U);
    h1.authorized.insert(X.unitId);
    h1.authorized.insert(x2.unitId);
    REQUIRE(hostS1.registerRoamer(X));
    REQUIRE(hostS2.registerRoamer(x2));

    const CallMessage setup = hostSetup(hostS1, X, x2);
    hostS1.send(setup);
    const CallMessage atS2 = hostS2.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    hostS2.send(success(atS2));
    hostS1.send(confirm(setup));
    REQUIRE(h1.calls.connectedCount() == 1U);
    hostS1.rx.clear();
    hostS2.rx.clear();

    // the called SU moves to S3: the shared home moves the called side
    REQUIRE(hostS3.registerRoamer(x2));
    g_now = 1000U;
    h1.clock();
    const CallMessage calledAtS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(calledAtS3.targetRole == CallRole::CALLED_SERVING);
    hostS3.send(success(calledAtS3));
    CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == calledAtS3.segmentId);
    CHECK(hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(hostS1.rx.empty());

    // then the calling SU moves to S3 as well: both parties are served there, through their home
    REQUIRE(hostS3.registerRoamer(X));
    g_now = 2000U;
    h1.clock();
    const CallMessage callingAtS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK(callingAtS3.targetRole == CallRole::CALLING_SERVING);
    CHECK(callingAtS3.segmentId != calledAtS3.segmentId);
    hostS3.send(success(callingAtS3));
    CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_CONFIRM).segmentId == callingAtS3.segmentId);
    CHECK(hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(s1.calls.callCount() == 0U);
    CHECK(s2.calls.callCount() == 0U);
    CHECK(s3.calls.connectedCount() == 2U);
    CHECK(h1.calls.connectedCount() == 1U);

    CallVoiceHop hop;
    REQUIRE(voice(s3, hostS3.link, X, x2, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5006U, true }));
    REQUIRE(voice(h1, P25RoamingLink{ 5006U, false }, X, x2, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == (P25RoamingLink{ 5006U, false }));
    REQUIRE(voice(s3, P25RoamingLink{ 5006U, true }, X, x2, hop) == CallVoiceRoute::FORWARD);
    CHECK(hop.link == hostS3.link);
}

TEST_CASE("Roaming in-call roaming to a system without unit call control ends the call", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    CallFne s3(WACN, 0x444U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(chain.h2, s3, 5005U, false);

    establish(chain, hostSetup(chain.hostS1, X, Y));
    REQUIRE(hostS3.registerRoamer(Y));
    g_now = 1000U;
    chain.h2.clock();

    // the new segment cannot be set up, and a failed segment ends the call
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
    CHECK(chain.records() == 0U);
}

TEST_CASE("Roaming in-call roaming ends the call when the new segment fails", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    CallFne s3(WACN, 0x444U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(chain.h2, s3, 5005U);

    establish(chain, hostSetup(chain.hostS1, X, Y));
    REQUIRE(hostS3.registerRoamer(Y));
    g_now = 1000U;
    chain.h2.clock();
    const CallMessage atS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    hostS3.rx.clear();

    SECTION("No_RF") {
        hostS3.send(failure(atS3, CallResult::VCE_NO_RF));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);

        // the failure is acknowledged and nothing else goes back to the new serving host
        REQUIRE(hostS3.rx.size() == 1U);
        const CallMessage ack = hostS3.only(NET_SUBFUNC::ROAM_CALL_CONFIRM);
        CHECK(ack.segmentId == atS3.segmentId);
        CHECK(ack.flags == 0U);
    }

    SECTION("New_Serving_Host_Refuses") {
        hostS3.send(release(atS3, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::CANCEL));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    }

    SECTION("Success_Without_RF") {
        CallMessage ok = success(atS3);
        ok.flags = 0U;
        hostS3.send(ok);
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
        CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::POLICY);
    }

    SECTION("Not_Answered") {
        // voice from the party that stayed keeps Tu2uhangtime running while the new segment is pending
        g_now = 20000U;
        CallVoiceHop hop;
        CHECK(voice(chain.h2, P25RoamingLink{ 5002U, true }, X, Y, hop) == CallVoiceRoute::DROP);

        g_now = 1000U + ROAM_CALL_SETUP_TIMEOUT_MS - 1U;
        chain.h2.clock();
        CHECK(chain.hostS1.rx.empty());
        g_now = 1000U + ROAM_CALL_SETUP_TIMEOUT_MS;
        chain.h2.clock();
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::NO_RESPONSE);
        CHECK(hostS3.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::CANCEL);
    }

    CHECK(chain.records() == 0U);
    CHECK(s3.calls.callCount() == 0U);
}

TEST_CASE("Roaming call control ends a call whose party roams before it is established", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    CallFne s3(WACN, 0x444U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(chain.h2, s3, 5005U);
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atS2 = reachCalled(chain, setup);

    SECTION("Before_The_Answer") {
    }

    SECTION("Awaiting_The_Confirmation") {
        chain.hostS2.send(success(atS2));
        REQUIRE(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
    }

    chain.clear();
    REQUIRE(hostS3.registerRoamer(Y));
    g_now = 1000U;
    chain.h2.clock();

    // the called home ends a call still being set up instead of moving it
    const CallMessage rel = chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RELEASE);
    CHECK(rel.reason == CallReleaseReason::ROAMED);
    CHECK(rel.segmentId == setup.segmentId);
    CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::ROAMED);
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
    CHECK(chain.records() == 0U);
}

TEST_CASE("Roaming call control refuses in-call roaming setups it cannot take", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    REQUIRE(chain.hostS1.registerRoamer(X));

    std::vector<Received> sent;
    const P25RoamingLink probe = { 6001U, false };
    // the probe claims a system no other link holds (the link toward system 222 holds that one, S2 is 333)
    // both parties' homes are configured behind the probe, so it may speak for either home
    P25RoamingPeerSystem probePin;
    probePin.peerId = probe.peerId;
    probePin.netId = WACN;
    probePin.sysId = 0x777U;
    probePin.behind = { RfssIdentity{ WACN, 0x911U, 0x00U }, RfssIdentity{ WACN, 0x222U, 0x00U } };
    chain.s2.mobility.setPinnedSystems({ probePin });
    chain.s2.mobility.linkUp(probe, true, true, WACN, 0x777U, true);
    chain.s2.links[probe.key()] = [&](uint8_t s, const uint8_t* d, uint32_t l) { sent.push_back({ s, std::vector<uint8_t>(d, d + l) }); };
    auto ask = [&](uint8_t role, uint32_t segmentId) {
        CallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
        msg.segmentId = segmentId;
        msg.callId = 0x5U;
        msg.origin = chain.hostS1.rfss;
        msg.calling = X;
        msg.called = Y;
        msg.targetRole = role;
        msg.flags = ROAM_CALL_FLAG_IN_CALL_ROAMING;
        msg.initialTx = CallInitialTx::CALLING;
        uint8_t buffer[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t len = P25RoamingCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        sent.clear();
        chain.s2.receive(probe, msg.subFunc, buffer, len);
        REQUIRE(sent.size() == 1U);
        CallMessage rsp;
        REQUIRE(P25RoamingCall::decode(sent[0U].subFunc, sent[0U].data.data(), (uint32_t)sent[0U].data.size(), rsp) == RoamDecode::OK);
        CHECK(rsp.subFunc == NET_SUBFUNC::ROAM_CALL_RESULT);
        CHECK(rsp.segmentId == segmentId);
        return rsp.result;
    };

    // a serving FNE that never registered the party says so, for either party
    CHECK(ask(CallRole::CALLED_SERVING, 0x601U) == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
    CHECK(ask(CallRole::CALLING_SERVING, 0x602U) == CallResult::VCE_SU_NOT_REG_BY_CALLED_SERV);
    // an in-call roaming segment never asks for a home role
    CHECK(ask(CallRole::CALLED_HOME, 0x603U) == CallResult::GEN_PROC_UNSUPPORTED);
    CHECK(chain.s2.calls.callCount() == 0U);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());

    // a host never asks for an in-call roaming segment
    chain.hostS1.send(hostSetup(chain.hostS1, X, Y, ROAM_CALL_FLAG_IN_CALL_ROAMING));
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::GEN_PROC_UNSUPPORTED);
    CHECK(chain.records() == 0U);
}

TEST_CASE("Roaming home carries the unit service profile in the registration response", "[p25][fne][roaming][call][harness]")
{
    // registers X at the serving FNE behind a link to its home and captures the home's response on that link
    auto registerThroughHome = [](bool unitCall, std::vector<uint8_t>& rsp, P25RoamingService::ServingRecord& serving) {
        g_now = 0U;
        CallFne s1(WACN, 0x13BU);
        CallFne h1(WACN, 0x911U);
        h1.profile.secure = true;
        FakeHost host(s1, 1001U, 1U);
        connect(h1, s1, 5001U, unitCall);
        const P25RoamingLink toServing = { 5001U, false };
        const Delivery deliver = h1.links[toServing.key()];
        h1.links[toServing.key()] = [&rsp, deliver](uint8_t s, const uint8_t* d, uint32_t l) {
            if (s == NET_SUBFUNC::ROAM_SERVING_REG_RSP)
                rsp.assign(d, d + l);
            deliver(s, d, l);
        };
        h1.authorized.insert(X.unitId);
        REQUIRE(host.registerRoamer(X));
        REQUIRE(s1.mobility.servingRecord(X, serving));
    };

    // toward a link with unit call control: the 21-byte form, then u-ucall, u-upri, u-dup, u-sec, u-availcheck and
    //  u-prefsetup
    std::vector<uint8_t> rsp;
    P25RoamingService::ServingRecord serving;
    registerThroughHome(true, rsp, serving);
    REQUIRE(rsp.size() == MSG_ROAM_SERVING_REG_RSP_LEN + 6U);
    CHECK(rsp[21U] == RoamUnitCall::BOTH);
    CHECK(rsp[24U] == 1U);
    CHECK(serving.hasProfile);
    CHECK(serving.profile.unitCall == RoamUnitCall::BOTH);
    CHECK(serving.profile.secure);

    // toward a link without unit call control the home sends the 21-byte form, so the roamer has no profile
    rsp.clear();
    registerThroughHome(false, rsp, serving);
    CHECK(rsp.size() == MSG_ROAM_SERVING_REG_RSP_LEN);
    CHECK_FALSE(serving.hasProfile);
    CHECK(serving.profile.unitCall == RoamUnitCall::NONE);
}

TEST_CASE("Roaming call control creates no call for a link that went down while the party lookups ran", "[p25][fne][roaming][call][harness]")
{
    Chain chain;
    FakeHost second(chain.h1, 2002U, 2U);
    const SUID x2 = { WACN, 0x911U, 0x0F4241U };
    chain.h1.authorized.insert(x2.unitId);
    chain.h1.localPeers[X.unitId] = chain.hostH1.link.peerId;
    chain.h1.localPeers[x2.unitId] = second.link.peerId;

    // the calling host's link drops between the unlocked capability check and the locked block that would create the call
    const P25RoamingLink calling = chain.hostH1.link;
    bool dropped = false;
    chain.h1.inAuthorize = [&chain, &dropped, calling](uint32_t) {
        if (!dropped) {
            dropped = true;
            chain.h1.mobility.linkDown(calling);
            chain.h1.calls.linkDown(calling);
        }
    };
    chain.hostH1.send(hostSetup(chain.hostH1, X, x2));
    REQUIRE(dropped);
    CHECK(chain.h1.calls.callCount() == 0U);
    CHECK(second.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
}

TEST_CASE("Roaming call control answers a request of an unknown version and drops a response", "[p25][fne][roaming][call][harness][version]")
{
    Chain chain;
    std::vector<Received> sent;
    const P25RoamingLink probe = { 6001U, false };
    chain.s2.mobility.linkUp(probe, true, true, WACN, 0x777U, true);
    chain.s2.links[probe.key()] = [&](uint8_t s, const uint8_t* d, uint32_t l) { sent.push_back({ s, std::vector<uint8_t>(d, d + l) }); };

    // a CALL_SETUP header of version 2, transaction (segment) $00000700, the body is never read
    const std::vector<uint8_t> request = { 0x02U, 0x08U, 0x00U, 0x00U, 0x07U, 0x00U, 0x00U, 0x00U };
    chain.s2.receive(probe, NET_SUBFUNC::ROAM_CALL_SETUP, request.data(), (uint32_t)request.size());
    REQUIRE(sent.size() == 1U);
    CHECK(sent[0U].subFunc == NET_SUBFUNC::ROAM_GEN_RSP);
    // version 1, hop count 8, transaction $00000700, rejected sub-function $40, General Procedure Unsupported
    CHECK(sent[0U].data == std::vector<uint8_t>({ 0x01U, 0x08U, 0x00U, 0x00U, 0x07U, 0x00U, 0x40U, 0x1CU }));

    sent.clear();
    chain.s2.receive(probe, NET_SUBFUNC::ROAM_CALL_RESULT, request.data(), (uint32_t)request.size());
    CHECK(sent.empty());
}

// ---------------------------------------------------------------------------
//  Retransmission
// ---------------------------------------------------------------------------

TEST_CASE("Roaming call control: a CALL_SETUP lost at any hop is retransmitted and reaches the called host once", "[p25][fne][roaming][call][retransmit]")
{
    // the hops of the setup: S1 to H1, H1 to H2, H2 to S2, S2 to the called host
    for (uint32_t hop = 0U; hop < 4U; hop++) {
        INFO("hop " << hop);
        Chain chain;
        REQUIRE(chain.hostS1.registerRoamer(X));
        REQUIRE(chain.hostS2.registerRoamer(Y));
        CallFne* fnes[4U] = { &chain.s1, &chain.h1, &chain.h2, &chain.s2 };
        const P25RoamingLink links[4U] = { { 5001U, true }, { 5002U, false }, { 5003U, false }, chain.hostS2.link };
        fnes[hop]->drop = dropFirst(links[hop], NET_SUBFUNC::ROAM_CALL_SETUP, 1U);

        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        chain.hostS1.send(setup);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
        CHECK(chain.records() == hop + 1U);

        // the calling host retransmits the same bytes; each FNE with the segment open sends its own setup on again
        g_now = ROAM_RETRANSMIT_T1_MS;
        chain.hostS1.send(setup);
        const CallMessage atCalled = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_SETUP);
        CHECK(chain.records() == 4U);

        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(chain.s1.calls.connectedCount() == 1U);
        CHECK(chain.h1.calls.connectedCount() == 1U);
        CHECK(chain.h2.calls.connectedCount() == 1U);
        CHECK(chain.s2.calls.connectedCount() == 1U);
    }
}

TEST_CASE("Roaming call control: a CALL_RESULT lost at any hop is retransmitted by the called host and reaches the calling host once",
    "[p25][fne][roaming][call][retransmit]")
{
    // the hops of the result: S2 to H2, H2 to H1, H1 to S1, S1 to the calling host
    for (uint32_t hop = 0U; hop < 4U; hop++) {
        INFO("hop " << hop);
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        CallFne* fnes[4U] = { &chain.s2, &chain.h2, &chain.h1, &chain.s1 };
        const P25RoamingLink links[4U] = { { 5003U, true }, { 5002U, true }, { 5001U, false }, chain.hostS1.link };
        fnes[hop]->drop = dropFirst(links[hop], NET_SUBFUNC::ROAM_CALL_RESULT, 1U);

        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).empty());

        // a success is retransmitted by its sender until confirmed; each FNE waiting for the confirmation relays it again
        g_now = ROAM_RETRANSMIT_T1_MS;
        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result == CallResult::SUCCESS);

        chain.hostS1.send(confirm(setup));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(chain.s2.calls.connectedCount() == 1U);
        CHECK(chain.s1.calls.connectedCount() == 1U);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
    }
}

TEST_CASE("Roaming call control: a CALL_CONFIRM lost at any hop is sent again for the retransmitted success", "[p25][fne][roaming][call][retransmit]")
{
    // the hops of the confirmation: S1 to H1, H1 to H2, H2 to S2, S2 to the called host
    for (uint32_t hop = 0U; hop < 4U; hop++) {
        INFO("hop " << hop);
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        CallFne* fnes[4U] = { &chain.s1, &chain.h1, &chain.h2, &chain.s2 };
        const P25RoamingLink links[4U] = { { 5001U, true }, { 5002U, false }, { 5003U, false }, chain.hostS2.link };
        fnes[hop]->drop = dropFirst(links[hop], NET_SUBFUNC::ROAM_CALL_CONFIRM, 1U);

        chain.hostS1.send(confirm(setup));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).empty());

        // the called host, still unconfirmed, retransmits its success; the FNE that sent the lost confirmation sends it
        //  again, and the calling host sees no second result
        g_now = ROAM_RETRANSMIT_T1_MS;
        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
        CHECK(chain.s1.calls.connectedCount() == 1U);
        CHECK(chain.h1.calls.connectedCount() == 1U);
        CHECK(chain.h2.calls.connectedCount() == 1U);
        CHECK(chain.s2.calls.connectedCount() == 1U);

        // once confirmed, a further copy of the success is confirmed again and changes nothing
        chain.hostS2.send(success(atCalled));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 2U);
        CHECK(chain.records() == 4U);
    }
}

TEST_CASE("Roaming call control answers a retransmitted CALL_SETUP with the last answer and no second ring", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atCalled = reachCalled(chain, setup);

    CallMessage ringing = answer(atCalled, NET_SUBFUNC::ROAM_CALL_PROGRESS);
    ringing.progress = CallProgress::RINGING;
    chain.hostS2.send(ringing);
    REQUIRE(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_PROGRESS).size() == 1U);

    // a copy after the provisional answer gets that answer again
    chain.hostS1.send(setup);
    std::vector<std::vector<uint8_t>> progress = chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_PROGRESS);
    REQUIRE(progress.size() == 2U);
    CHECK(progress[1U] == progress[0U]);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);

    // a copy after the success gets the success
    chain.hostS2.send(success(atCalled));
    chain.hostS1.send(setup);
    std::vector<std::vector<uint8_t>> results = chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RESULT);
    REQUIRE(results.size() == 2U);
    CHECK(results[1U] == results[0U]);
    CHECK(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_PROGRESS).size() == 2U);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
    CHECK(chain.records() == 4U);
}

TEST_CASE("Roaming call control answers a retransmitted CALL_SETUP of a failed call with the same failure until the answer expires",
    "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    REQUIRE(chain.hostS1.registerRoamer(X));
    std::shared_ptr<uint32_t> towardH2 = std::make_shared<uint32_t>(0U);
    chain.h1.drop = [towardH2](const P25RoamingLink& l, uint8_t s) {
        if (l.key() == P25RoamingLink{ 5002U, false }.key() && s == NET_SUBFUNC::ROAM_CALL_SETUP)
            (*towardH2)++;
        return false;
    };

    // Y is registered nowhere: the called home refuses the call
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    chain.hostS1.send(setup);
    REQUIRE(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
    CHECK(chain.hostS1.only(NET_SUBFUNC::ROAM_CALL_RESULT).result != CallResult::SUCCESS);
    CHECK(chain.records() == 0U);
    CHECK(*towardH2 == 1U);

    // the answer to the lost failure is sent again by the first FNE, and nothing is attempted a second time
    g_now = ROAM_RETRANSMIT_T1_MS;
    chain.hostS1.send(setup);
    std::vector<std::vector<uint8_t>> results = chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RESULT);
    REQUIRE(results.size() == 2U);
    CHECK(results[1U] == results[0U]);
    CHECK(chain.records() == 0U);
    CHECK(*towardH2 == 1U);

    // the kept answer expires, after which the same bytes are a new request
    runUntil(chain, ROAM_ANSWER_HOLD_MS + 1000U);
    chain.hostS1.send(setup);
    CHECK(*towardH2 == 2U);
}

TEST_CASE("Roaming call control retransmits a lost CALL_RELEASE at each hop until that hop acknowledges it", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    establish(chain, setup);
    chain.hostS2.ackReleases = true;
    const P25RoamingLink h1ToH2 = { 5002U, false };
    const P25RoamingLink h2ToH1 = { 5002U, true };
    const P25RoamingLink h2ToS2 = { 5003U, false };
    const P25RoamingLink s2ToH2 = { 5003U, true };
    const CallMessage rel = release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL);

    SECTION("Lost_Release_Is_Sent_Again_And_Acknowledged_Then_No_Copy_Follows") {
        chain.h1.drop = dropFirst(h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE, 1U);
        chain.hostS1.send(rel);

        // the calling host's release is acknowledged with its own octets
        REQUIRE(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK)[0U] == encoded(rel));
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
        CHECK(chain.h2.calls.callCount() == 1U);

        // H1 sends its release again on the first retransmission interval; H2 and S2 release once
        runUntil(chain, ROAM_RETRANSMIT_T1_MS);
        CHECK(chain.records() == 0U);
        CHECK(chain.hostS2.raw(NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);

        // every hop acknowledged: two datagrams from H1 (the lost one and its copy), one from every other hop
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        const std::vector<std::vector<uint8_t>> copies = sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE);
        REQUIRE(copies.size() == 2U);
        CHECK(copies[1U] == copies[0U]);
        const std::vector<std::vector<uint8_t>> acks = sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        REQUIRE(acks.size() == 1U);
        CHECK(acks[0U] == copies[0U]);
        CHECK(sentOn(chain.h2, h2ToS2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(sentOn(chain.s2, s2ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(chain.hostS2.raw(NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("Lost_Acknowledgement_Gets_The_Copy_Acknowledged_Again_And_Acted_On_Once") {
        chain.h2.drop = dropFirst(h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, 1U);
        chain.hostS1.send(rel);
        CHECK(chain.records() == 0U);

        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 2U);
        const std::vector<std::vector<uint8_t>> acks = sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
        REQUIRE(acks.size() == 2U);
        CHECK(acks[1U] == acks[0U]);
        CHECK(sentOn(chain.h2, h2ToS2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(chain.hostS2.raw(NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
    }

    SECTION("Never_Acknowledged_Ends_As_Before_After_The_Window") {
        // a neighbour of the previous revision never acknowledges: the call ends at once, as before, and the copies
        //  stop with the FNE window (0.5, 1.5, 3.5 and 7.5 s)
        chain.h2.drop = dropFirst(h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, UINT32_MAX);
        chain.hostS1.send(rel);
        CHECK(chain.records() == 0U);

        runUntil(chain, ROAM_FNE_PENDING_TIMEOUT_MS + 1000U);
        const std::vector<std::vector<uint8_t>> copies = sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE);
        REQUIRE(copies.size() == 5U);
        for (const std::vector<uint8_t>& copy : copies) {
            CHECK(copy == copies[0U]);
        }
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 5U);
        CHECK(sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 5U);
        CHECK(sentOn(chain.h2, h2ToS2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(chain.records() == 0U);
    }

    SECTION("Acknowledgement_From_Another_Link_Is_Ignored") {
        chain.h2.drop = dropFirst(h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, UINT32_MAX);
        chain.hostS1.send(rel);
        const std::vector<uint8_t> bytes = sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE)[0U];

        // the same octets from H1's own host and from S1 do not stop the release sent toward H2
        chain.h1.receive(chain.hostH1.link, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, bytes.data(), (uint32_t)bytes.size());
        chain.h1.receive(P25RoamingLink{ 5001U, false }, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, bytes.data(), (uint32_t)bytes.size());
        runUntil(chain, ROAM_RETRANSMIT_T1_MS);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 2U);

        // from the link the release went on, it does
        chain.h1.receive(h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK, bytes.data(), (uint32_t)bytes.size());
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 2U);
    }
}

TEST_CASE("Roaming call control acknowledges a CALL_RELEASE that names no call here, and crossing releases settle", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);

    SECTION("No_Call") {
        const CallMessage rel = release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL);
        chain.hostS1.send(rel);
        REQUIRE(chain.hostS1.rx.size() == 1U);
        REQUIRE(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK)[0U] == encoded(rel));
        CHECK(sentOn(chain.s1, P25RoamingLink{ 5001U, true }, NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }

    SECTION("From_A_Link_The_Call_Does_Not_Use") {
        establish(chain, setup);
        chain.hostH1.send(release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL));
        CHECK(chain.hostH1.raw(NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(chain.records() == 4U);
        CHECK(chain.h1.calls.connectedCount() == 1U);
    }

    SECTION("Crossing_Releases") {
        // X and Y release at once; H1's release toward H2 is delayed, so each release reaches a hop whose call is gone
        const CallMessage atCalled = establish(chain, setup);
        const P25RoamingLink h1ToH2 = { 5002U, false };
        const P25RoamingLink h2ToH1 = { 5002U, true };
        chain.h1.drop = dropFirst(h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE, 1U);
        chain.hostS1.send(release(setup, CallReleaseDir::TOWARD_CALLED, CallReleaseReason::NORMAL));
        chain.hostS2.send(release(atCalled, CallReleaseDir::TOWARD_CALLING, CallReleaseReason::NORMAL));
        CHECK(chain.records() == 0U);

        // each side acknowledges the other's release and both stop
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 2U);
        CHECK(sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE).size() == 1U);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RELEASE_ACK).size() == 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_RELEASE).empty());
    }
}

TEST_CASE("Roaming call control retransmits a failure that followed a provisional answer until each hop confirms it", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    const CallMessage atCalled = reachCalled(chain, setup);
    CallMessage ringing = answer(atCalled, NET_SUBFUNC::ROAM_CALL_PROGRESS);
    ringing.progress = CallProgress::RINGING;
    chain.hostS2.send(ringing);
    REQUIRE(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_PROGRESS).size() == 1U);
    const P25RoamingLink s1ToH1 = { 5001U, true };
    const P25RoamingLink h1ToS1 = { 5001U, false };
    const P25RoamingLink h1ToH2 = { 5002U, false };
    const P25RoamingLink h2ToH1 = { 5002U, true };
    const P25RoamingLink h2ToS2 = { 5003U, false };
    const P25RoamingLink s2ToH2 = { 5003U, true };

    // the failure from S2 toward H2 is lost
    chain.s2.drop = dropFirst(s2ToH2, NET_SUBFUNC::ROAM_CALL_RESULT, 1U);
    chain.hostS2.send(failure(atCalled, CallResult::VCE_CALLED_SU_REFUSE_CALL));

    // S2 acknowledges the called host's failure with a confirm naming its segment and no flags
    const CallMessage hostAck = chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_CONFIRM);
    CHECK(hostAck.segmentId == atCalled.segmentId);
    CHECK(hostAck.flags == 0U);
    CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).empty());

    runUntil(chain, ROAM_RETRANSMIT_T1_MS);
    REQUIRE(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
    CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT)[0U].result == CallResult::VCE_CALLED_SU_REFUSE_CALL);
    CHECK(chain.records() == 0U);

    SECTION("Every_Hop_Confirms") {
        // the calling host confirms the failure too
        chain.hostS1.send(answer(setup, NET_SUBFUNC::ROAM_CALL_CONFIRM));
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);

        const std::vector<std::vector<uint8_t>> copies = sentOn(chain.s2, s2ToH2, NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(copies.size() == 2U);
        CHECK(copies[1U] == copies[0U]);
        CHECK(sentOn(chain.h2, h2ToS2, NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(sentOn(chain.h2, h2ToH1, NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
        CHECK(sentOn(chain.h1, h1ToH2, NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(sentOn(chain.h1, h1ToS1, NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
        CHECK(sentOn(chain.s1, s1ToH1, NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
        CHECK(chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
        CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
    }

    SECTION("Calling_Host_Never_Confirms") {
        // a host of the previous revision never confirms: S1 stops with the window (copies at 0.5, 1.5, 3.5, 7.5 s)
        runUntil(chain, 3U * ROAM_FNE_PENDING_TIMEOUT_MS);
        const std::vector<std::vector<uint8_t>> copies = chain.hostS1.raw(NET_SUBFUNC::ROAM_CALL_RESULT);
        REQUIRE(copies.size() == 5U);
        for (const std::vector<uint8_t>& copy : copies) {
            CHECK(copy == copies[0U]);
        }
        CHECK(sentOn(chain.h1, h1ToS1, NET_SUBFUNC::ROAM_CALL_RESULT).size() == 1U);
        CHECK(chain.records() == 0U);
    }
}

TEST_CASE("Roaming call control times out as before when every copy of a CALL_SETUP is lost", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    REQUIRE(chain.hostS1.registerRoamer(X));
    REQUIRE(chain.hostS2.registerRoamer(Y));
    std::shared_ptr<uint32_t> lost = std::make_shared<uint32_t>(0U);
    chain.h1.drop = dropFirst({ 5002U, false }, NET_SUBFUNC::ROAM_CALL_SETUP, UINT32_MAX, lost);

    // the calling host retransmits on the call setup schedule: 0.5, 1.5, 3.5, 7.5, 15.5 and 31.5 s
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    chain.hostS1.send(setup);
    for (uint64_t at : { 500U, 1500U, 3500U, 7500U, 15500U, 31500U }) {
        runUntil(chain, at);
        chain.hostS1.send(setup);
    }
    CHECK(*lost == 7U);
    CHECK(chain.records() == 2U);

    runUntil(chain, ROAM_CALL_SETUP_TIMEOUT_MS);
    CHECK(chain.records() == 0U);
    const std::vector<CallMessage> releases = chain.hostS1.received(NET_SUBFUNC::ROAM_CALL_RELEASE);
    REQUIRE_FALSE(releases.empty());
    CHECK(releases[0U].reason == CallReleaseReason::NO_RESPONSE);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
}

TEST_CASE("Roaming call control does not take a copy of a CALL_SETUP from another link as a retransmission", "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    reachCalled(chain, setup);

    // the same bytes from H1's own host are a new request there, refused by the checks every new setup gets
    chain.hostH1.send(setup);
    const std::vector<CallMessage> refused = chain.hostH1.received(NET_SUBFUNC::ROAM_CALL_RESULT);
    REQUIRE(refused.size() == 1U);
    CHECK(refused[0U].result != CallResult::SUCCESS);
    CHECK(chain.hostS2.received(NET_SUBFUNC::ROAM_CALL_SETUP).size() == 1U);
    CHECK(chain.records() == 4U);
}

TEST_CASE("Roaming in-call roaming retransmits the home's lost CALL_SETUP and confirms a retransmitted success again",
    "[p25][fne][roaming][call][retransmit]")
{
    Chain chain;
    CallFne s3(WACN, 0x444U);
    FakeHost hostS3(s3, 7001U, 1U);
    connect(s3, chain.h2, 5005U);
    const P25RoamingLink h2ToS3 = { 5005U, true };

    const CallMessage setup = hostSetup(chain.hostS1, X, Y);
    establish(chain, setup);
    REQUIRE(hostS3.registerRoamer(Y));
    chain.h2.drop = dropFirst(h2ToS3, NET_SUBFUNC::ROAM_CALL_SETUP, 1U);

    // the home finds Y at S3; its setup there is lost and sent again, unchanged, on the call setup schedule
    g_now = 1000U;
    chain.h2.clock();
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());
    g_now = 1000U + ROAM_RETRANSMIT_T1_MS;
    chain.h2.clock();
    const CallMessage atS3 = hostS3.only(NET_SUBFUNC::ROAM_CALL_SETUP);
    CHECK((atS3.flags & ROAM_CALL_FLAG_IN_CALL_ROAMING) != 0U);

    // the answer ends the retransmission
    hostS3.rx.clear();
    chain.h2.drop = dropFirst(h2ToS3, NET_SUBFUNC::ROAM_CALL_CONFIRM, 1U);
    hostS3.send(success(atS3));
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).empty());
    CHECK(chain.h2.calls.connectedCount() == 1U);
    const uint64_t until = g_now + 20000U;
    while (g_now < until) {
        g_now += 100U;
        chain.h2.clock();
    }
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_SETUP).empty());

    // the confirmation was lost: the new serving host retransmits its success and is confirmed once
    hostS3.send(success(atS3));
    CHECK(hostS3.received(NET_SUBFUNC::ROAM_CALL_CONFIRM).size() == 1U);
    CHECK(s3.calls.connectedCount() == 1U);
    CHECK(chain.s1.calls.connectedCount() == 1U);
}

TEST_CASE("Roaming call control idle timer is a configurable safety net never shorter than the default", "[p25][fne][roaming][call][idle]")
{
    // the called home owns teardown (Tu2uhangtime); every other FNE on the call holds it only until it has heard
    //  nothing for the idle time, standing in for heartbeat loss
    SECTION("Default_Is_Forty_Seconds") {
        Chain chain;
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        REQUIRE(chain.s1.calls.connectedCount() == 1U);

        g_now = ROAM_CALL_IDLE_TIMEOUT_MS - 1U;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 1U);
        g_now = ROAM_CALL_IDLE_TIMEOUT_MS;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 0U);
    }

    SECTION("Longer_Value_Holds_The_Call_Longer") {
        Chain chain;
        chain.s1.calls.setIdleTimeout(90000U);
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        REQUIRE(chain.s1.calls.connectedCount() == 1U);

        g_now = ROAM_CALL_IDLE_TIMEOUT_MS;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 1U);
        g_now = 89999U;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 1U);
        g_now = 90000U;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 0U);
    }

    SECTION("Shorter_Value_Is_Raised_To_The_Default") {
        Chain chain;
        chain.s1.calls.setIdleTimeout(1000U);
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));

        g_now = ROAM_CALL_IDLE_TIMEOUT_MS - 1U;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 1U);
        g_now = ROAM_CALL_IDLE_TIMEOUT_MS;
        chain.s1.clock();
        CHECK(chain.s1.calls.callCount() == 0U);
    }

    SECTION("Called_Home_Keeps_Its_Hang_Time") {
        // the setting never changes the owner's Tu2uhangtime
        Chain chain;
        chain.h2.calls.setIdleTimeout(90000U);
        const CallMessage setup = hostSetup(chain.hostS1, X, Y);
        const CallMessage atCalled = reachCalled(chain, setup);
        chain.hostS2.send(success(atCalled));
        chain.hostS1.send(confirm(setup));
        chain.clear();

        g_now = ROAM_CALL_HANG_TIME_MS;
        chain.h2.clock();
        CHECK(chain.hostS2.only(NET_SUBFUNC::ROAM_CALL_RELEASE).reason == CallReleaseReason::HANG_TIME);
    }
}
