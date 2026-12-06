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
#include "fne/network/P25RoamingGroupCallService.h"
#include "fne/network/P25RoamingService.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingGroupCall.h"
#include "common/network/RTPFNEHeader.h"
#include "common/yaml/Yaml.h"

#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <tuple>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    const uint32_t WACN = 0xDEE00U;
    const uint32_t SYS_HOME = 0x911U;
    const uint32_t SYS_S1 = 0x13BU;
    const uint32_t SYS_S2 = 0x222U;
    const uint32_t SYS_S3 = 0x333U;
    const uint32_t SYS_TRANSIT = 0x555U;

    const SGID SG = { WACN, SYS_HOME, 0x0FA1U };
    const SGID SG_UNHOMED = { WACN, SYS_HOME, 0x0FA9U };

    /** @brief Host peer at each serving FNE where the talker sits. */
    const uint32_t TALKER_PEER = 101U;
    /** @brief Second host peer at each serving FNE holding the group. */
    const uint32_t LISTENER_PEER = 102U;
    /** @brief Host peer of the group home's own site. */
    const uint32_t HOME_SITE = 501U;

    class Net;

    /**
     * @brief One message a node sent.
     */
    struct Sent {
        P25RoamingLink link;                       //!< Egress link.
        uint8_t subFunc = 0U;                   //!< ROAMING sub-function.
        std::vector<uint8_t> data;              //!< Encoded message.
    };

    /**
     * @brief One floor answer a node gave a host.
     */
    struct FloorAnswer {
        uint32_t peerId = 0U;                   //!< Host peer.
        SUID talker;                            //!< Talker.
        uint8_t reason = 0U;                   //!< Group home's deny reason (GroupPttDeny::E), or 0.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One FNE: mobility and group call control over a simulated network.
     */
    class Node : public P25RoamingServiceHost, public P25RoamingGroupCallHost {
    public:
        /**
         * @brief Initializes a new instance of the Node class.
         * @param net Owning network.
         * @param sysId System ID.
         */
        Node(Net* net, uint32_t sysId) : m_net(net), sysId(sysId), mobility(this), calls(&mobility, this, this)
        {
            mobility.setIdentity(WACN, sysId, ROAM_DEFAULT_EXPIRES);
        }

        /**
         * @brief Sends a message over the simulated network.
         * @param link Egress link.
         * @param subFunc ROAMING sub-function.
         * @param data Encoded message.
         * @param length Message length.
         * @returns bool True if a wire carries it.
         */
        bool sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length) override;
        /**
         * @brief No unit mobility is exercised.
         * @param unitId Unit ID.
         * @returns bool Always false.
         */
        bool isHomeUnitAuthorized(uint32_t unitId) override { (void)unitId; return false; }
        /**
         * @brief No local unit registrations.
         * @param unitId Unit ID.
         * @returns uint32_t Always 0.
         */
        uint32_t findLocalUnitPeer(uint32_t unitId) override { (void)unitId; return 0U; }
        /**
         * @brief Ignored.
         * @param peerId Peer ID.
         * @param unitId Unit ID.
         */
        void removeLocalUnitRegistration(uint32_t peerId, uint32_t unitId) override { (void)peerId; (void)unitId; }
        /**
         * @brief Ignored.
         * @param suid SUID.
         * @param link Link.
         */
        void setUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Ignored.
         * @param suid SUID.
         * @param link Link.
         */
        void eraseUnitRoute(const SUID& suid, const P25RoamingLink& link) override { (void)suid; (void)link; }
        /**
         * @brief Runs the in-window hook, then answers from the group table.
         * @param groupId Group ID.
         * @param[out] profile Profile.
         * @returns bool True if homed here.
         */
        bool findHomeGroup(uint32_t groupId, GroupServiceProfile& profile) override
        {
            if (inFindGroup) {
                inFindGroup(groupId);
            }

            auto it = groups.find(groupId);
            if (it == groups.end()) {
                return false;
            }
            profile = it->second;
            return true;
        }
        /**
         * @brief Records a denial.
         * @param peerId Host peer.
         * @param sgid Group.
         * @param talker Talker.
         * @param reason Deny reason.
         */
        void groupFloorDenied(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t reason) override
        {
            (void)sgid;
            denials.push_back(FloorAnswer{ peerId, talker, reason });
        }
        /**
         * @brief Records a grant.
         * @param peerId Host peer.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options.
         */
        void groupFloorGranted(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions) override
        {
            (void)sgid;
            (void)serviceOptions;
            grants.push_back(FloorAnswer{ peerId, talker });
        }
        /**
         * @brief Records a grant given to the group home's own sites for a talker elsewhere.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options.
         */
        void groupHomeFloorGranted(const SGID& sgid, const SUID& talker, uint8_t serviceOptions) override
        {
            (void)serviceOptions;
            homeGrants.push_back(std::make_pair(sgid, talker));
        }
        /**
         * @brief Records a held grant request of an own site that the group home granted.
         * @param peerId Host peer.
         * @param sgid Group.
         * @param talker Talker.
         * @param serviceOptions Service options.
         */
        void groupHomeRequestGranted(uint32_t peerId, const SGID& sgid, const SUID& talker, uint8_t serviceOptions) override
        {
            (void)sgid;
            (void)serviceOptions;
            requestGrants.push_back(FloorAnswer{ peerId, talker });
        }
        /**
         * @brief Answers the own sites holding a group from the site table.
         * @param groupId Group ID.
         * @returns std::vector<uint32_t> Host peers.
         */
        std::vector<uint32_t> groupHomeSites(uint32_t groupId) override
        {
            auto it = sites.find(groupId);
            return (it != sites.end()) ? it->second : std::vector<uint32_t>();
        }

        /**
         * @brief Gets an own unit of this node's system.
         * @param unitId Unit ID.
         * @returns SUID SUID.
         */
        SUID unit(uint32_t unitId) const { return SUID{ WACN, sysId, unitId }; }

        Net* m_net;
        uint32_t sysId;
        P25RoamingService mobility;
        P25RoamingGroupCallService calls;
        std::map<uint32_t, GroupServiceProfile> groups;
        std::vector<Sent> sent;
        std::vector<FloorAnswer> denials;
        std::vector<FloorAnswer> grants;
        std::vector<std::pair<SGID, SUID>> homeGrants;
        std::vector<FloorAnswer> requestGrants;
        std::map<uint32_t, std::vector<uint32_t>> sites;
        //! Called with the Group ID from findHomeGroup(), which group call control calls without its lock.
        std::function<void(uint32_t)> inFindGroup;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Simulated FNE links between nodes; delivers queued messages in order.
     */
    class Net {
    public:
        /**
         * @brief Adds a node.
         * @param sysId System ID.
         * @returns Node& Node.
         */
        Node& add(uint32_t sysId)
        {
            nodes.push_back(std::unique_ptr<Node>(new Node(this, sysId)));
            return *nodes.back();
        }

        /**
         * @brief Connects a peer FNE to a master FNE with call control negotiated on both ends.
         * @param master Master FNE (sees a downstream peer link).
         * @param peerId Peer ID of the link.
         * @param peer Peer FNE (sees an upstream link).
         * @param confirmed Flag indicating the confirmed group call procedures are negotiated on the link as well.
         */
        void connect(Node& master, uint32_t peerId, Node& peer, bool confirmed = false)
        {
            const P25RoamingLink down = { peerId, false };
            const P25RoamingLink up = { peerId, true };
            wires[std::make_pair(&master, down.key())] = std::make_pair(&peer, up);
            wires[std::make_pair(&peer, up.key())] = std::make_pair(&master, down);
            master.mobility.linkUp(down, true, true, WACN, peer.sysId, true, ROAM_VERSION, false, confirmed);
            peer.mobility.linkUp(up, true, true, WACN, master.sysId, true, ROAM_VERSION, false, confirmed);
        }

        /**
         * @brief Queues a message on a wire unless the wire's sending end is cut.
         * @param from Sending node.
         * @param link Egress link.
         * @param subFunc Sub-function.
         * @param data Message.
         * @param length Length.
         * @returns bool True if queued.
         */
        bool send(Node* from, const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
        {
            auto it = wires.find(std::make_pair(from, link.key()));
            if (it == wires.end() || cut.count(std::make_pair(from, link.key())) != 0U) {
                return false;
            }

            // a datagram lost on the way
            auto lost = lose.find(std::make_tuple(from, link.key(), subFunc));
            if (lost != lose.end() && lost->second > 0U) {
                lost->second--;
                return true;
            }

            Queued q;
            q.to = it->second.first;
            q.ingress = it->second.second;
            q.subFunc = subFunc;
            q.data.assign(data, data + length);
            queue.push_back(q);
            return true;
        }

        /**
         * @brief Delivers queued messages until none remain.
         */
        void pump()
        {
            for (int guard = 0; guard < 10000 && !queue.empty(); ++guard) {
                Queued q = queue.front();
                queue.pop_front();
                if (P25RoamingGroupCall::isGroupCallMessage(q.subFunc, q.data.data(), (uint32_t)q.data.size()))
                    q.to->calls.process(q.ingress, q.subFunc, q.data.data(), (uint32_t)q.data.size(), now);
                else
                    q.to->mobility.process(q.ingress, q.subFunc, q.data.data(), (uint32_t)q.data.size(), now);
            }
        }

        /**
         * @brief Advances time, runs every node's timers and delivers what they sent.
         * @param ms Milliseconds to advance.
         */
        void clock(uint64_t ms)
        {
            now += ms;
            for (auto& node : nodes) {
                node->mobility.clock(now);
                node->calls.clock(now);
            }
            pump();
        }

        /**
         * @brief Cuts or restores the sending end of a link.
         * @param from Sending node.
         * @param link Egress link.
         * @param down Flag indicating the end is cut.
         */
        void setCut(Node& from, const P25RoamingLink& link, bool down)
        {
            if (down)
                cut.insert(std::make_pair(&from, link.key()));
            else
                cut.erase(std::make_pair(&from, link.key()));
        }

        /**
         * @brief One message in flight.
         */
        struct Queued {
            Node* to = nullptr;                 //!< Receiving node.
            P25RoamingLink ingress;                //!< Ingress link at the receiver.
            uint8_t subFunc = 0U;               //!< Sub-function.
            std::vector<uint8_t> data;          //!< Message.
        };

        uint64_t now = 1000U;
        std::vector<std::unique_ptr<Node>> nodes;
        std::map<std::pair<Node*, uint64_t>, std::pair<Node*, P25RoamingLink>> wires;
        std::set<std::pair<Node*, uint64_t>> cut;
        //! (sending node, egress link key, sub-function) -> number of further sends lost.
        std::map<std::tuple<Node*, uint64_t, uint8_t>, uint32_t> lose;
        std::deque<Queued> queue;
    };

    bool Node::sendRoaming(const P25RoamingLink& link, uint8_t subFunc, const uint8_t* data, uint32_t length)
    {
        Sent s;
        s.link = link;
        s.subFunc = subFunc;
        s.data.assign(data, data + length);
        sent.push_back(s);
        return m_net->send(this, link, subFunc, data, length);
    }

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Counts a node's group call sends of a sub-function, optionally on one link.
     * @param node Node.
     * @param subFunc Sub-function.
     * @param link Link to match, or an invalid link for any.
     * @returns size_t Count.
     */
    size_t count(const Node& node, uint8_t subFunc, const P25RoamingLink& link = P25RoamingLink())
    {
        size_t n = 0U;
        for (const Sent& s : node.sent) {
            if (s.subFunc == subFunc && (!link.valid() || s.link == link)) {
                ++n;
            }
        }
        return n;
    }

    /**
     * @brief Gets a node's sends of a sub-function on a link, as encoded.
     * @param node Node.
     * @param subFunc Sub-function.
     * @param link Link.
     * @returns std::vector<std::vector<uint8_t>> Message bytes.
     */
    std::vector<std::vector<uint8_t>> sends(const Node& node, uint8_t subFunc, const P25RoamingLink& link)
    {
        std::vector<std::vector<uint8_t>> out;
        for (const Sent& s : node.sent) {
            if (s.subFunc == subFunc && s.link == link) {
                out.push_back(s.data);
            }
        }
        return out;
    }

    /**
     * @brief Runs the network clock in 100 ms steps.
     * @param net Network.
     * @param ms Milliseconds to advance.
     */
    void advance(Net& net, uint64_t ms)
    {
        for (uint64_t t = 0U; t < ms; t += 100U) {
            net.clock(100U);
        }
    }

    /**
     * @brief Decodes a node's last group call send of a sub-function on a link (REQUIREs it exists).
     * @param node Node.
     * @param subFunc Sub-function.
     * @param link Link.
     * @returns GroupCallMessage Message.
     */
    GroupCallMessage last(const Node& node, uint8_t subFunc, const P25RoamingLink& link)
    {
        for (auto it = node.sent.rbegin(); it != node.sent.rend(); ++it) {
            if (it->subFunc == subFunc && it->link == link) {
                GroupCallMessage msg;
                REQUIRE(P25RoamingGroupCall::decode(subFunc, it->data.data(), (uint32_t)it->data.size(), msg) == RoamDecode::OK);
                return msg;
            }
        }
        FAIL("no matching send");
        return GroupCallMessage();
    }

    /**
     * @brief Delivers one group call message to a node as if it arrived on a link.
     * @param net Network (for time and pumping replies).
     * @param node Receiving node.
     * @param ingress Ingress link.
     * @param msg Message.
     */
    void inject(Net& net, Node& node, const P25RoamingLink& ingress, const GroupCallMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t len = P25RoamingGroupCall::encode(msg, buffer, sizeof(buffer));
        REQUIRE(len > 0U);
        node.calls.process(ingress, msg.subFunc, buffer, len, net.now);
        net.pump();
    }

    /**
     * @brief Result of one voice frame.
     */
    struct VoiceOut {
        GroupVoiceRoute::E route = GroupVoiceRoute::NOT_CONTROLLED;    //!< Route.
        GroupVoiceDecision decision;                                    //!< Decision.
        size_t deferred = 0U;                                           //!< Messages the frame held back until after its hops.

        /**
         * @brief Gets whether a hop goes to a link.
         * @param link Link.
         * @returns bool True if present.
         */
        bool hasHop(const P25RoamingLink& link) const
        {
            for (const GroupVoiceHop& hop : decision.hops) {
                if (hop.link == link) {
                    return true;
                }
            }
            return false;
        }
    };

    /**
     * @brief Hands one voice frame to a node's group call control, then delivers what it sent.
     * @param net Network.
     * @param node Node.
     * @param ingress Ingress link.
     * @param fne Flag indicating the ingress link is another system's FNE.
     * @param streamId Stream ID.
     * @param talker Talker as the header names it.
     * @param svc Service options.
     * @param terminator Flag indicating a terminator.
     * @param sgid Group.
     * @returns VoiceOut Route and decision.
     */
    VoiceOut voice(Net& net, Node& node, const P25RoamingLink& ingress, bool fne, uint32_t streamId, const SUID& talker, uint8_t svc = 0U,
        bool terminator = false, const SGID& sgid = SG)
    {
        GroupVoiceFrame frame;
        frame.ingress = ingress;
        frame.ingressFne = fne;
        frame.streamId = streamId;
        frame.sgid = sgid;
        frame.talker = talker;
        frame.serviceOptions = svc;
        frame.terminator = terminator;

        VoiceOut out;
        out.route = node.calls.routeVoice(frame, net.now, out.decision);

        // the caller writes the frame on every hop and then runs what the frame held back
        out.deferred = out.decision.afterFrame.size();
        runActions(out.decision.afterFrame);
        net.pump();
        return out;
    }

    /**
     * @brief Builds a group service profile.
     * @param security g-sec.
     * @param interruptMode g-intmode.
     * @returns GroupServiceProfile Profile.
     */
    GroupServiceProfile profileOf(uint8_t security = ROAM_GSP_SEC_BOTH, uint8_t interruptMode = 0U)
    {
        GroupServiceProfile profile;
        profile.present = ROAM_GSP_SEC | ROAM_GSP_INTMODE;
        profile.security = security;
        profile.interruptMode = interruptMode;
        return profile;
    }

    /**
     * @brief A group home with three serving FNEs directly connected as its downstream peers.
     */
    struct Star {
        Net net;
        Node& home;
        Node& s1;
        Node& s2;
        Node& s3;
        const P25RoamingLink homeToS1 = { 2001U, false };
        const P25RoamingLink homeToS2 = { 2002U, false };
        const P25RoamingLink homeToS3 = { 2003U, false };
        const P25RoamingLink s1Up = { 2001U, true };
        const P25RoamingLink s2Up = { 2002U, true };
        const P25RoamingLink s3Up = { 2003U, true };

        /**
         * @brief Initializes a new instance of the Star structure.
         * @param profile Group service profile of SG at the group home.
         * @param confirmed Flag indicating every link negotiates the confirmed group call procedures.
         */
        explicit Star(const GroupServiceProfile& profile = profileOf(), bool confirmed = false) :
            net(), home(net.add(SYS_HOME)), s1(net.add(SYS_S1)), s2(net.add(SYS_S2)), s3(net.add(SYS_S3))
        {
            home.groups[SG.groupId] = profile;
            std::vector<P25RoamingGroupSystem> systems;
            for (uint32_t sys : { SYS_S1, SYS_S2, SYS_S3, SYS_TRANSIT }) {
                P25RoamingGroupSystem allowed;
                allowed.netId = WACN;
                allowed.sysId = sys;
                allowed.talkgroups = { SG.groupId, SG_UNHOMED.groupId };
                systems.push_back(allowed);
            }
            home.mobility.setGroupSystems(systems);

            net.connect(home, 2001U, s1, confirmed);
            net.connect(home, 2002U, s2, confirmed);
            net.connect(home, 2003U, s3, confirmed);
        }

        /**
         * @brief Registers SG at a serving FNE through a talker and a listener affiliation.
         * @param node Serving node.
         */
        void join(Node& node)
        {
            REQUIRE(node.mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
            REQUIRE(node.mobility.groupAffiliation(SG, LISTENER_PEER, 0x0007D2U, net.now));
            net.pump();
            P25RoamingService::GroupServingRecord rec;
            REQUIRE(node.mobility.groupRegistration(SG, rec));
            REQUIRE(rec.state == GroupRegState::REGISTERED);
        }

        /**
         * @brief Starts a call from serving S1's talker and returns the stream ID of its talk spurt.
         * @returns uint32_t Stream ID.
         */
        uint32_t s1Talks()
        {
            const uint32_t stream = 0x5100U;
            CHECK(voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, s1.unit(0x7D1U)).route == GroupVoiceRoute::DROP);
            return stream;
        }
    };
} // namespace

TEST_CASE("Group call set up by a serving FNE invites the other servings and fans the granted talk spurt out", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.join(star.s3);

    // voice before the grant is not forwarded; it sets up the segment and asks for the floor
    const uint32_t stream = star.s1Talks();
    REQUIRE(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up) == 1U);
    const GroupCallMessage setup = last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up);
    CHECK(setup.serving == (RfssIdentity{ WACN, SYS_S1, 0x00U }));
    CHECK(setup.origin == (RfssIdentity{ WACN, SYS_S1, 0x00U }));
    CHECK((setup.flags & ROAM_GRP_CALL_FLAG_RF_AVAILABLE) != 0U);
    CHECK((setup.flags & ROAM_GRP_CALL_FLAG_CONFIRMED) == 0U);

    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1).result == GroupCallResult::SUCCESS);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS3) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1) == 0U);
    CHECK(star.home.calls.homeSegmentCount(SG) == 3U);

    // the PTT request names the talker by full SUID; the group home grants it and announces it to the others
    const GroupCallMessage request = last(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up);
    CHECK(request.talker == star.s1.unit(0x7D1U));
    CHECK(request.streamId == stream);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1) == 0U);
    for (const P25RoamingLink& link : { star.homeToS2, star.homeToS3 }) {
        const GroupCallMessage start = last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, link);
        CHECK(start.talker == star.s1.unit(0x7D1U));
        CHECK(start.streamId == stream);
    }

    // granted voice: to the group home, and to S1's other host holding the group, never back to the talker's host
    VoiceOut out = voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U));
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(star.s1Up));
    CHECK(out.hasHop(P25RoamingLink{ LISTENER_PEER, false }));
    CHECK_FALSE(out.hasHop(P25RoamingLink{ TALKER_PEER, false }));
    CHECK_FALSE(out.decision.deliverLocal);

    // at the group home: its own sites and every other segment, never back to the talker's segment
    out = voice(star.net, star.home, star.homeToS1, true, stream, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.deliverLocal);
    CHECK(out.decision.talker == star.s1.unit(0x7D1U));
    CHECK(out.hasHop(star.homeToS2));
    CHECK(out.hasHop(star.homeToS3));
    CHECK_FALSE(out.hasHop(star.homeToS1));

    // at a listening serving: every host holding the group, named by the announced talker
    out = voice(star.net, star.s2, star.s2Up, true, stream, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(P25RoamingLink{ TALKER_PEER, false }));
    CHECK(out.hasHop(P25RoamingLink{ LISTENER_PEER, false }));
    CHECK(out.decision.talker == star.s1.unit(0x7D1U));

    // a stream no PTT message announced is dropped
    CHECK(voice(star.net, star.s2, star.s2Up, true, 0x9999U, SUID()).route == GroupVoiceRoute::DROP);
    CHECK(voice(star.net, star.home, star.homeToS2, true, stream, SUID()).route == GroupVoiceRoute::DROP);

    // the terminator ends the talk spurt everywhere; the call stays up
    out = voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U), 0U, true);
    CHECK(out.route == GroupVoiceRoute::FORWARD);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_END, star.s1Up) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS2) == 1U);
    CHECK(voice(star.net, star.s2, star.s2Up, true, stream, SUID()).route == GroupVoiceRoute::DROP);
    CHECK(star.home.calls.homeCallCount() == 1U);
    CHECK(star.s1.denials.empty());
}

TEST_CASE("Group call terminator is written on every hop before the message that ends the talk spurt there", "[p25][fne][roaming][grpcall][terminator]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.join(star.s3);
    const uint32_t stream = star.s1Talks();
    REQUIRE(voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U)).route == GroupVoiceRoute::FORWARD);
    REQUIRE(voice(star.net, star.home, star.homeToS1, true, stream, SUID()).route == GroupVoiceRoute::FORWARD);

    // the serving FNE routes the talker's terminator: the end of the talk spurt toward the group home is held back for
    //  the caller to run once the terminator is written
    GroupVoiceFrame frame;
    frame.ingress = P25RoamingLink{ TALKER_PEER, false };
    frame.streamId = stream;
    frame.sgid = SG;
    frame.talker = star.s1.unit(0x7D1U);
    frame.terminator = true;
    GroupVoiceDecision servingDecision;
    REQUIRE(star.s1.calls.routeVoice(frame, star.net.now, servingDecision) == GroupVoiceRoute::FORWARD);
    star.net.pump();
    CHECK(servingDecision.afterFrame.size() == 1U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_END, star.s1Up) == 0U);

    // the group home still holds the talk spurt when the terminator arrives: its own sites and the other servings get
    //  it; its own end of the talk spurt toward them is held back the same way
    GroupVoiceFrame atHome;
    atHome.ingress = star.homeToS1;
    atHome.ingressFne = true;
    atHome.streamId = stream;
    atHome.sgid = SG;
    atHome.terminator = true;
    GroupVoiceDecision homeDecision;
    REQUIRE(star.home.calls.routeVoice(atHome, star.net.now, homeDecision) == GroupVoiceRoute::FORWARD);
    star.net.pump();
    CHECK(homeDecision.deliverLocal);
    CHECK(homeDecision.talker == star.s1.unit(0x7D1U));
    CHECK(homeDecision.afterFrame.size() == 2U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS2) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS3) == 0U);

    // a listening serving still carries the talk spurt when the terminator reaches it
    VoiceOut out = voice(star.net, star.s2, star.s2Up, true, stream, SUID(), 0U, true);
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(P25RoamingLink{ TALKER_PEER, false }));
    CHECK(out.hasHop(P25RoamingLink{ LISTENER_PEER, false }));

    // the caller has written the terminator on every hop: now the talk spurt ends everywhere
    runActions(servingDecision.afterFrame);
    runActions(homeDecision.afterFrame);
    star.net.pump();
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_END, star.s1Up) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS3) == 1U);

    // and nothing of the talk spurt is carried afterward; a talker of another serving may take the floor
    CHECK(voice(star.net, star.s2, star.s2Up, true, stream, SUID()).route == GroupVoiceRoute::DROP);
    CHECK(voice(star.net, star.home, star.homeToS1, true, stream, SUID()).route == GroupVoiceRoute::DROP);
    voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x5200U, star.s2.unit(0x7D1U));
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS2) == 1U);
}

TEST_CASE("Group call terminator of a talker at the group home reaches the servings before the end of the talk spurt", "[p25][fne][roaming][grpcall][terminator]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));
    voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));

    // the home's own talker ends: the servings are told only after the terminator is written toward them
    GroupVoiceFrame frame;
    frame.ingress = P25RoamingLink{ HOME_SITE, false };
    frame.streamId = 0x7100U;
    frame.sgid = SG;
    frame.talker = star.home.unit(0x0BB8U);
    frame.terminator = true;
    GroupVoiceDecision decision;
    REQUIRE(star.home.calls.routeVoice(frame, star.net.now, decision) == GroupVoiceRoute::FORWARD);
    star.net.pump();
    CHECK(decision.hops.size() == 2U);
    CHECK(decision.afterFrame.size() == 2U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS1) == 0U);

    // each serving still carries the talk spurt at that point
    for (Node* serving : { &star.s1, &star.s2 }) {
        const P25RoamingLink up = (serving == &star.s1) ? star.s1Up : star.s2Up;
        const VoiceOut out = voice(star.net, *serving, up, true, 0x7100U, SUID(), 0U, true);
        REQUIRE(out.route == GroupVoiceRoute::FORWARD);
        CHECK(out.decision.talker == star.home.unit(0x0BB8U));
    }

    runActions(decision.afterFrame);
    star.net.pump();
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS2) == 1U);
    CHECK(voice(star.net, star.s1, star.s1Up, true, 0x7100U, SUID()).route == GroupVoiceRoute::DROP);
}

TEST_CASE("Group call terminator lost toward the group home: the end of the talk spurt alone ends it everywhere", "[p25][fne][roaming][grpcall][terminator]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.join(star.s3);
    const uint32_t stream = star.s1Talks();
    REQUIRE(voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U)).route == GroupVoiceRoute::FORWARD);
    REQUIRE(voice(star.net, star.home, star.homeToS1, true, stream, SUID()).route == GroupVoiceRoute::FORWARD);

    // the terminator is routed and held, but never reaches the group home: only the end of the talk spurt does
    GroupVoiceFrame frame;
    frame.ingress = P25RoamingLink{ TALKER_PEER, false };
    frame.streamId = stream;
    frame.sgid = SG;
    frame.talker = star.s1.unit(0x7D1U);
    frame.terminator = true;
    GroupVoiceDecision decision;
    REQUIRE(star.s1.calls.routeVoice(frame, star.net.now, decision) == GroupVoiceRoute::FORWARD);
    runActions(decision.afterFrame);
    star.net.pump();
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS3) == 1U);

    // the floor is free and the talk spurt is carried nowhere; a late copy of the terminator is dropped as before
    CHECK(voice(star.net, star.s2, star.s2Up, true, stream, SUID()).route == GroupVoiceRoute::DROP);
    CHECK(voice(star.net, star.home, star.homeToS1, true, stream, SUID(), 0U, true).route == GroupVoiceRoute::DROP);
    voice(star.net, star.s3, P25RoamingLink{ TALKER_PEER, false }, false, 0x5300U, star.s3.unit(0x7D1U));
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS3) == 1U);
}

TEST_CASE("Group home refuses a setup from a serving it has not registered and the serving registers again", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);

    // the group home loses the registration without the serving hearing of it
    star.net.setCut(star.home, star.homeToS1, true);
    REQUIRE(star.home.mobility.groupHomeDeregistration(SG, RfssIdentity{ WACN, SYS_S1, 0x00U }, star.net.now));
    star.net.setCut(star.home, star.homeToS1, false);
    REQUIRE(star.home.mobility.groupServingLinks(SG).empty());

    const size_t regsBefore = count(star.s1, NET_SUBFUNC::ROAM_GRP_SERVING_REG, star.s1Up);
    star.s1Talks();
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1).result == GroupCallResult::VCE_SG_NOT_REG);
    REQUIRE(star.s1.denials.size() == 1U);
    CHECK(star.s1.denials[0U].peerId == TALKER_PEER);
    CHECK(star.s1.calls.servingSegmentCount() == 0U);
    CHECK(star.home.calls.homeCallCount() == 0U);

    // the serving counts itself unregistered and registers first
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_SERVING_REG, star.s1Up) == regsBefore + 1U);
    CHECK(star.home.mobility.groupServingLinks(SG).size() == 1U);

    // a fresh talk spurt now sets up
    CHECK(voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x5200U, star.s1.unit(0x7D1U)).route == GroupVoiceRoute::DROP);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
}

TEST_CASE("Group call for a group nobody homes is refused at every step", "[p25][fne][roaming][grpcall]")
{
    Star star;

    SECTION("Serving_Without_Registration_Denies_Without_Asking") {
        REQUIRE(star.s1.mobility.groupAffiliation(SG_UNHOMED, TALKER_PEER, 0x0007D1U, star.net.now));
        star.net.pump();
        CHECK(voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x5300U, star.s1.unit(0x7D1U), 0U, false, SG_UNHOMED).route ==
            GroupVoiceRoute::DROP);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 0U);
        CHECK(star.s1.denials.size() == 1U);
    }

    SECTION("Group_Home_Answers_Unknown_Group") {
        GroupCallMessage setup;
        setup.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
        setup.segmentId = 0x77U;
        setup.callId = 0x88U;
        setup.sgid = SG_UNHOMED;
        setup.serving = RfssIdentity{ WACN, SYS_S1, 0x00U };
        setup.origin = setup.serving;
        inject(star.net, star.home, star.homeToS1, setup);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1).result == GroupCallResult::VCE_SG_UNKNOWN);
    }

    SECTION("Serving_That_Lost_The_Group_Leaves_The_Serving_List") {
        star.join(star.s1);
        star.join(star.s2);

        // S2 drops the group while its deregistration is lost: the group home still lists it
        star.net.setCut(star.s2, star.s2Up, true);
        REQUIRE(star.s2.mobility.groupDeaffiliation(SG, TALKER_PEER, 0x0007D1U, star.net.now));
        REQUIRE(star.s2.mobility.groupDeaffiliation(SG, LISTENER_PEER, 0x0007D2U, star.net.now));
        star.net.setCut(star.s2, star.s2Up, false);
        P25RoamingService::GroupServingRecord rec;
        REQUIRE_FALSE(star.s2.mobility.groupRegistration(SG, rec));
        REQUIRE(star.home.mobility.groupServingLinks(SG).size() == 2U);

        star.s1Talks();
        CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).result == GroupCallResult::VCE_SG_UNKNOWN);
        CHECK(star.home.mobility.groupServingLinks(SG).size() == 1U);
        CHECK(star.home.calls.homeSegmentCount(SG) == 1U);
    }
}

TEST_CASE("Group home arbitrates the floor between servings", "[p25][fne][roaming][grpcall][floor]")
{
    auto setUp = [](Star& star) {
        star.join(star.s1);
        star.join(star.s2);
        star.join(star.s3);
        star.s1Talks();
        REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    };

    SECTION("Second_Talker_Is_Denied_When_Interrupts_Are_Off") {
        Star star(profileOf(ROAM_GSP_SEC_BOTH, 0U));
        setUp(star);
        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U), 0x07U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS2).reason == GroupPttDeny::BUSY);
        REQUIRE(star.s2.denials.size() == 1U);
        CHECK(star.s2.denials[0U].peerId == TALKER_PEER);
        CHECK(star.s2.denials[0U].reason == GroupPttDeny::BUSY);

        // the denied stream does not ask again
        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U), 0x07U);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST) == 1U);
    }

    SECTION("Higher_Priority_Interrupts_By_Priority_Mode") {
        Star star(profileOf(ROAM_GSP_SEC_BOTH, 1U));
        setUp(star);

        // equal priority does not interrupt
        voice(star.net, star.s3, P25RoamingLink{ TALKER_PEER, false }, false, 0x6300U, star.s3.unit(0x7D1U), 0x00U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS3).reason == GroupPttDeny::BUSY);

        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U), 0x05U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS2) == 1U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS1).reason == GroupPttDeny::PREEMPTED);
        REQUIRE(star.s1.denials.size() == 1U);
        CHECK(star.s1.denials[0U].reason == GroupPttDeny::PREEMPTED);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1).streamId == 0x6200U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS3).streamId == 0x5100U);

        // the preempted talker's voice no longer travels
        CHECK(voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x5100U, star.s1.unit(0x7D1U)).route == GroupVoiceRoute::DROP);
    }

    SECTION("Always_Mode_Interrupts_At_Any_Priority") {
        Star star(profileOf(ROAM_GSP_SEC_BOTH, 2U));
        setUp(star);
        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U), 0x00U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS2) == 1U);
    }

    SECTION("Emergency_Interrupts_Regardless_Of_Priority_And_Mode") {
        Star star(profileOf(ROAM_GSP_SEC_BOTH, 0U));
        setUp(star);
        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U), ROAM_GRP_SVC_EMERGENCY);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS2) == 1U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS1).reason == GroupPttDeny::PREEMPTED);

        // a normal request cannot interrupt the emergency, even in the always mode's place
        voice(star.net, star.s3, P25RoamingLink{ TALKER_PEER, false }, false, 0x6300U, star.s3.unit(0x7D1U), 0x07U);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS3).reason == GroupPttDeny::BUSY);
    }

    SECTION("Protected_State_The_Group_Does_Not_Take_Is_Denied") {
        Star star;
        setUp(star);

        // the group home applies its own g-sec to a request on an established segment
        star.home.groups[SG.groupId] = profileOf(ROAM_GSP_SEC_CLEAR, 2U);
        GroupCallMessage request = last(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up);
        request.streamId = 0x6100U;
        request.serviceOptions = ROAM_GRP_SVC_PROTECTED;
        inject(star.net, star.home, star.homeToS1, request);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS1).reason == GroupPttDeny::PROTECTION);
    }

    SECTION("Serving_Applies_g_sec_Before_Asking") {
        Star star(profileOf(ROAM_GSP_SEC_CLEAR, 0U));
        star.join(star.s1);
        voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x6100U, star.s1.unit(0x7D1U), ROAM_GRP_SVC_PROTECTED);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 0U);
        REQUIRE(star.s1.denials.size() == 1U);
        CHECK(star.s1.denials[0U].reason == 0U);                                    // refused here, not by the group home
    }
}

TEST_CASE("Group home invites a serving that registers during the call and announces the talk spurt in progress", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);
    const uint32_t stream = star.s1Talks();
    REQUIRE(star.home.calls.homeSegmentCount(SG) == 1U);

    star.join(star.s2);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 0U);
    star.net.clock(100U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 1U);
    CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS2).streamId == stream);

    voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U));
    CHECK(voice(star.net, star.home, star.homeToS1, true, stream, SUID()).hasHop(star.homeToS2));
}

TEST_CASE("Group call hang time releases every segment, while one serving leaving keeps the call", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.join(star.s3);
    const uint32_t stream = star.s1Talks();
    voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U), 0U, true);
    REQUIRE(star.home.calls.homeSegmentCount(SG) == 3U);

    SECTION("Serving_Leaving_Ends_Only_Its_Segment") {
        REQUIRE(star.s3.mobility.groupDeaffiliation(SG, TALKER_PEER, 0x0007D1U, star.net.now));
        REQUIRE(star.s3.mobility.groupDeaffiliation(SG, LISTENER_PEER, 0x0007D2U, star.net.now));
        star.net.pump();
        star.net.clock(100U);
        CHECK(star.s3.calls.servingSegmentCount() == 0U);
        CHECK(star.home.calls.homeCallCount() == 1U);
        CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS2) == 0U);
    }

    SECTION("Hang_Time_Expiry") {
        star.net.clock(ROAM_GRP_CALL_HANG_TIME_MS - 200U);
        CHECK(star.home.calls.homeCallCount() == 1U);
        star.net.clock(300U);
        CHECK(star.home.calls.homeCallCount() == 0U);
        for (const P25RoamingLink& link : { star.homeToS1, star.homeToS2, star.homeToS3 }) {
            const GroupCallMessage rel = last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, link);
            CHECK(rel.scope == GroupReleaseScope::CALL);
            CHECK(rel.reason == GroupReleaseReason::HANG_TIME);
        }
        CHECK(star.s1.calls.servingSegmentCount() == 0U);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);
        CHECK(star.s3.calls.servingSegmentCount() == 0U);
    }

    SECTION("Voice_Restarts_Hang_Time") {
        star.net.clock(ROAM_GRP_CALL_HANG_TIME_MS - 1000U);
        voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x6200U, star.s2.unit(0x7D1U));
        voice(star.net, star.home, star.homeToS2, true, 0x6200U, SUID());
        star.net.clock(2000U);
        CHECK(star.home.calls.homeCallCount() == 1U);
    }
}

TEST_CASE("Group home's own sites take part in the call as talker and as listener", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);

    // a home site talker starts the call: the registered servings are invited and its voice reaches them once joined
    VoiceOut out = voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.deliverLocal);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1) == 1U);
    CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1).talker == star.home.unit(0x0BB8U));

    out = voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));
    CHECK(out.hasHop(star.homeToS1));
    CHECK(out.hasHop(star.homeToS2));
    out = voice(star.net, star.s1, star.s1Up, true, 0x7100U, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.talker == star.home.unit(0x0BB8U));

    // a serving's request while the home site talks is denied; another home site talker is denied by the host path
    voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x7200U, star.s2.unit(0x7D1U));
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS2).reason == GroupPttDeny::BUSY);
    CHECK(voice(star.net, star.home, P25RoamingLink{ HOME_SITE + 1U, false }, false, 0x7300U, star.home.unit(0x0BB9U)).route ==
        GroupVoiceRoute::DROP);
    REQUIRE(star.home.denials.size() == 1U);
    CHECK(star.home.denials[0U].peerId == HOME_SITE + 1U);
    CHECK(star.home.denials[0U].reason == GroupPttDeny::BUSY);

    // the home site ends; a serving talker is then heard at the home's sites
    voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U), 0U, true);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_END, star.homeToS1) == 1U);
    voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x7400U, star.s2.unit(0x7D1U));
    out = voice(star.net, star.home, star.homeToS2, true, 0x7400U, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.deliverLocal);
    CHECK(out.decision.talker == star.s2.unit(0x7D1U));
}

TEST_CASE("Group home gives its own sites the grant for a talker at a serving elsewhere, never for its own sites' talker",
    "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);

    // a home site talker's own grant request already reached the home's sites: nothing more is given
    voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));
    CHECK(star.home.homeGrants.empty());
    voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U), 0U, true);
    CHECK(star.home.homeGrants.empty());

    // a serving's talker granted the floor: the home's sites are given the grant once, naming the group and talker
    voice(star.net, star.s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x7400U, star.s2.unit(0x7D1U));
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS2) == 1U);
    REQUIRE(star.home.homeGrants.size() == 1U);
    CHECK(star.home.homeGrants[0U].first == SG);
    CHECK(star.home.homeGrants[0U].second == star.s2.unit(0x7D1U));

    // its voice and a repeated request of the same talk spurt give nothing more; a request the floor refuses gives none
    voice(star.net, star.home, star.homeToS2, true, 0x7400U, SUID());
    voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x7500U, star.s1.unit(0x7D1U));
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS1).reason == GroupPttDeny::BUSY);
    CHECK(star.home.homeGrants.size() == 1U);

    // and no serving is ever told to give its own sites such a grant
    CHECK(star.s1.homeGrants.empty());
    CHECK(star.s2.homeGrants.empty());
}

TEST_CASE("Group of this system with no foreign registration is left to ordinary talkgroup routing", "[p25][fne][roaming][grpcall]")
{
    Star star;
    CHECK_FALSE(star.home.calls.controls(SG));
    CHECK(voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U)).route ==
        GroupVoiceRoute::NOT_CONTROLLED);
    CHECK(star.home.calls.homeCallCount() == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 0U);

    // a group homed elsewhere is always controlled
    CHECK(star.s1.calls.controls(SG));
}

TEST_CASE("Serving FNE abandons the floor request when the group home is unreachable or silent", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);

    SECTION("Setup_Unanswered") {
        star.net.setCut(star.home, star.homeToS1, true);
        star.s1Talks();
        CHECK(star.s1.denials.empty());
        star.net.clock(ROAM_GRP_CALL_SETUP_TIMEOUT_MS + 10U);
        CHECK(star.s1.denials.size() == 1U);
        CHECK(star.s1.calls.servingSegmentCount() == 0U);
    }

    SECTION("No_Link_Toward_The_Group_Home") {
        star.s1.mobility.linkDown(star.s1Up);
        star.s1.calls.linkDown(star.s1Up);
        REQUIRE(star.s1.calls.grantRequest(TALKER_PEER, SG, star.s1.unit(0x7D1U), 0U, star.net.now) == false);
        REQUIRE(star.s1.denials.size() == 1U);
        CHECK(star.s1.denials[0U].peerId == TALKER_PEER);
        CHECK(star.s1.denials[0U].talker == star.s1.unit(0x7D1U));
        CHECK(star.s1.denials[0U].reason == 0U);
    }

    SECTION("PTT_Request_Repeats_Then_Times_Out") {
        // the segment comes up, then the group home goes silent
        REQUIRE(star.s1.calls.grantRequest(TALKER_PEER, SG, star.s1.unit(0x7D1U), 0U, star.net.now));
        star.net.pump();
        REQUIRE(star.s1.grants.size() == 1U);
        star.net.clock(2000U);                                                      // granted spurt without voice is kept
        CHECK(star.s1.denials.empty());

        star.net.setCut(star.home, star.homeToS1, true);
        star.net.clock(ROAM_GRP_PTT_LOSS_TIMEOUT_MS + 5000U);                        // the first spurt ends unused
        REQUIRE(star.s1.calls.grantRequest(TALKER_PEER, SG, star.s1.unit(0x7D1U), 0U, star.net.now));
        star.net.pump();
        const size_t before = count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST);
        star.net.clock(ROAM_GRP_PTT_REQUEST_INTERVAL_MS);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST) == before + 1U);
        star.net.clock(ROAM_GRP_PTT_REQUEST_INTERVAL_MS);
        CHECK(star.s1.denials.size() == 1U);
    }
}

TEST_CASE("Transit FNE relays group call control and the granted voice", "[p25][fne][roaming][grpcall][transit]")
{
    Net net;
    Node& home = net.add(SYS_HOME);
    Node& transit = net.add(SYS_TRANSIT);
    Node& s1 = net.add(SYS_S1);
    Node& s2 = net.add(SYS_S2);
    home.groups[SG.groupId] = profileOf();
    std::vector<P25RoamingGroupSystem> systems;
    for (uint32_t sys : { SYS_S1, SYS_S2 }) {
        P25RoamingGroupSystem allowed;
        allowed.netId = WACN;
        allowed.sysId = sys;
        allowed.talkgroups = { SG.groupId };
        systems.push_back(allowed);
    }
    home.mobility.setGroupSystems(systems);
    // S1 is configured behind the transit link at the group home
    P25RoamingPeerSystem relay;
    relay.peerId = 2005U;
    relay.netId = WACN;
    relay.sysId = SYS_TRANSIT;
    relay.behind = { RfssIdentity{ WACN, SYS_S1, 0x00U } };
    home.mobility.setPinnedSystems({ relay });

    // S1 reaches the group home only through the transit FNE; S2 is directly attached
    net.connect(home, 2005U, transit);
    net.connect(transit, 2101U, s1);
    net.connect(home, 2002U, s2);
    const P25RoamingLink homeToTransit = { 2005U, false };
    const P25RoamingLink transitUp = { 2005U, true };
    const P25RoamingLink transitToS1 = { 2101U, false };
    const P25RoamingLink s1Up = { 2101U, true };
    const P25RoamingLink homeToS2 = { 2002U, false };
    const P25RoamingLink s2Up = { 2002U, true };

    for (Node* node : { &s1, &s2 }) {
        REQUIRE(node->mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
        net.pump();
    }
    REQUIRE(home.mobility.groupServingLinks(SG).size() == 2U);

    // S1's call crosses the transit FNE both ways
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U));
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, transitUp) == 1U);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, transitToS1) == 1U);
    CHECK(FNETestHooks::groupCallTransitSegmentCount(transit.calls) == 1U);
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_START, homeToS2) == 1U);

    VoiceOut out = voice(net, transit, transitToS1, true, 0x8100U, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(transitUp));
    CHECK(voice(net, home, homeToTransit, true, 0x8100U, SUID()).hasHop(homeToS2));

    // a stream the transit FNE never saw granted is dropped
    CHECK(voice(net, transit, transitToS1, true, 0x8199U, SUID()).route == GroupVoiceRoute::DROP);

    // S2 talks next: the transit FNE relays the announcement and the voice toward S1
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U), 0U, true);
    voice(net, s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x8200U, s2.unit(0x7D1U));
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_PTT_START, transitToS1) == 1U);
    out = voice(net, transit, transitUp, true, 0x8200U, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(transitToS1));
    out = voice(net, s1, s1Up, true, 0x8200U, SUID());
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.talker == s2.unit(0x7D1U));
    (void)s2Up;
}

TEST_CASE("Group call works with the group home as an inbound peer of the serving FNE", "[p25][fne][roaming][grpcall]")
{
    // the star of the other cases makes the group home the master of every link; here the serving FNE is
    Net net;
    Node& home = net.add(SYS_HOME);
    Node& serving = net.add(SYS_S1);
    home.groups[SG.groupId] = profileOf();
    P25RoamingGroupSystem allowed;
    allowed.netId = WACN;
    allowed.sysId = SYS_S1;
    allowed.talkgroups = { SG.groupId };
    home.mobility.setGroupSystems({ allowed });

    net.connect(serving, 3001U, home);
    const P25RoamingLink atHome = { 3001U, true };
    const P25RoamingLink atServing = { 3001U, false };

    REQUIRE(serving.mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
    REQUIRE(serving.mobility.groupAffiliation(SG, LISTENER_PEER, 0x0007D2U, net.now));
    net.pump();

    voice(net, serving, P25RoamingLink{ TALKER_PEER, false }, false, 0x9100U, serving.unit(0x7D1U));
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, atHome) == 1U);
    VoiceOut out = voice(net, serving, P25RoamingLink{ TALKER_PEER, false }, false, 0x9100U, serving.unit(0x7D1U));
    CHECK(out.hasHop(atServing));
    out = voice(net, home, atHome, true, 0x9100U, SUID());
    CHECK(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.decision.deliverLocal);

    // the home site's talk spurt reaches the serving's hosts
    voice(net, serving, P25RoamingLink{ TALKER_PEER, false }, false, 0x9100U, serving.unit(0x7D1U), 0U, true);
    voice(net, home, P25RoamingLink{ HOME_SITE, false }, false, 0x9200U, home.unit(0x0BB8U));
    out = voice(net, serving, atServing, true, 0x9200U, SUID());
    CHECK(out.hasHop(P25RoamingLink{ TALKER_PEER, false }));
    CHECK(out.hasHop(P25RoamingLink{ LISTENER_PEER, false }));
}

TEST_CASE("Colliding group call setups resolve in favour of the group home at equal priority", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);

    GroupCallMessage servingSetup;
    servingSetup.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
    servingSetup.segmentId = 0x00AB0001U;
    servingSetup.callId = 0x00AB0002U;
    servingSetup.sgid = SG;
    servingSetup.serving = RfssIdentity{ WACN, SYS_S1, 0x00U };
    servingSetup.origin = servingSetup.serving;

    SECTION("At_The_Group_Home") {
        // the home site's call invites S1, and that invitation is lost on the way
        star.net.setCut(star.home, star.homeToS1, true);
        voice(star.net, star.home, P25RoamingLink{ HOME_SITE, false }, false, 0x7100U, star.home.unit(0x0BB8U));
        star.net.setCut(star.home, star.homeToS1, false);
        REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1) == 1U);

        // S1's own setup at equal priority loses
        inject(star.net, star.home, star.homeToS1, servingSetup);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1).result == GroupCallResult::VCE_COLLIDING_CALL);
        CHECK(star.home.calls.homeSegmentCount(SG) == 0U);

        // an emergency setup wins and becomes the segment
        servingSetup.serviceOptions = ROAM_GRP_SVC_EMERGENCY;
        inject(star.net, star.home, star.homeToS1, servingSetup);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1).result == GroupCallResult::SUCCESS);
        CHECK(star.home.calls.homeSegmentCount(SG) == 1U);
    }

    SECTION("At_The_Serving_FNE") {
        // S1's setup is lost on the way; the group home's invitation arrives instead
        star.net.setCut(star.s1, star.s1Up, true);
        star.s1Talks();
        const GroupCallMessage mine = last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up);

        GroupCallMessage invite = servingSetup;
        invite.segmentId = 0x00CD0001U;
        invite.callId = 0x00CD0002U;
        invite.origin = RfssIdentity{ WACN, SYS_HOME, 0x00U };
        inject(star.net, star.s1, star.s1Up, invite);
        const GroupCallMessage answer = last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s1Up);
        CHECK(answer.result == GroupCallResult::SUCCESS);
        CHECK(answer.segmentId == invite.segmentId);

        // the waiting floor request moves to the invited segment
        const GroupCallMessage request = last(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up);
        CHECK(request.segmentId == invite.segmentId);
        CHECK(request.segmentId != mine.segmentId);
        CHECK(star.s1.denials.empty());
    }

    SECTION("Serving_Emergency_Setup_Beats_The_Invitation") {
        star.net.setCut(star.s1, star.s1Up, true);
        voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x5100U, star.s1.unit(0x7D1U), ROAM_GRP_SVC_EMERGENCY);

        GroupCallMessage invite = servingSetup;
        invite.segmentId = 0x00CD0001U;
        invite.origin = RfssIdentity{ WACN, SYS_HOME, 0x00U };
        inject(star.net, star.s1, star.s1Up, invite);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s1Up).result == GroupCallResult::VCE_COLLIDING_CALL);
    }
}

TEST_CASE("Group call control refuses links without call control between FNEs and unsupported requests", "[p25][fne][roaming][grpcall]")
{
    Star star;
    const P25RoamingLink hostLink = { 4001U, false };
    star.home.mobility.linkUp(hostLink, true, false, WACN, SYS_HOME, true);

    GroupCallMessage setup;
    setup.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_SETUP;
    setup.segmentId = 0x77U;
    setup.callId = 0x88U;
    setup.sgid = SG;
    setup.serving = RfssIdentity{ WACN, SYS_S1, 0x00U };
    setup.origin = setup.serving;
    inject(star.net, star.home, hostLink, setup);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT) == 0U);

    // an unassigned request in the range is answered as unsupported
    uint8_t unknown[MSG_ROAM_GRP_CALL_RELEASE_LEN] = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x09U };
    star.home.calls.process(star.homeToS1, 0x5EU, unknown, sizeof(unknown), star.net.now);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GEN_RSP, star.homeToS1) == 1U);
}

TEST_CASE("Group home creates no call for a link that went down while the group lookups ran", "[p25][fne][roaming][grpcall]")
{
    Star star;
    star.join(star.s1);

    // the link toward the serving drops between the unlocked capability check and the locked block that would create
    //  the call
    bool dropped = false;
    star.home.inFindGroup = [&star, &dropped](uint32_t) {
        if (!dropped) {
            dropped = true;
            star.home.mobility.linkDown(star.homeToS1);
            star.home.calls.linkDown(star.homeToS1);
        }
    };
    star.s1Talks();
    REQUIRE(dropped);
    CHECK(star.home.calls.homeCallCount() == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1) == 0U);
}

// ---------------------------------------------------------------------------
//  Retransmission
// ---------------------------------------------------------------------------

TEST_CASE("Group call setup lost toward the group home is retransmitted and makes one segment", "[p25][fne][roaming][grpcall][retransmit]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.net.lose[std::make_tuple(&star.s1, star.s1Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_SETUP)] = 1U;

    star.s1Talks();
    CHECK(star.home.calls.homeSegmentCount(SG) == 0U);

    // the serving FNE retransmits the same bytes after the first interval
    star.net.clock(ROAM_RETRANSMIT_T1_MS);
    const std::vector<std::vector<uint8_t>> setups = sends(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up);
    REQUIRE(setups.size() == 2U);
    CHECK(setups[1U] == setups[0U]);
    CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);

    // answered: nothing more is sent
    advance(star.net, ROAM_GRP_CALL_SETUP_TIMEOUT_MS);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up) == 2U);
}

TEST_CASE("Group call result lost toward the serving FNE: the retransmitted setup gets the same answer", "[p25][fne][roaming][grpcall][retransmit]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    star.net.lose[std::make_tuple(&star.home, star.homeToS1.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RESULT)] = 1U;

    star.s1Talks();
    CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
    CHECK(star.s1.calls.servingSegmentCount() == 1U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up) == 0U);

    star.net.clock(ROAM_RETRANSMIT_T1_MS);
    const std::vector<std::vector<uint8_t>> results = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.homeToS1);
    REQUIRE(results.size() == 2U);
    CHECK(results[1U] == results[0U]);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
}

TEST_CASE("Group home retransmits a lost invitation, and gives up as before when every copy is lost", "[p25][fne][roaming][grpcall][retransmit]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);

    SECTION("First_Copy_Lost") {
        star.net.lose[std::make_tuple(&star.home, star.homeToS2.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_SETUP)] = 1U;
        star.s1Talks();
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up) == 0U);

        star.net.clock(ROAM_RETRANSMIT_T1_MS);
        const std::vector<std::vector<uint8_t>> invites = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2);
        REQUIRE(invites.size() == 2U);
        CHECK(invites[1U] == invites[0U]);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up) == 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);

        advance(star.net, ROAM_GRP_CALL_SETUP_TIMEOUT_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 2U);
        CHECK(star.home.calls.homeSegmentCount(SG) == 2U);
    }

    SECTION("Every_Copy_Lost") {
        star.net.lose[std::make_tuple(&star.home, star.homeToS2.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_SETUP)] = 100U;
        star.s1Talks();
        advance(star.net, ROAM_GRP_CALL_SETUP_TIMEOUT_MS - 100U);

        // the copies at 0.5, 1.5 and 3.5 s, then the same timeout as without retransmission
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 4U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS2) == 0U);
        advance(star.net, 200U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2) == 4U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS2) == 1U);
        CHECK(star.home.calls.homeSegmentCount(SG) == 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);
    }
}

TEST_CASE("Group call release lost behind a transit FNE is retransmitted hop by hop until acknowledged; a copy from another link is not relayed",
    "[p25][fne][roaming][grpcall][transit][retransmit]")
{
    Net net;
    Node& home = net.add(SYS_HOME);
    Node& transit = net.add(SYS_TRANSIT);
    Node& s1 = net.add(SYS_S1);
    home.groups[SG.groupId] = profileOf();
    P25RoamingGroupSystem allowed;
    allowed.netId = WACN;
    allowed.sysId = SYS_S1;
    allowed.talkgroups = { SG.groupId };
    home.mobility.setGroupSystems({ allowed });
    P25RoamingPeerSystem relay;
    relay.peerId = 2005U;
    relay.netId = WACN;
    relay.sysId = SYS_TRANSIT;
    relay.behind = { RfssIdentity{ WACN, SYS_S1, 0x00U } };
    home.mobility.setPinnedSystems({ relay });
    net.connect(home, 2005U, transit);
    net.connect(transit, 2101U, s1);
    const P25RoamingLink homeToTransit = { 2005U, false };
    const P25RoamingLink transitUp = { 2005U, true };
    const P25RoamingLink transitToS1 = { 2101U, false };

    REQUIRE(s1.mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
    net.pump();

    // a setup lost beyond the transit FNE is retransmitted through it along the same route
    net.lose[std::make_tuple(&transit, transitUp.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_SETUP)] = 1U;
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U));
    CHECK(home.calls.homeSegmentCount(SG) == 0U);
    net.clock(ROAM_RETRANSMIT_T1_MS);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, transitUp) == 2U);
    CHECK(home.calls.homeSegmentCount(SG) == 1U);
    CHECK(FNETestHooks::groupCallTransitSegmentCount(transit.calls) == 1U);
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U), 0U, true);

    // the call hangs up at the group home; the transit FNE's relay of the release is lost
    net.lose[std::make_tuple(&transit, transitToS1.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE)] = 1U;
    for (uint32_t i = 0U; i < 400U && home.calls.homeSegmentCount(SG) != 0U; i++) {
        net.clock(100U);
    }
    REQUIRE(home.calls.homeSegmentCount(SG) == 0U);
    CHECK(FNETestHooks::groupCallTransitSegmentCount(transit.calls) == 0U);
    CHECK(s1.calls.servingSegmentCount() == 1U);

    // the transit FNE acknowledged the group home's release, so the group home sends no copy
    const P25RoamingLink s1Up = { 2101U, true };
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, homeToTransit) == 1U);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, transitUp) == 1U);
    CHECK(sends(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, transitUp)[0U] == sends(home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, homeToTransit)[0U]);

    // the transit FNE retransmits its own relay with the same bytes; the serving FNE ends its segment and acknowledges
    advance(net, ROAM_RETRANSMIT_T1_MS);
    CHECK(s1.calls.servingSegmentCount() == 0U);
    const std::vector<std::vector<uint8_t>> relayed = sends(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, transitToS1);
    REQUIRE(relayed.size() == 2U);
    CHECK(relayed[1U] == relayed[0U]);
    REQUIRE(count(s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, s1Up) == 1U);
    CHECK(sends(s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, s1Up)[0U] == relayed[1U]);

    // the same release arriving at the transit FNE on a third link is acknowledged there and not relayed
    const P25RoamingLink other = { 2999U, false };
    transit.mobility.linkUp(other, true, true, WACN, 0x777U, true);
    const std::vector<std::vector<uint8_t>> fromHome = sends(home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, homeToTransit);
    REQUIRE_FALSE(fromHome.empty());
    const size_t before = count(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE);
    transit.calls.process(other, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, fromHome[0U].data(), (uint32_t)fromHome[0U].size(), net.now);
    net.pump();
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == before);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, other) == 1U);

    // acknowledged at every hop: no further copy is sent within or after the window
    advance(net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, homeToTransit) == 1U);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, transitToS1) == 2U);
    CHECK(count(s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == 0U);
}

TEST_CASE("Group call release is retransmitted until the serving FNE acknowledges it, only from its link", "[p25][fne][roaming][grpcall][retransmit]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    const uint32_t stream = star.s1Talks();
    voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U), 0U, true);
    REQUIRE(star.home.calls.homeSegmentCount(SG) == 2U);
    const auto hangUp = [&]() {
        star.net.clock(ROAM_GRP_CALL_HANG_TIME_MS + 100U);
        REQUIRE(star.home.calls.homeCallCount() == 0U);
    };

    SECTION("Lost_Release_Sent_Again_And_Acknowledged_Then_No_Copy_Follows") {
        star.net.lose[std::make_tuple(&star.home, star.homeToS1.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE)] = 1U;
        hangUp();
        CHECK(star.s1.calls.servingSegmentCount() == 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);

        advance(star.net, ROAM_RETRANSMIT_T1_MS);
        CHECK(star.s1.calls.servingSegmentCount() == 0U);
        const std::vector<std::vector<uint8_t>> copies = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1);
        REQUIRE(copies.size() == 2U);
        CHECK(copies[1U] == copies[0U]);
        const std::vector<std::vector<uint8_t>> acks = sends(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s1Up);
        REQUIRE(acks.size() == 1U);
        CHECK(acks[0U] == copies[0U]);

        advance(star.net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 2U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS2) == 1U);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s2Up) == 1U);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == 0U);
    }

    SECTION("Lost_Acknowledgement_Gets_The_Copy_Acknowledged_Again_And_Acted_On_Once") {
        star.net.lose[std::make_tuple(&star.s1, star.s1Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK)] = 1U;
        hangUp();
        CHECK(star.s1.calls.servingSegmentCount() == 0U);

        advance(star.net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 2U);
        const std::vector<std::vector<uint8_t>> acks = sends(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s1Up);
        REQUIRE(acks.size() == 2U);
        CHECK(acks[1U] == acks[0U]);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == 0U);
    }

    SECTION("Never_Acknowledged_Ends_As_Before_After_The_Window") {
        // a serving FNE of the previous revision never acknowledges: copies at 0.5, 1.5, 3.5 and 7.5 s, then no more
        star.net.lose[std::make_tuple(&star.s1, star.s1Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK)] = 100U;
        hangUp();
        CHECK(star.s1.calls.servingSegmentCount() == 0U);
        advance(star.net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
        const std::vector<std::vector<uint8_t>> copies = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1);
        REQUIRE(copies.size() == 5U);
        for (const std::vector<uint8_t>& copy : copies) {
            CHECK(copy == copies[0U]);
        }
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s1Up) == 5U);
        advance(star.net, ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 5U);
        CHECK(star.home.calls.homeCallCount() == 0U);
    }

    SECTION("Acknowledgement_From_Another_Link_Is_Ignored") {
        star.net.lose[std::make_tuple(&star.s1, star.s1Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK)] = 100U;
        hangUp();
        const std::vector<uint8_t> bytes = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1)[0U];
        star.home.calls.process(star.homeToS2, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, bytes.data(), (uint32_t)bytes.size(), star.net.now);
        advance(star.net, ROAM_RETRANSMIT_T1_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 2U);

        star.home.calls.process(star.homeToS1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, bytes.data(), (uint32_t)bytes.size(), star.net.now);
        advance(star.net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS1) == 2U);
    }
}

TEST_CASE("Group call release for no segment is acknowledged, and crossing releases settle", "[p25][fne][roaming][grpcall][retransmit]")
{
    Star star;
    star.join(star.s1);
    star.join(star.s2);

    SECTION("No_Segment") {
        GroupCallMessage rel;
        rel.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_RELEASE;
        rel.segmentId = 0x00ABCDEFU;
        rel.callId = 0x00C0FFEEU;
        rel.sgid = SG;
        rel.serving = RfssIdentity{ WACN, SYS_S1, 0x00U };
        rel.scope = GroupReleaseScope::SEGMENT;
        rel.reason = GroupReleaseReason::NORMAL;
        uint8_t buffer[MSG_ROAM_GRP_CALL_MAX_LEN];
        const uint32_t len = P25RoamingGroupCall::encode(rel, buffer, sizeof(buffer));
        REQUIRE(len == MSG_ROAM_GRP_CALL_RELEASE_LEN);

        // at the group home, and at the serving FNE
        inject(star.net, star.home, star.homeToS1, rel);
        REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.homeToS1) == 1U);
        CHECK(sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.homeToS1)[0U] == std::vector<uint8_t>(buffer, buffer + len));
        inject(star.net, star.s1, star.s1Up, rel);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s1Up) == 1U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == 0U);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE) == 0U);
    }

    SECTION("Crossing_Releases") {
        const uint32_t stream = star.s1Talks();
        voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U), 0U, true);
        REQUIRE(star.home.calls.homeSegmentCount(SG) == 2U);

        // S2 releases its segment while the group home releases the whole call; S2's release is delayed
        star.net.lose[std::make_tuple(&star.s2, star.s2Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_RELEASE)] = 1U;
        star.net.clock(ROAM_GRP_CALL_HANG_TIME_MS - 100U);
        REQUIRE(star.s2.mobility.groupDeaffiliation(SG, TALKER_PEER, 0x0007D1U, star.net.now));
        REQUIRE(star.s2.mobility.groupDeaffiliation(SG, LISTENER_PEER, 0x0007D2U, star.net.now));
        star.net.clock(200U);
        CHECK(star.home.calls.homeCallCount() == 0U);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);

        // each side acknowledges the other's release and both stop
        advance(star.net, 2U * ROAM_FNE_PENDING_TIMEOUT_MS);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.s2Up) == 2U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE, star.homeToS2) == 1U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.homeToS2) == 1U);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RELEASE_ACK, star.s2Up) == 1U);
    }
}

// ---------------------------------------------------------------------------
//  Confirmed group calls
// ---------------------------------------------------------------------------

namespace {
    /** @brief g-ccsetupT of the confirmed test group, in tenths of a second (2 s). */
    const uint16_t SETUP_TIME = 20U;

    /**
     * @brief Builds the group service profile of a confirmed group.
     * @param setupTime g-ccsetupT in tenths of a second.
     * @returns GroupServiceProfile Profile.
     */
    GroupServiceProfile confirmedProfile(uint16_t setupTime = SETUP_TIME)
    {
        GroupServiceProfile profile = profileOf();
        profile.present |= ROAM_GSP_CCSETUPT;
        profile.ccSetupTime = setupTime;
        return profile;
    }

    /**
     * @brief Raises a site host link at a node, as a control channel host that logged in with roaming and unit call
     *  control.
     * @param node Node.
     * @param peerId Host peer ID.
     * @param confirmed Flag indicating the confirmed group call procedures are negotiated as well.
     */
    void hostUp(Node& node, uint32_t peerId, bool confirmed = true)
    {
        REQUIRE(node.mobility.linkUp(P25RoamingLink{ peerId, false }, true, false, WACN, node.sysId, true, ROAM_VERSION, false, confirmed));
    }

    /**
     * @brief Delivers a site host's RF resource report to a node.
     * @param net Network.
     * @param node Node.
     * @param peerId Host peer ID.
     * @param available Flag indicating the host can grant a voice channel.
     */
    void hostRf(Net& net, Node& node, uint32_t peerId, bool available)
    {
        GroupCallMessage msg;
        msg.subFunc = NET_SUBFUNC::ROAM_GRP_HOST_RF_STATUS;
        msg.flags = available ? ROAM_GRP_HOST_RF_AVAILABLE : 0U;
        inject(net, node, P25RoamingLink{ peerId, false }, msg);
    }

    /**
     * @brief Raises both host links of a serving node, then registers SG there.
     * @param star Star.
     * @param node Serving node.
     * @param confirmed Flag indicating the host links negotiate the confirmed group call procedures.
     */
    void confirmedJoin(Star& star, Node& node, bool confirmed = true)
    {
        hostUp(node, TALKER_PEER, confirmed);
        hostUp(node, LISTENER_PEER, confirmed);
        star.join(node);
    }

    /**
     * @brief Sends the grant request of serving S1's talker and delivers what follows.
     * @param star Star.
     * @param svc Service options.
     */
    void s1Asks(Star& star, uint8_t svc = 0U)
    {
        REQUIRE(star.s1.calls.grantRequest(TALKER_PEER, SG, star.s1.unit(0x7D1U), svc, star.net.now));
        star.net.pump();
    }

    /**
     * @brief Gets the position of a node's first send of a sub-function on a link.
     * @param node Node.
     * @param subFunc Sub-function.
     * @param link Link.
     * @returns size_t Position, or the number of sends when there is none.
     */
    size_t firstSend(const Node& node, uint8_t subFunc, const P25RoamingLink& link)
    {
        for (size_t i = 0U; i < node.sent.size(); i++) {
            if (node.sent[i].subFunc == subFunc && node.sent[i].link == link) {
                return i;
            }
        }
        return node.sent.size();
    }

    /** @brief Host link of the talker at a serving node. */
    const P25RoamingLink TALKER_HOST = { TALKER_PEER, false };
} // namespace

TEST_CASE("Confirmed group call: the group home holds the first request until every serving's RF is known, then grants",
    "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);

    s1Asks(star);

    // the serving's setup and the invited serving's result carry the confirmed flag and the real RF state
    CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
    CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));

    // the request came while S2's segment was being set up: held with a single wait, granted once S2 answered with RF
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(firstSend(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) < firstSend(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1));
    const GroupCallMessage wait = last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1);
    CHECK(wait.talker == star.s1.unit(0x7D1U));
    CHECK(wait.streamId == last(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up).streamId);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS2) == 1U);

    // the talker's host heard the wait before the grant
    REQUIRE(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, TALKER_HOST) == 1U);
    const GroupCallMessage hostWait = last(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, TALKER_HOST);
    CHECK(hostWait.sgid == SG);
    CHECK(hostWait.talker == star.s1.unit(0x7D1U));
    REQUIRE(star.s1.grants.size() == 1U);
    CHECK(star.s1.denials.empty());
}

TEST_CASE("Confirmed group call: enough RF at the first request is granted at once", "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);

    s1Asks(star);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
    CHECK(star.s1.grants.size() == 1U);
}

TEST_CASE("Confirmed group call: a serving without RF is waited for, and its modification starts the call", "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    hostRf(star.net, star.s2, LISTENER_PEER, false);

    s1Asks(star);
    CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);

    // within the setup time nothing changes; the serving stops repeating its request while it waits
    advance(star.net, 1000U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up) == 1U);
    CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY) == 0U);
    CHECK(star.s1.denials.empty());

    // the host gains a channel: S2 tells the group home, which acknowledges with the same octets and grants
    hostRf(star.net, star.s2, LISTENER_PEER, true);
    star.net.clock(100U);
    REQUIRE(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up) == 1U);
    const GroupCallMessage mod = last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up);
    CHECK(mod.flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
    CHECK(mod.sequence == 1U);
    CHECK(mod.serving == (RfssIdentity{ WACN, SYS_S2, 0x00U }));
    CHECK(sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, star.homeToS2) == sends(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up));
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS2) == 1U);
    CHECK(star.s1.grants.size() == 1U);

    // a later change is still reported; the call has started, so it holds nothing
    hostRf(star.net, star.s2, LISTENER_PEER, false);
    star.net.clock(100U);
    CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up).sequence == 2U);
    advance(star.net, 1000U);
    CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up) == 2U);
}

TEST_CASE("Confirmed group call: Tgchstartconfirmed expiry grants the held request", "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(SETUP_TIME), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    hostRf(star.net, star.s2, TALKER_PEER, false);

    s1Asks(star);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    advance(star.net, 1800U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    advance(star.net, 300U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS2) == 1U);
    CHECK(star.s1.grants.size() == 1U);
    CHECK(star.s1.denials.empty());
}

TEST_CASE("Confirmed group call: the requesting serving's own missing RF holds the call; with an infinite setup time it waits for the RF",
    "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(ROAM_GRP_CCSETUPT_INFINITE), true);
    confirmedJoin(star, star.s1);
    hostRf(star.net, star.s1, TALKER_PEER, false);

    s1Asks(star);
    CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);

    // WaitTimeout: the serving asks again after 5 s, and is told to wait again, as is its host
    advance(star.net, ROAM_GRP_PTT_WAIT_TIMEOUT_MS + 100U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up) == 2U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 2U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, TALKER_HOST) == 2U);
    advance(star.net, 5000U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    CHECK(star.s1.denials.empty());

    hostRf(star.net, star.s1, TALKER_PEER, true);
    star.net.clock(100U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    CHECK(star.s1.grants.size() == 1U);
}

TEST_CASE("Confirmed group call: a talker letting go while held is no longer held", "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    hostRf(star.net, star.s2, TALKER_PEER, false);

    // voice starts the request (no host floor wait: no grant request to queue); a PTT_END for the held stream before
    //  the decision ends it at the group home, and the setup time then has nothing to grant
    star.s1Talks();
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
    GroupCallMessage end = last(star.s1, NET_SUBFUNC::ROAM_GRP_PTT_REQUEST, star.s1Up);
    end.subFunc = NET_SUBFUNC::ROAM_GRP_PTT_END;
    inject(star.net, star.home, star.homeToS1, end);
    advance(star.net, 3000U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY) == 0U);
}

TEST_CASE("Confirmed group call profile left at 0 keeps an unconfirmed call byte for byte", "[p25][fne][roaming][grpcall][confirmed]")
{
    std::vector<std::vector<uint8_t>> setups, results, grants;
    for (bool negotiated : { false, true }) {
        Star star(profileOf(), negotiated);
        confirmedJoin(star, star.s1, negotiated);
        confirmedJoin(star, star.s2, negotiated);
        hostRf(star.net, star.s1, TALKER_PEER, false);
        hostRf(star.net, star.s2, TALKER_PEER, false);

        s1Asks(star);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
        CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);

        hostRf(star.net, star.s2, TALKER_PEER, true);
        advance(star.net, 1000U);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY) == 0U);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);

        setups.push_back(sends(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).front());
        results.push_back(sends(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).front());
        grants.push_back(sends(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1).front());
    }

    CHECK(setups[0U] == setups[1U]);
    CHECK(results[0U] == results[1U]);
    CHECK(grants[0U] == grants[1U]);
}

TEST_CASE("Confirmed group call with an older serving behaves as unconfirmed for that serving", "[p25][fne][roaming][grpcall][confirmed]")
{
    SECTION("Older_Invited_Serving_Counts_As_Ready") {
        Star star(confirmedProfile(), true);
        // S2 logs in again without the confirmed procedures
        star.home.mobility.linkUp(star.homeToS2, true, true, WACN, SYS_S2, true);
        star.s2.mobility.linkUp(star.s2Up, true, true, WACN, SYS_HOME, true);
        confirmedJoin(star, star.s1);
        confirmedJoin(star, star.s2, false);
        hostRf(star.net, star.s2, TALKER_PEER, false);

        s1Asks(star);
        CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY) == 0U);
        CHECK(star.s1.grants.size() == 1U);
    }

    SECTION("Older_Requesting_Serving_Is_Granted_At_Once") {
        Star star(confirmedProfile(), true);
        star.home.mobility.linkUp(star.homeToS1, true, true, WACN, SYS_S1, true);
        star.s1.mobility.linkUp(star.s1Up, true, true, WACN, SYS_HOME, true);
        confirmedJoin(star, star.s1, false);
        confirmedJoin(star, star.s2);
        hostRf(star.net, star.s2, TALKER_PEER, false);

        // the older serving's setup keeps its bytes (confirmed flag from the profile, RF always available)
        s1Asks(star);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
        CHECK(star.s1.grants.size() == 1U);
    }

    SECTION("Host_Report_Without_Negotiation_Is_Dropped") {
        Star star(confirmedProfile(), true);
        confirmedJoin(star, star.s1, false);
        hostRf(star.net, star.s1, TALKER_PEER, false);
        s1Asks(star);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        // the grant request's host gets no floor wait it did not negotiate
        CHECK(count(star.s1, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
    }
}

TEST_CASE("Confirmed group call modification is retransmitted until acknowledged and acted on once", "[p25][fne][roaming][grpcall][confirmed][retransmit]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    hostRf(star.net, star.s2, TALKER_PEER, false);
    s1Asks(star);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);

    // the first copy is lost: retransmitted unchanged after T1
    star.net.lose[std::make_tuple(&star.s2, star.s2Up.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY)] = 1U;
    hostRf(star.net, star.s2, TALKER_PEER, true);
    star.net.clock(100U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    advance(star.net, 600U);
    std::vector<std::vector<uint8_t>> copies = sends(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up);
    REQUIRE(copies.size() == 2U);
    CHECK(copies[0U] == copies[1U]);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);

    // the acknowledgement is lost: the retransmission is acknowledged again with the same octets, and acted on once
    star.net.lose[std::make_tuple(&star.home, star.homeToS2.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK)] = 1U;
    hostRf(star.net, star.s2, TALKER_PEER, false);
    star.net.clock(100U);
    advance(star.net, 600U);
    copies = sends(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up);
    REQUIRE(copies.size() == 4U);
    CHECK(copies[2U] == copies[3U]);
    const std::vector<std::vector<uint8_t>> acks = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, star.homeToS2);
    REQUIRE(acks.size() == 3U);
    CHECK(acks[1U] == copies[2U]);
    CHECK(acks[2U] == copies[2U]);

    // acknowledged: no further copies
    advance(star.net, 5000U);
    CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up) == 4U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
}

TEST_CASE("Confirmed group call modification counts only on the segment's link, and its acknowledgement only from that link",
    "[p25][fne][roaming][grpcall][confirmed][retransmit]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    star.net.connect(star.s2, 3001U, star.s3, true);
    hostRf(star.net, star.s2, TALKER_PEER, false);
    s1Asks(star);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);

    // a modification naming S2's segment from S3's link is acknowledged there and changes nothing
    const GroupCallMessage invite = last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2);
    GroupCallMessage mod;
    mod.subFunc = NET_SUBFUNC::ROAM_GRP_CALL_MODIFY;
    mod.segmentId = invite.segmentId;
    mod.callId = invite.callId;
    mod.sgid = SG;
    mod.serving = invite.serving;
    mod.origin = invite.origin;
    mod.flags = ROAM_GRP_CALL_FLAG_RF_AVAILABLE;
    mod.sequence = 7U;
    inject(star.net, star.home, star.homeToS3, mod);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, star.homeToS3) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);

    // S2's own modification: its acknowledgement is lost, and a copy from another link does not stop the retransmission
    star.net.lose[std::make_tuple(&star.home, star.homeToS2.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK)] = 1U;
    hostRf(star.net, star.s2, TALKER_PEER, true);
    star.net.clock(100U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    const std::vector<uint8_t> sentMod = sends(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up).front();
    star.s2.calls.process(P25RoamingLink{ 3001U, false }, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, sentMod.data(), (uint32_t)sentMod.size(), star.net.now);
    advance(star.net, 600U);
    CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up) == 2U);
    advance(star.net, 5000U);
    CHECK(count(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, star.s2Up) == 2U);
}

TEST_CASE("Transit FNE relays the confirmed call procedures between links that negotiated them", "[p25][fne][roaming][grpcall][confirmed][transit]")
{
    for (bool servingNegotiated : { true, false }) {
        Net net;
        Node& home = net.add(SYS_HOME);
        Node& transit = net.add(SYS_TRANSIT);
        Node& s1 = net.add(SYS_S1);
        Node& s2 = net.add(SYS_S2);
        home.groups[SG.groupId] = confirmedProfile();
        std::vector<P25RoamingGroupSystem> systems;
        for (uint32_t sys : { SYS_S1, SYS_S2 }) {
            P25RoamingGroupSystem allowed;
            allowed.netId = WACN;
            allowed.sysId = sys;
            allowed.talkgroups = { SG.groupId };
            systems.push_back(allowed);
        }
        home.mobility.setGroupSystems(systems);
        P25RoamingPeerSystem relay;
        relay.peerId = 2005U;
        relay.netId = WACN;
        relay.sysId = SYS_TRANSIT;
        relay.behind = { RfssIdentity{ WACN, SYS_S1, 0x00U } };
        home.mobility.setPinnedSystems({ relay });

        net.connect(home, 2005U, transit, true);
        net.connect(transit, 2101U, s1, servingNegotiated);
        net.connect(home, 2002U, s2, true);
        const P25RoamingLink homeToTransit = { 2005U, false };
        const P25RoamingLink transitUp = { 2005U, true };
        const P25RoamingLink transitToS1 = { 2101U, false };
        const P25RoamingLink s1Up = { 2101U, true };
        const P25RoamingLink homeToS2 = { 2002U, false };

        for (Node* node : { &s1, &s2 }) {
            hostUp(*node, TALKER_PEER, node != &s1 || servingNegotiated);
            REQUIRE(node->mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
            net.pump();
        }
        hostRf(net, s1, TALKER_PEER, false);

        // S2 asks; S1 behind the transit FNE is invited
        REQUIRE(s2.calls.grantRequest(TALKER_PEER, SG, s2.unit(0x7D1U), 0U, net.now));
        net.pump();
        REQUIRE(count(home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, homeToS2) == 1U);

        if (servingNegotiated) {
            // S1's result keeps its confirmed flag across the transit FNE: no RF, so the call waits
            CHECK(last(transit, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, transitUp).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
            CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);

            // the modification goes on hop by hop; the transit FNE's own copy is lost once and retransmitted
            net.lose[std::make_tuple(&transit, transitUp.key(), (uint8_t)NET_SUBFUNC::ROAM_GRP_CALL_MODIFY)] = 1U;
            hostRf(net, s1, TALKER_PEER, true);
            net.clock(100U);
            CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, transitToS1) == 1U);
            CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
            advance(net, 600U);
            CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, transitUp) == 2U);
            CHECK(count(home, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY_ACK, homeToTransit) == 1U);
            CHECK(count(s1, NET_SUBFUNC::ROAM_GRP_CALL_MODIFY, s1Up) == 1U);
            CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, homeToS2) == 1U);
            CHECK(s2.grants.size() == 1U);
        }
        else {
            // S1 runs no confirmed procedures: its result carries no confirmed flag and counts as ready, and its host's
            //  report is not taken
            CHECK(last(transit, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, transitUp).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
            CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, homeToS2) == 1U);
        }

        // S1 asks next, behind the transit FNE: its setup reaches the home with the confirmed flag only when S1 runs the
        //  procedures; the call has started, so it is arbitrated (busy) either way
        voice(net, s2, P25RoamingLink{ TALKER_PEER, false }, false, 0x8200U, s2.unit(0x7D1U));
        REQUIRE(s1.calls.grantRequest(TALKER_PEER, SG, s1.unit(0x7D1U), 0U, net.now));
        net.pump();
        CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
        CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, homeToTransit) == 1U);
    }
}

TEST_CASE("Transit FNE clears the confirmed flag of a setup from a serving without the procedures toward a home with them",
    "[p25][fne][roaming][grpcall][confirmed][transit]")
{
    Net net;
    Node& home = net.add(SYS_HOME);
    Node& transit = net.add(SYS_TRANSIT);
    Node& s1 = net.add(SYS_S1);
    Node& s2 = net.add(SYS_S2);
    home.groups[SG.groupId] = confirmedProfile();
    std::vector<P25RoamingGroupSystem> systems;
    for (uint32_t sys : { SYS_S1, SYS_S2 }) {
        P25RoamingGroupSystem allowed;
        allowed.netId = WACN;
        allowed.sysId = sys;
        allowed.talkgroups = { SG.groupId };
        systems.push_back(allowed);
    }
    home.mobility.setGroupSystems(systems);
    P25RoamingPeerSystem relay;
    relay.peerId = 2005U;
    relay.netId = WACN;
    relay.sysId = SYS_TRANSIT;
    relay.behind = { RfssIdentity{ WACN, SYS_S1, 0x00U } };
    home.mobility.setPinnedSystems({ relay });

    net.connect(home, 2005U, transit, true);
    net.connect(transit, 2101U, s1, false);
    net.connect(home, 2002U, s2, true);
    const P25RoamingLink transitUp = { 2005U, true };
    const P25RoamingLink s1Up = { 2101U, true };
    const P25RoamingLink homeToTransit = { 2005U, false };

    for (Node* node : { &s1, &s2 }) {
        hostUp(*node, TALKER_PEER, node == &s2);
        REQUIRE(node->mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
        net.pump();
    }
    hostRf(net, s2, TALKER_PEER, false);

    REQUIRE(s1.calls.grantRequest(TALKER_PEER, SG, s1.unit(0x7D1U), 0U, net.now));
    net.pump();
    CHECK(last(s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
    CHECK(last(transit, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, transitUp).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);

    // the group home treats S1 as a serving without the procedures: granted at once, though S2 has no RF
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, homeToTransit) == 1U);
    CHECK(s1.grants.size() == 1U);
}

TEST_CASE("Confirmed groups are configured per group and absent means unconfirmed", "[p25][fne][roaming][grpcall][confirmed][config]")
{
    auto loadWith = [](const std::string& extra, P25RoamingConfig& config) {
        yaml::Node root;
        REQUIRE(yaml::Parse(root, "systemIdentityEnforcement: true\np25NetId: \"DEE00\"\np25SysId: \"911\"\n" + extra));
        return config.load(root);
    };

    SECTION("Absent") {
        P25RoamingConfig config;
        REQUIRE(loadWith("", config) == RoamingConfigLoad::OK);
        CHECK(config.confirmedGroups().empty());
        CHECK(config.confirmedSetupTime(0x0FA1U) == 0U);
    }

    SECTION("Listed") {
        P25RoamingConfig config;
        REQUIRE(loadWith("p25RoamingConfirmedGroups:\n  - talkgroup: 4001\n    setupTime: 30\n  - talkgroup: 4002\n    setupTime: 32767\n", config) ==
            RoamingConfigLoad::OK);
        CHECK(config.confirmedSetupTime(4001U) == 30U);
        CHECK(config.confirmedSetupTime(4002U) == ROAM_GRP_CCSETUPT_INFINITE);
        CHECK(config.confirmedSetupTime(4003U) == 0U);
    }

    SECTION("Malformed") {
        for (const char* entry : { "  - talkgroup: 4001\n    setupTime: 0\n", "  - talkgroup: 4001\n    setupTime: 32768\n",
                 "  - talkgroup: 0\n    setupTime: 30\n", "  - talkgroup: 65536\n    setupTime: 30\n", "  - talkgroup: 4001\n",
                 "  - setupTime: 30\n", "  - talkgroup: 4001\n    setupTime: -1\n", "  - talkgroup: 4001\n    setupTime: 3.5\n",
                 "  - 4001\n", "  - talkgroup: 4001\n    setupTime: 30\n  - talkgroup: 4001\n    setupTime: 40\n" }) {
            P25RoamingConfig config;
            CHECK(loadWith(std::string("p25RoamingConfirmedGroups:\n") + entry, config) == RoamingConfigLoad::INVALID_CONFIRMED_GROUPS);
            CHECK(config.confirmedGroups().empty());
        }

        P25RoamingConfig scalar;
        CHECK(loadWith("p25RoamingConfirmedGroups: 4001\n", scalar) == RoamingConfigLoad::INVALID_CONFIRMED_GROUPS);
    }

    SECTION("Set_Directly") {
        P25RoamingConfig config;
        REQUIRE(config.set(WACN, SYS_HOME, ROAM_DEFAULT_EXPIRES));
        P25RoamingConfirmedGroup group;
        group.talkgroup = 4001U;
        group.setupTime = 50U;
        REQUIRE(config.setConfirmedGroups({ group }));
        CHECK(config.confirmedSetupTime(4001U) == 50U);
        group.setupTime = 0U;
        CHECK_FALSE(config.setConfirmedGroups({ group }));
        CHECK(config.confirmedSetupTime(4001U) == 50U);

        // BACA-B-2 3.8.1.7: 1 to 32766 tenths of a second, 32767 infinite, anything above refused
        for (uint16_t setupTime : { (uint16_t)1U, (uint16_t)32766U, ROAM_GRP_CCSETUPT_INFINITE }) {
            group.setupTime = setupTime;
            REQUIRE(config.setConfirmedGroups({ group }));
            CHECK(config.confirmedSetupTime(4001U) == setupTime);
        }
        group.setupTime = 32768U;
        CHECK_FALSE(config.setConfirmedGroups({ group }));
        CHECK(config.confirmedSetupTime(4001U) == ROAM_GRP_CCSETUPT_INFINITE);
    }
}

TEST_CASE("Transit FNE relays the terminator of a talk spurt before the end of it, and the end alone when the terminator is lost",
    "[p25][fne][roaming][grpcall][transit][terminator]")
{
    Net net;
    Node& home = net.add(SYS_HOME);
    Node& transit = net.add(SYS_TRANSIT);
    Node& s1 = net.add(SYS_S1);
    Node& s2 = net.add(SYS_S2);
    home.groups[SG.groupId] = profileOf();
    std::vector<P25RoamingGroupSystem> systems;
    for (uint32_t sys : { SYS_S1, SYS_S2 }) {
        P25RoamingGroupSystem allowed;
        allowed.netId = WACN;
        allowed.sysId = sys;
        allowed.talkgroups = { SG.groupId };
        systems.push_back(allowed);
    }
    home.mobility.setGroupSystems(systems);
    P25RoamingPeerSystem relay;
    relay.peerId = 2005U;
    relay.netId = WACN;
    relay.sysId = SYS_TRANSIT;
    relay.behind = { RfssIdentity{ WACN, SYS_S1, 0x00U } };
    home.mobility.setPinnedSystems({ relay });

    net.connect(home, 2005U, transit);
    net.connect(transit, 2101U, s1);
    net.connect(home, 2002U, s2);
    const P25RoamingLink homeToTransit = { 2005U, false };
    const P25RoamingLink transitUp = { 2005U, true };
    const P25RoamingLink transitToS1 = { 2101U, false };
    const P25RoamingLink s1Up = { 2101U, true };
    const P25RoamingLink homeToS2 = { 2002U, false };
    const P25RoamingLink s2Up = { 2002U, true };

    for (Node* node : { &s1, &s2 }) {
        REQUIRE(node->mobility.groupAffiliation(SG, TALKER_PEER, 0x0007D1U, net.now));
        net.pump();
    }

    GroupVoiceFrame frame;
    frame.ingress = P25RoamingLink{ TALKER_PEER, false };
    frame.sgid = SG;
    frame.terminator = true;

    // a spurt whose terminator arrives: it crosses the transit FNE and reaches the home's sites and the other serving
    //  while each still carries the talk spurt, and the end of the talk spurt follows it on every link
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U));
    REQUIRE(voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8100U, s1.unit(0x7D1U)).route == GroupVoiceRoute::FORWARD);
    frame.streamId = 0x8100U;
    frame.talker = s1.unit(0x7D1U);
    GroupVoiceDecision servingDecision;
    REQUIRE(s1.calls.routeVoice(frame, net.now, servingDecision) == GroupVoiceRoute::FORWARD);
    net.pump();
    CHECK(servingDecision.afterFrame.size() == 1U);
    CHECK(count(s1, NET_SUBFUNC::ROAM_GRP_PTT_END, s1Up) == 0U);

    VoiceOut out = voice(net, transit, transitToS1, true, 0x8100U, SUID(), 0U, true);
    REQUIRE(out.route == GroupVoiceRoute::FORWARD);
    CHECK(out.hasHop(transitUp));
    GroupVoiceFrame atHome = frame;
    atHome.ingress = homeToTransit;
    atHome.ingressFne = true;
    atHome.talker = SUID();
    GroupVoiceDecision homeDecision;
    REQUIRE(home.calls.routeVoice(atHome, net.now, homeDecision) == GroupVoiceRoute::FORWARD);
    CHECK(homeDecision.deliverLocal);
    CHECK(homeDecision.afterFrame.size() == 1U);
    bool towardS2 = false;
    for (const GroupVoiceHop& hop : homeDecision.hops) {
        towardS2 = towardS2 || hop.link == homeToS2;
    }
    CHECK(towardS2);
    out = voice(net, s2, s2Up, true, 0x8100U, SUID(), 0U, true);
    CHECK(out.route == GroupVoiceRoute::FORWARD);
    runActions(homeDecision.afterFrame);

    runActions(servingDecision.afterFrame);
    net.pump();
    CHECK(count(s1, NET_SUBFUNC::ROAM_GRP_PTT_END, s1Up) == 1U);
    CHECK(count(transit, NET_SUBFUNC::ROAM_GRP_PTT_END, transitUp) == 1U);
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_END, homeToS2) == 1U);

    // the next spurt loses its terminator on the way: only the end of the talk spurt crosses the transit FNE, and it
    //  still ends the talk spurt at the group home and at the other serving
    voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8200U, s1.unit(0x7D1U));
    REQUIRE(voice(net, s1, P25RoamingLink{ TALKER_PEER, false }, false, 0x8200U, s1.unit(0x7D1U)).route == GroupVoiceRoute::FORWARD);
    frame.streamId = 0x8200U;
    GroupVoiceDecision lostDecision;
    REQUIRE(s1.calls.routeVoice(frame, net.now, lostDecision) == GroupVoiceRoute::FORWARD);
    runActions(lostDecision.afterFrame);
    net.pump();
    CHECK(count(home, NET_SUBFUNC::ROAM_GRP_PTT_END, homeToS2) == 2U);
    CHECK(voice(net, home, homeToTransit, true, 0x8200U, SUID()).route == GroupVoiceRoute::DROP);
    CHECK(voice(net, s2, s2Up, true, 0x8200U, SUID()).route == GroupVoiceRoute::DROP);
}

// ---------------------------------------------------------------------------
//  Confirmed group calls at the group home's own sites
// ---------------------------------------------------------------------------

namespace {
    /** @brief Host link of the group home's own site holding the group. */
    const P25RoamingLink HOME_HOST = { HOME_SITE, false };

    /**
     * @brief Raises the group home's own site host link and lists it as holding a member of SG.
     * @param star Star.
     */
    void homeSiteUp(Star& star)
    {
        hostUp(star.home, HOME_SITE);
        star.home.sites[SG.groupId] = { HOME_SITE };
    }
} // namespace

TEST_CASE("Confirmed group call: a grant request at the group home's own site is held, queued at its host, then granted",
    "[p25][fne][roaming][grpcall][confirmed][homesite]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    homeSiteUp(star);
    hostRf(star.net, star.s1, TALKER_PEER, false);

    const SUID talker = star.home.unit(0x0BB8U);
    REQUIRE(star.home.calls.homeGrantRequest(HOME_SITE, SG, talker, 0U, star.net.now));
    star.net.pump();

    // the group home originates the call confirmed; S1 answers without RF, so the site's host queues its unit
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
    CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s1Up).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, HOME_HOST) == 1U);
    const GroupCallMessage wait = last(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, HOME_HOST);
    CHECK(wait.sgid == SG);
    CHECK(wait.talker == talker);

    // hand-built: header (version 1, hop count 8), SGID $DEE00.$911.$0FA1 (this system's own group), talker
    //  $DEE00.$911.3000 (an own unit named by this system's identity)
    const std::vector<uint8_t> expected = { 0x01U, 0x08U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x0FU, 0xA1U,
        0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x0BU, 0xB8U };
    CHECK(sends(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, HOME_HOST)[0U] == expected);
    CHECK(star.home.requestGrants.empty());
    CHECK(star.home.denials.empty());
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START) == 0U);

    // the host repeating the request is held and queued again (BACA 7.9.1(3))
    REQUIRE(star.home.calls.homeGrantRequest(HOME_SITE, SG, talker, 0U, star.net.now));
    star.net.pump();
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT, HOME_HOST) == 2U);

    // S1's host gains a channel: the call starts and the held request is granted
    hostRf(star.net, star.s1, TALKER_PEER, true);
    star.net.clock(100U);
    REQUIRE(star.home.requestGrants.size() == 1U);
    CHECK(star.home.requestGrants[0U].peerId == HOME_SITE);
    CHECK(star.home.requestGrants[0U].talker == talker);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1) == 1U);
    const GroupCallMessage start = last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1);
    CHECK(start.talker == talker);

    // the talker's voice, under its host's own stream ID, reaches S1 under the talk spurt's stream ID
    VoiceOut out = voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker);
    CHECK(out.route == GroupVoiceRoute::FORWARD);
    REQUIRE(out.decision.hops.size() == 1U);
    CHECK(out.decision.hops[0U].link == star.homeToS1);
    CHECK(out.decision.hops[0U].streamId == start.streamId);
    CHECK(voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker).route == GroupVoiceRoute::FORWARD);

    // once the call started, a request is left to the caller (no re-check, BACA 6.6.1.3.1(4))
    hostRf(star.net, star.s1, TALKER_PEER, false);
    star.net.clock(100U);
    CHECK_FALSE(star.home.calls.homeGrantRequest(HOME_SITE, SG, star.home.unit(0x0BB9U), 0U, star.net.now));
}

TEST_CASE("Confirmed group call: a grant request at the group home's own site is left to the caller when nothing is confirmed or RF suffices",
    "[p25][fne][roaming][grpcall][confirmed][homesite]")
{
    SECTION("Unconfirmed_Group") {
        Star star(profileOf(), true);
        confirmedJoin(star, star.s1);
        homeSiteUp(star);
        CHECK_FALSE(star.home.calls.homeGrantRequest(HOME_SITE, SG, star.home.unit(0x0BB8U), 0U, star.net.now));
        CHECK(star.home.calls.homeCallCount() == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP) == 0U);
    }

    SECTION("No_Serving_Registered") {
        Star star(confirmedProfile(), true);
        homeSiteUp(star);
        CHECK_FALSE(star.home.calls.homeGrantRequest(HOME_SITE, SG, star.home.unit(0x0BB8U), 0U, star.net.now));
        CHECK(star.home.calls.homeCallCount() == 0U);
    }

    SECTION("RF_Sufficient_At_Once") {
        Star star(confirmedProfile(), true);
        confirmedJoin(star, star.s1);
        homeSiteUp(star);
        const SUID talker = star.home.unit(0x0BB8U);

        // the segment must answer first: the first request is held, the second finds the call started
        REQUIRE(star.home.calls.homeGrantRequest(HOME_SITE, SG, talker, 0U, star.net.now));
        star.net.pump();
        CHECK(star.home.requestGrants.size() == 1U);
        CHECK_FALSE(star.home.calls.homeGrantRequest(HOME_SITE, SG, talker, 0U, star.net.now));
    }
}

TEST_CASE("Confirmed group call: at Tgchstartconfirmed expiry a held own-site request is granted, or denied busy when another is preferred",
    "[p25][fne][roaming][grpcall][confirmed][homesite]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    homeSiteUp(star);
    hostRf(star.net, star.s1, LISTENER_PEER, false);
    const SUID talker = star.home.unit(0x0BB8U);
    REQUIRE(star.home.calls.homeGrantRequest(HOME_SITE, SG, talker, 0U, star.net.now));
    star.net.pump();

    SECTION("Alone_Granted") {
        advance(star.net, 1800U);
        CHECK(star.home.requestGrants.empty());
        advance(star.net, 300U);
        REQUIRE(star.home.requestGrants.size() == 1U);
        CHECK(star.home.requestGrants[0U].peerId == HOME_SITE);
        CHECK(star.home.denials.empty());
    }

    SECTION("Emergency_Preferred") {
        // a later emergency request on the call set up confirmed is held too, then preferred (BACA 7.9.1)
        s1Asks(star, ROAM_GRP_SVC_EMERGENCY);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
        advance(star.net, 2100U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        CHECK(star.home.requestGrants.empty());
        REQUIRE(star.home.denials.size() == 1U);
        CHECK(star.home.denials[0U].peerId == HOME_SITE);
        CHECK(star.home.denials[0U].talker == talker);
        CHECK(star.home.denials[0U].reason == GroupPttDeny::BUSY);
    }
}

TEST_CASE("Confirmed group call: the group home's own site with a member counts in the RF resources, one without does not",
    "[p25][fne][roaming][grpcall][confirmed][homesite]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    homeSiteUp(star);

    SECTION("Member_Site_Busy_Holds") {
        hostRf(star.net, star.home, HOME_SITE, false);
        s1Asks(star);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);

        // the site's host gains a channel: the next clock starts the call
        hostRf(star.net, star.home, HOME_SITE, true);
        star.net.clock(100U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        CHECK(star.s1.grants.size() == 1U);
    }

    SECTION("Site_Without_Members_Does_Not_Hold") {
        hostUp(star.home, HOME_SITE + 1U);
        hostRf(star.net, star.home, HOME_SITE + 1U, false);
        s1Asks(star);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    }
}

TEST_CASE("Confirmed group call: a serving reports RF available while every site holding a member has a channel",
    "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);

    // a third host of S1 with no member of SG is busy: it does not count
    hostUp(star.s1, 103U);
    hostRf(star.net, star.s1, 103U, false);
    s1Asks(star);
    CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
}

TEST_CASE("Confirmed group call: a talker at the group home's own site that starts by voice is held and its voice dropped until the call starts",
    "[p25][fne][roaming][grpcall][confirmed][homesite]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    homeSiteUp(star);
    hostRf(star.net, star.s1, TALKER_PEER, false);
    const SUID talker = star.home.unit(0x0BB8U);

    CHECK(voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker).route == GroupVoiceRoute::DROP);
    CHECK(voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker).route == GroupVoiceRoute::DROP);
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1).flags == ROAM_GRP_CALL_FLAG_CONFIRMED);

    // a site that granted on its own has no request to queue
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START) == 0U);

    SECTION("Started") {
        hostRf(star.net, star.s1, TALKER_PEER, true);
        star.net.clock(100U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START, star.homeToS1) == 1U);
        VoiceOut out = voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker);
        CHECK(out.route == GroupVoiceRoute::FORWARD);
        REQUIRE(out.decision.hops.size() == 1U);
        CHECK(out.decision.hops[0U].streamId == 0x7100U);
        CHECK(star.home.denials.empty());
    }

    SECTION("Ended_Before_Start") {
        voice(star.net, star.home, HOME_HOST, false, 0x7100U, talker, 0U, true);
        advance(star.net, 2500U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_START) == 0U);
        CHECK(star.home.denials.empty());
    }
}

TEST_CASE("Confirmed group call: a later request while the call is held is held as well, and the earlier one wins at the start",
    "[p25][fne][roaming][grpcall][confirmed]")
{
    Star star(confirmedProfile(), true);
    confirmedJoin(star, star.s1);
    confirmedJoin(star, star.s2);
    hostRf(star.net, star.s2, LISTENER_PEER, false);

    s1Asks(star);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    REQUIRE(star.s2.calls.grantRequest(TALKER_PEER, SG, star.s2.unit(0x7D3U), 0U, star.net.now));
    star.net.pump();
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS2) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);

    hostRf(star.net, star.s2, LISTENER_PEER, true);
    star.net.clock(100U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS2) == 1U);
    CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_PTT_DENY, star.homeToS2).reason == GroupPttDeny::BUSY);
    CHECK(star.s1.grants.size() == 1U);
}

TEST_CASE("Confirmed group call: an emergency talk spurt that starts the call is set up unconfirmed by either end",
    "[p25][fne][roaming][grpcall][confirmed][emergency]")
{
    SECTION("Serving_Elects_Unconfirmed") {
        Star star(confirmedProfile(), true);
        confirmedJoin(star, star.s1);
        confirmedJoin(star, star.s2);
        hostRf(star.net, star.s2, LISTENER_PEER, false);

        s1Asks(star, ROAM_GRP_SVC_EMERGENCY);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == ROAM_GRP_CALL_FLAG_RF_AVAILABLE);
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2).flags == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT) == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
        CHECK(star.s1.grants.size() == 1U);
    }

    SECTION("Older_Link_Keeps_Its_Bytes") {
        // a link without the confirmed procedures keeps the setup as before: the confirmed flag from the profile
        Star star(confirmedProfile(), false);
        star.join(star.s1);
        s1Asks(star, ROAM_GRP_SVC_EMERGENCY);
        CHECK(last(star.s1, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.s1Up).flags == (ROAM_GRP_CALL_FLAG_CONFIRMED | ROAM_GRP_CALL_FLAG_RF_AVAILABLE));
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
    }

    SECTION("Group_Home_Elects_Unconfirmed") {
        Star star(confirmedProfile(), true);
        confirmedJoin(star, star.s1);
        homeSiteUp(star);
        hostRf(star.net, star.s1, TALKER_PEER, false);

        CHECK_FALSE(star.home.calls.homeGrantRequest(HOME_SITE, SG, star.home.unit(0x0BB8U), ROAM_GRP_SVC_EMERGENCY, star.net.now));
        star.net.pump();
        CHECK(last(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS1).flags == 0U);
        CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_HOST_FLOOR_WAIT) == 0U);
        CHECK(star.home.denials.empty());
    }
}

TEST_CASE("Confirmed group call setup time keeps the BACA-B-2 range in the profile and expires after one tenth of a second at its minimum",
    "[p25][fne][roaming][grpcall][confirmed]")
{
    GroupServiceProfile profile = confirmedProfile(ROAM_GRP_CCSETUPT_INFINITE);
    CHECK(profile.valid());
    profile.ccSetupTime = 32768U;
    CHECK_FALSE(profile.valid());

    Star star(confirmedProfile(1U), true);
    confirmedJoin(star, star.s1);
    hostRf(star.net, star.s1, TALKER_PEER, false);
    s1Asks(star);
    REQUIRE(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_WAIT, star.homeToS1) == 1U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT) == 0U);
    advance(star.net, 200U);
    CHECK(count(star.home, NET_SUBFUNC::ROAM_GRP_PTT_GRANT, star.homeToS1) == 1U);
}

TEST_CASE("Serving FNE's segment idle timer is a configurable safety net under the group home's hang time", "[p25][fne][roaming][grpcall][idle]")
{
    // only S2's own timer runs from here on, as if its group home kept a longer group call hang time than DVM's
    Star star;
    star.join(star.s1);
    star.join(star.s2);
    const uint32_t stream = star.s1Talks();
    voice(star.net, star.s1, P25RoamingLink{ TALKER_PEER, false }, false, stream, star.s1.unit(0x7D1U), 0U, true);
    REQUIRE(star.s2.calls.servingSegmentCount() == 1U);
    const uint64_t start = star.net.now;

    SECTION("Default_Is_Forty_Seconds") {
        star.s2.calls.clock(start + ROAM_GRP_CALL_IDLE_TIMEOUT_MS - 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
        star.s2.calls.clock(start + ROAM_GRP_CALL_IDLE_TIMEOUT_MS);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);
    }

    SECTION("Longer_Value_Holds_The_Segment_Longer") {
        star.s2.calls.setIdleTimeout(120000U);
        star.s2.calls.clock(start + ROAM_GRP_CALL_IDLE_TIMEOUT_MS);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
        star.s2.calls.clock(start + 119999U);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
        star.s2.calls.clock(start + 120000U);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);
    }

    SECTION("Shorter_Value_Is_Raised_To_The_Default") {
        star.s2.calls.setIdleTimeout(5000U);
        star.s2.calls.clock(start + ROAM_GRP_CALL_IDLE_TIMEOUT_MS - 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
    }

    SECTION("Repeated_Setup_Of_The_Same_Segment_Keeps_It") {
        // a copy inside the answer hold time is a retransmission, answered from the transaction layer, and is not
        //  activity; the group home setting up the segment it holds again after that (DVM's re-invite) is handled and
        //  restarts the idle time
        const std::vector<std::vector<uint8_t>> setups = sends(star.home, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, star.homeToS2);
        REQUIRE_FALSE(setups.empty());
        const std::vector<uint8_t> again = setups.back();
        const uint64_t reinvite = start + ROAM_ANSWER_HOLD_MS + 1000U;
        star.s2.calls.process(star.s2Up, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, again.data(), (uint32_t)again.size(), start + 10000U);
        star.s2.calls.process(star.s2Up, NET_SUBFUNC::ROAM_GRP_CALL_SETUP, again.data(), (uint32_t)again.size(), reinvite);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
        CHECK(last(star.s2, NET_SUBFUNC::ROAM_GRP_CALL_RESULT, star.s2Up).result == GroupCallResult::SUCCESS);
        star.s2.calls.clock(reinvite + ROAM_GRP_CALL_IDLE_TIMEOUT_MS - 1U);
        CHECK(star.s2.calls.servingSegmentCount() == 1U);
        star.s2.calls.clock(reinvite + ROAM_GRP_CALL_IDLE_TIMEOUT_MS);
        CHECK(star.s2.calls.servingSegmentCount() == 0U);
    }
}
