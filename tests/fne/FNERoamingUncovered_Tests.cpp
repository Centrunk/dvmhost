// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 *  Copyright (C) 2026 David Andrzejewski
 *
 */

/*
 * FNE P25 roaming branches not reached by the other roaming tests: private call
 * routing off for call-controlled unit-to-unit voice, a repeated CALL_SETUP, and
 * a roamer whose home never accepted its registration (the host's
 * roamingAllowUnverified REG_FAIL case).
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/FNETestHooks.h"
#include "fne/HostFNE.h"
#include "fne/network/P25RoamingConfig.h"
#include "common/BitManipulation.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/network/roaming/P25RoamingCall.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief Roaming-capable site host of this system (DEE00.13B). */
    const uint32_t SITE_A = 1001U;
    /** @brief Second roaming-capable site host of this system. */
    const uint32_t SITE_B = 1002U;
    /** @brief Peer that receives repeated group voice. */
    const uint32_t LISTENER = 1003U;
    /** @brief Downstream FNE link to DEE00.911. */
    const uint32_t LINK_911 = 3001U;
    /** @brief Own unit of DEE00.13B. */
    const uint32_t OWN = 2001U;
    /** @brief Second own unit of DEE00.13B, roamed to DEE00.911. */
    const uint32_t OWN_2 = 2002U;
    /** @brief Unit ID of a unit of DEE00.911. */
    const uint32_t ROAMER = 0x00235BU;
    /** @brief Talkgroup used for group service. */
    const uint32_t TALKGROUP = 500U;

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Socket-free FNE harness for roaming tests (the traffic network is never opened).
     * @ingroup fne_network
     */
    class UncoveredFNEHarness {
    public:
        /**
         * @brief Initializes a new instance of the UncoveredFNEHarness class.
         */
        UncoveredFNEHarness() :
            configFile("fne-test.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, true, false),
            traffic(&host, "127.0.0.1", 62061U, 999999U, "test-password", "test-fne", false, false, false, false, true,
                true, true, true, true, 0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, "127.0.0.1", 62062U, 2U)
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, nullptr);
        }
        /**
         * @brief Finalizes a instance of the UncoveredFNEHarness class.
         */
        ~UncoveredFNEHarness()
        {
            FNETestHooks::clearPeerWriteCapture(traffic);
            FNETestHooks::clearPeers(traffic);
        }

        std::string configFile;                 //!< Configuration file name.
        HostFNE host;                           //!< FNE host.
        lookups::RadioIdLookup radios;          //!< Radio ID lookup.
        lookups::TalkgroupRulesLookup talkgroups; //!< Talkgroup rules lookup.
        lookups::PeerListLookup peers;          //!< Peer list lookup.
        network::TrafficNetwork traffic;        //!< Traffic network (never opened).
        network::MetadataNetwork metadata;      //!< Metadata network (never opened).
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
     * @brief Builds a P25 network LDU1 message (24 octet header, LDU1 DUID, frame length $B4).
     * @param srcId Source Unit ID.
     * @param dstId Destination ID.
     * @param netId Header WACN ID.
     * @param sysId Header System ID.
     * @param controlByte Header control octet.
     * @returns std::vector<uint8_t> Message bytes.
     */
    std::vector<uint8_t> ldu1(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId, uint8_t controlByte)
    {
        std::vector<uint8_t> message(204U, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[4U] = ((controlByte & NET_CTRL_U2U) != 0U) ? 0x03U : 0x00U;      // LCO, unit-to-unit or group voice
        SET_UINT24(srcId, message.data(), 5U);
        SET_UINT24(dstId, message.data(), 8U);
        SET_UINT16(sysId, message.data(), 11U);
        message[14U] = controlByte;
        SET_UINT24(netId, message.data(), 16U);
        message[22U] = 0x05U;
        message[23U] = 0xB4U;
        return message;
    }

    /**
     * @brief Builds a 24 octet GRANT_REQ payload for a group call (layout in BaseNetwork.h writeGrantReq).
     * @param srcId Source Unit ID.
     * @param dstId Talkgroup.
     * @param netId Source WACN ID (0 = own system).
     * @param sysId Source System ID (0 = own system).
     * @returns std::vector<uint8_t> Payload bytes.
     */
    std::vector<uint8_t> groupGrantRequest(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId)
    {
        std::vector<uint8_t> packet(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(netId, packet.data(), 4U);
        SET_UINT16(sysId, packet.data(), 7U);
        SET_UINT24(srcId, packet.data(), 11U);
        SET_UINT24(dstId, packet.data(), 15U);
        packet[19U] = 0x00U;                                                        // group
        packet[20U] = 2U;                                                           // DVM_STATE::STATE_P25
        packet[21U] = 0x04U;                                                        // service options
        return packet;
    }

    /**
     * @brief Keeps only the P25 protocol messages of a write capture.
     * @param writes Captured writes.
     * @returns std::vector<FNETestHooks::PeerWrite> P25 protocol writes.
     */
    std::vector<FNETestHooks::PeerWrite> p25Writes(const std::vector<FNETestHooks::PeerWrite>& writes)
    {
        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.data.size() >= 24U && ::memcmp(write.data.data(), "P25D", 4U) == 0) {
                out.push_back(write);
            }
        }

        return out;
    }

    /**
     * @brief Encodes and delivers a mobility message to the roaming service.
     * @param traffic Traffic network.
     * @param from Link the message arrives on.
     * @param msg Message.
     */
    void deliverMobility(network::TrafficNetwork& traffic, const P25RoamingLink& from, const RoamingMessage& msg)
    {
        uint8_t buffer[MSG_ROAM_MAX_LEN];
        const uint32_t length = P25Roaming::encode(msg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        traffic.roaming()->process(from, msg.subFunc, buffer, length, 0U);
    }

    /**
     * @brief Sets up site B and the FNE link to DEE00.911 for unit call control, with own unit 2 registered at home
     *  as served by DEE00.911.
     * @param harness Harness to set up.
     * @param privateCallRouting Value of privateCallRouting.enable on this FNE.
     */
    void setUpCallControl(UncoveredFNEHarness& harness, bool privateCallRouting)
    {
        P25RoamingConfig config = configFor(0xDEE00U, 0x13BU);
        UnitProfile profile;
        profile.unitCall = RoamUnitCall::BOTH;
        config.setUnitProfile(profile);
        harness.traffic.setP25RoamingConfig(config);
        FNETestHooks::configurePrivateCallRouting(harness.traffic, privateCallRouting, "flood", false, 0U);
        FNETestHooks::addPeer(harness.traffic, SITE_B, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, LINK_911, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_B, false, false, 0xDEE00U, 0x13BU, true);
        FNETestHooks::roamingLinkUp(harness.traffic, LINK_911, false, true, 0xDEE00U, 0x911U, true);
        FNETestHooks::registerP25Unit(harness.traffic, SITE_B, OWN);
        harness.radios.addEntry(OWN, true, "own unit");
        harness.radios.addEntry(OWN_2, true, "own unit 2");

        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x00000100U;
        reg.suid = SUID{ 0xDEE00U, 0x13BU, OWN_2 };
        reg.serving = RfssIdentity{ 0xDEE00U, 0x911U, 0x01U };
        deliverMobility(harness.traffic, P25RoamingLink{ LINK_911, false }, reg);
        P25RoamingService::HomeRecord rec;
        REQUIRE(harness.traffic.roaming()->homeRecord(reg.suid, rec));
    }

    /**
     * @brief Delivers a call control message and returns the roaming writes it caused.
     * @param harness Harness.
     * @param link Link the message arrives on.
     * @param msg Message.
     * @returns std::vector<FNETestHooks::PeerWrite> ROAMING function writes.
     */
    std::vector<FNETestHooks::PeerWrite> deliverCall(UncoveredFNEHarness& harness, const P25RoamingLink& link, const CallMessage& msg)
    {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        uint8_t bytes[MSG_ROAM_CALL_MAX_LEN];
        const uint32_t length = P25RoamingCall::encode(msg, bytes, sizeof(bytes));
        REQUIRE(length > 0U);
        harness.traffic.roamingCall()->process(link, msg.subFunc, bytes, length, 0U);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);

        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.function == NET_FUNC::ROAMING) {
                out.push_back(write);
            }
        }

        return out;
    }

    /**
     * @brief Processes a P25 frame and returns the P25 writes it caused.
     * @param harness Harness.
     * @param message P25 network message.
     * @param peerId Originating peer.
     * @param streamId Stream ID.
     * @returns std::vector<FNETestHooks::PeerWrite> P25 protocol writes.
     */
    std::vector<FNETestHooks::PeerWrite> deliverVoice(UncoveredFNEHarness& harness, const std::vector<uint8_t>& message, uint32_t peerId,
        uint32_t streamId)
    {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);
        return p25Writes(writes);
    }

    /**
     * @brief Sets up a call from own unit 1 at site B to own unit 2 served by DEE00.911 up to the confirmed state.
     * @param harness Harness set up by setUpCallControl().
     * @param[out] setup The CALL_SETUP site B sent.
     */
    void establishCall(UncoveredFNEHarness& harness, CallMessage& setup)
    {
        const P25RoamingLink siteB = { SITE_B, false };
        const P25RoamingLink link911 = { LINK_911, false };

        setup = CallMessage();
        setup.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
        setup.segmentId = 0x00000051U;
        setup.callId = 0xCA110001U;
        setup.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        setup.calling = SUID{ 0xDEE00U, 0x13BU, OWN };
        setup.called = SUID{ 0xDEE00U, 0x13BU, OWN_2 };
        setup.targetRole = CallRole::CALLING_SERVING;

        // the setup messages do not look at privateCallRouting
        std::vector<FNETestHooks::PeerWrite> out = deliverCall(harness, siteB, setup);
        REQUIRE(out.size() == 1U);
        REQUIRE(out[0U].peerId == LINK_911);
        REQUIRE(out[0U].subFunction == NET_SUBFUNC::ROAM_CALL_SETUP);
        CallMessage toServing;
        REQUIRE(P25RoamingCall::decode(NET_SUBFUNC::ROAM_CALL_SETUP, out[0U].data.data(), (uint32_t)out[0U].data.size(),
            toServing) == RoamDecode::OK);

        CallMessage result = toServing;
        result.subFunc = NET_SUBFUNC::ROAM_CALL_RESULT;
        result.result = CallResult::SUCCESS;
        result.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        result.initialTx = CallInitialTx::CALLING;
        out = deliverCall(harness, link911, result);
        REQUIRE(out.size() == 1U);
        REQUIRE(out[0U].peerId == SITE_B);

        CallMessage confirm = setup;
        confirm.subFunc = NET_SUBFUNC::ROAM_CALL_CONFIRM;
        confirm.flags = ROAM_CALL_FLAG_RF_AVAILABLE;
        out = deliverCall(harness, siteB, confirm);
        REQUIRE(out.size() == 1U);
        REQUIRE(harness.traffic.roamingCall()->connectedCount() == 1U);
    }
} // namespace

TEST_CASE("FNE with privateCallRouting off sets up a roaming unit-to-unit call but withholds its voice from sites and downstream FNEs", "[p25][fne][roaming][u2u][call][uncovered]")
{
    // docs/P25 Roaming Registration.md, unit-to-unit call control, host behaviour: call-controlled voice is
    //  written toward a site host or a downstream FNE only with privateCallRouting.enable true; the call setup
    //  messages do not check it
    UncoveredFNEHarness harness;
    setUpCallControl(harness, false);
    CallMessage setup;
    establishCall(harness, setup);

    // calling unit's voice toward the downstream FNE link of the called serving system: withheld
    CHECK(deliverVoice(harness, ldu1(OWN, OWN_2, 0U, 0U, NET_CTRL_U2U), SITE_B, 0x3001U).empty());

    // called unit's voice back toward the calling site host: withheld
    CHECK(deliverVoice(harness, ldu1(OWN_2, OWN, 0xDEE00U, 0x13BU, NET_CTRL_U2U | NET_CTRL_SRC_SUID), LINK_911, 0x3002U).empty());

    // the call record is untouched by the withheld voice
    CHECK(harness.traffic.roamingCall()->connectedCount() == 1U);

    // the same frames are carried once private call routing is on, so the withholding is the setting's alone
    FNETestHooks::configurePrivateCallRouting(harness.traffic, true, "flood", false, 0U);
    std::vector<FNETestHooks::PeerWrite> frames = deliverVoice(harness, ldu1(OWN, OWN_2, 0U, 0U, NET_CTRL_U2U), SITE_B, 0x3003U);
    REQUIRE(frames.size() == 1U);
    CHECK(frames[0U].peerId == LINK_911);
    frames = deliverVoice(harness, ldu1(OWN_2, OWN, 0xDEE00U, 0x13BU, NET_CTRL_U2U | NET_CTRL_SRC_SUID), LINK_911, 0x3004U);
    REQUIRE(frames.size() == 1U);
    CHECK(frames[0U].peerId == SITE_B);
}

TEST_CASE("FNE forwards a repeated CALL_SETUP on an open segment unchanged and keeps one call record", "[p25][fne][roaming][u2u][call][uncovered]")
{
    UncoveredFNEHarness harness;
    setUpCallControl(harness, true);
    const P25RoamingLink siteB = { SITE_B, false };

    CallMessage setup;
    setup.subFunc = NET_SUBFUNC::ROAM_CALL_SETUP;
    setup.segmentId = 0x00000051U;
    setup.callId = 0xCA110001U;
    setup.origin = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
    setup.calling = SUID{ 0xDEE00U, 0x13BU, OWN };
    setup.called = SUID{ 0xDEE00U, 0x13BU, OWN_2 };
    setup.targetRole = CallRole::CALLING_SERVING;

    std::vector<FNETestHooks::PeerWrite> out = deliverCall(harness, siteB, setup);
    REQUIRE(out.size() == 1U);
    CHECK(out[0U].peerId == LINK_911);
    CHECK(harness.traffic.roamingCall()->callCount() == 1U);

    // the same setup again (a host retransmission on the same segment) before any answer goes on along the same route
    //  unchanged, and no record is added
    const std::vector<uint8_t> first = out[0U].data;
    out = deliverCall(harness, siteB, setup);
    REQUIRE(out.size() == 1U);
    CHECK(out[0U].peerId == LINK_911);
    CHECK(out[0U].data == first);
    CHECK(harness.traffic.roamingCall()->callCount() == 1U);

    // a cancel from the calling site releases that one record toward the called serving system
    CallMessage cancel = setup;
    cancel.subFunc = NET_SUBFUNC::ROAM_CALL_RELEASE;
    cancel.direction = CallReleaseDir::TOWARD_CALLED;
    cancel.reason = CallReleaseReason::CANCEL;
    out = deliverCall(harness, siteB, cancel);
    REQUIRE(out.size() == 2U);
    CHECK(out[0U].peerId == siteB.peerId);
    CHECK(out[0U].subFunction == NET_SUBFUNC::ROAM_CALL_RELEASE_ACK);
    CHECK(out[1U].peerId == LINK_911);
    CHECK(out[1U].subFunction == NET_SUBFUNC::ROAM_CALL_RELEASE);
    CHECK(harness.traffic.roamingCall()->callCount() == 0U);
}

TEST_CASE("FNE gives a roamer whose home did not accept its registration no grant and repeats none of its voice", "[p25][fne][roaming][grant][admission][uncovered]")
{
    // docs/P25 Roaming Registration.md, roamingAllowUnverified: the host admits the SU with REG_FAIL when the home
    //  cannot be reached; the FNE holds no registration for it, so it grants no channel and carries none of its voice
    const SUID roamer = { 0xDEE00U, 0x911U, ROAMER };

    // homeAnswer: false = the home never answers (timeout at the host), true = the home answers with result
    auto run = [&](bool homeAnswer, uint8_t result, bool& granted, bool& repeated) {
        UncoveredFNEHarness harness;
        harness.traffic.setP25RoamingConfig(configFor(0xDEE00U, 0x13BU));
        FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, LISTENER, network::NET_STAT_RUNNING, true).p25HomeIdentity(true);
        FNETestHooks::addPeer(harness.traffic, LINK_911, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, 0xDEE00U, 0x13BU);
        FNETestHooks::roamingLinkUp(harness.traffic, LINK_911, false, true, 0xDEE00U, 0x911U);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);

        // the site relays the serving registration toward the home
        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x7001U;
        reg.suid = roamer;
        reg.serving = RfssIdentity{ 0xDEE00U, 0x13BU, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;
        deliverMobility(harness.traffic, P25RoamingLink{ SITE_A, false }, reg);

        if (homeAnswer) {
            RoamingMessage answer;
            answer.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
            answer.txnId = 0x7001U;
            answer.suid = roamer;
            answer.result = result;
            answer.expires = ROAM_DEFAULT_EXPIRES;
            answer.access = RoamAccess::FULL;
            deliverMobility(harness.traffic, P25RoamingLink{ LINK_911, false }, answer);
        }

        FNETestHooks::dispatchTraffic(harness.traffic, NET_FUNC::GRANT_REQ, NET_SUBFUNC::NOP, SITE_A,
            groupGrantRequest(ROAMER, TALKGROUP, roamer.netId, roamer.sysId));
        granted = FNETestHooks::isGranted(harness.traffic, TALKGROUP);

        std::vector<FNETestHooks::PeerWrite> frames = deliverVoice(harness, ldu1(ROAMER, TALKGROUP, roamer.netId, roamer.sysId,
            NET_CTRL_SRC_SUID), SITE_A, 0x1001U);
        repeated = std::any_of(frames.begin(), frames.end(), [](const FNETestHooks::PeerWrite& write) {
            return write.peerId == LISTENER && write.data[22U] == 0x05U;
        });
    };

    bool granted = true;
    bool repeated = true;

    SECTION("Home_Never_Answers") {
        run(false, RoamResult::SUCCESS, granted, repeated);
        CHECK_FALSE(granted);
        CHECK_FALSE(repeated);
    }

    SECTION("Home_Refuses") {
        run(true, RoamResult::MME_SU_UNKNOWN, granted, repeated);
        CHECK_FALSE(granted);
        CHECK_FALSE(repeated);
    }

    SECTION("Home_Accepts_Control") {
        // the same steps with an accepting home grant and repeat, so the refusals above are the registration's alone
        run(true, RoamResult::SUCCESS, granted, repeated);
        CHECK(granted);
        CHECK(repeated);
    }
}
