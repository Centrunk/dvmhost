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
 * FNE delivery of P25 group voice with a roaming talker to bridge and patch
 * applications. Every dvmbridge and dvmpatch build logs in with a software
 * identifier starting BRIDGE_R or PATCH_R and never declares p25HomeIdentity;
 * such a peer receives group voice of a talker named by home identity with the
 * talker renamed to the FNE address (WUID_FNE), the control flag cleared and
 * the header WACN ID and System ID set to this system's. An older host still
 * receives nothing for such a call; a host that declared p25HomeIdentity still
 * receives the flagged frames unchanged.
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/FNETestHooks.h"
#include "fne/HostFNE.h"
#include "fne/network/P25RoamingConfig.h"
#include "common/BitManipulation.h"
#include "common/edac/RS634717.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/Network.h"
#include "common/network/roaming/P25Roaming.h"
#include "common/p25/P25Defines.h"
#include "common/p25/data/LowSpeedData.h"
#include "common/p25/dfsi/DFSIDefines.h"
#include "common/p25/lc/LC.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

using namespace network;
using namespace network::roaming;
using namespace p25::defines;

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief WACN ID of this system and of the roamer's home system. */
    const uint32_t WACN = 0xDEE00U;
    /** @brief System ID of this system. */
    const uint32_t OWN_SYS = 0x13BU;
    /** @brief System ID of the roamer's home system. */
    const uint32_t HOME_SYS = 0x911U;

    /** @brief Roaming-capable site host of this system the roamer is registered at. */
    const uint32_t SITE_A = 1001U;
    /** @brief Current host that declared p25HomeIdentity. */
    const uint32_t LISTENER = 1003U;
    /** @brief Host built without P25 roaming. */
    const uint32_t OLD_HOST = 1004U;
    /** @brief dvmbridge peer. */
    const uint32_t BRIDGE = 1005U;
    /** @brief dvmpatch peer. */
    const uint32_t PATCH = 1006U;
    /** @brief Downstream FNE link to DEE00.911, roaming negotiated. */
    const uint32_t LINK_911 = 3001U;

    /** @brief Unit ID of a unit of DEE00.911. */
    const uint32_t ROAMER = 0x00235BU;
    /** @brief Own unit of DEE00.13B. */
    const uint32_t OWN = 2001U;
    /** @brief Talkgroup of this system. */
    const uint32_t TALKGROUP = 500U;
    /** @brief Talkgroup of this system the bridge is excluded from. */
    const uint32_t EXCLUDED_TG = 600U;
    /** @brief Group ID of a group homed in DEE00.911. */
    const uint32_t HOME_GROUP = 0x01F4U;

    /** @brief RPTC configuration a dvmbridge build sends (src/bridge/network/PeerNetwork.cpp writeConfig()). */
    const char* const BRIDGE_CONFIG = "{\"identity\": \"BRIDGE1\", \"rxFrequency\": 0, \"txFrequency\": 0, "
        "\"info\": {\"latitude\": 0.0, \"longitude\": 0.0, \"height\": 0, \"location\": \"\"}, "
        "\"channel\": {\"txPower\": 0, \"txOffsetMhz\": 0.0, \"chBandwidthKhz\": 0.0, \"channelId\": 0, \"channelNo\": 0}, "
        "\"rcon\": {\"password\": \"\", \"port\": 0}, \"peerClass\": 2, \"software\": \"BRIDGE_R04H30\"}";
    /** @brief RPTC configuration a dvmpatch build sends (src/patch/network/PeerNetwork.cpp writeConfig()). */
    const char* const PATCH_CONFIG = "{\"identity\": \"PATCH1\", \"rxFrequency\": 0, \"txFrequency\": 0, "
        "\"info\": {\"latitude\": 0.0, \"longitude\": 0.0, \"height\": 0, \"location\": \"\"}, "
        "\"channel\": {\"txPower\": 0, \"txOffsetMhz\": 0.0, \"chBandwidthKhz\": 0.0, \"channelId\": 0, \"channelNo\": 0}, "
        "\"rcon\": {\"password\": \"\", \"port\": 0}, \"peerClass\": 2, \"software\": \"PATCH_R06A02\"}";
    /** @brief RPTC configuration a host built without P25 roaming sends. */
    const char* const OLD_HOST_CONFIG = "{\"identity\": \"OLDHOST\", \"rxFrequency\": 0, \"txFrequency\": 0, "
        "\"rcon\": {\"password\": \"\", \"port\": 0}, \"peerClass\": 2, \"conventionalPeer\": false, \"software\": \"DVM_R06A00\"}";
    /** @brief RPTC configuration a current host without its own roaming offer sends. */
    const char* const LISTENER_CONFIG = "{\"identity\": \"LISTEN\", \"rxFrequency\": 0, \"txFrequency\": 0, "
        "\"rcon\": {\"password\": \"\", \"port\": 0}, \"peerClass\": 2, \"conventionalPeer\": false, \"software\": \"DVM_R06A02\", "
        "\"p25HomeIdentity\": true}";

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Socket-free FNE harness for the bridge and patch tests (the traffic network is never opened).
     * @ingroup fne_network
     */
    class BridgeFNEHarness {
    public:
        /**
         * @brief Initializes a new instance of the BridgeFNEHarness class.
         */
        BridgeFNEHarness() :
            configFile("fne-test.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, true, false),
            traffic(&host, "127.0.0.1", 62071U, 999999U, "test-password", "test-fne", false, false, false, false, true,
                true, true, true, true, 0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, "127.0.0.1", 62072U, 2U)
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, nullptr);
        }
        /**
         * @brief Finalizes a instance of the BridgeFNEHarness class.
         */
        ~BridgeFNEHarness()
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
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Exposes the protected P25 network message encoders of the host network, so a frame is built exactly as
     *  a host writes it.
     * @ingroup fne_network
     */
    class HostFrameEncoder : public network::Network {
    public:
        /**
         * @brief Initializes a new instance of the HostFrameEncoder class (never opened).
         */
        HostFrameEncoder() : network::Network("127.0.0.1", 1U, 0U, 1U, "test", true, false, true, true, true, true,
            true, true, false, false, false, false, false)
        {
            /* stub */
        }

        /**
         * @brief Encodes a P25 LDU1 network message.
         * @param lc Link control.
         * @param[in] data LDU air interface bytes.
         * @param controlByte Header control octet.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> ldu1(const p25::lc::LC& lc, const uint8_t* data, uint8_t controlByte)
        {
            p25::data::LowSpeedData lsd;
            uint32_t len = 0U;
            UInt8Array message = createP25_LDU1Message(len, lc, lsd, data, FrameType::HDU_VALID, controlByte);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }

        /**
         * @brief Encodes a P25 LDU2 network message.
         * @param lc Link control.
         * @param[in] data LDU air interface bytes.
         * @param controlByte Header control octet.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> ldu2(const p25::lc::LC& lc, const uint8_t* data, uint8_t controlByte)
        {
            p25::data::LowSpeedData lsd;
            uint32_t len = 0U;
            UInt8Array message = createP25_LDU2Message(len, lc, lsd, data, controlByte);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }

        /**
         * @brief Encodes a P25 TDU network message.
         * @param lc Link control.
         * @param controlByte Header control octet.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> tdu(const p25::lc::LC& lc, uint8_t controlByte)
        {
            p25::data::LowSpeedData lsd;
            uint32_t len = 0U;
            UInt8Array message = createP25_TDUMessage(len, lc, lsd, controlByte);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief The three frames of one talk spurt.
     * @ingroup fne_network
     */
    struct TalkSpurt {
        std::vector<uint8_t> ldu1;              //!< LDU1 network message.
        std::vector<uint8_t> ldu2;              //!< LDU2 network message.
        std::vector<uint8_t> tdu;               //!< TDU network message.
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Reads a big-endian 24-bit field of a message.
     * @param message Message bytes.
     * @param offset Field offset in octets.
     * @returns uint32_t Field value.
     */
    uint32_t field24(const std::vector<uint8_t>& message, uint32_t offset)
    {
        REQUIRE(message.size() >= offset + 3U);
        const uint32_t value = GET_UINT24(message, offset);
        return value;
    }

    /**
     * @brief Reads a big-endian 16-bit field of a message.
     * @param message Message bytes.
     * @param offset Field offset in octets.
     * @returns uint32_t Field value.
     */
    uint32_t field16(const std::vector<uint8_t>& message, uint32_t offset)
    {
        REQUIRE(message.size() >= offset + 2U);
        const uint32_t value = GET_UINT16(message, offset);
        return value;
    }

    /**
     * @brief Builds an enabled roaming configuration for DEE00.13B.
     * @returns P25RoamingConfig Enabled configuration with the default expires.
     */
    P25RoamingConfig ownConfig()
    {
        P25RoamingConfig config;
        REQUIRE(config.set(WACN, OWN_SYS, ROAM_DEFAULT_EXPIRES));
        return config;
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
     * @brief Logs a peer in through the RPTC handler with the given configuration.
     * @param harness Harness.
     * @param peerId Peer ID.
     * @param json Configuration JSON text.
     * @returns network::FNEPeerConnection& The logged-in peer.
     */
    network::FNEPeerConnection& login(BridgeFNEHarness& harness, uint32_t peerId, const std::string& json)
    {
        network::FNEPeerConnection& peer = FNETestHooks::addPeer(harness.traffic, peerId, network::NET_STAT_WAITING_CONFIG);
        FNETestHooks::dispatchTraffic(harness.traffic, NET_FUNC::RPTC, NET_SUBFUNC::NOP, peerId, rptcPacket(json));
        REQUIRE(FNETestHooks::peerState(harness.traffic, peerId) == network::NET_STAT_RUNNING);
        return peer;
    }

    /**
     * @brief Builds an LDU-sized air interface pattern.
     * @param seed Pattern seed.
     * @returns std::vector<uint8_t> LDU sized pattern.
     */
    std::vector<uint8_t> airPattern(uint8_t seed)
    {
        std::vector<uint8_t> data(P25_LDU_FRAME_LENGTH_BYTES);
        for (size_t i = 0U; i < data.size(); i++) {
            data[i] = (uint8_t)(i * 7U + seed);
        }

        return data;
    }

    /**
     * @brief Builds group voice link control.
     * @param srcId Source address.
     * @param dstId Talkgroup.
     * @param netId Source home WACN ID (used only when the source is flagged).
     * @param sysId Source home System ID (used only when the source is flagged).
     * @returns p25::lc::LC Link control.
     */
    p25::lc::LC groupLC(uint32_t srcId, uint32_t dstId, uint32_t netId, uint32_t sysId)
    {
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setSrcId(srcId);
        lc.setDstId(dstId);
        lc.setNetId(netId);
        lc.setSysId(sysId);
        return lc;
    }

    /**
     * @brief Builds a talk spurt as a host writes it.
     * @param encoder Encoder.
     * @param lc Link control.
     * @param controlByte Header control octet.
     * @returns TalkSpurt LDU1, LDU2 and TDU.
     */
    TalkSpurt talkSpurt(HostFrameEncoder& encoder, const p25::lc::LC& lc, uint8_t controlByte)
    {
        const std::vector<uint8_t> air1 = airPattern(0x11U);
        const std::vector<uint8_t> air2 = airPattern(0x22U);

        TalkSpurt spurt;
        spurt.ldu1 = encoder.ldu1(lc, air1.data(), controlByte);
        spurt.ldu2 = encoder.ldu2(lc, air2.data(), controlByte);
        spurt.tdu = encoder.tdu(lc, controlByte);
        return spurt;
    }

    /**
     * @brief Builds the roamer's talk spurt on a talkgroup as its site host writes it (source flagged with its home).
     * @param encoder Encoder.
     * @param dstId Talkgroup.
     * @returns TalkSpurt LDU1, LDU2 and TDU.
     */
    TalkSpurt roamerSpurt(HostFrameEncoder& encoder, uint32_t dstId)
    {
        return talkSpurt(encoder, groupLC(ROAMER, dstId, WACN, HOME_SYS), NET_CTRL_SRC_SUID);
    }

    /**
     * @brief Builds the local form a bridge or patch application is expected to receive: the talk spurt a host of this
     *  system would write for the FNE address as talker, with this system's WACN ID and System ID in the header.
     * @param encoder Encoder.
     * @param dstId Talkgroup.
     * @returns TalkSpurt LDU1, LDU2 and TDU.
     */
    TalkSpurt localSpurt(HostFrameEncoder& encoder, uint32_t dstId)
    {
        TalkSpurt spurt = talkSpurt(encoder, groupLC(WUID_FNE, dstId, 0U, 0U), 0x00U);
        for (std::vector<uint8_t>* frame : { &spurt.ldu1, &spurt.ldu2, &spurt.tdu }) {
            SET_UINT16(OWN_SYS, frame->data(), 11U);
            SET_UINT24(WACN, frame->data(), 16U);
        }

        return spurt;
    }

    /**
     * @brief Delivers a Serving Registration of the roamer from site A and the home's acceptance, so the FNE holds the
     *  served-roamer record its voice needs.
     * @param harness Harness.
     */
    void registerRoamer(BridgeFNEHarness& harness)
    {
        const SUID roamer = { WACN, HOME_SYS, ROAMER };

        RoamingMessage reg;
        reg.subFunc = NET_SUBFUNC::ROAM_SERVING_REG;
        reg.txnId = 0x7001U;
        reg.suid = roamer;
        reg.serving = RfssIdentity{ WACN, OWN_SYS, 0x01U };
        reg.presence = RoamPresence::CONFIRMED;

        uint8_t buffer[MSG_ROAM_MAX_LEN];
        uint32_t length = P25Roaming::encode(reg, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        harness.traffic.roaming()->process(P25RoamingLink{ SITE_A, false }, reg.subFunc, buffer, length, 0U);

        RoamingMessage answer;
        answer.subFunc = NET_SUBFUNC::ROAM_SERVING_REG_RSP;
        answer.txnId = 0x7001U;
        answer.suid = roamer;
        answer.result = RoamResult::SUCCESS;
        answer.expires = ROAM_DEFAULT_EXPIRES;
        answer.access = RoamAccess::FULL;
        length = P25Roaming::encode(answer, buffer, sizeof(buffer));
        REQUIRE(length > 0U);
        harness.traffic.roaming()->process(P25RoamingLink{ LINK_911, false }, answer.subFunc, buffer, length, 0U);
    }

    /**
     * @brief Sets up this system (DEE00.13B) with the roamer registered at site A, the FNE link to its home, the bridge,
     *  the patch, an older host and a home identity host logged in through the RPTC handler, and talkgroup 500.
     * @param harness Harness to set up.
     */
    void setUp(BridgeFNEHarness& harness)
    {
        harness.traffic.setP25RoamingConfig(ownConfig());
        FNETestHooks::addPeer(harness.traffic, SITE_A, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::addPeer(harness.traffic, LINK_911, network::NET_STAT_RUNNING, true).p25RoamingCapable(true);
        FNETestHooks::roamingLinkUp(harness.traffic, SITE_A, false, false, WACN, OWN_SYS);
        FNETestHooks::roamingLinkUp(harness.traffic, LINK_911, false, true, WACN, HOME_SYS);
        harness.talkgroups.addEntry(TALKGROUP, 0U, true);
        harness.radios.addEntry(OWN, true, "own unit");
        harness.radios.addEntry(WUID_FNE, true, "bridge default source");

        REQUIRE(login(harness, BRIDGE, BRIDGE_CONFIG).p25LocalForm());
        REQUIRE(login(harness, PATCH, PATCH_CONFIG).p25LocalForm());
        REQUIRE_FALSE(login(harness, OLD_HOST, OLD_HOST_CONFIG).p25LocalForm());
        REQUIRE_FALSE(login(harness, LISTENER, LISTENER_CONFIG).p25LocalForm());

        registerRoamer(harness);
    }

    /**
     * @brief Builds a 24 octet GRANT_REQ payload for a group call of the roamer (layout in BaseNetwork.h writeGrantReq).
     * @param dstId Talkgroup.
     * @returns std::vector<uint8_t> Payload bytes.
     */
    std::vector<uint8_t> roamerGrantRequest(uint32_t dstId)
    {
        std::vector<uint8_t> packet(ROAM_GRANT_REQ_LEN, 0x00U);
        SET_UINT24(WACN, packet.data(), 4U);
        SET_UINT16(HOME_SYS, packet.data(), 7U);
        SET_UINT24(ROAMER, packet.data(), 11U);
        SET_UINT24(dstId, packet.data(), 15U);
        packet[19U] = 0x00U;                                                        // group
        packet[20U] = 2U;                                                           // DVM_STATE::STATE_P25
        packet[21U] = 0x04U;                                                        // service options
        return packet;
    }

    /**
     * @brief Processes a P25 frame and returns the P25 protocol writes it caused.
     * @param harness Harness.
     * @param message P25 network message.
     * @param peerId Originating peer.
     * @param streamId Stream ID.
     * @returns std::vector<FNETestHooks::PeerWrite> P25 protocol writes.
     */
    std::vector<FNETestHooks::PeerWrite> deliver(BridgeFNEHarness& harness, const std::vector<uint8_t>& message, uint32_t peerId,
        uint32_t streamId)
    {
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(harness.traffic, writes);
        FNETestHooks::processP25Frame(harness.traffic, message, peerId, streamId);
        FNETestHooks::clearPeerWriteCapture(harness.traffic);

        std::vector<FNETestHooks::PeerWrite> out;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.function == NET_FUNC::PROTOCOL && write.data.size() >= 24U && ::memcmp(write.data.data(), "P25D", 4U) == 0) {
                out.push_back(write);
            }
        }

        return out;
    }

    /**
     * @brief Finds the frames written to one peer.
     * @param writes Captured writes.
     * @param peerId Peer ID.
     * @returns std::vector<std::vector<uint8_t>> Frames written to the peer.
     */
    std::vector<std::vector<uint8_t>> framesTo(const std::vector<FNETestHooks::PeerWrite>& writes, uint32_t peerId)
    {
        std::vector<std::vector<uint8_t>> frames;
        for (const FNETestHooks::PeerWrite& write : writes) {
            if (write.peerId == peerId) {
                frames.push_back(write.data);
            }
        }

        return frames;
    }

    /**
     * @brief Reads the link control of an LDU1 network message's voice frames 3 - 8 and checks it with RS (24,12,13).
     * @param message LDU1 network message.
     * @param[out] errs Symbol errors the decoder corrected (-1 when uncorrectable).
     * @param[out] srcId Source address of the decoded link control.
     * @returns bool True if the link control decoded.
     */
    bool decodeLDU1LinkControl(const std::vector<uint8_t>& message, int8_t& errs, uint32_t& srcId)
    {
        using namespace p25::dfsi::defines;
        const uint32_t vc3 = 24U + DFSI_LDU1_VOICE1_FRAME_LENGTH_BYTES + DFSI_LDU1_VOICE2_FRAME_LENGTH_BYTES;
        REQUIRE(message.size() >= vc3 + 6U * DFSI_LDU1_VOICE3_FRAME_LENGTH_BYTES);

        uint8_t rs[P25_LDU_LC_FEC_LENGTH_BYTES];
        for (uint32_t n = 0U; n < 6U; n++) {
            ::memcpy(rs + n * 3U, message.data() + vc3 + n * DFSI_LDU1_VOICE3_FRAME_LENGTH_BYTES + 1U, 3U);
        }

        edac::RS634717 fec;
        errs = 0;
        const bool ok = fec.decode241213(rs, &errs);
        srcId = GET_UINT24(rs, 6U);
        return ok;
    }
} // namespace

TEST_CASE("FNE recognises a bridge or patch application at login by its software identifier only", "[p25][fne][roaming][bridge][login]")
{
    BridgeFNEHarness harness;
    harness.traffic.setP25RoamingConfig(ownConfig());

    // every dvmbridge and dvmpatch build, older or current: software BRIDGE_R / PATCH_R, no p25HomeIdentity
    CHECK(login(harness, 2001U, BRIDGE_CONFIG).p25LocalForm());
    CHECK(login(harness, 2002U, PATCH_CONFIG).p25LocalForm());
    std::string current = BRIDGE_CONFIG;
    current.replace(current.find("BRIDGE_R04H30"), 13U, "BRIDGE_R06A02");
    CHECK(login(harness, 2003U, current).p25LocalForm());

    // a host, older or current, is never one
    CHECK_FALSE(login(harness, 2004U, OLD_HOST_CONFIG).p25LocalForm());
    CHECK_FALSE(login(harness, 2005U, LISTENER_CONFIG).p25LocalForm());

    // a bridge that declares p25HomeIdentity reads the flags itself and keeps the flagged form
    std::string declaring = BRIDGE_CONFIG;
    declaring.replace(declaring.rfind('}'), 1U, ", \"p25HomeIdentity\": true}");
    network::FNEPeerConnection& declared = login(harness, 2006U, declaring);
    CHECK_FALSE(declared.p25LocalForm());
    CHECK(declared.p25HomeIdentity());

    // the identifier alone does not make a SysView, console or FNE peer one
    std::string sysView = BRIDGE_CONFIG;
    sysView.replace(sysView.find("\"peerClass\": 2"), 14U, "\"peerClass\": 3");
    CHECK_FALSE(login(harness, 2007U, sysView).p25LocalForm());

    // the flag follows the latest login of a peer ID
    CHECK(login(harness, 2008U, PATCH_CONFIG).p25LocalForm());
    CHECK_FALSE(login(harness, 2008U, OLD_HOST_CONFIG).p25LocalForm());
}

TEST_CASE("FNE gives a bridge and a patch a roamer's group voice on an own talkgroup in local form, a home identity host the flagged form and an older host nothing", "[p25][fne][roaming][bridge]")
{
    BridgeFNEHarness harness;
    setUp(harness);
    HostFrameEncoder encoder;

    FNETestHooks::dispatchTraffic(harness.traffic, NET_FUNC::GRANT_REQ, NET_SUBFUNC::NOP, SITE_A, roamerGrantRequest(TALKGROUP));
    REQUIRE(FNETestHooks::isGranted(harness.traffic, TALKGROUP));

    const TalkSpurt flagged = roamerSpurt(encoder, TALKGROUP);
    const TalkSpurt local = localSpurt(encoder, TALKGROUP);

    // the input is what a roaming site writes: source flagged, home WACN ID and System ID, home Unit ID
    REQUIRE(flagged.ldu1[14U] == NET_CTRL_SRC_SUID);
    REQUIRE(field24(flagged.ldu1, 5U) == ROAMER);
    REQUIRE(field16(flagged.ldu1, 11U) == HOME_SYS);

    const std::vector<FNETestHooks::PeerWrite> ldu1 = deliver(harness, flagged.ldu1, SITE_A, 0x5001U);
    const std::vector<FNETestHooks::PeerWrite> ldu2 = deliver(harness, flagged.ldu2, SITE_A, 0x5001U);
    const std::vector<FNETestHooks::PeerWrite> tdu = deliver(harness, flagged.tdu, SITE_A, 0x5001U);

    SECTION("Bridge_And_Patch_Local_Form") {
        for (uint32_t peerId : { BRIDGE, PATCH }) {
            CAPTURE(peerId);
            const std::vector<std::vector<uint8_t>> l1 = framesTo(ldu1, peerId);
            const std::vector<std::vector<uint8_t>> l2 = framesTo(ldu2, peerId);
            const std::vector<std::vector<uint8_t>> t = framesTo(tdu, peerId);
            REQUIRE(l1.size() == 1U);
            REQUIRE(l2.size() == 1U);
            REQUIRE(t.size() == 1U);

            // every byte is what a host of this system writes for the FNE address as talker on the talkgroup
            CHECK(l1[0U] == local.ldu1);
            CHECK(l2[0U] == local.ldu2);
            CHECK(t[0U] == local.tdu);
        }

        // the header octets spelled out: source $FFFFFC, talkgroup 500, System ID $13B, flags clear, WACN ID $DEE00
        const std::vector<uint8_t> bridgeLdu1 = framesTo(ldu1, BRIDGE)[0U];
        const std::vector<uint8_t> header = { 0xFFU, 0xFFU, 0xFCU, 0x00U, 0x01U, 0xF4U, 0x01U, 0x3BU };
        CHECK(std::vector<uint8_t>(bridgeLdu1.begin() + 5U, bridgeLdu1.begin() + 13U) == header);
        CHECK(bridgeLdu1[14U] == 0x00U);
        CHECK(std::vector<uint8_t>(bridgeLdu1.begin() + 16U, bridgeLdu1.begin() + 19U) == std::vector<uint8_t>({ 0x0DU, 0xEEU, 0x00U }));

        // the LDU1 link control in the voice frames names the same source, with valid RS (24,12,13) parity
        int8_t errs = -1;
        uint32_t lcSrcId = 0U;
        CHECK(decodeLDU1LinkControl(bridgeLdu1, errs, lcSrcId));
        CHECK(errs == 0);
        CHECK(lcSrcId == WUID_FNE);

        // the voice itself is untouched: the frame differs from the input only in the source naming
        std::vector<uint8_t> renamed = flagged.ldu1;
        REQUIRE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, renamed, DUID::LDU1));
        CHECK(renamed == bridgeLdu1);
    }

    SECTION("Home_Identity_Host_Flagged_Form") {
        // a host that declared p25HomeIdentity receives exactly what the site wrote
        REQUIRE(framesTo(ldu1, LISTENER).size() == 1U);
        REQUIRE(framesTo(ldu2, LISTENER).size() == 1U);
        REQUIRE(framesTo(tdu, LISTENER).size() == 1U);
        CHECK(framesTo(ldu1, LISTENER)[0U] == flagged.ldu1);
        CHECK(framesTo(ldu2, LISTENER)[0U] == flagged.ldu2);
        CHECK(framesTo(tdu, LISTENER)[0U] == flagged.tdu);
    }

    SECTION("Older_Host_Nothing") {
        CHECK(framesTo(ldu1, OLD_HOST).empty());
        CHECK(framesTo(ldu2, OLD_HOST).empty());
        CHECK(framesTo(tdu, OLD_HOST).empty());
    }
}

TEST_CASE("FNE gives a bridge no roamer voice on a talkgroup it is excluded from", "[p25][fne][roaming][bridge]")
{
    BridgeFNEHarness harness;
    setUp(harness);
    HostFrameEncoder encoder;

    harness.talkgroups.addEntry(EXCLUDED_TG, 0U, true, false);
    lookups::TalkgroupRuleGroupVoice talkgroup = harness.talkgroups.find(EXCLUDED_TG);
    lookups::TalkgroupRuleConfig config = talkgroup.config();
    config.exclusion({ BRIDGE });
    talkgroup.config(config);
    harness.talkgroups.addEntry(talkgroup);

    FNETestHooks::dispatchTraffic(harness.traffic, NET_FUNC::GRANT_REQ, NET_SUBFUNC::NOP, SITE_A, roamerGrantRequest(EXCLUDED_TG));
    const TalkSpurt flagged = roamerSpurt(encoder, EXCLUDED_TG);
    const std::vector<FNETestHooks::PeerWrite> writes = deliver(harness, flagged.ldu1, SITE_A, 0x6001U);

    // the talkgroup rules decide as for any call; the patch, not excluded, is the control
    CHECK(framesTo(writes, BRIDGE).empty());
    REQUIRE(framesTo(writes, PATCH).size() == 1U);
    CHECK(framesTo(writes, PATCH)[0U] == localSpurt(encoder, EXCLUDED_TG).ldu1);
}

TEST_CASE("FNE gives a bridge and a patch nothing of a group homed in another system", "[p25][fne][roaming][bridge]")
{
    // the FNE has no map from a group homed elsewhere to a local talkgroup (roamingGroupMap is a host setting, and the
    //  host group reports carry only the SGID); such voice travels only on its call segments to hosts that reported the
    //  group, never on the talkgroup path a bridge or patch is served from
    BridgeFNEHarness harness;
    setUp(harness);
    HostFrameEncoder encoder;
    harness.talkgroups.addEntry(HOME_GROUP, 0U, true);

    p25::lc::LC lc = groupLC(ROAMER, HOME_GROUP, WACN, HOME_SYS);
    const std::vector<uint8_t> air = airPattern(0x33U);
    const std::vector<uint8_t> ldu1 = encoder.ldu1(lc, air.data(), NET_CTRL_SRC_SUID | NET_CTRL_DST_SUID);
    const std::vector<FNETestHooks::PeerWrite> writes = deliver(harness, ldu1, LINK_911, 0x7001U);

    CHECK(framesTo(writes, BRIDGE).empty());
    CHECK(framesTo(writes, PATCH).empty());
    CHECK(framesTo(writes, OLD_HOST).empty());

    // and the renaming leaves a group named by home identity as it is
    std::vector<uint8_t> copy = ldu1;
    CHECK_FALSE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, copy, DUID::LDU1));
    CHECK(copy == ldu1);
}

TEST_CASE("FNE names a bridge's audio toward a roaming FNE link as any own source", "[p25][fne][roaming][bridge]")
{
    BridgeFNEHarness harness;
    setUp(harness);
    HostFrameEncoder encoder;
    const std::vector<uint8_t> air = airPattern(0x44U);

    SECTION("Default_Source_FNE_Address") {
        // dvmbridge's default sourceId is the FNE address: a system address, never flagged
        const std::vector<uint8_t> ldu1 = encoder.ldu1(groupLC(WUID_FNE, TALKGROUP, 0U, 0U), air.data(), 0x00U);
        const std::vector<FNETestHooks::PeerWrite> writes = deliver(harness, ldu1, BRIDGE, 0x8001U);

        const std::vector<std::vector<uint8_t>> toHome = framesTo(writes, LINK_911);
        REQUIRE(toHome.size() == 1U);
        CHECK(toHome[0U][14U] == 0x00U);
        CHECK(field24(toHome[0U], 5U) == WUID_FNE);
        REQUIRE(framesTo(writes, SITE_A).size() == 1U);
        CHECK(framesTo(writes, SITE_A)[0U] == ldu1);
    }

    SECTION("Configured_Own_Unit_Source") {
        // a sourceId of a unit of this system leaves for the other system named by this system's identity
        const std::vector<uint8_t> ldu1 = encoder.ldu1(groupLC(OWN, TALKGROUP, 0U, 0U), air.data(), 0x00U);
        const std::vector<FNETestHooks::PeerWrite> writes = deliver(harness, ldu1, BRIDGE, 0x8002U);

        const std::vector<std::vector<uint8_t>> toHome = framesTo(writes, LINK_911);
        REQUIRE(toHome.size() == 1U);
        CHECK(toHome[0U][14U] == NET_CTRL_SRC_SUID);
        CHECK(field24(toHome[0U], 5U) == OWN);
        CHECK(field16(toHome[0U], 11U) == OWN_SYS);
        CHECK(field24(toHome[0U], 16U) == WACN);
        REQUIRE(framesTo(writes, SITE_A).size() == 1U);
        CHECK(framesTo(writes, SITE_A)[0U] == ldu1);
    }
}

TEST_CASE("FNE renames only the talker of group voice for a bridge or patch application", "[p25][fne][roaming][bridge]")
{
    BridgeFNEHarness harness;
    harness.traffic.setP25RoamingConfig(ownConfig());
    HostFrameEncoder encoder;
    const std::vector<uint8_t> air = airPattern(0x55U);

    SECTION("Unflagged_Talker_Unchanged") {
        const std::vector<uint8_t> ldu1 = encoder.ldu1(groupLC(OWN, TALKGROUP, 0U, 0U), air.data(), 0x00U);
        std::vector<uint8_t> copy = ldu1;
        CHECK_FALSE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, copy, DUID::LDU1));
        CHECK(copy == ldu1);
    }

    SECTION("Unit_To_Unit_Unchanged") {
        // bridge and patch carry group calls only (both act on LCO GROUP alone); unit-to-unit voice keeps its naming
        p25::lc::LC lc = groupLC(ROAMER, OWN, WACN, HOME_SYS);
        lc.setLCO(LCO::PRIVATE);
        const std::vector<uint8_t> ldu1 = encoder.ldu1(lc, air.data(), NET_CTRL_U2U | NET_CTRL_SRC_SUID);
        std::vector<uint8_t> copy = ldu1;
        CHECK_FALSE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, copy, DUID::LDU1));
        CHECK(copy == ldu1);
    }

    SECTION("Trunking_Block_Unchanged") {
        std::vector<uint8_t> tsdu(24U + P25_TSDU_FRAME_LENGTH_BYTES, 0x00U);
        ::memcpy(tsdu.data(), "P25D", 4U);
        SET_UINT24(ROAMER, tsdu.data(), 5U);
        tsdu[14U] = NET_CTRL_SRC_SUID;
        tsdu[22U] = DUID::TSDU;
        std::vector<uint8_t> copy = tsdu;
        CHECK_FALSE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, copy, DUID::TSDU));
        CHECK(copy == tsdu);
    }

    SECTION("Manufacturer_Link_Control_Payload_Unchanged") {
        // a non-standard link control carries its manufacturer ID in octet 1 and has no defined source address in
        //  voice frame 5; only the header is renamed
        p25::lc::LC lc = groupLC(ROAMER, TALKGROUP, WACN, HOME_SYS);
        lc.setMFId(MFG_MOT);
        lc.setRS(((ulong64_t)MFG_MOT << 56) | 0x0000123456789AULL);
        const std::vector<uint8_t> ldu1 = encoder.ldu1(lc, air.data(), NET_CTRL_SRC_SUID);
        std::vector<uint8_t> copy = ldu1;
        REQUIRE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, copy, DUID::LDU1));
        CHECK(field24(copy, 5U) == WUID_FNE);
        CHECK(copy[14U] == 0x00U);
        CHECK(std::equal(copy.begin() + 24U, copy.end(), ldu1.begin() + 24U));
    }

    SECTION("Truncated_LDU1_Header_Only") {
        // a frame too short to hold voice frames 3 - 8 has only its header renamed, never read or written past its end
        const std::vector<uint8_t> full = encoder.ldu1(groupLC(ROAMER, TALKGROUP, WACN, HOME_SYS), air.data(), NET_CTRL_SRC_SUID);
        std::vector<uint8_t> truncated(full.begin(), full.begin() + 100U);
        const std::vector<uint8_t> original = truncated;
        REQUIRE(FNETestHooks::nameP25TalkerForLocalPeer(harness.traffic, truncated, DUID::LDU1));
        CHECK(field24(truncated, 5U) == WUID_FNE);
        CHECK(std::equal(truncated.begin() + 24U, truncated.end(), original.begin() + 24U));
    }
}
