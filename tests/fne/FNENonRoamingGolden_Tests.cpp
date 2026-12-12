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
 * Golden byte tests for FNE behaviour with P25 roaming left unconfigured.
 *
 * Every expected byte string in this file was produced by origin/r06a02_dev at
 * commit 358856740f42fdc64798654ba428dc8b3199a52f (the base of the roaming
 * work), by a temporary Catch2 driver (tests/fne/ZZGoldCapture_FNE.cpp, built
 * only in a scratch worktree of that commit and never committed). The driver
 * built the same harness as FNEHarness below (HostFNE "fne-test.yml", traffic
 * network peer 999999 on 62051, metadata network on 62052, file-less radio,
 * talkgroup and peer lookups) and fed the inputs below:
 *
 *  - (a) peers 1001 and 1002 RUNNING, talkgroup 500 enabled, radio 2001
 *    enabled; each input message dispatched from peer 1001 with
 *    FNETestHooks::dispatchTraffic(PROTOCOL, PROTOCOL_SUBFUNC_P25) and the
 *    traffic worker pool, the payload captured with capturePeerPayloadWrite.
 *  - (b) peers 1001 and 1002 RUNNING, talkgroup 500 and radio 2001 enabled;
 *    FNETestHooks::processP25GrantRequest(1001, 2001, 500, group), then
 *    processGrantRelease, then a second request.
 *  - (c) peer 1001 with a unit table, talkgroup 500 enabled and affiliation
 *    gated; ANNOUNCE UNIT_REG {00 07 D1}, GRP_AFFIL {00 07 D1 00 01 F4} and
 *    UNIT_DEREG {00 07 D1} through FNETestHooks::dispatchMetadata. The replica
 *    relay datagrams were taken from a PeerNetwork (peer 888888) aimed at a
 *    loopback UDP sink, calling announceUnitRegistration(2001),
 *    announceUnitDeregistration(2001) and announceGroupAffiliation(2001, 500).
 *  - (d) peer 1001 WAITING_CONFIG sent RPTC + four zero octets +
 *    {"identity": "GOLDSITE", "rxFrequency": 0, "txFrequency": 0} through
 *    dispatchTraffic; the PeerNetwork above, after setMetadata("GOLDFNE", all
 *    zero), sent its own RPTC with writeConfig() to the sink.
 *
 * Capture level: the base tree has no hook that places a PeerNetwork into
 * HostFNE's upstream list, so the FNE-to-upstream relay of announcements and
 * the upstream RPTC offer are captured at the PeerNetwork encoder (the bytes
 * that PeerNetwork puts on the wire), not after TrafficNetwork routing.
 *
 * Masked fields: octets 4 to 7 of every datagram (RTP timestamp, wall-clock
 * derived). The announcement and login datagrams carry fixed stream IDs (zero
 * and the forced login stream ID 0x00C0FFEE), so nothing else is masked.
 *
 * These are regression goldens: they pin that a branch without roaming
 * configuration emits exactly what the base did. They do not, on their own,
 * show conformance to any standard.
 */

#include <catch2/catch_test_macros.hpp>

#include "fne/FNETestHooks.h"
#include "fne/HostFNE.h"
#include "fne/network/PeerNetwork.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/Network.h"
#include "common/p25/P25Defines.h"
#include "common/p25/P25Utils.h"
#include "common/p25/Sync.h"
#include "common/p25/lc/tsbk/IOSP_STS_UPDT.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstring>
#include <string>
#include <vector>

namespace {
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief Peer ID of the originating site. */
    const uint32_t SRC_PEER = 1001U;
    /** @brief Peer ID of the second site. */
    const uint32_t DST_PEER = 1002U;
    /** @brief Home unit ID used as the call source. */
    const uint32_t UNIT = 2001U;
    /** @brief Talkgroup used as the call destination. */
    const uint32_t TG = 500U;

    /** @brief P25 network LDU1 message fed to the FNE in scenario (a). */
    const char* const IN_LDU1 =
        "50323544000007D10001F400010000000BB80000123405B26200000000000000"
        "0000CAF971C884972A8CD32B7C0063BC27EF2B6202842F33998C000064000004"
        "00F25D8FC18888747CC71A6000650001F400274B52B22DC3F3BD087AE5006600"
        "07D100317F74721284F52D2B38A60067EDBA4A00A72F300C489A8A9A99C1C700"
        "684D06E0002D51F84603C4BC130E7FE100693C3752005AA20AC0355C04D3D50F"
        "CC006A1234008B6A6E95355212E2A6E35E000000018000000000000000000000"
        "000000000000000000";
    /** @brief P25 network LDU2 message fed to the FNE in scenario (a). */
    const char* const IN_LDU2 =
        "50323544000007D10001F400010000000BB8000012340AB26B00000000000000"
        "0000FA78CE06B845EB79332A6C006C762248EF2E2C18C9A1028C00006D000000"
        "00F25907728C84744FE77A69006E000000000477CEBCCB110839D548A3006F00"
        "000000FA7A4573B4EAB04C48A1E6007080000000A7ABC246AF548BC7AA174600"
        "71ACB8A4003E7AE5D261B15AF04A978700729BDC7500D3A8CAA8529A8F6F3609"
        "EC00731234008B6AA6B6045252E196A54E000000000000000000000000";
    /** @brief P25 network TDU message fed to the FNE in scenario (a). */
    const char* const IN_TDU =
        "50323544000007D10001F400010000000BB80000123403180000000000000000";
    /** @brief P25 network TSDU (IOSP_STS_UPDT) message fed to the FNE in scenario (a). */
    const char* const IN_TSDU =
        "50323544180007D10001F400010000000BB800000000072D5575F5FF77FF0000"
        "030000000000048B388C2283C5722E22822BB0F48B08ACB38DA48808CE23C540"
        "00000000000000000000000000";
    /** @brief Grant TSDU payload the base FNE wrote to the requesting peer (scenario (b)). */
    const char* const GOLD_GRANT =
        "50323544000007D10001F400010000000BB800000000072D5575F5FF77FF0000"
        "0300000000000488888C228D45922C22822B7808B388ACB38D88B888CE23C640"
        "00000000000000000000000000";
    /** @brief Unit registration announcement datagram from PeerNetwork (scenario (c)). */
    const char* const GOLD_RELAY_UNIT_REG =
        "9056FFFF58936507000D903800FE00048E57910100000000000D903800000003"
        "0007D1";
    /** @brief Unit deregistration announcement datagram from PeerNetwork (scenario (c)). */
    const char* const GOLD_RELAY_UNIT_DEREG =
        "9056FFFF58936507000D903800FE00048E57910200000000000D903800000003"
        "0007D1";
    /** @brief Group affiliation announcement datagram from PeerNetwork (scenario (c)). */
    const char* const GOLD_RELAY_GRP_AFF =
        "9056FFFF58936507000D903800FE00042BD9910000000000000D903800000006"
        "0007D10001F4";
    /** @brief RPTC acknowledgement payload written to a peer with no roaming keys (scenario (d)). */
    const char* const GOLD_LOGIN_ACK =
        "000003E900008000000000";
    /** @brief RPTC datagram PeerNetwork sent upstream with roaming unconfigured (scenario (d)). */
    const char* const GOLD_RPTC_OFFER =
        "905600003D6A0540000D903800FE0004EC9A62FF00C0FFEE000D9038000001CA"
        "52505443000000007B226368616E6E656C223A7B22636842616E647769647468"
        "4B687A223A302E3030303030302C226368616E6E656C4964223A302C22636861"
        "6E6E656C4E6F223A302C22646D724E65744964223A302C226E65744964223A30"
        "2C22726673734964223A302C22736974654964223A302C227379734964223A30"
        "2C2274784F66667365744D687A223A302E3030303030302C227478506F776572"
        "223A307D2C2265787465726E616C50656572223A747275652C226964656E7469"
        "7479223A22474F4C44464E45222C22696E666F223A7B22686569676874223A30"
        "2C226C61746974756465223A302E3030303030302C226C6F636174696F6E223A"
        "22222C226C6F6E676974756465223A302E3030303030307D2C226D6173746572"
        "506565724964223A302C226D6F646573223A7B22616E616C6F67223A74727565"
        "2C22646D72223A747275652C226E78646E223A747275652C22703235223A7472"
        "75657D2C2270656572436C617373223A312C2272636F6E223A7B227061737377"
        "6F7264223A22222C22706F7274223A307D2C2272784672657175656E6379223A"
        "302C22736F667477617265223A22464E455F523036413032222C227478467265"
        "7175656E6379223A307D";

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Converts a hexadecimal string literal to bytes.
     * @param hex Hexadecimal digits, two per octet.
     * @returns std::vector<uint8_t> Decoded bytes.
     */
    std::vector<uint8_t> fromHex(const char* hex)
    {
        std::vector<uint8_t> out;
        const size_t len = ::strlen(hex);
        for (size_t i = 0U; i + 1U < len; i += 2U) {
            out.push_back((uint8_t)std::stoul(std::string(hex + i, 2U), nullptr, 16));
        }

        return out;
    }

    /**
     * @brief Copies a datagram with its RTP timestamp (octets 4 to 7) cleared.
     * @param datagram Datagram bytes.
     * @returns std::vector<uint8_t> Datagram with the per-run field zeroed.
     */
    std::vector<uint8_t> maskTimestamp(std::vector<uint8_t> datagram)
    {
        for (size_t i = 4U; i < 8U && i < datagram.size(); i++) {
            datagram[i] = 0x00U;
        }

        return datagram;
    }

    /**
     * @brief Builds the scenario (a) air interface pattern.
     * @param seed Pattern seed.
     * @returns std::vector<uint8_t> LDU sized pattern.
     */
    std::vector<uint8_t> airPattern(uint8_t seed)
    {
        std::vector<uint8_t> data(p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
        for (size_t i = 0U; i < data.size(); i++) {
            data[i] = (uint8_t)(i * 7U + seed);
        }

        return data;
    }

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Exposes the protected P25 network message encoders of the host network.
     * @ingroup fne_network
     */
    class GoldenMessageEncoder : public network::Network {
    public:
        /**
         * @brief Initializes a new instance of the GoldenMessageEncoder class (never opened).
         */
        GoldenMessageEncoder() : network::Network("127.0.0.1", 1U, 0U, 1U, "test", true, false, true, true, true, true,
            true, true, false, false, false, false, false)
        {
            /* stub */
        }

        /**
         * @brief Encodes a P25 LDU1 network message.
         * @param lc Link control.
         * @param lsd Low speed data.
         * @param[in] data LDU air interface bytes.
         * @param frameType Frame type.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> ldu1(const p25::lc::LC& lc, const p25::data::LowSpeedData& lsd, const uint8_t* data,
            p25::defines::FrameType::E frameType)
        {
            uint32_t len = 0U;
            UInt8Array message = createP25_LDU1Message(len, lc, lsd, data, frameType, 0U);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }

        /**
         * @brief Encodes a P25 LDU2 network message.
         * @param lc Link control.
         * @param lsd Low speed data.
         * @param[in] data LDU air interface bytes.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> ldu2(const p25::lc::LC& lc, const p25::data::LowSpeedData& lsd, const uint8_t* data)
        {
            uint32_t len = 0U;
            UInt8Array message = createP25_LDU2Message(len, lc, lsd, data, 0U);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }

        /**
         * @brief Encodes a P25 TDU network message.
         * @param lc Link control.
         * @param lsd Low speed data.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> tdu(const p25::lc::LC& lc, const p25::data::LowSpeedData& lsd)
        {
            uint32_t len = 0U;
            UInt8Array message = createP25_TDUMessage(len, lc, lsd, 0U);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }

        /**
         * @brief Encodes a P25 TSDU network message.
         * @param lc Link control.
         * @param[in] data TSDU air interface bytes.
         * @returns std::vector<uint8_t> Network message.
         */
        std::vector<uint8_t> tsdu(const p25::lc::LC& lc, const uint8_t* data)
        {
            uint32_t len = 0U;
            UInt8Array message = createP25_TSDUMessage(len, lc, data, 0U);
            return std::vector<uint8_t>(message.get(), message.get() + len);
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Loopback UDP sink bound to a port and the port above it (traffic and metadata).
     * @ingroup fne_network
     */
    class DatagramSink {
    public:
        /**
         * @brief Initializes a new instance of the DatagramSink class.
         */
        DatagramSink() :
            m_trafficFd(-1),
            m_metadataFd(-1),
            m_port(0U)
        {
            /* stub */
        }
        /**
         * @brief Finalizes a instance of the DatagramSink class.
         */
        ~DatagramSink()
        {
            closeSockets();
        }

        /**
         * @brief Binds the two loopback sockets on adjacent ports.
         * @returns bool True if both sockets were bound, otherwise false.
         */
        bool open()
        {
            for (uint32_t attempt = 0U; attempt < 50U; attempt++) {
                m_trafficFd = ::socket(AF_INET, SOCK_DGRAM, 0);
                m_metadataFd = ::socket(AF_INET, SOCK_DGRAM, 0);
                sockaddr_in addr = {};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                socklen_t addrLen = sizeof(addr);
                if (m_trafficFd >= 0 && m_metadataFd >= 0 && ::bind(m_trafficFd, (sockaddr*)&addr, sizeof(addr)) == 0 &&
                    ::getsockname(m_trafficFd, (sockaddr*)&addr, &addrLen) == 0) {
                    m_port = ntohs(addr.sin_port);
                    addr.sin_port = htons((uint16_t)(m_port + 1U));
                    if (m_port < 65535U && ::bind(m_metadataFd, (sockaddr*)&addr, sizeof(addr)) == 0) {
                        return true;
                    }
                }

                closeSockets();
            }

            return false;
        }

        /**
         * @brief Receives one datagram.
         * @param metadata Flag selecting the metadata (port + 1) socket.
         * @returns std::vector<uint8_t> Datagram, or empty on timeout.
         */
        std::vector<uint8_t> receive(bool metadata)
        {
            pollfd pfd = { metadata ? m_metadataFd : m_trafficFd, POLLIN, 0 };
            if (::poll(&pfd, 1, 1000) <= 0) {
                return {};
            }

            uint8_t buffer[4096U];
            ssize_t len = ::recv(pfd.fd, buffer, sizeof(buffer), 0);
            if (len <= 0) {
                return {};
            }

            return std::vector<uint8_t>(buffer, buffer + len);
        }

        /**
         * @brief Gets the traffic port (the metadata port is one above).
         * @returns uint16_t Traffic port.
         */
        uint16_t port() const { return m_port; }

    private:
        int m_trafficFd;                        //!< Traffic socket.
        int m_metadataFd;                       //!< Metadata (port + 1) socket.
        uint16_t m_port;                        //!< Bound traffic port.

        /**
         * @brief Closes both sockets.
         */
        void closeSockets()
        {
            if (m_trafficFd >= 0) {
                ::close(m_trafficFd);
            }
            if (m_metadataFd >= 0) {
                ::close(m_metadataFd);
            }

            m_trafficFd = -1;
            m_metadataFd = -1;
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Peer network forced to the running state and aimed at a loopback sink, without a login exchange.
     * @ingroup fne_network
     */
    class LoopbackPeerNetwork : public network::PeerNetwork {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackPeerNetwork class.
         */
        LoopbackPeerNetwork() : network::PeerNetwork("127.0.0.1", 1U, 0U, 888888U, "test-password", true, false, true,
            true, true, true, true, true, true, true, false, false)
        {
            /* stub */
        }

        /**
         * @brief Points the network at a loopback port and marks it running.
         * @param port Destination traffic port.
         * @returns bool True if the socket was opened, otherwise false.
         */
        bool loop(uint16_t port)
        {
            if (network::udp::Socket::lookup("127.0.0.1", port, m_addr, m_addrLen) != 0) {
                return false;
            }
            if (!m_socket->open(m_addr.ss_family)) {
                return false;
            }

            m_enabled = true;
            m_status = network::NET_STAT_RUNNING;
            m_loginStreamId = 0x00C0FFEEU;
            return true;
        }

        /**
         * @brief Sends the RPTC configuration message.
         * @returns bool True if the message was sent, otherwise false.
         */
        bool sendConfig() { return writeConfig(); }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Socket-free FNE harness with P25 roaming left unconfigured.
     * @ingroup fne_network
     */
    class FNEHarness {
    public:
        /**
         * @brief Initializes a new instance of the FNEHarness class.
         */
        FNEHarness() :
            configFile("fne-test.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, true, false),
            traffic(&host, "127.0.0.1", 62051U, 999999U, "test-password", "test-fne", false, false, false, false, true,
                true, true, true, true, 0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, "127.0.0.1", 62052U, 2U)
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, nullptr);
        }
        /**
         * @brief Finalizes a instance of the FNEHarness class.
         */
        ~FNEHarness()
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

    /**
     * @brief Builds the four scenario (a) input messages with the network encoders.
     * @returns std::vector<std::vector<uint8_t>> LDU1, LDU2, TDU and TSDU messages.
     */
    std::vector<std::vector<uint8_t>> encodeVoiceInputs()
    {
        using namespace p25::defines;

        GoldenMessageEncoder encoder;
        p25::lc::LC lc;
        lc.setLCO(LCO::GROUP);
        lc.setMFId(MFG_STANDARD);
        lc.setSrcId(UNIT);
        lc.setDstId(TG);
        lc.setAlgId(ALGO_UNENCRYPT);
        lc.setKId(0U);
        p25::data::LowSpeedData lsd;
        lsd.setLSD1(0x12U);
        lsd.setLSD2(0x34U);

        std::vector<uint8_t> air1 = airPattern(3U);
        std::vector<uint8_t> air2 = airPattern(5U);

        p25::lc::tsbk::IOSP_STS_UPDT sts;
        sts.setSrcId(UNIT);
        sts.setDstId(TG);
        sts.setStatus(0x45U);
        uint8_t tsduAir[P25_TSDU_FRAME_LENGTH_BYTES];
        ::memset(tsduAir, 0x00U, sizeof(tsduAir));
        p25::Sync::addP25Sync(tsduAir);
        sts.setLastBlock(true);
        sts.encode(tsduAir);
        p25::P25Utils::addStatusBits(tsduAir, P25_TSDU_FRAME_LENGTH_BYTES, false, true);
        p25::P25Utils::setStatusBitsStartIdle(tsduAir);
        p25::lc::LC tsduLc;
        tsduLc.setLCO(TSBKO::IOSP_STS_UPDT);
        tsduLc.setMFId(MFG_STANDARD);
        tsduLc.setSrcId(UNIT);
        tsduLc.setDstId(TG);

        return { encoder.ldu1(lc, lsd, air1.data(), FrameType::HDU_VALID), encoder.ldu2(lc, lsd, air2.data()),
            encoder.tdu(lc, lsd), encoder.tsdu(tsduLc, tsduAir) };
    }
} // namespace

TEST_CASE("FNE without roaming relays own-system P25 group voice and TSDU byte-identical to the base", "[fne][p25][golden][nonroaming]")
{
    std::vector<std::vector<uint8_t>> encoded = encodeVoiceInputs();
    const char* const literals[] = { IN_LDU1, IN_LDU2, IN_TDU, IN_TSDU };

    for (size_t i = 0U; i < 4U; i++) {
        INFO("message " << i << " (LDU1, LDU2, TDU, TSDU)");
        std::vector<uint8_t> input = fromHex(literals[i]);

        // the encoders of this tree still produce the base message bytes
        CHECK(encoded[i] == input);

        FNEHarness h;
        FNETestHooks::addPeer(h.traffic, SRC_PEER, network::NET_STAT_RUNNING, true);
        FNETestHooks::addPeer(h.traffic, DST_PEER, network::NET_STAT_RUNNING, true);
        h.talkgroups.addEntry(TG, 0U, true);
        h.radios.addEntry(UNIT, true, "home unit");

        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(h.traffic, writes);
        FNETestHooks::processP25Frame(h.traffic, input, SRC_PEER, 1U);

        // base: exactly one write, to the other peer, PROTOCOL/P25, payload equal to the input (control byte 0)
        REQUIRE(writes.size() == 1U);
        CHECK(writes[0U].peerId == DST_PEER);
        CHECK(writes[0U].function == network::NET_FUNC::PROTOCOL);
        CHECK(writes[0U].subFunction == network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);
        CHECK(writes[0U].data == input);
    }
}

TEST_CASE("FNE without roaming answers an own-system group grant request with the base bytes", "[fne][p25][golden][nonroaming]")
{
    FNEHarness h;
    FNETestHooks::addPeer(h.traffic, SRC_PEER, network::NET_STAT_RUNNING, true);
    FNETestHooks::addPeer(h.traffic, DST_PEER, network::NET_STAT_RUNNING, true);
    h.talkgroups.addEntry(TG, 0U, true);
    h.radios.addEntry(UNIT, true, "home unit");

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(h.traffic, writes);

    // base: the grant goes to the requesting peer only, even with a second peer connected
    REQUIRE(FNETestHooks::processP25GrantRequest(h.traffic, SRC_PEER, UNIT, TG, false));
    REQUIRE(writes.size() == 1U);
    CHECK(writes[0U].peerId == SRC_PEER);
    CHECK(writes[0U].function == network::NET_FUNC::PROTOCOL);
    CHECK(writes[0U].subFunction == network::NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);
    CHECK(writes[0U].data == fromHex(GOLD_GRANT));

    // base: the release is accepted and writes nothing; the talkgroup can be granted again
    writes.clear();
    CHECK(FNETestHooks::processGrantRelease(h.traffic, SRC_PEER, UNIT, TG, false));
    CHECK(writes.empty());
    CHECK(FNETestHooks::processP25GrantRequest(h.traffic, SRC_PEER, UNIT, TG, false));
}

TEST_CASE("FNE without roaming handles 3-octet unit and group announcements as the base did", "[fne][p25][golden][nonroaming]")
{
    FNEHarness h;
    FNETestHooks::addPeer(h.traffic, SRC_PEER, network::NET_STAT_RUNNING, true);
    FNETestHooks::registerP25Unit(h.traffic, SRC_PEER, 1234U);
    h.talkgroups.addEntry(TG, 0U, true, true);

    std::vector<FNETestHooks::PeerWrite> writes;
    FNETestHooks::capturePeerWriteData(h.traffic, writes);

    CHECK(FNETestHooks::findUnitRoute(h.traffic, UNIT) == 0U);
    CHECK_FALSE(FNETestHooks::isPeerPermitted(h.traffic, FNETestHooks::ParrotProtocol::P25, SRC_PEER, TG));

    FNETestHooks::dispatchMetadata(h.traffic, h.metadata, network::NET_FUNC::ANNOUNCE,
        network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG, SRC_PEER, { 0x00U, 0x07U, 0xD1U });
    CHECK(FNETestHooks::findUnitRoute(h.traffic, UNIT) == SRC_PEER);

    FNETestHooks::dispatchMetadata(h.traffic, h.metadata, network::NET_FUNC::ANNOUNCE,
        network::NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL, SRC_PEER, { 0x00U, 0x07U, 0xD1U, 0x00U, 0x01U, 0xF4U });
    CHECK(FNETestHooks::isPeerPermitted(h.traffic, FNETestHooks::ParrotProtocol::P25, SRC_PEER, TG));

    FNETestHooks::dispatchMetadata(h.traffic, h.metadata, network::NET_FUNC::ANNOUNCE,
        network::NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG, SRC_PEER, { 0x00U, 0x07U, 0xD1U });
    CHECK(FNETestHooks::findUnitRoute(h.traffic, UNIT) == 0U);
    CHECK_FALSE(FNETestHooks::isPeerPermitted(h.traffic, FNETestHooks::ParrotProtocol::P25, SRC_PEER, TG));

    // base: none of the three announcements wrote to a peer
    CHECK(writes.empty());
}

TEST_CASE("FNE peer network relays 3-octet announcements upstream with the base wire bytes", "[fne][p25][golden][nonroaming]")
{
    DatagramSink sink;
    REQUIRE(sink.open());
    LoopbackPeerNetwork peer;
    REQUIRE(peer.loop(sink.port()));

    // a relayed announcement carries no protocol (NOP), as the FNE relays a 3 octet announcement
    REQUIRE(peer.announceUnitRegistration(UNIT, network::NET_SUBFUNC::NOP));
    CHECK(maskTimestamp(sink.receive(true)) == maskTimestamp(fromHex(GOLD_RELAY_UNIT_REG)));
    REQUIRE(peer.announceUnitDeregistration(UNIT, network::NET_SUBFUNC::NOP));
    CHECK(maskTimestamp(sink.receive(true)) == maskTimestamp(fromHex(GOLD_RELAY_UNIT_DEREG)));
    REQUIRE(peer.announceGroupAffiliation(UNIT, TG));
    CHECK(maskTimestamp(sink.receive(true)) == maskTimestamp(fromHex(GOLD_RELAY_GRP_AFF)));
}

TEST_CASE("FNE without roaming keys acknowledges a peer login and offers RPTC upstream with the base bytes", "[fne][p25][golden][nonroaming]")
{
    SECTION("login acknowledgement to a peer with no roaming keys")
    {
        FNEHarness h;
        std::vector<FNETestHooks::PeerWrite> writes;
        FNETestHooks::capturePeerWriteData(h.traffic, writes);
        FNETestHooks::addPeer(h.traffic, SRC_PEER, network::NET_STAT_WAITING_CONFIG);

        const std::string json = "{\"identity\": \"GOLDSITE\", \"rxFrequency\": 0, \"txFrequency\": 0}";
        std::vector<uint8_t> request(8U, 0x00U);
        ::memcpy(request.data(), "RPTC", 4U);
        request.insert(request.end(), json.begin(), json.end());
        FNETestHooks::dispatchTraffic(h.traffic, network::NET_FUNC::RPTC, network::NET_SUBFUNC::NOP, SRC_PEER, request);

        // base: one ACK (function $7E, sub-function $FF) carrying the base acknowledgement, with no roaming version octet
        REQUIRE(writes.size() == 1U);
        CHECK(writes[0U].peerId == SRC_PEER);
        CHECK(writes[0U].function == network::NET_FUNC::ACK);
        CHECK(writes[0U].subFunction == network::NET_SUBFUNC::NOP);
        CHECK(writes[0U].data == fromHex(GOLD_LOGIN_ACK));
        CHECK(FNETestHooks::peerState(h.traffic, SRC_PEER) == network::NET_STAT_RUNNING);
    }

    SECTION("RPTC offer upstream with roaming unconfigured")
    {
        DatagramSink sink;
        REQUIRE(sink.open());
        LoopbackPeerNetwork peer;
        peer.setMetadata("GOLDFNE", 0U, 0U, 0.0F, 0.0F, 0U, 0U, 0U, 0.0F, 0.0F, 0, "", 0U, 0U, 0U, 0U, 0U);
        REQUIRE(peer.loop(sink.port()));
        REQUIRE(peer.sendConfig());

        // base: the JSON carries no roaming member at all
        CHECK(maskTimestamp(sink.receive(false)) == maskTimestamp(fromHex(GOLD_RPTC_OFFER)));
    }
}
