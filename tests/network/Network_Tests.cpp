// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES FROM THIS FILE HEADER.
 *
 *  Copyright (C) 2026 Bryan Biedenkapp, N2PLL
 *
 */
#include "Defines.h"
#include "common/Log.h"
#include "common/network/FrameQueue.h"
#include "common/network/Network.h"
#include "common/network/roaming/P25RoamingSuppData.h"
#include "common/network/RTPFNEHeader.h"
#include "common/network/RTPHeader.h"
#include "common/network/udp/Socket.h"
#include "host/modem/Modem.h"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include <utility>

using namespace network;
using namespace network::frame;
using namespace network::udp;

// ---------------------------------------------------------------------------
//  Class Declaration
// ---------------------------------------------------------------------------

/**
 * @brief TestableNetwork is a subclass of Network that exposes internal state for testing purposes. It allows
 * direct manipulation of the network status, activity transfer flags, and diagnostic transfer flags. This class
 */
class TestableNetwork : public Network {
public:
    using Network::Network;

    /**
     * @brief Sets the network connection status for testing purposes.
     * @param status The NET_CONN_STATUS value to set.
     */
    void setStatusForTest(NET_CONN_STATUS status) { m_status = status; }
    /**
     * @brief Gets the current network connection status for testing purposes.
     * @returns NET_CONN_STATUS The current network connection status.
     */
    NET_CONN_STATUS getStatusForTest() const { return m_status; }

    /**
     * @brief Sets the allow activity transfer flag for testing purposes.
     * @param enabled True to enable activity transfer, false to disable.
     */
    void setAllowActivityTransferForTest(bool enabled) { m_allowActivityTransfer = enabled; }
    /**
     * @brief Sets the allow diagnostic transfer flag for testing purposes.
     * @param enabled True to enable diagnostic transfer, false to disable.
     */
    void setAllowDiagnosticTransferForTest(bool enabled) { m_allowDiagnosticTransfer = enabled; }

    /**
     * @brief Builds the p25Roaming RPTC JSON exactly as writeConfig() appends it.
     * @returns json::object Configuration object holding only the roaming key, if offered.
     */
    json::object roamingConfigForTest() const
    {
        json::object config = json::object();
        appendP25RoamingConfig(config);
        return config;
    }
    /**
     * @brief Forces the negotiated P25 roaming state for transport tests.
     * @param active True to mark roaming negotiated.
     */
    void setP25RoamingActiveForTest(bool active) { m_p25RoamingActive = active; }
    /**
     * @brief Forces the P25 roaming capability bit of the master's RPTC ACK for transport tests.
     * @param capable True to mark the master P25 roaming capable.
     */
    void setMasterP25CapableForTest(bool capable) { m_masterP25Capable = capable; }
    /**
     * @brief Forces the talker SUID field bit of the master's RPTC ACK for transport tests.
     * @param talkerSuid True to mark the master as carrying the talker SUID field.
     */
    void setMasterP25TalkerSuidForTest(bool talkerSuid) { m_masterP25TalkerSuid = talkerSuid; }
    /**
     * @brief Gets whether the master's RPTC ACK carried the P25 roaming capability bit.
     * @returns bool True if the master answered P25 roaming capable.
     */
    bool getMasterP25CapableForTest() const { return m_masterP25Capable; }
    /**
     * @brief Gets the allow activity transfer flag for testing purposes.
     * @returns bool True if activity transfer is allowed, false otherwise.
     */
    bool getAllowActivityTransferForTest() const { return m_allowActivityTransfer; }
    /**
     * @brief Gets the allow diagnostic transfer flag for testing purposes.
     * @returns bool True if diagnostic transfer is allowed, false otherwise.
     */
    bool getAllowDiagnosticTransferForTest() const { return m_allowDiagnosticTransfer; }

    /**
     * @brief Gets the duplicate connection flag for testing purposes.
     * @returns bool True if a duplicate connection has been flagged, false otherwise.
     */
    bool hasDuplicateConnFlagForTest() const { return m_flaggedDuplicateConn; }
    /**
     * @brief Gets the maximum retry count for testing purposes.
     * @returns uint8_t The maximum retry count.
     */
    uint8_t getMaxRetryCountForTest() const { return m_maxRetryCount; }
    /**
     * @brief Gets the current retry count for testing purposes.
     * @returns uint8_t The current retry count.
     */
    uint32_t getRemotePeerIdForTest() const { return m_remotePeerId; }

    /**
     * @brief Checks if the network is ready to attempt a connection based on the retry timer.
     * @returns bool True if ready to attempt, false otherwise.
     */
    bool readyToAttempt() const { return m_retryTimer.isRunning() && m_retryTimer.hasExpired(); }
    /**
     * @brief Gets the retry timeout in seconds.
     * @returns uint32_t The retry timeout in seconds.
     */
    uint32_t retrySeconds() const { return m_retryTimer.getTimeout(); }
    /**
     * @brief Advances the retry timer by the specified number of milliseconds.
     * @param ms The number of milliseconds to advance the retry timer.
     */
    void retryClock(uint32_t ms) { m_retryTimer.clock(ms); }
};

// ---------------------------------------------------------------------------
//  Global Functions
// ---------------------------------------------------------------------------
namespace {

/**
 * @brief Reserve a UDP port on the loopback interface for testing.
 * @returns uint16_t Reserved UDP port number, or 0 if reservation failed.
 */
static uint16_t reserveLoopbackPort()
{
#if defined(_WIN32)
    SOCKET fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == INVALID_SOCKET)
        return 0U;
#else
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0U;
#endif // defined(_WIN32)

    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_port = htons(0U);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
#if defined(_WIN32)
        ::closesocket(fd);
#else
        ::close(fd);
#endif // defined(_WIN32)
        return 0U;
    }

    socklen_t addrLen = sizeof(address);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &addrLen) < 0) {
#if defined(_WIN32)
        ::closesocket(fd);
#else
        ::close(fd);
#endif // defined(_WIN32)
        return 0U;
    }

#if defined(_WIN32)
    ::closesocket(fd);
#else
    ::close(fd);
#endif // defined(_WIN32)

    return ntohs(address.sin_port);
}

/**
 * @brief Wait for a frame message to be received on the specified FrameQueue.
 * @param queue Reference to the FrameQueue to read from.
 * @param[out] out String to store the received message.
 * @param[out] rtpHeader RTPHeader to store the received RTP header.
 * @param[out] fneHeader RTPFNEHeader to store the received FNE header.
 * @returns bool True if a message was received, otherwise false.
 */
static bool waitForFrameMessage(FrameQueue& queue, std::string& out, RTPHeader& rtpHeader, RTPFNEHeader& fneHeader)
{
    for (uint32_t attempt = 0U; attempt < 100U; attempt++) {
        int messageLength = -1;
        sockaddr_storage source = {};
        uint32_t sourceLen = 0U;
        UInt8Array message = queue.read(messageLength, source, sourceLen, &rtpHeader, &fneHeader);
        if (message != nullptr && messageLength > 0) {
            out.assign(reinterpret_cast<char*>(message.get()), (size_t)messageLength);
            return true;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    return false;
}

/**
 * @brief Waits for a frame with the given function, skipping unrelated frames (for example pings).
 * @param queue Reference to the FrameQueue to read from.
 * @param function Network function to wait for.
 * @param[out] out String to store the received message.
 * @param[out] fneHeader RTPFNEHeader of the received message.
 * @returns bool True if a matching message was received, otherwise false.
 */
static bool waitForFunctionMessage(FrameQueue& queue, uint8_t function, std::string& out, RTPFNEHeader& fneHeader)
{
    for (uint32_t i = 0U; i < 8U; i++) {
        RTPHeader rtpHeader;
        if (!waitForFrameMessage(queue, out, rtpHeader, fneHeader)) {
            return false;
        }

        if (fneHeader.getFunction() == function) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Send a frame message to the specified destination using the FrameQueue.
 * @param senderQueue Reference to the FrameQueue to send from.
 * @param destination sockaddr_storage containing the destination address.
 * @param destinationLen Length of the destination address.
 * @param payload Vector containing the message payload to send.
 * @param opcode OpcodePair containing the function and sub-function.
 * @param streamId Stream ID for the message.
 * @param peerId Peer ID for the message.
 * @param ssrc SSRC for the RTP header.
 * @param sequence Sequence number for the RTP header.
 * @returns bool True if the message was sent successfully, otherwise false.
 */
static bool sendLoopbackFrame(FrameQueue& senderQueue, sockaddr_storage& destination, uint32_t destinationLen,
    const std::vector<uint8_t>& payload, FrameQueue::OpcodePair opcode, uint32_t streamId, uint32_t peerId,
    uint32_t ssrc, uint16_t sequence)
{
    return senderQueue.write(payload.data(), (uint32_t)payload.size(), streamId, peerId, ssrc, opcode, sequence,
        destination, destinationLen);
}

/**
 * @brief Complete the handshake process for the TestableNetwork instance.
 * @param network Reference to the TestableNetwork instance.
 * @param masterReceiverQueue Reference to the FrameQueue for receiving messages from the master.
 * @param masterSenderQueue Reference to the FrameQueue for sending messages to the master.
 * @param networkDestination sockaddr_storage containing the destination address for the network.
 * @param networkDestinationLen Length of the destination address.
 * @param peerId Peer ID for the network.
 * @param[out] configJson If not null, receives the RPTC configuration JSON the network sent.
 * @param[in] configAck If not null, the RPTC ACK payload to answer with (default: the 1 byte payload $80 of an older FNE).
 */
static void completeHandshake(TestableNetwork& network, FrameQueue& masterReceiverQueue, FrameQueue& masterSenderQueue,
    sockaddr_storage& networkDestination, uint32_t networkDestinationLen, uint32_t peerId, std::string* configJson = nullptr,
    const std::vector<uint8_t>* configAck = nullptr)
{
    network.clock(11000U);

    std::string loginPayload;
    RTPHeader loginRtp;
    RTPFNEHeader loginFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, loginPayload, loginRtp, loginFne));
    REQUIRE(loginFne.getFunction() == NET_FUNC::RPTL);

    std::array<uint8_t, 10U> saltPayload = {};
    ::memcpy(saltPayload.data() + 6U, "ABCD", 4U);
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(saltPayload.begin(), saltPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, loginFne.getStreamId(), peerId, peerId, 0U));

    network.clock(1000U);

    std::string authPayload;
    RTPHeader authRtp;
    RTPFNEHeader authFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, authPayload, authRtp, authFne));
    REQUIRE(authFne.getFunction() == NET_FUNC::RPTK);

    std::array<uint8_t, 8U> ackPayload = {};
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(ackPayload.begin(), ackPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, authFne.getStreamId(), peerId, peerId, 0U));

    network.clock(1000U);

    std::string configPayload;
    RTPHeader configRtp;
    RTPFNEHeader configFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, configPayload, configRtp, configFne));
    REQUIRE(configFne.getFunction() == NET_FUNC::RPTC);
    if (configJson != nullptr && configPayload.size() > 8U) {
        configJson->assign(configPayload.begin() + 8U, configPayload.end());
    }

    std::array<uint8_t, 8U> configAckPayload = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x00U };
    const std::vector<uint8_t> legacyAck(configAckPayload.begin(), configAckPayload.end());
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, configAck != nullptr ? *configAck : legacyAck,
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, configFne.getStreamId(), peerId, peerId, 0U));

    network.clock(1000U);
}

} // namespace

TEST_CASE("Network performs a full loopback login handshake", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x1234U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0x5678U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    Network network("127.0.0.1", masterPort, localPort, 4242U, "loopback-password", true, false, true, true, true, true, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    bool connected = false;
    bool aliasRequestWritten = false;
    network.setPeerConnectedCallback([&network, &connected, &aliasRequestWritten]() {
        connected = true;
        aliasRequestWritten = network.writeRadioAliasSyncRequest();
    });

    network.clock(11000U);

    std::string loginPayload;
    RTPHeader loginRtp;
    RTPFNEHeader loginFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, loginPayload, loginRtp, loginFne));
    REQUIRE(loginFne.getFunction() == NET_FUNC::RPTL);
    REQUIRE(loginPayload.size() == 8U);
    REQUIRE(std::string(loginPayload.begin(), loginPayload.begin() + 4U) == TAG_REPEATER_LOGIN);

    std::array<uint8_t, 10U> saltPayload = {};
    ::memcpy(saltPayload.data() + 6U, "ABCD", 4U);

    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(saltPayload.begin(), saltPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, loginFne.getStreamId(), 4242U, 4242U, 0U));

    network.clock(1000U);

    std::string authPayload;
    RTPHeader authRtp;
    RTPFNEHeader authFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, authPayload, authRtp, authFne));
    REQUIRE(authFne.getFunction() == NET_FUNC::RPTK);
    REQUIRE(authPayload.size() == 40U);
    REQUIRE(std::string(authPayload.begin(), authPayload.begin() + 4U) == TAG_REPEATER_AUTH);

    std::array<uint8_t, 8U> ackPayload = {};
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(ackPayload.begin(), ackPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, authFne.getStreamId(), 4242U, 4242U, 0U));

    network.clock(1000U);

    std::string configPayload;
    RTPHeader configRtp;
    RTPFNEHeader configFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, configPayload, configRtp, configFne));
    REQUIRE(configFne.getFunction() == NET_FUNC::RPTC);
    REQUIRE(configPayload.size() >= 8U);
    REQUIRE(std::string(configPayload.begin(), configPayload.begin() + 4U) == TAG_REPEATER_CONFIG);

    std::array<uint8_t, 8U> configAckPayload = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x00U };
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(configAckPayload.begin(), configAckPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, configFne.getStreamId(), 4242U, 4242U, 0U));

    network.clock(1000U);
    REQUIRE(connected);
    REQUIRE(aliasRequestWritten);

    masterReceiver.close();
}

TEST_CASE("Network stores loopback DMR protocol frames into the receive ring buffer", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x9ABCU, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xDEF0U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    Network network("127.0.0.1", masterPort, localPort, 7777U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    network.resetDMR(1U);

    network.clock(11000U);

    std::string loginPayload;
    RTPHeader loginRtp;
    RTPFNEHeader loginFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, loginPayload, loginRtp, loginFne));

    std::array<uint8_t, 10U> saltPayload = {};
    ::memcpy(saltPayload.data() + 6U, "ABCD", 4U);
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(saltPayload.begin(), saltPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, loginFne.getStreamId(), 7777U, 7777U, 0U));

    network.clock(1000U);

    std::string authPayload;
    RTPHeader authRtp;
    RTPFNEHeader authFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, authPayload, authRtp, authFne));

    std::array<uint8_t, 8U> ackPayload = {};
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(ackPayload.begin(), ackPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, authFne.getStreamId(), 7777U, 7777U, 0U));

    network.clock(1000U);

    std::string configPayload;
    RTPHeader configRtp;
    RTPFNEHeader configFne;
    REQUIRE(waitForFrameMessage(masterReceiverQueue, configPayload, configRtp, configFne));

    std::array<uint8_t, 8U> configAckPayload = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x00U };
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(configAckPayload.begin(), configAckPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, configFne.getStreamId(), 7777U, 7777U, 0U));

    network.clock(1000U);

    std::vector<uint8_t> payload(DMR_PACKET_LENGTH + PACKET_PAD, 0x00U);
    ::memcpy(payload.data(), TAG_DMR_DATA, 4U);
    payload[4U] = 0x10U;       // DMR sequence number
    payload[15U] = 0x21U;      // Slot 1, data sync, Voice LC Header
    payload[20U] = 0x11U;      // Distinct CAI bytes for the round-trip check
    payload[21U] = 0x12U;
    payload[52U] = 0x13U;
    payload[53U] = 0x14U;      // BER
    payload[54U] = 0x15U;      // RSSI
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
        { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR }, 0x12345678U, 7777U, 7777U, 0x1234U));

    network.clock(0U);

    bool ret = false;
    uint32_t frameLength = 0U;
    UInt8Array decoded = network.readDMR(ret, frameLength);
    REQUIRE(ret);
    REQUIRE(frameLength == payload.size());
    REQUIRE(decoded != nullptr);
    REQUIRE(std::memcmp(decoded.get(), payload.data(), payload.size()) == 0);

    masterReceiver.close();
}

TEST_CASE("Network stores loopback NXDN protocol frames into the receive ring buffer", "[network][loopback][nxdn]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x9ABDU, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xDEF1U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 7778U, "loopback-password", true, false, false, false, true, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 7778U);

    std::vector<uint8_t> payload(NXDN_PACKET_LENGTH + PACKET_PAD, 0x00U);
    ::memcpy(payload.data(), TAG_NXDN_DATA, 4U);
    payload[4U] = 0x20U;       // NXDN sequence number
    payload[24U] = 0x21U;      // Distinct CAI bytes for the round-trip check
    payload[25U] = 0x22U;
    payload[71U] = 0x23U;
    payload[72U] = 0x24U;      // BER
    payload[73U] = 0x25U;      // RSSI
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
        { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN }, 0x23456789U, 7778U, 7778U, 0x2345U));

    network.clock(0U);

    bool ret = false;
    uint32_t frameLength = 0U;
    UInt8Array decoded = network.readNXDN(ret, frameLength);
    REQUIRE(ret);
    REQUIRE(frameLength == payload.size());
    REQUIRE(decoded != nullptr);
    REQUIRE(std::memcmp(decoded.get(), payload.data(), payload.size()) == 0);

    masterReceiver.close();
}

TEST_CASE("Network stores loopback P25 Phase 2 protocol frames into the receive ring buffer", "[network][loopback][p25][p2]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x9ABEU, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xDEF2U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 7779U, "loopback-password", true, false, false, true, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 7779U);
    network.resetP25P2(2U);

    std::vector<uint8_t> payload(P25_P2_PACKET_LENGTH + PACKET_PAD, 0x00U);
    ::memcpy(payload.data(), TAG_P25_DATA, 4U);
    payload[4U] = 0x30U;       // MAC PDU opcode
    payload[19U] = 0x80U;      // Slot 2
    payload[20U] = 0x31U;      // Scrambler offset
    payload[21U] = 0x32U;
    payload[23U] = 0x40U;      // Header plus 40-byte Phase 2 frame
    payload[24U] = 0x33U;      // Distinct CAI bytes for the round-trip check
    payload[57U] = 0x34U;
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
        { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25_P2 }, 0x3456789AU, 7779U, 7779U, 0x3456U));

    network.clock(0U);

    bool ret = false;
    uint32_t frameLength = 0U;
    UInt8Array decoded = network.readP25P2(ret, frameLength);
    REQUIRE(ret);
    REQUIRE(frameLength == payload.size());
    REQUIRE(decoded != nullptr);
    REQUIRE(std::memcmp(decoded.get(), payload.data(), payload.size()) == 0);

    masterReceiver.close();
}

TEST_CASE("Network stores loopback analog protocol frames into the receive ring buffer", "[analog][network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x9ABFU, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xDEF3U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 7780U, "loopback-password", true, false, false, false, false, true, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 7780U);
    network.resetAnalog();

    std::vector<uint8_t> payload(ANALOG_PACKET_LENGTH + PACKET_PAD, 0x00U);
    ::memcpy(payload.data(), TAG_ANALOG_DATA, 4U);
    payload[4U] = 0x40U;       // Analog sequence number
    payload[15U] = 0x01U;      // Audio frame type
    payload[20U] = 0x41U;      // Distinct PCM bytes for the round-trip check
    payload[21U] = 0x42U;
    payload[339U] = 0x43U;
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
        { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_ANALOG }, 0x456789ABU, 7780U, 7780U, 0x4567U));

    network.clock(0U);

    bool ret = false;
    uint32_t frameLength = 0U;
    UInt8Array decoded = network.readAnalog(ret, frameLength);
    REQUIRE(ret);
    REQUIRE(frameLength == payload.size());
    REQUIRE(decoded != nullptr);
    REQUIRE(std::memcmp(decoded.get(), payload.data(), payload.size()) == 0);

    masterReceiver.close();
}

TEST_CASE("Network invokes loopback in-call callbacks for incoming control frames", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0xA1B2U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xC3D4U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 6000U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 6000U);

    bool callbackFired = false;
    NET_ICC::ENUM lastCommand = NET_ICC::NOP;
    uint32_t lastDstId = 0U;
    uint8_t lastSlot = 0U;
    uint32_t lastPeerId = 0U;
    uint32_t lastSsrc = 0U;
    uint32_t lastStreamId = 0U;

    network.setDMRICCCallback([&](NET_ICC::ENUM command, uint32_t dstId, uint8_t slotNo, uint32_t peerId, uint32_t ssrc, uint32_t streamId) {
        callbackFired = true;
        lastCommand = command;
        lastDstId = dstId;
        lastSlot = slotNo;
        lastPeerId = peerId;
        lastSsrc = ssrc;
        lastStreamId = streamId;
    });

    std::vector<uint8_t> payload(15U, 0x00U);
    payload[10U] = static_cast<uint8_t>(NET_ICC::REJECT_TRAFFIC);
    payload[11U] = 0x0AU;
    payload[12U] = 0x0BU;
    payload[13U] = 0x0CU;
    payload[14U] = 0x02U;
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
        { NET_FUNC::INCALL_CTRL, NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR }, 0x55AA55AAU, 6000U, 6000U, 0x0102U));

    network.clock(1000U);

    REQUIRE(callbackFired);
    REQUIRE(lastCommand == NET_ICC::REJECT_TRAFFIC);
    REQUIRE(lastDstId == 0x0A0B0CU);
    REQUIRE(lastSlot == 0x02U);
    REQUIRE(lastPeerId == 6000U);
    REQUIRE(lastSsrc == 6000U);
    REQUIRE(lastStreamId == 0x55AA55AAU);

    masterReceiver.close();
}

TEST_CASE("Network handles duplicate-connection NAKs by returning to waiting-connect", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0xB1B2U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xD1D2U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9001U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9001U);

    std::vector<uint8_t> nakPayload(12U, 0x00U);
    nakPayload[10U] = static_cast<uint8_t>((NET_CONN_NAK_FNE_DUPLICATE_CONN >> 8U) & 0xFFU);
    nakPayload[11U] = static_cast<uint8_t>(NET_CONN_NAK_FNE_DUPLICATE_CONN & 0xFFU);
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, nakPayload,
        { NET_FUNC::NAK, NET_SUBFUNC::NOP }, 0x12345678U, 9001U, 9001U, 0x0102U));

    network.clock(1000U);

    REQUIRE(network.getStatusForTest() == NET_STAT_WAITING_CONNECT);
    REQUIRE(network.hasDuplicateConnFlagForTest());
    REQUIRE(network.getMaxRetryCountForTest() == 2U);
    REQUIRE(network.getRemotePeerIdForTest() == 0U);

    masterReceiver.close();
}

TEST_CASE("Network enables or disables metadata-transfer flags from the config ack", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0xE1E2U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0xF1F2U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9002U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    network.setAllowActivityTransferForTest(false);
    network.setAllowDiagnosticTransferForTest(false);
    network.setStatusForTest(NET_STAT_WAITING_CONFIG);

    std::array<uint8_t, 8U> configAckPayload = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U };
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(configAckPayload.begin(), configAckPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 0x12345678U, 9002U, 9002U, 0U));

    network.clock(1000U);

    REQUIRE(!network.getAllowActivityTransferForTest());
    REQUIRE(!network.getAllowDiagnosticTransferForTest());

    network.setAllowActivityTransferForTest(true);
    network.setAllowDiagnosticTransferForTest(true);

    network.setStatusForTest(NET_STAT_WAITING_CONFIG);
    configAckPayload[6U] = 0x80U;
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, std::vector<uint8_t>(configAckPayload.begin(), configAckPayload.end()),
        { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 0x12345678U, 9002U, 9002U, 0U));

    network.clock(1000U);

    REQUIRE(network.getAllowActivityTransferForTest());
    REQUIRE(network.getAllowDiagnosticTransferForTest());

    masterReceiver.close();
}

TEST_CASE("BaseNetwork emits announcement frames with the expected payloads while running", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    Socket metadataReceiver("127.0.0.1", masterPort + 1U);
    REQUIRE(metadataReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x1111U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0x2222U, false);
    FrameQueue metadataReceiverQueue(&metadataReceiver, 0x3333U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9003U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9003U);

    REQUIRE(network.announceGroupAffiliation(0x123456U, 0x654321U));
    std::string payload;
    RTPHeader rtpHeader;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL);
    REQUIRE(payload.size() == MSG_ANNC_GRP_AFFIL);
    const uint32_t grpSrc = GET_UINT24(reinterpret_cast<const uint8_t*>(payload.data()), 0U);
    const uint32_t grpDst = GET_UINT24(reinterpret_cast<const uint8_t*>(payload.data()), 3U);
    REQUIRE(grpSrc == 0x123456U);
    REQUIRE(grpDst == 0x654321U);

    // toward a master that did not answer P25 roaming capable (an older FNE) a unit (de)registration keeps the
    //  3 byte form of the base: the Source ID only
    {
        const std::string expected = { '\x11', '\x22', '\x33' };

        REQUIRE(network.announceUnitRegistration(0x112233U, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG);
        CHECK(payload == expected);

        REQUIRE(network.announceUnitDeregistration(0x112233U, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG);
        CHECK(payload == expected);
    }

    // toward a P25 roaming capable master unit (de)registrations carry the registering protocol at offset 3
    //  (Source ID, then protocol)
    network.setMasterP25CapableForTest(true);
    const std::vector<std::pair<NET_SUBFUNC::ENUM, uint8_t>> protocols = {
        { NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR, 0x00U },
        { NET_SUBFUNC::PROTOCOL_SUBFUNC_P25, 0x01U },
        { NET_SUBFUNC::PROTOCOL_SUBFUNC_NXDN, 0x02U }
    };
    for (const auto& protocol : protocols) {
        const std::string expected = { '\x11', '\x22', '\x33', static_cast<char>(protocol.second) };

        REQUIRE(network.announceUnitRegistration(0x112233U, protocol.first));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG);
        REQUIRE(payload.size() == MSG_ANNC_UNIT_REG_PROTO);
        CHECK(payload == expected);

        REQUIRE(network.announceUnitDeregistration(0x112233U, protocol.first));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG);
        REQUIRE(payload.size() == MSG_ANNC_UNIT_REG_PROTO);
        CHECK(payload == expected);
    }

    // an FNE relaying a 3 byte announcement passes NOP: the relay keeps the 3 byte form, as does any protocol that is
    //  not DMR, P25 or NXDN; the protocol byte is never invented
    for (NET_SUBFUNC::ENUM protocol : { NET_SUBFUNC::NOP, NET_SUBFUNC::PROTOCOL_SUBFUNC_ANALOG }) {
        const std::string expected = { '\x11', '\x22', '\x33' };

        REQUIRE(network.announceUnitRegistration(0x112233U, protocol));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG);
        REQUIRE(payload.size() == MSG_ANNC_UNIT_REG);
        CHECK(payload == expected);

        REQUIRE(network.announceUnitDeregistration(0x112233U, protocol));
        REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG);
        REQUIRE(payload.size() == MSG_ANNC_UNIT_REG);
        CHECK(payload == expected);
    }
    network.setMasterP25CapableForTest(false);

    std::unordered_map<uint32_t, uint32_t> affs = { {0x111111U, 0x222222U}, {0x333333U, 0x444444U} };
    REQUIRE(network.announceAffiliationUpdate(affs));
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_AFFILS);
    REQUIRE(payload.size() == 4U + (affs.size() * 8U));

    std::vector<uint32_t> regs = { 0xAAAAAAU, 0xBBBBBBU };
    REQUIRE(network.announceUnitRegUpdate(regs));
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS);
    REQUIRE(payload.size() == 4U + (regs.size() * 3U));

    std::vector<uint32_t> peers = { 0x010203U, 0x040506U };
    REQUIRE(network.announceSiteVCs(peers));
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::ANNOUNCE);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_SITE_VC);
    REQUIRE(payload.size() == 4U + (peers.size() * 4U));

    masterReceiver.close();
}

TEST_CASE("BaseNetwork emits transfer and status frames over the metadata path when enabled", "[network][loopback]")
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    Socket masterReceiver("127.0.0.1", masterPort);
    REQUIRE(masterReceiver.open(AF_INET));

    Socket metadataReceiver("127.0.0.1", masterPort + 1U);
    REQUIRE(metadataReceiver.open(AF_INET));

    FrameQueue masterReceiverQueue(&masterReceiver, 0x3333U, false);
    FrameQueue masterSenderQueue(&masterReceiver, 0x4444U, false);
    FrameQueue metadataReceiverQueue(&metadataReceiver, 0x5555U, false);

    sockaddr_storage networkDestination = {};
    uint32_t networkDestinationLen = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9004U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9004U);

    REQUIRE(network.writeActLog("activity-test"));
    std::string payload;
    RTPHeader rtpHeader;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_ACTIVITY);
    REQUIRE(payload.find("activity-test") != std::string::npos);

    REQUIRE(network.writeDiagLog("diagnostic-test"));
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_DIAG);
    REQUIRE(payload.find("diagnostic-test") != std::string::npos);

    const auto uniqueLogId = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::string logRoot = "dvm-log-transfer-test-" + std::to_string(uniqueLogId);
    REQUIRE(LogInitialise(".", logRoot, 1U, 0U, false, false));
    LogSetNetwork(&network);

    ActivityLog("activity-wrapper-%u", 42U);
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_ACTIVITY);
    REQUIRE(payload.find("activity-wrapper-42") != std::string::npos);

    ActivityLogEx("P25", true, "activity-ex-wrapper-%u", 24U);
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_ACTIVITY);
    REQUIRE(payload.find("P25 RF activity-ex-wrapper-24") != std::string::npos);

    log_internal::LogInternal(2U, "diagnostic-wrapper-test");
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_DIAG);
    REQUIRE(payload.find("diagnostic-wrapper-test") != std::string::npos);

    LogSetNetwork(nullptr);
    LogFinalise();

    time_t now;
    ::time(&now);
    struct tm* tm = ::localtime(&now);
    char logFilename[256U];
    ::snprintf(logFilename, sizeof(logFilename), "./%s-%04d-%02d-%02d.log", logRoot.c_str(),
        tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday);
    REQUIRE(::remove(logFilename) == 0);

    json::object statusObj;
    REQUIRE(network.writePeerStatus(statusObj));
    REQUIRE(waitForFrameMessage(metadataReceiverQueue, payload, rtpHeader, fneHeader));
    REQUIRE(fneHeader.getFunction() == NET_FUNC::TRANSFER);
    REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::TRANSFER_SUBFUNC_STATUS);
    REQUIRE(payload.size() > 0U);

    masterReceiver.close();
}

TEST_CASE("RTPStreamMultiplex detects lost and out-of-order sequences and resets on end-of-call", "[network][loopback]")
{
    RTPStreamMultiplex mux;

    mux.setPktSeq(0x1234U, 1U);

    uint16_t lastSeq = 0U;
    REQUIRE(mux.verifyStream(0x1234U, 1U, NET_FUNC::PROTOCOL, &lastSeq) == MUX_VALID_SUCCESS);
    REQUIRE(lastSeq == 1U);

    REQUIRE(mux.verifyStream(0x1234U, 3U, NET_FUNC::PROTOCOL, &lastSeq) == MUX_LOST_FRAMES);
    REQUIRE(lastSeq == 1U);

    REQUIRE(mux.verifyStream(0x1234U, 2U, NET_FUNC::PROTOCOL, &lastSeq) == MUX_OUT_OF_ORDER);
    REQUIRE(lastSeq == 3U);

    REQUIRE(mux.verifyStream(0x1234U, RTP_END_OF_CALL_SEQ, NET_FUNC::PROTOCOL, &lastSeq) == MUX_VALID_SUCCESS);
    REQUIRE_FALSE(mux.hasPktSeq(0x1234U));
}

TEST_CASE("First FNE connection is immediate and reconnect keeps its backoff", "[network][loopback]") 
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9004U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    REQUIRE(network.readyToAttempt());
    REQUIRE(network.retrySeconds() == 10U);
    network.close();
    REQUIRE(network.open());
    REQUIRE_FALSE(network.readyToAttempt());
    REQUIRE(network.retrySeconds() == 10U);
    network.retryClock(9999U);
    REQUIRE_FALSE(network.readyToAttempt());
    network.retryClock(1U);
    REQUIRE(network.readyToAttempt());
    network.close();
}

TEST_CASE("Disabled open does not consume the initial connection", "[network][loopback]") 
{
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort != 0U);

    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);

    TestableNetwork network("127.0.0.1", masterPort, localPort, 9004U, "loopback-password", true, false, true, false, false, false, true, true, true, true, false, false);
    network.enable(true);
    REQUIRE(network.open());

    REQUIRE(network.readyToAttempt());
    network.close();
}

/**
 * @brief Loopback rig of a Network peer and its master's socket, as the P25 roaming loopback tests set them up.
 */
struct LoopbackRig {
    /**
     * @brief Initializes a new instance of the LoopbackRig struct, opening the master socket and the network.
     * @param peerId Peer ID of the network under test.
     * @param receiverQueueId SSRC of the master's receiving frame queue.
     * @param senderQueueId SSRC of the master's sending frame queue.
     */
    LoopbackRig(uint32_t peerId, uint32_t receiverQueueId, uint32_t senderQueueId) :
        masterPort(reserveLoopbackPort()),
        localPort(reserveLoopbackPort()),
        masterReceiver("127.0.0.1", masterPort),
        masterReceiverQueue(&masterReceiver, receiverQueueId, false),
        masterSenderQueue(&masterReceiver, senderQueueId, false),
        networkDestination(),
        networkDestinationLen(0U),
        network("127.0.0.1", masterPort, localPort, peerId, "loopback-password", true, false, true, false, false, false, true, true,
            true, true, false, false)
    {
        REQUIRE(masterPort != 0U);
        REQUIRE(localPort != 0U);
        REQUIRE(masterReceiver.open(AF_INET));
        REQUIRE(Socket::lookup("127.0.0.1", localPort, networkDestination, networkDestinationLen) == 0);
        network.enable(true);
        REQUIRE(network.open());
    }

    uint16_t masterPort;                        //!< Master port.
    uint16_t localPort;                         //!< Port of the network under test.
    Socket masterReceiver;                      //!< Master socket.
    FrameQueue masterReceiverQueue;             //!< Master's receiving frame queue.
    FrameQueue masterSenderQueue;               //!< Master's sending frame queue.
    sockaddr_storage networkDestination;        //!< Address of the network under test.
    uint32_t networkDestinationLen;             //!< Length of networkDestination.
    TestableNetwork network;                    //!< Network under test.
};

TEST_CASE("Network negotiates P25 roaming from the config ack", "[network][loopback][roaming]")
{
    LoopbackRig rig(9010U, 0x0000U, 0xF3F4U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    // the first clock opens the peer socket and sends the login
    network.clock(11000U);

    // payload bytes 6-11: flags $C0, WACN $DEE00, System ID $13B; bytes 12-15 are the FNE's zero trailer
    const std::vector<uint8_t> extendedAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U };
    const std::vector<uint8_t> legacyAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U, 0x00U, 0x00U, 0x00U, 0x00U };
    const std::vector<uint8_t> truncatedAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC0U, 0x0DU, 0xEEU };

    auto sendConfigAck = [&](const std::vector<uint8_t>& payload) {
        network.setStatusForTest(NET_STAT_WAITING_CONFIG);
        REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
            { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 0x12345678U, 9010U, 9010U, 0U));
        network.clock(1000U);
        REQUIRE(network.getStatusForTest() == NET_STAT_RUNNING);
    };

    // a peer that did not offer roaming never activates it, even when the master is capable; the capability itself
    //  is still learned
    CHECK(network.roamingConfigForTest().count("p25Roaming") == 0U);
    sendConfigAck(extendedAck);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK(network.getMasterP25CapableForTest());

    // an identity offered for the login check only is sent, marked as not roaming, and never activates roaming
    network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x01U, false);
    json::object identityOnly = network.roamingConfigForTest();
    REQUIRE(identityOnly["p25Roaming"].is<json::object>());
    json::object identityRoam = identityOnly["p25Roaming"].get<json::object>();
    CHECK(identityRoam["netId"].get<uint32_t>() == 0xDEE00U);
    CHECK(identityRoam["sysId"].get<uint32_t>() == 0x13BU);
    REQUIRE(identityRoam["roaming"].is<bool>());
    CHECK_FALSE(identityRoam["roaming"].get<bool>());
    sendConfigAck(extendedAck);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK(network.getMasterP25NetId() == 0U);

    network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x01U);
    json::object config = network.roamingConfigForTest();
    REQUIRE(config["p25Roaming"].is<json::object>());
    json::object roam = config["p25Roaming"].get<json::object>();
    CHECK(roam["version"].get<uint32_t>() == 1U);
    CHECK(roam["netId"].get<uint32_t>() == 0xDEE00U);
    CHECK(roam["sysId"].get<uint32_t>() == 0x13BU);
    CHECK(roam["rfssId"].get<uint32_t>() == 1U);
    CHECK(roam.find("roaming") == roam.end());

    // an older master sends a 1-byte payload without the capability bit
    sendConfigAck(legacyAck);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK(network.getMasterP25NetId() == 0U);

    sendConfigAck(extendedAck);
    CHECK(network.isP25RoamingActive());
    CHECK(network.getMasterP25NetId() == 0xDEE00U);
    CHECK(network.getMasterP25SysId() == 0x13BU);
    CHECK_FALSE(network.isMasterP25UnitCall());
    // a master built before the version byte (zero byte 6, the frame trailer) negotiated version 1
    CHECK(network.getMasterP25Version() == 1U);

    // a current master states the version at byte 6; a later one is held to the version this build implements
    const std::vector<uint8_t> versionAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
    sendConfigAck(versionAck);
    CHECK(network.isP25RoamingActive());
    CHECK(network.getMasterP25Version() == 1U);
    std::vector<uint8_t> laterAck = versionAck;
    laterAck[12U] = 0x05U;
    sendConfigAck(laterAck);
    CHECK(network.isP25RoamingActive());
    CHECK(network.getMasterP25Version() == roaming::ROAM_VERSION);

    // unit call control needs the master's flag bit 5 ($E0) and this peer's offer
    const std::vector<uint8_t> unitCallAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xE0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U };
    sendConfigAck(unitCallAck);
    CHECK(network.isP25RoamingActive());
    CHECK_FALSE(network.isMasterP25UnitCall());
    network.setP25RoamingUnitCall(true);
    sendConfigAck(unitCallAck);
    CHECK(network.isMasterP25UnitCall());
    sendConfigAck(extendedAck);
    CHECK_FALSE(network.isMasterP25UnitCall());
    network.setP25RoamingUnitCall(false);

    // the talker SUID field needs the master's flag bit 2 ($C4) beside the capability bit; every login learns it again
    const std::vector<uint8_t> talkerAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC4U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
    CHECK_FALSE(network.isP25TalkerSuidActive());
    sendConfigAck(talkerAck);
    CHECK(network.isP25TalkerSuidActive());
    sendConfigAck(versionAck);
    CHECK_FALSE(network.isP25TalkerSuidActive());
    sendConfigAck(talkerAck);
    sendConfigAck(legacyAck);
    CHECK_FALSE(network.isP25TalkerSuidActive());

    // a capability bit without the identity bytes is malformed and leaves roaming off
    sendConfigAck(truncatedAck);
    CHECK_FALSE(network.isP25RoamingActive());

    // the running state gates the flag
    sendConfigAck(extendedAck);
    REQUIRE(network.isP25RoamingActive());
    network.setStatusForTest(NET_STAT_WAITING_CONNECT);
    CHECK_FALSE(network.isP25RoamingActive());

    network.setP25RoamingIdentity(0U, 0U, 0U);
    CHECK(network.roamingConfigForTest().count("p25Roaming") == 0U);

    rig.masterReceiver.close();
}

TEST_CASE("Network handles a 1-byte config ack and an out-of-range master identity", "[network][loopback][roaming]")
{
    LoopbackRig rig(9011U, 0x0000U, 0xF3F5U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;
    network.clock(11000U);
    network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x01U);

    auto sendConfigAck = [&](const std::vector<uint8_t>& payload) {
        network.setAllowDiagnosticTransferForTest(true);
        network.setAllowActivityTransferForTest(true);
        network.setStatusForTest(NET_STAT_WAITING_CONFIG);
        REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
            { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 0x12345678U, 9011U, 9011U, 0U));
        network.clock(1000U);
    };

    // a true pre-roaming master ACK: payload byte 0 = $80 only (packet length 7); roaming stays off, the login
    //  completes and the alternate diagnostics port stays enabled
    sendConfigAck({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U });
    CHECK(network.getStatusForTest() == NET_STAT_RUNNING);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK(network.getMasterP25NetId() == 0U);
    CHECK(network.getAllowDiagnosticTransferForTest());
    CHECK(network.getAllowActivityTransferForTest());

    // the same 1-byte ACK without bit 7 still disables diagnostics and activity transfer, as before roaming
    sendConfigAck({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U });
    CHECK(network.getStatusForTest() == NET_STAT_RUNNING);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK_FALSE(network.getAllowDiagnosticTransferForTest());
    CHECK_FALSE(network.getAllowActivityTransferForTest());

    // bit 6 with a WACN ID above $FFFFF is malformed: roaming stays off (the codec tests cover the other identity
    //  rejections)
    sendConfigAck({ 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xC0U, 0x10U, 0x00U, 0x00U, 0x01U, 0x3BU });
    CHECK(network.getStatusForTest() == NET_STAT_RUNNING);
    CHECK_FALSE(network.isP25RoamingActive());
    CHECK(network.getMasterP25NetId() == 0U);
    CHECK(network.getAllowDiagnosticTransferForTest());

    rig.masterReceiver.close();
}

TEST_CASE("Network offers itself as an ISSI gateway and learns its admission from the config ack", "[network][loopback][roaming][isgw]")
{
    LoopbackRig rig(9015U, 0x0000U, 0xF3F6U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;
    network.clock(11000U);

    // payload byte 6 flags: $C0 roaming capable with the alternate diagnostics port, $01 CONFIG_ACK_ISGW; bytes 7-11
    //  WACN $DEE00 and System ID $13B; byte 12 version 1
    const std::vector<uint8_t> admittedAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC1U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
    const std::vector<uint8_t> capableAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0xC0U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U };
    const std::vector<uint8_t> refusedAck = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x80U };

    auto sendConfigAck = [&](const std::vector<uint8_t>& payload) {
        network.setStatusForTest(NET_STAT_WAITING_CONFIG);
        REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, payload,
            { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 0x12345678U, 9015U, 9015U, 0U));
        network.clock(1000U);
        REQUIRE(network.getStatusForTest() == NET_STAT_RUNNING);
    };

    const std::vector<roaming::RfssIdentity> systems = { roaming::RfssIdentity{ 0xA4C21U, 0x2F1U, 0x00U }, roaming::RfssIdentity{ 0xDEE00U, 0x911U, 0x00U } };

    SECTION("Offer_Lists_The_Systems_And_The_Bit_Admits") {
        network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x00U);
        network.setP25RoamingIssiGateway(systems);
        CHECK(network.isP25RoamingIssiGatewayOffered());

        json::object config = network.roamingConfigForTest();
        REQUIRE(config["p25Roaming"].is<json::object>());
        json::object roam = config["p25Roaming"].get<json::object>();
        REQUIRE(roam["isgw"].is<json::object>());
        json::object isgw = roam["isgw"].get<json::object>();
        CHECK(isgw["version"].get<uint32_t>() == roaming::ROAM_CONFIG_ISGW_VERSION);
        REQUIRE(isgw["systems"].is<json::array>());
        json::array offered = isgw["systems"].get<json::array>();
        REQUIRE(offered.size() == 2U);
        json::object first = offered[0U].get<json::object>();
        CHECK(first["netId"].get<uint32_t>() == 0xA4C21U);
        CHECK(first["sysId"].get<uint32_t>() == 0x2F1U);
        json::object second = offered[1U].get<json::object>();
        CHECK(second["netId"].get<uint32_t>() == 0xDEE00U);
        CHECK(second["sysId"].get<uint32_t>() == 0x911U);

        // the codec reads back what was offered
        roaming::RoamingPeerConfig peer;
        REQUIRE(roaming::P25Roaming::parseConfig(config, peer));
        CHECK(peer.isgw);
        REQUIRE(peer.isgwSystems.size() == 2U);
        CHECK(peer.isgwSystems[0U].netId == 0xA4C21U);
        CHECK(peer.isgwSystems[1U].sysId == 0x911U);

        sendConfigAck(admittedAck);
        CHECK(network.isP25RoamingActive());
        CHECK(network.isMasterP25IssiGateway());

        // a capable master that does not set the bit has not admitted the gateway, and every login learns it again
        sendConfigAck(capableAck);
        CHECK(network.isP25RoamingActive());
        CHECK_FALSE(network.isMasterP25IssiGateway());

        sendConfigAck(admittedAck);
        REQUIRE(network.isMasterP25IssiGateway());
        sendConfigAck(refusedAck);
        CHECK_FALSE(network.isP25RoamingActive());
        CHECK_FALSE(network.isMasterP25IssiGateway());
    }

    SECTION("Gateway_Messages_Go_Only_On_An_Admitted_Link") {
        network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x00U);
        network.setP25RoamingIssiGateway(systems);

        uint8_t status[roaming::MSG_ROAM_ISGW_STATUS_LEN];
        REQUIRE(roaming::P25Roaming::encodeIsgwStatus(1U, true, roaming::RoamIsgwRole::STANDBY, 0U, status, sizeof(status)) ==
            roaming::MSG_ROAM_ISGW_STATUS_LEN);
        uint8_t role[roaming::MSG_ROAM_ISGW_ROLE_LEN];
        REQUIRE(roaming::P25Roaming::encodeIsgwRole(1U, roaming::RoamIsgwRole::ACTIVE, 3U, role, sizeof(role)) ==
            roaming::MSG_ROAM_ISGW_ROLE_LEN);

        sendConfigAck(capableAck);
        REQUIRE(network.isP25RoamingActive());
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, status, sizeof(status)));

        sendConfigAck(admittedAck);
        CHECK(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, status, sizeof(status)));

        // only the master gives roles, and the mobility write never carries a gateway message
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_ROLE, role, sizeof(role)));
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_SERVING_REG, status, sizeof(status)));
        CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_ISGW_STATUS, status, sizeof(status)));
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, nullptr, sizeof(status)));
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, status, 0U));

        // the longest envelope fits, one byte more does not
        std::vector<uint8_t> envelope(roaming::MSG_ROAM_ISGW_ENVELOPE_MAX_LEN, 0x00U);
        CHECK(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_ENVELOPE, envelope.data(), (uint32_t)envelope.size()));
        envelope.push_back(0x00U);
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_ENVELOPE, envelope.data(), (uint32_t)envelope.size()));

        sendConfigAck(refusedAck);
        CHECK_FALSE(network.writeIssiGateway(NET_SUBFUNC::ROAM_ISGW_STATUS, status, sizeof(status)));
    }

    SECTION("No_Offer_Without_Systems_Or_Roaming") {
        // a peer that offers no gateway is never admitted as one, whatever the master sets
        network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x00U);
        CHECK_FALSE(network.isP25RoamingIssiGatewayOffered());
        json::object plain = network.roamingConfigForTest()["p25Roaming"].get<json::object>();
        CHECK(plain.find("isgw") == plain.end());
        sendConfigAck(admittedAck);
        CHECK(network.isP25RoamingActive());
        CHECK_FALSE(network.isMasterP25IssiGateway());

        // an identity offered for the login check only carries no gateway offer
        network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x00U, false);
        network.setP25RoamingIssiGateway(systems);
        CHECK_FALSE(network.isP25RoamingIssiGatewayOffered());
        json::object identityOnly = network.roamingConfigForTest()["p25Roaming"].get<json::object>();
        CHECK(identityOnly.find("isgw") == identityOnly.end());
        sendConfigAck(admittedAck);
        CHECK_FALSE(network.isP25RoamingActive());
        CHECK_FALSE(network.isMasterP25IssiGateway());

        // an empty list withdraws the offer
        network.setP25RoamingIdentity(0xDEE00U, 0x13BU, 0x00U);
        network.setP25RoamingIssiGateway(std::vector<roaming::RfssIdentity>());
        CHECK_FALSE(network.isP25RoamingIssiGatewayOffered());
        json::object withdrawn = network.roamingConfigForTest()["p25Roaming"].get<json::object>();
        CHECK(withdrawn.find("isgw") == withdrawn.end());
        sendConfigAck(admittedAck);
        CHECK_FALSE(network.isMasterP25IssiGateway());
    }

    rig.masterReceiver.close();
}

TEST_CASE("Network carries P25 roaming frames and SUID announcements only on a negotiated link", "[network][loopback][roaming]")
{
    LoopbackRig rig(9011U, 0x4141U, 0x4242U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterReceiverQueue = rig.masterReceiverQueue;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    Socket metadataReceiver("127.0.0.1", rig.masterPort + 1U);
    REQUIRE(metadataReceiver.open(AF_INET));
    FrameQueue metadataReceiverQueue(&metadataReceiver, 0x4343U, false);

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9011U);

    uint32_t callbacks = 0U;
    uint8_t receivedSubFunc = 0xFFU;
    std::vector<uint8_t> received;
    network.setP25RoamingCallback([&](uint8_t subFunc, const uint8_t* data, uint32_t length) {
        ++callbacks;
        receivedSubFunc = subFunc;
        received.assign(data, data + length);
    });

    // ROAM_SERVING_REG known-answer bytes from tests/network/P25Roaming_Tests.cpp
    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    const roaming::SUID suid = { 0xDEE00U, 0x911U, 0x0F4240U };

    // not negotiated: nothing is sent and inbound ROAMING frames are dropped
    CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size()));
    CHECK_FALSE(network.announceUnitRegistrationSUID(suid));
    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, reg,
        { NET_FUNC::ROAMING, NET_SUBFUNC::ROAM_SERVING_REG }, 0x2468ACE0U, 9011U, 9011U, 0U));
    network.clock(1000U);
    CHECK(callbacks == 0U);

    network.setP25RoamingActiveForTest(true);

    REQUIRE(network.writeRoaming(NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size()));
    std::string payload;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::ROAMING, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ROAM_SERVING_REG);
    CHECK(fneHeader.getStreamId() != 0U);
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == reg);

    std::vector<uint8_t> tooLong(roaming::MSG_ROAM_ANY_MAX_LEN + 1U, 0x00U);
    CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_SERVING_REG, tooLong.data(), (uint32_t)tooLong.size()));

    // supplementary data messages alone may carry their parameter octets beyond the general limit
    std::vector<uint8_t> sdLongest(roaming::MSG_ROAM_SD_MAX_LEN, 0x00U);
    REQUIRE(network.writeRoaming(NET_SUBFUNC::ROAM_SD_REQ, sdLongest.data(), (uint32_t)sdLongest.size()));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::ROAMING, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ROAM_SD_REQ);
    CHECK(payload.size() == roaming::MSG_ROAM_SD_MAX_LEN);
    std::vector<uint8_t> sdTooLong(roaming::MSG_ROAM_SD_MAX_LEN + 1U, 0x00U);
    CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_SD_REQ, sdTooLong.data(), (uint32_t)sdTooLong.size()));

    REQUIRE(sendLoopbackFrame(masterSenderQueue, networkDestination, networkDestinationLen, reg,
        { NET_FUNC::ROAMING, NET_SUBFUNC::ROAM_SERVING_REG }, 0x2468ACE1U, 9011U, 9011U, 0U));
    network.clock(1000U);
    CHECK(callbacks == 1U);
    CHECK(receivedSubFunc == NET_SUBFUNC::ROAM_SERVING_REG);
    CHECK(received == reg);

    const std::vector<uint8_t> unitBytes = { 0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };
    const std::vector<uint8_t> affilBytes = { 0x0FU, 0x42U, 0x40U, 0x00U, 0x0FU, 0xA1U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U };

    REQUIRE(network.announceUnitRegistrationSUID(suid));
    REQUIRE(waitForFunctionMessage(metadataReceiverQueue, NET_FUNC::ANNOUNCE, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REG_SUID);
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == unitBytes);

    REQUIRE(network.announceUnitDeregistrationSUID(suid));
    REQUIRE(waitForFunctionMessage(metadataReceiverQueue, NET_FUNC::ANNOUNCE, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_DEREG_SUID);
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == unitBytes);

    REQUIRE(network.announceGroupAffiliationSUID(suid, 4001U));
    REQUIRE(waitForFunctionMessage(metadataReceiverQueue, NET_FUNC::ANNOUNCE, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_GRP_AFFIL_SUID);
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == affilBytes);

    REQUIRE(network.announceUnitRegUpdateSUID(std::vector<roaming::SUID>({ suid })));
    REQUIRE(waitForFunctionMessage(metadataReceiverQueue, NET_FUNC::ANNOUNCE, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_UNIT_REGS_SUID);
    std::vector<uint8_t> expectedRegs = { 0x00U, 0x00U, 0x00U, 0x01U };
    expectedRegs.insert(expectedRegs.end(), unitBytes.begin(), unitBytes.end());
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == expectedRegs);

    roaming::SuidAnnouncement aff;
    aff.suid = suid;
    aff.talkgroup = 4001U;
    REQUIRE(network.announceAffiliationUpdateSUID(std::vector<roaming::SuidAnnouncement>({ aff })));
    REQUIRE(waitForFunctionMessage(metadataReceiverQueue, NET_FUNC::ANNOUNCE, payload, fneHeader));
    CHECK(fneHeader.getSubFunction() == NET_SUBFUNC::ANNC_SUBFUNC_AFFILS_SUID);
    std::vector<uint8_t> expectedAffs = { 0x00U, 0x00U, 0x00U, 0x01U };
    expectedAffs.insert(expectedAffs.end(), affilBytes.begin(), affilBytes.end());
    CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == expectedAffs);

    // an out-of-range SUID is never written
    CHECK_FALSE(network.announceUnitRegistrationSUID(roaming::SUID{ 0x100000U, 0x911U, 1U }));

    rig.masterReceiver.close();
    metadataReceiver.close();
}

TEST_CASE("Network grant requests carry the source WACN and System ID in bytes 4-8", "[network][loopback][roaming]")
{
    LoopbackRig rig(9012U, 0x5151U, 0x5252U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterReceiverQueue = rig.masterReceiverQueue;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9012U);
    network.setMasterP25CapableForTest(true);

    // existing callers: bytes 0-10 stay zero
    REQUIRE(network.writeGrantReq(2U, 0x0F4240U, 0x000FA1U, 0U, false, 0x04U));
    std::string payload;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(payload.data());
    for (uint32_t i = 0U; i < 11U; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == 0x00U);
    }
    const uint32_t wireSrcId = GET_UINT24(bytes, 11U);
    CHECK(wireSrcId == 0x0F4240U);

    // a roamer's home system ($DEE00.$911) occupies bytes 4-6 and 7-8
    REQUIRE(network.writeGrantReq(2U, 0x0F4240U, 0x000FA1U, 0U, false, 0x04U, 0xDEE00U, 0x911U));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    const uint8_t expected[11U] = { 0x00U, 0x00U, 0x00U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x00U };
    for (uint32_t i = 0U; i < 11U; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == expected[i]);
    }
    CHECK(bytes[20U] == 2U);
    CHECK(bytes[21U] == 0x04U);

    // an out-of-range source system is never written
    CHECK_FALSE(network.writeGrantReq(2U, 0x0F4240U, 0x000FA1U, 0U, false, 0x04U, 0x100000U, 0x911U));

    // a unit-to-unit request from a unit of this system to a unit of another system flags both facts in byte 19
    REQUIRE(network.writeGrantReq(2U, 1001U, 0x00235BU, 0U, true, 0x04U, 0xDEE00U, 0x911U,
        roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    CHECK(bytes[4U] == 0x0DU);
    CHECK(bytes[5U] == 0xEEU);
    CHECK(bytes[6U] == 0x00U);
    CHECK(bytes[7U] == 0x09U);
    CHECK(bytes[8U] == 0x11U);
    CHECK(bytes[15U] == 0x00U);
    CHECK(bytes[16U] == 0x23U);
    CHECK(bytes[17U] == 0x5BU);
    CHECK(bytes[19U] == 0xE0U);

    // both parties units of the other system
    REQUIRE(network.writeGrantReq(2U, 9051U, 0x00235BU, 0U, true, 0x04U, 0xDEE00U, 0x911U, roaming::ROAM_GRANT_REQ_DST));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    CHECK(bytes[19U] == 0xC0U);

    // a group request from a unit of this system ($001234) on group $0FA1 homed in $DEE00.$911: the destination flag
    //  without the unit-to-unit flag names the group of the system in bytes 4-8
    REQUIRE(network.writeGrantReq(2U, 0x001234U, 0x000FA1U, 0U, false, 0x04U, 0xDEE00U, 0x911U,
        roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    const uint8_t groupRequest[MSG_HDR_SIZE] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x00U, 0x00U,
        0x12U, 0x34U, 0x00U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x60U, 0x02U, 0x04U, 0x00U, 0x00U };
    for (uint32_t i = 0U; i < MSG_HDR_SIZE; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == groupRequest[i]);
    }

    // party flags without a system, an own-system source without a flagged destination, and unknown flag bits
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 1002U, 0U, true, 0x04U, 0U, 0U, roaming::ROAM_GRANT_REQ_DST));
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 1002U, 0U, true, 0x04U, 0xDEE00U, 0x911U, roaming::ROAM_GRANT_REQ_SRC_OWN));
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 1002U, 0U, true, 0x04U, 0xDEE00U, 0x911U, 0x10U));

    rig.masterReceiver.close();
}

TEST_CASE("Network group grant requests name a talker of a third system in bytes 24-31 only toward a master that carries the field",
    "[network][loopback][roaming][talker]")
{
    LoopbackRig rig(9014U, 0x5151U, 0x5252U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterReceiverQueue = rig.masterReceiverQueue;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9014U);
    network.setMasterP25CapableForTest(true);

    const roaming::SUID talker = { 0xBB800U, 0x002U, 1001U };

    // a master that does not carry the field is never sent it
    CHECK_FALSE(network.isP25TalkerSuidActive());
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST, &talker));

    network.setMasterP25TalkerSuidForTest(true);
    REQUIRE(network.isP25TalkerSuidActive());

    // talker $BB800.$002.1001 ($0003E9) asking for group $01F4 homed in $BB800.$004: bytes 4-8 the group's system,
    //  11-13 the talker's Unit ID, 15-17 the group, byte 19 the destination flag alone ($40), 20 the slot, 21 the
    //  service options, then the talker in full in bytes 24-31
    REQUIRE(network.writeGrantReq(2U, 1001U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST, &talker));
    std::string payload;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    REQUIRE(payload.size() == roaming::ROAM_GRANT_REQ_TALKER_LEN);
    const uint8_t expected[32U] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x04U, 0x00U, 0x00U, 0x00U,
        0x03U, 0xE9U, 0x00U, 0x00U, 0x01U, 0xF4U, 0x00U, 0x40U, 0x02U, 0x04U, 0x00U, 0x00U,
        0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(payload.data());
    for (uint32_t i = 0U; i < 32U; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == expected[i]);
    }

    // only a group request flagged by its destination alone names a talker, and only one whose Unit ID it repeats
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U,
        roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN, &talker));
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x235BU, 0U, true, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST, &talker));
    CHECK_FALSE(network.writeGrantReq(2U, 1002U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST, &talker));
    const roaming::SUID none;
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST, &none));

    // without a talker the request keeps its 24 bytes
    REQUIRE(network.writeGrantReq(2U, 1001U, 0x01F4U, 0U, false, 0x04U, 0xBB800U, 0x004U, roaming::ROAM_GRANT_REQ_DST));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REQ, payload, fneHeader));
    CHECK(payload.size() == MSG_HDR_SIZE);

    rig.masterReceiver.close();
}

TEST_CASE("P25 talker SUID field takes the packet pad that follows each P25 frame", "[network][roaming][talker]")
{
    using namespace p25::defines;

    const roaming::SUID talker = { 0xBB800U, 0x002U, 1001U };
    const uint8_t field[8U] = { 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x03U, 0xE9U };

    // DUID in byte 22; the field starts where the frame ends: LDU1 193, LDU2 181, TDU 24, TSDU 69, TDULC 78
    const std::vector<std::pair<uint8_t, uint32_t>> layouts = { { DUID::LDU1, 193U }, { DUID::LDU2, 181U }, { DUID::TDU, 24U },
        { DUID::TSDU, 69U }, { DUID::TDULC, 78U } };
    for (const auto& layout : layouts) {
        INFO("duid $" << std::hex << (uint32_t)layout.first);
        std::vector<uint8_t> message(layout.second + 8U, 0x00U);
        message[22U] = layout.first;
        REQUIRE(BaseNetwork::writeP25TalkerSuid(message.data(), (uint32_t)message.size(), talker));
        CHECK(::memcmp(message.data() + layout.second, field, sizeof(field)) == 0);
        for (uint32_t i = 23U; i < layout.second; i++) {
            CHECK(message[i] == 0x00U);
        }

        roaming::SUID read;
        REQUIRE(BaseNetwork::readP25TalkerSuid(message.data(), (uint32_t)message.size(), read));
        CHECK(read == talker);

        // a frame without its pad, or with the pad zero, names no talker
        CHECK_FALSE(BaseNetwork::readP25TalkerSuid(message.data(), (uint32_t)message.size() - 1U, read));
        REQUIRE_FALSE(BaseNetwork::writeP25TalkerSuid(message.data(), (uint32_t)message.size(), roaming::SUID()));
        CHECK_FALSE(BaseNetwork::readP25TalkerSuid(message.data(), (uint32_t)message.size(), read));
    }

    // a header data unit has no field
    std::vector<uint8_t> hdu(64U, 0x00U);
    hdu[22U] = DUID::HDU;
    CHECK_FALSE(BaseNetwork::writeP25TalkerSuid(hdu.data(), (uint32_t)hdu.size(), talker));
}

TEST_CASE("Network grant releases carry a roaming source's home WACN and System ID in bytes 4-8", "[network][loopback][roaming]")
{
    LoopbackRig rig(9013U, 0x5151U, 0x5252U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterReceiverQueue = rig.masterReceiverQueue;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9013U);

    // an own source keeps the message older peers parse: bytes 0-10 zero
    REQUIRE(network.writeGrantRelease(2U, 1001U, 4001U, 0U, false));
    std::string payload;
    RTPFNEHeader fneHeader;
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REL, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    const uint8_t own[MSG_HDR_SIZE] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
        0x03U, 0xE9U, 0x00U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U };
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(payload.data());
    for (uint32_t i = 0U; i < MSG_HDR_SIZE; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == own[i]);
    }

    // a roamer homed in $BB800.$002 as Unit ID 1001: home system in bytes 4-6 and 7-8, home Unit ID in 11-13 (only
    //  toward a master that answered P25 roaming capable)
    CHECK_FALSE(network.writeGrantRelease(2U, 1001U, 4001U, 0U, false, false, 0xBB800U, 0x002U));
    network.setMasterP25CapableForTest(true);
    REQUIRE(network.writeGrantRelease(2U, 1001U, 4001U, 0U, false, false, 0xBB800U, 0x002U));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REL, payload, fneHeader));
    REQUIRE(payload.size() == MSG_HDR_SIZE);
    const uint8_t roamer[MSG_HDR_SIZE] = {
        0x00U, 0x00U, 0x00U, 0x00U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U,
        0x03U, 0xE9U, 0x00U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U };
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    for (uint32_t i = 0U; i < MSG_HDR_SIZE; i++) {
        INFO("byte " << i);
        CHECK(bytes[i] == roamer[i]);
    }

    // the failed flag stays in byte 21
    REQUIRE(network.writeGrantRelease(2U, 1001U, 4001U, 0U, false, true, 0xBB800U, 0x002U));
    REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REL, payload, fneHeader));
    bytes = reinterpret_cast<const uint8_t*>(payload.data());
    CHECK(bytes[21U] == NET_GRANT_RELEASE_FAILED);

    // an out-of-range source system is never written
    CHECK_FALSE(network.writeGrantRelease(2U, 1001U, 4001U, 0U, false, false, 0x100000U, 0x002U));

    rig.masterReceiver.close();
}

// ---------------------------------------------------------------------------
//  Mixed-Version (Older Master) Compatibility
// ---------------------------------------------------------------------------

TEST_CASE("BaseNetwork classifies the P25 roaming content of a message", "[network][roaming][compat]")
{
    // 24 byte P25 message header: control byte at 14, DUID at 22 (LDU1 $05, PDU $0C)
    auto header = [](uint8_t controlByte, uint8_t duid) {
        std::vector<uint8_t> message(MSG_HDR_SIZE, 0x00U);
        ::memcpy(message.data(), "P25D", 4U);
        message[14U] = controlByte;
        message[22U] = duid;
        return message;
    };
    auto classify = [](FrameQueue::OpcodePair opcode, const std::vector<uint8_t>& data) {
        return BaseNetwork::p25RoamingContent(opcode, data.data(), (uint32_t)data.size());
    };
    const FrameQueue::OpcodePair p25 = { NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_P25 };
    const FrameQueue::OpcodePair grantReq = { NET_FUNC::GRANT_REQ, NET_SUBFUNC::NOP };

    // own-system traffic, as an older peer sends and expects it
    CHECK(classify(p25, header(0x00U, 0x05U)) == P25_ROAMING_CONTENT::NONE);
    CHECK(classify(p25, header(NET_CTRL_U2U | NET_CTRL_GRANT_ENCRYPT | NET_CTRL_ISP, 0x05U)) == P25_ROAMING_CONTENT::NONE);
    CHECK(classify(p25, header(0x04U, 0x0CU)) == P25_ROAMING_CONTENT::NONE);                       // a PDU has no control byte
    CHECK(classify({ NET_FUNC::PROTOCOL, NET_SUBFUNC::PROTOCOL_SUBFUNC_DMR }, header(0x04U, 0x05U)) == P25_ROAMING_CONTENT::NONE);
    CHECK(classify(p25, std::vector<uint8_t>(MSG_HDR_SIZE - 1U, 0x04U)) == P25_ROAMING_CONTENT::NONE);

    // a party named by its home identity
    CHECK(classify(p25, header(0x04U, 0x05U)) == P25_ROAMING_CONTENT::HOME_IDENTITY);
    CHECK(classify(p25, header(0x03U, 0x07U)) == P25_ROAMING_CONTENT::HOME_IDENTITY);              // TSDU, U2U with a flagged destination
    CHECK(classify(p25, header(0x04U, 0x0FU)) == P25_ROAMING_CONTENT::HOME_IDENTITY);              // TDULC

    // GRANT_REQ in the base layout: zero bytes 0-10, Source 11-13, Destination 15-17, byte 19 slot / unit-to-unit
    std::vector<uint8_t> grant(MSG_HDR_SIZE, 0x00U);
    grant[13U] = 0x01U;
    grant[17U] = 0x02U;
    grant[19U] = 0x80U;
    grant[20U] = 0x02U;
    CHECK(classify(grantReq, grant) == P25_ROAMING_CONTENT::NONE);
    grant[19U] = 0x82U;                                                                             // DMR slot 2, unit-to-unit
    CHECK(classify(grantReq, grant) == P25_ROAMING_CONTENT::NONE);
    grant[19U] = 0xC0U;                                                                             // destination party flag
    CHECK(classify(grantReq, grant) == P25_ROAMING_CONTENT::HOME_IDENTITY);
    grant[19U] = 0x80U;
    grant[8U] = 0x11U;                                                                              // home System ID
    CHECK(classify(grantReq, grant) == P25_ROAMING_CONTENT::HOME_IDENTITY);

    // a group voice grant request naming a group homed in another system (no unit-to-unit bit)
    const std::vector<uint8_t> groupGrant = { 0x00U, 0x00U, 0x00U, 0x00U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U, 0x00U, 0x00U, 0x00U,
        0x12U, 0x34U, 0x00U, 0x00U, 0x0FU, 0xA1U, 0x00U, 0x60U, 0x02U, 0x04U, 0x00U, 0x00U };
    CHECK(classify(grantReq, groupGrant) == P25_ROAMING_CONTENT::HOME_IDENTITY);

    // group voice, its grant and its grant denial named by the group's home (LDU1, TSDU, TDU)
    CHECK(classify(p25, header(NET_CTRL_DST_SUID, 0x05U)) == P25_ROAMING_CONTENT::HOME_IDENTITY);
    CHECK(classify(p25, header(NET_CTRL_DST_SUID | NET_CTRL_SRC_SUID, 0x07U)) == P25_ROAMING_CONTENT::HOME_IDENTITY);
    CHECK(classify(p25, header(NET_CTRL_GRANT_DEMAND | NET_CTRL_GRANT_DENIAL | NET_CTRL_DST_SUID, 0x03U)) == P25_ROAMING_CONTENT::HOME_IDENTITY);

    // GRANT_REL in the same layout: bytes 4-8 name a roaming source's home system, byte 19 is slot / unit-to-unit only
    const FrameQueue::OpcodePair grantRel = { NET_FUNC::GRANT_REL, NET_SUBFUNC::NOP };
    CHECK(classify(grantRel, grant) == P25_ROAMING_CONTENT::HOME_IDENTITY);
    grant[8U] = 0x00U;
    CHECK(classify(grantRel, grant) == P25_ROAMING_CONTENT::NONE);
    grant[19U] = 0xE2U;
    CHECK(classify(grantRel, grant) == P25_ROAMING_CONTENT::NONE);
    grant[19U] = 0x80U;

    // the ROAMING function and the SUID announcements; the base announcements are not roaming content
    CHECK(classify({ NET_FUNC::ROAMING, NET_SUBFUNC::ROAM_SERVING_REG }, grant) == P25_ROAMING_CONTENT::NEGOTIATED);
    // 0x07 has no enumerator but stays reserved and classified (roaming::ROAM_ANNC_SUBFUNC_RESERVED)
    CHECK(roaming::ROAM_ANNC_SUBFUNC_RESERVED == 0x07U);
    for (uint8_t subFunc : { 0x04U, 0x05U, 0x06U, 0x07U, 0x92U, 0x93U }) {
        INFO("subFunc " << (uint32_t)subFunc);
        CHECK(classify({ NET_FUNC::ANNOUNCE, (NET_SUBFUNC::ENUM)subFunc }, grant) == P25_ROAMING_CONTENT::NEGOTIATED);
    }
    for (uint8_t subFunc : { 0x00U, 0x01U, 0x02U, 0x03U, 0x90U, 0x91U, 0x9AU }) {
        INFO("subFunc " << (uint32_t)subFunc);
        CHECK(classify({ NET_FUNC::ANNOUNCE, (NET_SUBFUNC::ENUM)subFunc }, grant) == P25_ROAMING_CONTENT::NONE);
    }
}

TEST_CASE("Network toward an older master sends the base wire forms and never P25 roaming content", "[network][loopback][roaming][compat]")
{
    LoopbackRig rig(9013U, 0x6161U, 0x6262U);
    TestableNetwork& network = rig.network;
    FrameQueue& masterReceiverQueue = rig.masterReceiverQueue;
    FrameQueue& masterSenderQueue = rig.masterSenderQueue;
    sockaddr_storage& networkDestination = rig.networkDestination;
    uint32_t& networkDestinationLen = rig.networkDestinationLen;

    // the older master answers the RPTC with the 1 byte payload $80
    std::string configJson;
    completeHandshake(network, masterReceiverQueue, masterSenderQueue, networkDestination, networkDestinationLen, 9013U, &configJson);
    REQUIRE(network.getStatusForTest() == NET_STAT_RUNNING);

    // the RPTC adds one boolean an older master ignores; with no P25 identity configured there is no p25Roaming object
    json::value config;
    REQUIRE(json::parse(config, configJson).empty());
    REQUIRE(config.is<json::object>());
    json::object configObject = config.get<json::object>();
    REQUIRE(configObject["p25HomeIdentity"].is<bool>());
    CHECK(configObject["p25HomeIdentity"].get<bool>());
    REQUIRE(configObject["p25TalkerSuid"].is<bool>());
    CHECK(configObject["p25TalkerSuid"].get<bool>());
    CHECK(configObject.find("p25Roaming") == configObject.end());

    CHECK_FALSE(network.getMasterP25CapableForTest());
    CHECK_FALSE(network.isP25RoamingActive());

    const p25::SiteData previous = p25::lc::LC::getSiteData();
    p25::lc::LC::setSiteData(p25::SiteData(0xBB800U, 0x001U, 1U, 1U, 0U, 1U, 1U, 0U, 0));

    p25::data::LowSpeedData lsd;
    std::vector<uint8_t> voice(p25::defines::P25_LDU_FRAME_LENGTH_BYTES, 0x00U);

    // base header layout (BaseNetwork::createP25_MessageHdr at the base commit): tag 0-3, LCO 4, source 5-7,
    //  destination 8-10, site System ID 11-12, control byte 14, MFId 15, site WACN ID 16-18, LSD 20-21, DUID 22,
    //  frame length 23
    auto expectHeader = [](uint8_t lco, uint32_t srcId, uint32_t dstId, uint8_t controlByte, uint8_t duid, uint8_t frameLength) {
        std::vector<uint8_t> h = { 'P', '2', '5', 'D', lco, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U,
            controlByte, 0x00U, 0x0BU, 0xB8U, 0x00U, 0x00U, 0x00U, 0x00U, duid, frameLength };
        h[5U] = (uint8_t)(srcId >> 16);
        h[6U] = (uint8_t)(srcId >> 8);
        h[7U] = (uint8_t)srcId;
        h[8U] = (uint8_t)(dstId >> 16);
        h[9U] = (uint8_t)(dstId >> 8);
        h[10U] = (uint8_t)dstId;
        return h;
    };
    auto readP25 = [&](std::string& payload) {
        RTPFNEHeader fneHeader;
        REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::PROTOCOL, payload, fneHeader));
        REQUIRE(fneHeader.getSubFunction() == NET_SUBFUNC::PROTOCOL_SUBFUNC_P25);
        REQUIRE(payload.size() >= MSG_HDR_SIZE);
        return std::vector<uint8_t>(payload.begin(), payload.begin() + MSG_HDR_SIZE);
    };

    std::string payload;

    // own-system group call: LDU1 (24 + 154 DFSI octets = $B2) and TDU ($18)
    p25::lc::LC group;
    group.setLCO(p25::defines::LCO::GROUP);
    group.setSrcId(1001U);
    group.setDstId(500U);
    REQUIRE(network.writeP25LDU1(group, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, 0x00U));
    CHECK(readP25(payload) == expectHeader(0x00U, 1001U, 500U, 0x00U, 0x05U, 0xB2U));
    CHECK(payload.size() == P25_LDU1_PACKET_LENGTH + PACKET_PAD);
    network.resetP25();
    REQUIRE(network.writeP25TDU(group, lsd, 0x00U));
    CHECK(readP25(payload) == expectHeader(0x00U, 1001U, 500U, 0x00U, 0x03U, 0x18U));
    CHECK(payload.size() == MSG_HDR_SIZE + PACKET_PAD);
    network.resetP25();

    // own-system unit-to-unit call: LCO $03, unit-to-unit control bit
    p25::lc::LC unit;
    unit.setLCO(p25::defines::LCO::PRIVATE);
    unit.setGroup(false);
    unit.setSrcId(1001U);
    unit.setDstId(1002U);
    REQUIRE(network.writeP25LDU1(unit, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, NET_CTRL_U2U));
    CHECK(readP25(payload) == expectHeader(0x03U, 1001U, 1002U, 0x01U, 0x05U, 0xB2U));
    network.resetP25();

    // a roaming party is never written toward the older master, in any form
    p25::lc::LC roamer = group;
    roamer.setSrcId(0x0F4240U);
    roamer.setNetId(0xDEE00U);
    roamer.setSysId(0x911U);
    CHECK_FALSE(network.writeP25LDU1(roamer, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, NET_CTRL_SRC_SUID));
    CHECK_FALSE(network.writeP25TDU(roamer, lsd, NET_CTRL_SRC_SUID));
    CHECK_FALSE(network.writeP25LDU1(unit, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, NET_CTRL_U2U | NET_CTRL_DST_SUID));
    CHECK_FALSE(network.writeGrantReq(2U, 0x0F4240U, 500U, 0U, false, 0x00U, 0xDEE00U, 0x911U));
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x00235BU, 0U, true, 0x00U, 0xDEE00U, 0x911U,
        roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN));

    // nor a group homed in another system: its voice named by the group's home, or a grant request for it
    p25::lc::LC homedElsewhere = group;
    homedElsewhere.setDstId(0x0FA1U);
    homedElsewhere.setNetId(0xDEE00U);
    homedElsewhere.setSysId(0x911U);
    CHECK_FALSE(network.writeP25LDU1(homedElsewhere, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, NET_CTRL_DST_SUID));
    CHECK_FALSE(network.writeP25TDU(homedElsewhere, lsd, NET_CTRL_GRANT_DEMAND | NET_CTRL_DST_SUID));
    CHECK_FALSE(network.writeGrantReq(2U, 1001U, 0x0FA1U, 0U, false, 0x04U, 0xDEE00U, 0x911U,
        roaming::ROAM_GRANT_REQ_DST | roaming::ROAM_GRANT_REQ_SRC_OWN));
    const std::vector<uint8_t> reg = { 0x01U, 0x08U, 0x12U, 0x34U, 0x56U, 0x78U, 0x0DU, 0xEEU, 0x00U, 0x09U, 0x11U,
        0x0FU, 0x42U, 0x40U, 0x0DU, 0xEEU, 0x00U, 0x01U, 0x3BU, 0x01U, 0x01U };
    CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size()));
    CHECK_FALSE(network.announceUnitRegistrationSUID(roaming::SUID{ 0xDEE00U, 0x911U, 0x0F4240U }));

    // an own-system grant request still goes out in the base layout, and nothing roaming-specific went before it
    REQUIRE(network.writeGrantReq(2U, 1001U, 500U, 0U, false, 0x00U));
    bool granted = false;
    for (uint32_t i = 0U; i < 8U && !granted; i++) {
        RTPHeader rtpHeader;
        RTPFNEHeader fneHeader;
        REQUIRE(waitForFrameMessage(masterReceiverQueue, payload, rtpHeader, fneHeader));
        CHECK(fneHeader.getFunction() != NET_FUNC::ROAMING);
        CHECK(fneHeader.getFunction() != NET_FUNC::PROTOCOL);
        if (fneHeader.getFunction() == NET_FUNC::GRANT_REQ) {
            granted = true;
            const std::vector<uint8_t> expected = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
                0x00U, 0x03U, 0xE9U, 0x00U, 0x00U, 0x01U, 0xF4U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U };
            CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == expected);
        }
    }
    CHECK(granted);

    // the grant release of a roaming source is never written; an own-system release goes out in the base layout
    CHECK_FALSE(network.writeGrantRelease(2U, 0x0F4240U, 500U, 0U, false, false, 0xDEE00U, 0x911U));
    REQUIRE(network.writeGrantRelease(2U, 1001U, 500U, 0U, false, false));
    {
        RTPFNEHeader fneHeader;
        REQUIRE(waitForFunctionMessage(masterReceiverQueue, NET_FUNC::GRANT_REL, payload, fneHeader));
        const std::vector<uint8_t> expected = { 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
            0x00U, 0x03U, 0xE9U, 0x00U, 0x00U, 0x01U, 0xF4U, 0x00U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U };
        CHECK(std::vector<uint8_t>(payload.begin(), payload.end()) == expected);
    }

    // a current master that did not negotiate roaming with this host (a voice channel) accepts a party named by its
    //  home identity, but never the ROAMING function
    network.setMasterP25CapableForTest(true);
    REQUIRE(network.writeP25LDU1(roamer, lsd, voice.data(), p25::defines::FrameType::DATA_UNIT, NET_CTRL_SRC_SUID));
    const std::vector<uint8_t> flagged = readP25(payload);
    CHECK(flagged[14U] == NET_CTRL_SRC_SUID);
    CHECK(flagged[11U] == 0x09U);
    CHECK(flagged[12U] == 0x11U);
    network.resetP25();
    CHECK_FALSE(network.writeRoaming(NET_SUBFUNC::ROAM_SERVING_REG, reg.data(), (uint32_t)reg.size()));

    p25::lc::LC::setSiteData(previous);
    rig.masterReceiver.close();
}

TEST_CASE("Network sends and receives explicit provisioning transactions", "[network][provisioning][socket]")
{
    const uint32_t peerId = 4242U;
    const uint16_t masterPort = reserveLoopbackPort();
    REQUIRE(masterPort > 0U);
    REQUIRE(masterPort < 65535U);
    const uint16_t localPort = reserveLoopbackPort();
    REQUIRE(localPort != 0U);
    Socket traffic("127.0.0.1", masterPort);
    Socket metadata("127.0.0.1", static_cast<uint16_t>(masterPort + 1U));
    REQUIRE(traffic.open(AF_INET));
    REQUIRE(metadata.open(AF_INET));
    FrameQueue trafficQueue(&traffic, 9999U, false);
    FrameQueue metadataQueue(&metadata, 9999U, false);
    sockaddr_storage destination {};
    uint32_t destinationLength = 0U;
    REQUIRE(Socket::lookup("127.0.0.1", localPort, destination, destinationLength) == 0);
    TestableNetwork network("127.0.0.1", masterPort, localPort, peerId, "provision-password",
        true, false, true, true, true, true, true, true, true, true, false, false);
    REQUIRE_FALSE(network.writeProvisioningRequest(provisioning::PeerType::HOST));
    network.enable(true);
    REQUIRE(network.open());

    uint32_t callbacks = 0U;
    provisioning::Bundle received;
    std::string failure;
    network.setProvisioningResponseCallback([&](const provisioning::Bundle& bundle, const std::string& error) {
        REQUIRE_FALSE(network.hasPendingProvisioning());
        ++callbacks;
        received = bundle;
        failure = error;
    });

    const auto begin = [&](uint32_t timeoutMs) {
        REQUIRE(network.writeProvisioningRequest(provisioning::PeerType::HOST, timeoutMs));
        REQUIRE(network.hasPendingProvisioning());
        std::string payload;
        RTPHeader rtp;
        RTPFNEHeader fne;
        REQUIRE(waitForFrameMessage(metadataQueue, payload, rtp, fne));
        REQUIRE(fne.getFunction() == NET_FUNC::PROVISION);
        REQUIRE(fne.getSubFunction() == NET_SUBFUNC::NOP);
        REQUIRE(fne.getPeerId() == peerId);
        REQUIRE(fne.getStreamId() != 0U);
        provisioning::Request request;
        REQUIRE(provisioning::Provisioning::decodeRequest(reinterpret_cast<const uint8_t*>(payload.data()), payload.size(),
            "provision-password", static_cast<uint32_t>(std::time(nullptr)), request));
        REQUIRE(request.peerId == peerId);
        return std::make_pair(request, fne.getStreamId());
    };
    const auto responseFragments = [&](const provisioning::Bundle& bundle, const provisioning::Request& request, bool tamper) {
        std::vector<uint8_t> wire;
        REQUIRE(provisioning::Provisioning::encodeBundle(bundle, request.nonce, "provision-password", wire));
        if (tamper)
            wire.back() ^= 1U;
        PacketBuffer packets(true, "Network provisioning test");
        REQUIRE(packets.encode(wire.data(), wire.size()));
        std::vector<std::vector<uint8_t>> fragments;
        // Deliberately deliver legacy block zero last to exercise real reassembly.
        for (size_t i = packets.fragments.size(); i > 0U; --i) {
            auto fragment = packets.fragments.find(static_cast<uint16_t>(i - 1U));
            REQUIRE(fragment != packets.fragments.end());
            fragments.emplace_back(fragment->second->data, fragment->second->data + FRAG_SIZE);
        }
        return fragments;
    };
    const auto send = [&](const std::vector<std::vector<uint8_t>>& fragments, uint32_t streamId, FrameQueue& sender) {
        for (const auto& fragment : fragments) {
            REQUIRE(sendLoopbackFrame(sender, destination, destinationLength, fragment,
                { NET_FUNC::PROVISION, NET_SUBFUNC::NOP }, streamId, peerId, 9999U, RTP_END_OF_CALL_SEQ));
            network.clock(1U);
        }
    };
    const auto pump = [&]() {
        for (uint32_t i = 0U; i < 50U && callbacks == 0U; ++i) {
            network.clock(1U);
            std::this_thread::sleep_for(std::chrono::milliseconds(1U));
        }
    };

    provisioning::Bundle bundle;
    bundle.peerId = peerId;
    bundle.configuration = "system:\n    identity: managed\nnetwork:\n    remoteProvision: true\n    updateLookups: true\n";
    bundle.identifierTable = "0,851000000,6.25,-45,12.5\n";
    for (uint32_t i = 0U; i < 200U; ++i)
        bundle.configuration += "# unique comment " + std::to_string(i * 7919U) + "\n";

    SECTION("full response before registration and duplicate completion")
    {
        const auto transaction = begin(1000U);
        REQUIRE_FALSE(network.writeProvisioningRequest(provisioning::PeerType::PATCH));
        const auto fragments = responseFragments(bundle, transaction.first, false);
        REQUIRE(fragments.size() > 1U);
        send({ fragments.front() }, transaction.second, metadataQueue);
        REQUIRE(callbacks == 0U);
        send(fragments, transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty());
        REQUIRE(received.configuration == bundle.configuration);
        REQUIRE(received.identifierTable == bundle.identifierTable);
        REQUIRE(network.getStatusForTest() == NET_STAT_WAITING_CONNECT);
        send(fragments, transaction.second, metadataQueue);
        REQUIRE(callbacks == 1U);
    }
    SECTION("pre-login provisioning suppresses the normal handshake")
    {
        begin(30000U);
        network.clock(11000U);
        REQUIRE(network.hasPendingProvisioning());
        REQUIRE(network.getStatusForTest() == NET_STAT_WAITING_CONNECT);
        int length = 0;
        sockaddr_storage source {};
        uint32_t sourceLength = 0U;
        REQUIRE(trafficQueue.read(length, source, sourceLength) == nullptr);
        REQUIRE(sendLoopbackFrame(trafficQueue, destination, destinationLength, std::vector<uint8_t>(10U, 0U),
            { NET_FUNC::ACK, NET_SUBFUNC::NOP }, 1U, peerId, 9999U, RTP_END_OF_CALL_SEQ));
        network.clock(1U);
        REQUIRE(network.getStatusForTest() == NET_STAT_WAITING_CONNECT);
        REQUIRE(callbacks == 0U);
    }
    SECTION("invalid options never start a transaction")
    {
        REQUIRE_FALSE(network.writeProvisioningRequest(provisioning::PeerType::HOST, 0U));
        REQUIRE_FALSE(network.writeProvisioningRequest(provisioning::PeerType::HOST, 120001U));
        REQUIRE_FALSE(network.writeProvisioningRequest(static_cast<provisioning::PeerType>(0U)));
        network.setStatusForTest(NET_STAT_WAITING_LOGIN);
        REQUIRE_FALSE(network.writeProvisioningRequest(provisioning::PeerType::HOST));
        REQUIRE_FALSE(network.hasPendingProvisioning());
        REQUIRE(callbacks == 0U);
    }
    SECTION("existing transport encryption also protects provisioning")
    {
        std::array<uint8_t, 32U> key {};
        key.fill(0x37U);
        network.setPresharedKey(key.data());
        metadata.setPresharedKey(key.data());
        const auto transaction = begin(1000U);
        send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty());
        REQUIRE(received.identifierTable == bundle.identifierTable);
    }
    SECTION("authenticated status responses")
    {
        for (auto status : { provisioning::Status::UNASSIGNED,
                 provisioning::Status::INCOMPATIBLE, provisioning::Status::UNAVAILABLE }) {
            const auto transaction = begin(1000U);
            bundle.status = status;
            bundle.configuration.clear();
            bundle.identifierTable.clear();
            callbacks = 0U;
            send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
            pump();
            REQUIRE(callbacks == 1U);
            REQUIRE(failure.empty());
            REQUIRE(received.status == status);
        }
    }
    SECTION("metadata source and transaction stream are enforced")
    {
        const auto transaction = begin(1000U);
        const auto fragments = responseFragments(bundle, transaction.first, false);
        send(fragments, transaction.second, trafficQueue);
        REQUIRE(callbacks == 0U);
        send(fragments, transaction.second ^ 0x80000000U, metadataQueue);
        REQUIRE(callbacks == 0U);
        REQUIRE(network.hasPendingProvisioning());
        send(fragments, transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty());
    }
    SECTION("invalid authentication is rejected")
    {
        const auto transaction = begin(1000U);
        send(responseFragments(bundle, transaction.first, true), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE_FALSE(failure.empty());
        REQUIRE_FALSE(network.hasPendingProvisioning());
    }
    SECTION("nonce identity and type are checked")
    {
        const auto transaction = begin(1000U);
        auto request = transaction.first;
        SECTION("wrong nonce")
        {
            request.nonce[0U] ^= 1U;
        }
        SECTION("wrong payload peer")
        {
            bundle.peerId += 1U;
        }
        SECTION("wrong executable")
        {
            bundle.type = provisioning::PeerType::PATCH;
        }
        send(responseFragments(bundle, request, false), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE_FALSE(failure.empty());
    }
    SECTION("managed asset validation precedes callback success")
    {
        const auto transaction = begin(1000U);
        bundle.configuration = "system:\n    identity: managed\nnetwork:\n    remoteProvision: true\n    updateLookups: false\n";
        send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE_FALSE(failure.empty());
    }
    SECTION("managed connection settings are accepted before composition")
    {
        const auto transaction = begin(1000U);
        bundle.configuration += "    password: remote-password\n";
        send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty());
        REQUIRE(received.configuration == bundle.configuration);
    }
    SECTION("short fragments fail without indexing")
    {
        const auto transaction = begin(1000U);
        send({ std::vector<uint8_t>(1U, 0U) }, transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE_FALSE(failure.empty());
    }
    SECTION("timeout releases partial state and allows a fresh request")
    {
        const auto transaction = begin(10U);
        auto fragments = responseFragments(bundle, transaction.first, false);
        send({ fragments.front() }, transaction.second, metadataQueue);
        REQUIRE(callbacks == 0U);
        network.clock(10U);
        REQUIRE(callbacks == 1U);
        REQUIRE_FALSE(failure.empty());
        REQUIRE_FALSE(network.hasPendingProvisioning());
        const auto next = begin(1000U);
        REQUIRE(next.first.nonce != transaction.first.nonce);
        REQUIRE(next.second != transaction.second);
        callbacks = 0U;
        send(fragments, transaction.second, metadataQueue);
        REQUIRE(callbacks == 0U);
        send(responseFragments(bundle, next.first, false), next.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty());
    }
    SECTION("close reopen and disable cancel without callbacks")
    {
        begin(1000U);
        SECTION("close")
        {
            network.close();
        }
        SECTION("reopen")
        {
            REQUIRE(network.open());
        }
        SECTION("disable")
        {
            network.enable(false);
        }
        REQUIRE_FALSE(network.hasPendingProvisioning());
        REQUIRE(callbacks == 0U);
    }
    SECTION("callback may start the next request")
    {
        const auto transaction = begin(1000U);
        bool nextSent = false;
        network.setProvisioningResponseCallback([&](const provisioning::Bundle&, const std::string& error) {
            ++callbacks;
            REQUIRE(error.empty());
            nextSent = network.writeProvisioningRequest(provisioning::PeerType::HOST);
        });
        send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
        pump();
        REQUIRE(callbacks == 1U);
        REQUIRE(nextSent);
        REQUIRE(network.hasPendingProvisioning());
    }
    SECTION("running connection keeps its socket and clocks heartbeat timers")
    {
        completeHandshake(network, trafficQueue, trafficQueue, destination, destinationLength, peerId);
        REQUIRE(network.getStatusForTest() == NET_STAT_RUNNING);
        const auto transaction = begin(1000U);
        network.retryClock(network.retrySeconds() * 1000U);
        bool expectFailure = false;
        SECTION("fragment receipt")
        {
            send(responseFragments(bundle, transaction.first, false), transaction.second, metadataQueue);
            pump();
        }
        SECTION("provisioning timeout")
        {
            expectFailure = true;
            network.clock(1000U);
        }
        REQUIRE(callbacks == 1U);
        REQUIRE(failure.empty() == !expectFailure);
        REQUIRE(network.getStatusForTest() == NET_STAT_RUNNING);
        std::string ping;
        RTPHeader rtp;
        RTPFNEHeader fne;
        REQUIRE(waitForFrameMessage(trafficQueue, ping, rtp, fne));
        REQUIRE(fne.getFunction() == NET_FUNC::PING);
    }
    network.close();
}
