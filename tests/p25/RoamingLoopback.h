// SPDX-License-Identifier: GPL-2.0-only
/*
 * Digital Voice Modem - Test Suite
 * GPLv2 Open Source. Use is subject to license terms.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 *
 */
/**
 * @file RoamingLoopback.h
 * @ingroup host_p25
 *
 * Socket-free loopback harness joining real P25 host controllers, their real host network stacks, real FNE traffic
 * networks and real upstream FNE peer links in one process. Only the UDP socket of every network object is replaced:
 * every frame a host or FNE writes is captured with its real RTP and FNE headers and delivered to the real receive
 * path of the endpoint it is addressed to.
 */
#if !defined(__ROAMING_LOOPBACK_H__)
#define __ROAMING_LOOPBACK_H__

#include "host/Defines.h"
#include "host/HostTestHooks.h"
#include "host/modem/Modem.h"
#include "host/p25/Control.h"
#include "modem/port/IModemPort.h"
#include "fne/FNETestHooks.h"
#include "fne/network/P25RoamingConfig.h"
#include "fne/network/PeerNetwork.h"
#include "fne/HostFNE.h"
#include "common/lookups/AdjSiteMapLookup.h"
#include "common/lookups/ChannelLookup.h"
#include "common/lookups/IdenTableLookup.h"
#include "common/lookups/PeerListLookup.h"
#include "common/lookups/RSSIInterpolator.h"
#include "common/lookups/RadioAliasLookup.h"
#include "common/lookups/RadioIdLookup.h"
#include "common/lookups/TalkgroupRulesLookup.h"
#include "common/network/FrameQueue.h"
#include "common/network/NetRPC.h"
#include "common/network/Network.h"
#include "common/network/RawFrameQueue.h"
#include "common/network/RPCHeader.h"
#include "common/network/udp/Socket.h"
#include "common/Utils.h"
#include "common/p25/NID.h"
#include "common/p25/P25Defines.h"
#include "common/p25/P25Utils.h"
#include "common/p25/data/Assembler.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/SiteData.h"
#include "common/p25/lc/LC.h"
#include "common/p25/lc/TDULC.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/yaml/Yaml.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

extern network::NetRPC* g_RPC;

namespace roamloop
{
    // ---------------------------------------------------------------------------
    //  Constants
    // ---------------------------------------------------------------------------

    /** @brief Password every loopback peer logs in with. */
    const char* const PASSWORD = "loopback-password";
    /** @brief Address every loopback endpoint is reached at; endpoints differ by port only. */
    const char* const ADDRESS = "127.0.0.1";
    /** @brief First WUID of a host's roaming pool. */
    const uint32_t WUID_START = 9000000U;
    /** @brief Last WUID of a host's roaming pool. */
    const uint32_t WUID_END = 9000010U;
    /** @brief Native modem RF PDU pacing guard in milliseconds (P25_PDU_NATIVE_MODEM_GUARD_MS of host/p25/packet/Data.cpp). */
    const uint32_t PDU_PACING_GUARD_MS = 750U;
    /** @brief Upper bound on pump passes before the harness reports a message storm. */
    const uint32_t MAX_PUMP_PASSES = 2000U;
    /** @brief RPC port of the first voice channel host of a site (a site's control channel host has none of its own). */
    const uint16_t RPC_PORT_BASE = 9900U;

    /** @brief LDU1 of the 1011 Hz test pattern from the firmware calibration constants (without the leading tag). */
    static const uint8_t CAL_LDU1[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
        0x55U, 0x75U, 0xF5U, 0xFFU, 0x77U, 0xFFU, 0x29U, 0x35U, 0x54U, 0x7BU, 0xCBU, 0x19U, 0x4DU, 0x0DU, 0xCEU, 0x24U, 0xA1U, 0x24U,
        0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB9U, 0x18U, 0x44U, 0xFCU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xE4U, 0xE2U, 0x4AU, 0x10U,
        0x90U, 0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4CU, 0xFCU, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xC0U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x02U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x94U,
        0x89U, 0xD8U, 0x39U, 0x00U, 0x00U, 0x00U, 0x00U, 0x1CU, 0x38U, 0x24U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U,
        0x18U, 0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0xB0U, 0x00U, 0x00U, 0x00U, 0x00U, 0x70U, 0xE2U, 0x4AU, 0x12U, 0x40U,
        0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x6DU, 0xE5U, 0xD5U, 0x48U,
        0xADU, 0xE3U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x08U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x24U,
        0xD8U, 0x3BU, 0xA1U, 0x41U, 0xC2U, 0xD2U, 0xBAU, 0x38U, 0x90U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U, 0x60U,
        0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0x94U, 0xC8U, 0xFBU, 0x02U, 0x35U, 0xA4U, 0xE2U, 0x4AU, 0x12U, 0x43U, 0x50U,
        0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x58U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xC0U, 0x00U, 0x00U, 0x00U, 0x0CU,
        0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB8U, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xE4U
    };

    /** @brief LDU2 of the 1011 Hz test pattern from the firmware calibration constants (without the leading tag). */
    static const uint8_t CAL_LDU2[p25::defines::P25_LDU_FRAME_LENGTH_BYTES] = {
        0x55U, 0x75U, 0xF5U, 0xFFU, 0x77U, 0xFFU, 0x29U, 0x3AU, 0xB8U, 0xA4U, 0xEFU, 0xB0U, 0x9AU, 0x8AU, 0xCEU, 0x24U, 0xA1U, 0x24U,
        0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB9U, 0x18U, 0x44U, 0xFCU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xECU, 0xE2U, 0x4AU, 0x10U,
        0x90U, 0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4CU, 0xFCU, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x40U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x02U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x94U,
        0x89U, 0xD8U, 0x3BU, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x38U, 0x24U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U,
        0x18U, 0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0x90U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0xE2U, 0x4AU, 0x12U, 0x40U,
        0xD4U, 0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x16U, 0x29U, 0x62U, 0x76U, 0x0EU, 0xE0U, 0xE0U, 0x00U, 0x00U,
        0x00U, 0x03U, 0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x08U, 0xF8U, 0x6EU, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x24U,
        0xD8U, 0x39U, 0xAEU, 0x8BU, 0x48U, 0xB6U, 0x49U, 0x38U, 0x90U, 0xA1U, 0x24U, 0x35U, 0x0CU, 0xF0U, 0x2FU, 0x86U, 0xE4U, 0x60U,
        0x44U, 0xFFU, 0x05U, 0x8AU, 0x58U, 0x9DU, 0x83U, 0xB9U, 0xA8U, 0xF4U, 0xF1U, 0xFDU, 0x60U, 0xE2U, 0x4AU, 0x12U, 0x43U, 0x50U,
        0x33U, 0xC0U, 0xBEU, 0x1BU, 0x91U, 0x84U, 0x4FU, 0xF0U, 0x58U, 0x29U, 0x62U, 0x76U, 0x0EU, 0x40U, 0x00U, 0x00U, 0x00U, 0x0CU,
        0x89U, 0x28U, 0x49U, 0x0DU, 0x43U, 0x3CU, 0x0BU, 0xE1U, 0xB8U, 0x46U, 0x11U, 0x3FU, 0xC1U, 0x62U, 0x96U, 0x27U, 0x60U, 0xECU
    };

    // ---------------------------------------------------------------------------
    //  Global Functions
    // ---------------------------------------------------------------------------

    /**
     * @brief Resolves the loopback socket address of an endpoint port.
     * @param port Port number.
     * @param[out] addrLen Address length.
     * @returns sockaddr_storage Address.
     */
    inline sockaddr_storage endpointAddress(uint16_t port, uint32_t& addrLen)
    {
        sockaddr_storage address;
        ::memset(&address, 0x00U, sizeof(address));
        addrLen = 0U;
        network::udp::Socket::lookup(ADDRESS, port, address, addrLen);
        return address;
    }

    /**
     * @brief Extracts the 9 link control octets and the 9 RS(24,12,13) parity octets an aired LDU1 carries (the six
     *  groups of four codewords between its voice frames, as LC::decodeLDU1 reads them).
     * @param[in] ldu1 LDU1 frame without the modem tag and length.
     * @returns std::vector<uint8_t> Link control word (18 octets).
     */
    inline std::vector<uint8_t> ldu1LinkControlWord(const uint8_t* ldu1)
    {
        const uint32_t ranges[6U][2U] = { { 410U, 452U }, { 600U, 640U }, { 788U, 830U }, { 978U, 1020U },
            { 1168U, 1208U }, { 1356U, 1398U } };

        std::vector<uint8_t> word(18U, 0x00U);
        uint32_t m = 0U;
        for (uint32_t r = 0U; r < 6U; r++) {
            uint8_t raw[6U];
            ::memset(raw, 0x00U, sizeof(raw));
            p25::P25Utils::decode(ldu1, raw, ranges[r][0U], ranges[r][1U]);
            for (uint32_t cw = 0U; cw < 4U; cw++) {
                for (uint32_t b = 0U; b < 6U; b++) {
                    WRITE_BIT(word.data(), m, READ_BIT(raw, (cw * 10U) + b) != 0U);
                    m++;
                }
            }
        }

        return word;
    }

    /**
     * @brief Names the private members of NetRPC the loopback replaces (its UDP socket and frame queue), through the
     *  explicit instantiation idiom, which the language permits to ignore access control.
     * @ingroup host_p25
     */
    namespace rpcaccess
    {
        template<typename Tag, typename Tag::type Member>
        struct Grant {
            friend typename Tag::type grant(Tag) { return Member; }
        };

        struct SocketTag {
            typedef network::udp::Socket* network::NetRPC::* type;
            friend type grant(SocketTag);
        };
        struct QueueTag {
            typedef network::RawFrameQueue* network::NetRPC::* type;
            friend type grant(QueueTag);
        };

        template struct Grant<SocketTag, &network::NetRPC::m_socket>;
        template struct Grant<QueueTag, &network::NetRPC::m_frameQueue>;
    } // namespace rpcaccess

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief UDP socket replacement that keeps the datagrams written to it and returns the datagrams delivered to it.
     * @ingroup host_p25
     */
    class LoopbackSocket : public network::udp::Socket {
    public:
        /**
         * @brief One captured or delivered datagram.
         * @ingroup host_p25
         */
        struct Datagram {
            std::vector<uint8_t> data;          //!< Datagram bytes (RTP header, FNE header and message).
            sockaddr_storage address;           //!< Destination of a written datagram, source of a delivered one.
            uint32_t addrLen = 0U;              //!< Address length.
        };

        /**
         * @brief Initializes a new instance of the LoopbackSocket class.
         */
        LoopbackSocket() : network::udp::Socket((uint16_t)0U), m_outbound(), m_inbound() { /* stub */ }

        using network::udp::Socket::write;

        /**
         * @brief Returns the next delivered datagram.
         * @param[out] buffer Buffer receiving the datagram.
         * @param length Buffer length in bytes.
         * @param[out] address Source address of the datagram.
         * @param[out] addrLen Source address length.
         * @returns ssize_t Datagram length in bytes, or 0 when nothing is waiting.
         */
        ssize_t read(uint8_t* buffer, uint32_t length, sockaddr_storage& address, uint32_t& addrLen) noexcept override
        {
            if (m_inbound.empty()) {
                return 0;
            }

            Datagram datagram = m_inbound.front();
            m_inbound.pop_front();
            const uint32_t copied = std::min<uint32_t>(length, (uint32_t)datagram.data.size());
            ::memcpy(buffer, datagram.data.data(), copied);
            address = datagram.address;
            addrLen = datagram.addrLen;
            return (ssize_t)copied;
        }

        /**
         * @brief Captures one written datagram.
         * @param[in] buffer Datagram bytes.
         * @param length Datagram length in bytes.
         * @param address Destination address.
         * @param addrLen Destination address length.
         * @param[out] lenWritten Bytes written.
         * @returns bool Always true.
         */
        bool write(const uint8_t* buffer, uint32_t length, const sockaddr_storage& address, uint32_t addrLen,
            ssize_t* lenWritten = nullptr) noexcept override
        {
            Datagram datagram;
            datagram.data.assign(buffer, buffer + length);
            datagram.address = address;
            datagram.addrLen = addrLen;
            m_outbound.push_back(datagram);
            if (lenWritten != nullptr) {
                *lenWritten = (ssize_t)length;
            }

            return true;
        }

        /**
         * @brief Captures every queued datagram, releasing them as the real socket does.
         * @param buffers Queued datagrams.
         * @param[out] lenWritten Bytes written.
         * @returns bool True if any datagram was captured.
         */
        bool write(network::udp::BufferQueue* buffers, ssize_t* lenWritten = nullptr) noexcept override
        {
            ssize_t total = 0;
            bool any = false;
            while (buffers != nullptr && !buffers->empty()) {
                network::udp::UDPDatagram* packet = buffers->front();
                buffers->pop();
                if (packet == nullptr) {
                    continue;
                }

                if (packet->buffer != nullptr) {
                    write(packet->buffer, (uint32_t)packet->length, packet->address, packet->addrLen);
                    total += (ssize_t)packet->length;
                    any = true;
                    delete[] packet->buffer;
                }

                delete packet;
            }

            if (lenWritten != nullptr) {
                *lenWritten = total;
            }

            return any;
        }

        /**
         * @brief Takes every datagram written since the last call.
         * @returns std::vector<Datagram> Written datagrams in write order.
         */
        std::vector<Datagram> takeOutbound()
        {
            std::vector<Datagram> taken(m_outbound.begin(), m_outbound.end());
            m_outbound.clear();
            return taken;
        }

        /**
         * @brief Queues a datagram for a later read.
         * @param datagram Datagram (its address is the source).
         */
        void deliver(const Datagram& datagram) { m_inbound.push_back(datagram); }

        /**
         * @brief Gets whether a delivered datagram waits to be read.
         * @returns bool True if a datagram waits.
         */
        bool hasInbound() const { return !m_inbound.empty(); }

    private:
        std::deque<Datagram> m_outbound;
        std::deque<Datagram> m_inbound;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Loopback socket of a host's RPC: every datagram written to it is handed to the route at once, on the
     *  writing thread, so an RPC request is answered before the blocking request that sent it returns (in production
     *  the target's RPC thread answers while the requester waits up to 200 ms).
     * @ingroup host_p25
     */
    class LoopbackRpcSocket final : public LoopbackSocket {
    public:
        /**
         * @brief Delivers a written datagram to its destination.
         * @param datagram Written datagram (the address is the destination).
         * @returns bool True if the destination took it; false if nothing listens at the destination.
         */
        typedef std::function<bool(const Datagram& datagram)> Route;

        /**
         * @brief Initializes a new instance of the LoopbackRpcSocket class.
         * @param route Delivery function.
         */
        explicit LoopbackRpcSocket(const Route& route) : m_route(route) { /* stub */ }

        using LoopbackSocket::write;

        /**
         * @brief Hands one written datagram to the route.
         * @param[in] buffer Datagram bytes.
         * @param length Datagram length in bytes.
         * @param address Destination address.
         * @param addrLen Destination address length.
         * @param[out] lenWritten Bytes written.
         * @returns bool True if the destination took the datagram.
         */
        bool write(const uint8_t* buffer, uint32_t length, const sockaddr_storage& address, uint32_t addrLen,
            ssize_t* lenWritten = nullptr) noexcept override
        {
            Datagram datagram;
            datagram.data.assign(buffer, buffer + length);
            datagram.address = address;
            datagram.addrLen = addrLen;
            if (lenWritten != nullptr) {
                *lenWritten = (ssize_t)length;
            }

            return m_route(datagram);
        }

    private:
        Route m_route;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Real host network stack (network::Network) whose UDP socket is a loopback socket.
     * @ingroup host_p25
     */
    class LoopbackHostNetwork final : public network::Network {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackHostNetwork class, as Host::createNetwork() builds one for P25.
         * @param fnePort Traffic port of the FNE this host logs in to.
         * @param peerId Peer ID.
         */
        LoopbackHostNetwork(uint16_t fnePort, uint32_t peerId) :
            network::Network(ADDRESS, fnePort, 0U, peerId, PASSWORD, true, false, false, true, false, false, true, true,
                false, false, false, false, false),
            m_loopback(nullptr)
        {
            delete m_frameQueue;
            delete m_socket;
            m_loopback = new LoopbackSocket();
            m_socket = m_loopback;
            m_frameQueue = new network::FrameQueue(m_socket, peerId, false);
        }

        /**
         * @brief Gets the loopback socket.
         * @returns LoopbackSocket* Socket (owned by the network).
         */
        LoopbackSocket* loopback() const { return m_loopback; }

        /**
         * @brief Starts the real login exchange (RPTL), as Network::clock() does once its socket is open.
         */
        void startLogin()
        {
            enable(true);
            open();
            m_status = network::NET_STAT_WAITING_LOGIN;
            writeLogin();
            m_timeoutTimer.start();
            m_retryTimer.start();
        }

    private:
        LoopbackSocket* m_loopback;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Real upstream FNE peer link (network::PeerNetwork) whose UDP socket is a loopback socket.
     * @ingroup host_p25
     */
    class LoopbackPeerNetwork final : public network::PeerNetwork {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackPeerNetwork class, as HostFNE::createPeerNetworks() builds one.
         * @param fnePort Traffic port of the upstream FNE.
         * @param peerId Peer ID of the link.
         */
        LoopbackPeerNetwork(uint16_t fnePort, uint32_t peerId) :
            network::PeerNetwork(ADDRESS, fnePort, 0U, peerId, PASSWORD, true, false, false, true, false, false, true, true,
                false, false, false, false),
            m_loopback(nullptr)
        {
            delete m_frameQueue;
            delete m_socket;
            m_loopback = new LoopbackSocket();
            m_socket = m_loopback;
            m_frameQueue = new network::FrameQueue(m_socket, peerId, false);
        }

        /**
         * @brief Gets the loopback socket.
         * @returns LoopbackSocket* Socket (owned by the network).
         */
        LoopbackSocket* loopback() const { return m_loopback; }

        /**
         * @brief Starts the real login exchange (RPTL), as Network::clock() does once its socket is open.
         */
        void startLogin()
        {
            enable(true);
            open();
            m_status = network::NET_STAT_WAITING_LOGIN;
            writeLogin();
            m_timeoutTimer.start();
            m_retryTimer.start();
        }

    private:
        LoopbackSocket* m_loopback;
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Modem port that accepts every write and never has data to read.
     * @ingroup host_p25
     */
    class LoopbackModemPort final : public modem::port::IModemPort {
    public:
        /**
         * @brief Finalizes an instance of the LoopbackModemPort class.
         */
        ~LoopbackModemPort() override = default;
        /**
         * @brief Opens the modem port.
         * @returns bool Always true.
         */
        bool open() override { return true; }
        /**
         * @brief Reads data from the modem port.
         * @param buffer Buffer.
         * @param length Buffer length.
         * @returns int Always 0.
         */
        int read(uint8_t* buffer, uint32_t length) override
        {
            (void)buffer;
            (void)length;
            return 0;
        }
        /**
         * @brief Writes data to the modem port.
         * @param buffer Data.
         * @param length Data length.
         * @returns int Bytes written.
         */
        int write(const uint8_t* buffer, uint32_t length) override
        {
            (void)buffer;
            return (int)length;
        }
        /**
         * @brief Closes the modem port.
         */
        void close() override {}
    };

    // ---------------------------------------------------------------------------
    //  Structure Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One frame a host put on air (drained from its modem queues).
     * @ingroup host_p25
     */
    struct AirFrame {
        p25::defines::DUID::E duid = p25::defines::DUID::TDU;  //!< Data unit (TSDU, LDU1, LDU2, TDU, TDULC or PDU).
        std::vector<uint8_t> tsbk;                              //!< Decoded trunking block of a TSDU (12 bytes), else empty.
        std::vector<uint8_t> frame;                             //!< Frame bytes without the modem tag and length.
        bool pduComplete = false;                               //!< Flag indicating a PDU was disassembled completely.
        p25::data::DataHeader pduHeader;                        //!< Header of a complete PDU (an AMBT carries its opcode).
        std::vector<uint8_t> pduData;                           //!< User data of a complete PDU, without the packet CRC.
        std::vector<uint8_t> ldu1Lc;                            //!< Link control word of an LDU1 (9 octets and 9 parity octets), else empty.
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One real P25 host: a real p25::Control on a real host network stack, with fake modem and lookups.
     * @ingroup host_p25
     */
    class LoopbackHost {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackHost class.
         * @param name Name used in failure messages.
         * @param peerId Peer ID the host logs in to its FNE with.
         * @param port Loopback port of this host.
         * @param fnePort Traffic port of the FNE.
         * @param site Site data (WACN ID, System ID, RFSS ID, Site ID).
         * @param rpcPort Loopback RPC port of this host, or 0 for a host without RPC (a control channel host that has no
         *  voice channel). A voice channel's port is the one the control channel's channel table names it by.
         * @param voiceChannel Flag indicating the host is a non-authoritative voice channel of a trunked site (it
         *  carries the voice the control channel permits it by RPC) rather than a grant authoritative host.
         */
        LoopbackHost(const std::string& name, uint32_t peerId, uint16_t port, uint16_t fnePort, const p25::SiteData& site,
            uint16_t rpcPort = 0U, bool voiceChannel = false) :
            name(name),
            peerId(peerId),
            port(port),
            site(site),
            rpc(ADDRESS, (rpcPort != 0U) ? rpcPort : 1U, 0U, "test", false),
            modem(new LoopbackModemPort(), false, false, false, false, false, false,
                0U, 0U, 0U, 1024U, 4096U, 1024U, true, true, false, false, false, false),
            chLookup(),
            ridLookup("", 0U, false, false),
            ridAliasLookup("", 0U, false),
            tidLookup("", 0U, false, false),
            idenLookup("", 0U),
            rssiMapper(),
            network(new LoopbackHostNetwork(fnePort, peerId)),
            control(nullptr),
            air(),
            rpcPort(rpcPort),
            voiceChannel(voiceChannel),
            rpcSocket(nullptr)
        {
            g_RPC = &rpc;
            modem.setModeParams(false, true, false);
            ridAliasLookup.clear();
            control = new p25::Control(!voiceChannel, 0x293U, 1U, 4096U, &modem, network, 5U, 2U, true, &chLookup, &ridLookup,
                &ridAliasLookup, &tidLookup, &idenLookup, &rssiMapper, false, false, false, false, false);
            if (rpcPort != 0U) {
                installRpc();
            }

            select();
        }
        /**
         * @brief Finalizes an instance of the LoopbackHost class.
         */
        ~LoopbackHost()
        {
            if (rpcPort != 0U && registry()[rpcPort] == this) {
                registry().erase(rpcPort);
            }

            delete control;
            delete network;
            if (g_RPC == &rpc) {
                g_RPC = nullptr;
            }
        }

        /**
         * @brief Makes this host the one the process-wide P25 statics describe (each host is its own process in a
         *  real deployment): the link control and trunking block site data, and the RPC instance.
         */
        void select()
        {
            HostTestHooks::p25SetSiteData(*control, site);
            p25::lc::TDULC::setSiteData(site);
            g_RPC = &rpc;
        }

        /**
         * @brief Configures the host as a roaming control channel with unit call control, as a host configured with
         *  allowRoaming, a roaming WUID pool and unit-to-unit availability checks runs.
         * @param sysIds Permitted home System IDs (empty permits any in the WACN).
         * @param wuidStart First WUID of the host's roaming WUID pool (several hosts on one FNE may be given pools of
         *  their own).
         * @param wuidEnd Last WUID of the host's roaming WUID pool.
         * @param localVoiceChannel Flag indicating the host carries voice itself on channel 1 (no RPC); false for a
         *  dedicated control channel whose voice channels are added with addVoiceChannel().
         */
        void configureRoamingControl(const std::vector<uint32_t>& sysIds = {}, uint32_t wuidStart = WUID_START,
            uint32_t wuidEnd = WUID_END, bool localVoiceChannel = true)
        {
            select();
            if (localVoiceChannel) {
                chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
                chLookup.initializeRFCh(1U);
            }

            HostTestHooks::p25ConfigureRoaming(*control, true, sysIds, wuidStart, wuidEnd);
            HostTestHooks::p25SetRoamingAllowUnverified(*control, false);
            HostTestHooks::p25InstallUnitDeregCallback(*control);
            HostTestHooks::p25ConfigureU2U(*control, true);
            HostTestHooks::p25SetRFPDUPacing(*control, 0U);
        }

        /**
         * @brief Installs the grant release callback setOptions() installs, so a released grant clears its voice
         *  channel host's permit over RPC. Left out by default to keep the control channel only harness unchanged.
         */
        void installGrantRelease()
        {
            select();
            HostTestHooks::p25InstallGrantReleaseCallback(*control);
        }

        /**
         * @brief Adds a voice channel of another host to the control channel's channel table, as the host configuration
         *  and the voice channel's registration notice give it: the channel's RPC address and port, which the control
         *  channel permits the call's parties on.
         * @param chNo Channel number of the voice channel (not the control channel's own).
         * @param voiceRpcPort Loopback RPC port of the voice channel host.
         */
        void addVoiceChannel(uint32_t chNo, uint16_t voiceRpcPort)
        {
            chLookup.setRFChData(chNo, lookups::VoiceChData(1U, chNo, ADDRESS, voiceRpcPort, ""));
            chLookup.initializeRFCh(chNo);
        }

        /**
         * @brief Configures the host as a voice channel of a trunked site, as a host with the control channel disabled,
         *  allowRoaming and the site's roaming WUID pool runs: it reports to its control channel host over RPC and
         *  learns each call (group, parties, roaming source and pool) from the control channel's permit.
         * @param controlCh The control channel host's RPC address and port.
         * @param sysIds Permitted home System IDs (empty permits any in the WACN).
         * @param wuidStart First WUID of the site's roaming WUID pool.
         * @param wuidEnd Last WUID of the site's roaming WUID pool.
         */
        void configureVoiceChannel(const lookups::VoiceChData& controlCh, const std::vector<uint32_t>& sysIds = {},
            uint32_t wuidStart = WUID_START, uint32_t wuidEnd = WUID_END)
        {
            select();
            HostTestHooks::p25ConfigureRoaming(*control, true, sysIds, wuidStart, wuidEnd, false);
            HostTestHooks::p25SetControlChannel(*control, controlCh, true);
        }

        /**
         * @brief Configures the host as a whole trunked site in one instance, as setOptions() leaves a host configured
         *  with control enable and dedicated off, allowRoaming, a roaming WUID pool and a voice channel list naming only
         *  the host's own channel by its own RPC address and port (as the example configuration does): it is grant
         *  authoritative, grants its own channel and carries the voice itself.
         * @param sysIds Permitted home System IDs (empty permits any in the WACN).
         * @param wuidStart First WUID of the site's roaming WUID pool.
         * @param wuidEnd Last WUID of the site's roaming WUID pool.
         */
        void configureSingleHostSite(const std::vector<uint32_t>& sysIds = {}, uint32_t wuidStart = WUID_START,
            uint32_t wuidEnd = WUID_END)
        {
            configureRoamingControl(sysIds, wuidStart, wuidEnd, false);
            chLookup.setRFChData(site.channelNo(), lookups::VoiceChData(site.channelId(), site.channelNo(), ADDRESS, rpcPort, ""));
            chLookup.initializeRFCh(site.channelNo());
            HostTestHooks::p25ConfigureRFGrantSteering(*control, false, false);
            installGrantRelease();
        }

        /**
         * @brief Lets a received RF frame through the controller's RF path, as Host hands it the modem's frame.
         * @param frame Frame with the modem tag and control byte, the LDU or TDU and no length.
         * @param length Frame length in bytes.
         * @returns bool True if the controller accepted the frame.
         */
        bool rfFrame(uint8_t* frame, uint32_t length)
        {
            select();
            return control->processFrame(frame, length);
        }

        /**
         * @brief Receives one RF LDU1 (the 1011 Hz test pattern) carrying a link control word.
         * @param lc Link control the LDU1 carries.
         * @returns bool True if the controller accepted the frame.
         */
        bool rfLDU1(p25::lc::LC& lc)
        {
            uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
            frame[0U] = modem::TAG_DATA;
            frame[1U] = 0x01U;
            ::memcpy(frame + 2U, CAL_LDU1, p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
            select();
            lc.encodeLDU1(frame + 2U);
            HostTestHooks::p25StampRFFrameNID(*control, frame, p25::defines::DUID::LDU1);
            return control->processFrame(frame, sizeof(frame));
        }

        /**
         * @brief Receives one RF LDU2 (the 1011 Hz test pattern).
         * @returns bool True if the controller accepted the frame.
         */
        bool rfLDU2()
        {
            uint8_t frame[p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U];
            frame[0U] = modem::TAG_DATA;
            frame[1U] = 0x01U;
            ::memcpy(frame + 2U, CAL_LDU2, p25::defines::P25_LDU_FRAME_LENGTH_BYTES);
            select();
            HostTestHooks::p25StampRFFrameNID(*control, frame, p25::defines::DUID::LDU2);
            return control->processFrame(frame, sizeof(frame));
        }

        /**
         * @brief Receives one RF terminator without link control (TDU), which ends the talker's transmission.
         * @returns bool True if the controller accepted the frame.
         */
        bool rfTDU()
        {
            uint8_t frame[p25::defines::P25_TDU_FRAME_LENGTH_BYTES + 2U];
            ::memset(frame, 0x00U, sizeof(frame));
            frame[0U] = modem::TAG_DATA;
            frame[1U] = 0x01U;
            select();
            HostTestHooks::p25StampRFFrameNID(*control, frame, p25::defines::DUID::TDU);
            return control->processFrame(frame, sizeof(frame));
        }

        /**
         * @brief Processes a decoded inbound trunking block as received over the air.
         * @param[in] raw Decoded trunking block (12 bytes with CRC).
         * @returns bool True if the controller accepted the block.
         */
        bool rf(const uint8_t* raw)
        {
            select();
            return HostTestHooks::p25ProcessRawTSBK(*control, raw);
        }

        /**
         * @brief Lets the controller take what its network queued, as Control::clock() does every pass.
         */
        void processNetwork()
        {
            select();
            HostTestHooks::p25ProcessNetworkQueue(*control);
        }

        /**
         * @brief Advances the controller's roaming, unit call, supplementary data and grant timers.
         * @param ms Milliseconds.
         */
        void tick(uint32_t ms)
        {
            select();
            HostTestHooks::p25ProcessNetworkQueue(*control);
            HostTestHooks::p25ClockU2U(*control, ms);
            HostTestHooks::p25ClockSiteData(*control, ms);
        }

        /**
         * @brief Drains what the host put on air since the last drain and appends it to the air log.
         * @returns size_t Frames drained.
         */
        size_t drainAir()
        {
            select();
            size_t count = 0U;
            uint8_t frame[p25::defines::P25_PDU_FRAME_LENGTH_BYTES + 2U];
            uint32_t len = 0U;
            for (uint32_t round = 0U; round < 64U; round++) {
                // a PDU held by the native modem pacing guard is dispatched once the guard has run out
                if (round > 0U) {
                    if (!HostTestHooks::p25RFPDUPaced(*control)) {
                        break;
                    }

                    HostTestHooks::p25ClockData(*control, PDU_PACING_GUARD_MS);
                }

            while ((len = control->getFrame(frame)) > 0U) {
                if (frame[0U] == modem::TAG_EOT || len < 2U) {
                    continue;
                }

                AirFrame air_;
                air_.frame.assign(frame + 2U, frame + len);
                if (len == p25::defines::P25_TSDU_FRAME_LENGTH_BYTES + 2U) {
                    air_.duid = p25::defines::DUID::TSDU;
                    std::unique_ptr<p25::lc::TSBK> tsbk = p25::lc::tsbk::TSBKFactory::createTSBK(frame + 2U);
                    if (tsbk != nullptr && tsbk->getDecodedRaw() != nullptr) {
                        air_.tsbk.assign(tsbk->getDecodedRaw(), tsbk->getDecodedRaw() + p25::defines::P25_TSBK_LENGTH_BYTES);
                    }
                }
                else if (len == p25::defines::P25_LDU_FRAME_LENGTH_BYTES + 2U) {
                    p25::NID nid(0x293U);
                    air_.duid = (nid.decode(frame + 2U) && nid.getDUID() == p25::defines::DUID::LDU2) ?
                        p25::defines::DUID::LDU2 : p25::defines::DUID::LDU1;
                    if (air_.duid == p25::defines::DUID::LDU1) {
                        air_.ldu1Lc = ldu1LinkControlWord(frame + 2U);
                    }
                }
                else if (len == p25::defines::P25_TDU_FRAME_LENGTH_BYTES + 2U) {
                    air_.duid = p25::defines::DUID::TDU;
                }
                else if (len == p25::defines::P25_TDULC_FRAME_LENGTH_BYTES + 2U) {
                    air_.duid = p25::defines::DUID::TDULC;
                }
                else {
                    air_.duid = p25::defines::DUID::PDU;
                    disassemble(air_);
                }

                air.push_back(air_);
                count++;
            }
            }

            return count;
        }

        /**
         * @brief Disassembles an aired PDU frame (an AMBT or MBT) into its header and user data.
         * @param[in,out] air_ Aired frame.
         */
        static void disassemble(AirFrame& air_)
        {
            using namespace p25::defines;

            // strip the status symbols, then disassemble each FEC block following the preamble (sync and NID)
            std::vector<uint8_t> bits(air_.frame.size() + 1U, 0x00U);
            const uint32_t bitLength = p25::P25Utils::decode(air_.frame.data(), bits.data(), 0U, (uint32_t)air_.frame.size() * 8U);

            p25::data::Assembler assembler;
            for (uint32_t i = P25_PREAMBLE_LENGTH_BITS; i + P25_PDU_FEC_LENGTH_BITS <= bitLength; i += P25_PDU_FEC_LENGTH_BITS) {
                uint8_t block[P25_PDU_FEC_LENGTH_BYTES];
                ::memset(block, 0x00U, sizeof(block));
                Utils::getBitRange(bits.data(), block, i, P25_PDU_FEC_LENGTH_BITS);
                if (!assembler.disassemble(block, P25_PDU_FEC_LENGTH_BYTES, i == P25_PREAMBLE_LENGTH_BITS)) {
                    return;
                }

                if (assembler.getComplete()) {
                    std::vector<uint8_t> userData(P25_MAX_PDU_BLOCKS * P25_PDU_CONFIRMED_LENGTH_BYTES + 2U, 0x00U);
                    assembler.getUserData(userData.data());
                    air_.pduHeader = assembler.dataHeader;
                    air_.pduData = userData;
                    air_.pduComplete = true;
                    return;
                }
            }
        }

        /**
         * @brief Gets every complete aired AMBT with an opcode, in air order.
         * @param opcode AMBT opcode.
         * @returns std::vector<AirFrame> Aired AMBT frames.
         */
        std::vector<AirFrame> airedAMBT(uint8_t opcode) const
        {
            std::vector<AirFrame> found;
            for (const AirFrame& frame : air) {
                if (frame.pduComplete && frame.pduHeader.getFormat() == p25::defines::PDUFormatType::AMBT &&
                    frame.pduHeader.getAMBTOpcode() == opcode) {
                    found.push_back(frame);
                }
            }

            return found;
        }

        /**
         * @brief Gets every trunking block on the air log with an LCO, in air order.
         * @param lco Trunking block opcode.
         * @returns std::vector<std::vector<uint8_t>> Decoded trunking blocks.
         */
        std::vector<std::vector<uint8_t>> aired(uint8_t lco) const
        {
            std::vector<std::vector<uint8_t>> found;
            for (const AirFrame& frame : air) {
                if (!frame.tsbk.empty() && (frame.tsbk[0U] & 0x3FU) == lco) {
                    found.push_back(frame.tsbk);
                }
            }

            return found;
        }

        /**
         * @brief Counts the voice frames (LDUs) on the air log.
         * @returns size_t LDU count.
         */
        size_t airedVoiceFrames() const
        {
            size_t count = 0U;
            for (const AirFrame& frame : air) {
                if (frame.duid == p25::defines::DUID::LDU1 || frame.duid == p25::defines::DUID::LDU2) {
                    count++;
                }
            }

            return count;
        }

        /**
         * @brief Gets the link control word of every aired LDU1, in air order.
         * @returns std::vector<std::vector<uint8_t>> Link control words (9 octets and 9 parity octets).
         */
        std::vector<std::vector<uint8_t>> airedLDU1Words() const
        {
            std::vector<std::vector<uint8_t>> words;
            for (const AirFrame& frame : air) {
                if (frame.duid == p25::defines::DUID::LDU1) {
                    words.push_back(frame.ldu1Lc);
                }
            }

            return words;
        }

        /**
         * @brief Counts the terminator data units (TDU or TDU with link control) on the air log.
         * @returns size_t Terminator count.
         */
        size_t airedTerminators() const
        {
            size_t count = 0U;
            for (const AirFrame& frame : air) {
                if (frame.duid == p25::defines::DUID::TDU || frame.duid == p25::defines::DUID::TDULC) {
                    count++;
                }
            }

            return count;
        }

        /**
         * @brief Forgets the air log.
         */
        void clearAir() { air.clear(); }

        std::string name;                           //!< Name used in failure messages.
        uint32_t peerId;                            //!< Peer ID.
        uint16_t port;                              //!< Loopback port.
        p25::SiteData site;                         //!< Site data.
        network::NetRPC rpc;                        //!< RPC instance (never opened).
        modem::Modem modem;                         //!< Modem on a fake port.
        lookups::ChannelLookup chLookup;            //!< Channel lookup.
        lookups::RadioIdLookup ridLookup;           //!< Radio ID lookup (no ACL).
        lookups::RadioAliasLookup ridAliasLookup;   //!< Radio alias lookup.
        lookups::TalkgroupRulesLookup tidLookup;    //!< Talkgroup rules (no ACL).
        lookups::IdenTableLookup idenLookup;        //!< Identity table.
        lookups::RSSIInterpolator rssiMapper;       //!< RSSI mapper.
        LoopbackHostNetwork* network;               //!< Real host network stack on a loopback socket.
        p25::Control* control;                      //!< Real P25 controller.
        std::vector<AirFrame> air;                  //!< Every frame put on air since the last clearAir().
        uint16_t rpcPort;                           //!< Loopback RPC port, or 0 for a host without RPC.
        bool voiceChannel;                          //!< Flag indicating a non-authoritative voice channel host.
        LoopbackRpcSocket* rpcSocket;               //!< Loopback socket of the host's RPC (owned by it), or nullptr.

        /**
         * @brief One RPC request or reply that crossed between two hosts.
         * @ingroup host_p25
         */
        struct RpcMessage {
            uint16_t from = 0U;                     //!< RPC port of the writer.
            uint16_t to = 0U;                       //!< RPC port of the receiver.
            uint16_t function = 0U;                 //!< RPC function (with the reply flag for a reply).
            int status = -1;                        //!< Status of a reply (network::NetRPC::OK on success), or -1 for a request.
        };

        /**
         * @brief Gets the log of every RPC message routed between hosts.
         * @returns std::vector<RpcMessage>& RPC log (shared by all hosts; cleared by the owner of a test).
         */
        static std::vector<RpcMessage>& rpcLog()
        {
            static std::vector<RpcMessage> log;
            return log;
        }

        /**
         * @brief Makes the host reachable or unreachable by RPC from the other hosts (an RPC write to it then fails).
         * @param reachable Flag indicating the host answers RPC.
         */
        void setRpcReachable(bool reachable)
        {
            registry()[rpcPort] = reachable ? this : nullptr;
        }

    private:
        /**
         * @brief Gets the hosts that can be reached by RPC, by RPC port.
         * @returns std::map<uint16_t, LoopbackHost*>& Registry.
         */
        static std::map<uint16_t, LoopbackHost*>& registry()
        {
            static std::map<uint16_t, LoopbackHost*> hosts;
            return hosts;
        }

        /**
         * @brief Replaces the host's RPC socket with a loopback socket and makes the host reachable at its RPC port.
         */
        void installRpc()
        {
            rpcSocket = new LoopbackRpcSocket([this](const LoopbackSocket::Datagram& datagram) { return routeRpc(datagram); });

            network::udp::Socket*& socket = rpc.*grant(rpcaccess::SocketTag());
            delete socket;
            socket = rpcSocket;

            network::RawFrameQueue*& queue = rpc.*grant(rpcaccess::QueueTag());
            delete queue;
            queue = new network::RawFrameQueue(rpcSocket, false);

            registry()[rpcPort] = this;
        }

        /**
         * @brief Delivers an RPC datagram this host wrote to the host at the destination RPC port and runs that host's
         *  RPC receive path on it, as the target's RPC thread does in production (the target is selected while it
         *  runs, and this host again afterwards).
         * @param datagram Datagram written by this host (its address is the destination).
         * @returns bool True if a host listens at the destination; false otherwise (the RPC write then fails).
         */
        bool routeRpc(const LoopbackSocket::Datagram& datagram)
        {
            const std::map<uint16_t, LoopbackHost*>::iterator target = registry().find(network::udp::Socket::port(datagram.address));
            if (target == registry().end() || target->second == nullptr) {
                return false;
            }

            RpcMessage message;
            message.from = rpcPort;
            message.to = target->first;
            network::frame::RPCHeader header;
            if (datagram.data.size() >= 8U && header.decode(datagram.data.data())) {
                message.function = header.getFunction();
                if ((message.function & RPC_REPLY_FUNC) != 0U) {
                    const std::string body(reinterpret_cast<const char*>(datagram.data.data()) + 8U, datagram.data.size() - 8U);
                    const size_t at = body.find("\"status\"");
                    if (at != std::string::npos) {
                        message.status = ::atoi(body.c_str() + body.find(':', at) + 1U);
                    }
                }
            }
            rpcLog().push_back(message);

            LoopbackSocket::Datagram delivered = datagram;
            delivered.address = endpointAddress(rpcPort, delivered.addrLen);
            target->second->rpcSocket->deliver(delivered);
            target->second->select();
            target->second->rpc.clock(0U);
            select();
            return true;
        }
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief One P25 system's real FNE: a real TrafficNetwork and MetadataNetwork with a roaming identity, on a
     *  loopback socket.
     * @ingroup host_p25
     */
    class LoopbackFNE {
    public:
        /**
         * @brief Initializes a new instance of the LoopbackFNE class.
         * @param name Name used in failure messages.
         * @param peerId FNE peer ID.
         * @param port Traffic port (the metadata port is the next port).
         * @param netId System WACN ID.
         * @param sysId System ID.
         */
        LoopbackFNE(const std::string& name, uint32_t peerId, uint16_t port, uint32_t netId, uint32_t sysId) :
            name(name),
            peerId(peerId),
            port(port),
            netId(netId),
            sysId(sysId),
            configFile("fne-loopback.yml"),
            host(configFile),
            radios("", 0U, true, false),
            talkgroups("", 0U, true, false),
            peers("", 0U, false, false),
            adjSites("", 0U),
            traffic(&host, ADDRESS, port, peerId, PASSWORD, name, false, false, false, false, true, true, true, true, true,
                0U, false, true, true, true, 5U, 10U, 2U),
            metadata(&host, &traffic, ADDRESS, port + 1U, 2U),
            socket(new LoopbackSocket()),
            upstream()
        {
            traffic.setLookups(&radios, nullptr, &talkgroups, &peers, nullptr, &adjSites);
            configLoaded = loadRoamingConfig("");
            FNETestHooks::installLoopbackSocket(traffic, socket);
            FNETestHooks::attachFNEHost(traffic, &metadata);

            // the spanning tree registry is process wide: another FNE's root node would read as a duplicate connection
            FNETestHooks::setSpanningTree(traffic, false);
        }

        /**
         * @brief Finalizes an instance of the LoopbackFNE class.
         */
        ~LoopbackFNE()
        {
            FNETestHooks::detachUpstreamPeers(traffic);
            for (LoopbackPeerNetwork* link : upstream) {
                delete link;
            }
            upstream.clear();
            FNETestHooks::clearPeers(traffic);
        }

        /**
         * @brief Loads the FNE's system section the way an FNE configuration file gives it: the enforced system identity,
         *  a unit service profile permitting initiating and receiving unit calls (p25RoamingUnitCall: 3), and any
         *  further system keys.
         * @param extra Further system section keys (YAML, two-space indentation), such as p25RoamingGroupSystems.
         * @returns bool True if the section loaded.
         */
        bool loadRoamingConfig(const std::string& extra)
        {
            char identity[64];
            ::snprintf(identity, sizeof(identity), "p25NetId: \"%05X\"\np25SysId: \"%03X\"\n", netId, sysId);
            const std::string document = std::string("systemIdentityEnforcement: true\n") + identity + "p25RoamingUnitCall: 3\n" + extra;

            yaml::Node root;
            if (!yaml::Parse(root, document)) {
                return false;
            }

            network::P25RoamingConfig config;
            if (config.load(root) != network::RoamingConfigLoad::OK) {
                return false;
            }

            traffic.setP25RoamingConfig(config);
            return true;
        }

        std::string name;                           //!< Name used in failure messages.
        uint32_t peerId;                            //!< FNE peer ID.
        uint16_t port;                              //!< Traffic port.
        uint32_t netId;                             //!< System WACN ID.
        uint32_t sysId;                             //!< System ID.
        std::string configFile;                     //!< Configuration file name (never read).
        HostFNE host;                               //!< FNE host object owning the networks.
        lookups::RadioIdLookup radios;              //!< Radio ID ACL (home units of this system).
        lookups::TalkgroupRulesLookup talkgroups;   //!< Talkgroup rules.
        lookups::PeerListLookup peers;              //!< Peer list (no ACL).
        lookups::AdjSiteMapLookup adjSites;         //!< Adjacent site map (empty).
        bool configLoaded = false;                  //!< Flag indicating the system section loaded at construction.
        network::TrafficNetwork traffic;            //!< Real traffic network.
        network::MetadataNetwork metadata;          //!< Real metadata network.
        LoopbackSocket* socket;                     //!< Loopback socket of the traffic network (owned by it).
        std::vector<LoopbackPeerNetwork*> upstream; //!< Upstream peer links of this FNE (owned).
    };

    // ---------------------------------------------------------------------------
    //  Class Declaration
    // ---------------------------------------------------------------------------

    /**
     * @brief Moves frames between loopback hosts, upstream peer links and FNEs until nothing is in flight.
     * @ingroup host_p25
     */
    class LoopbackFabric {
    public:
        /**
         * @brief One datagram the fabric delivered.
         * @ingroup host_p25
         */
        struct Trace {
            uint16_t from = 0U;                     //!< Loopback port of the sender.
            uint16_t to = 0U;                       //!< Loopback port of the receiver.
            std::vector<uint8_t> data;              //!< Datagram bytes (RTP header, FNE header and message).
        };

        std::vector<Trace> trace;                   //!< Every datagram delivered, in delivery order.
        std::vector<Trace> lost;                    //!< Every datagram the loss rule discarded, in order.
        std::function<bool(const Trace&)> loses;    //!< Loss rule: when set, a datagram it returns true for is discarded
                                                    //!<  instead of delivered, and recorded in lost.

        /**
         * @brief Initializes a new instance of the LoopbackFabric class.
         */
        LoopbackFabric() : trace(), lost(), loses(), m_fnes(), m_clients(), m_delivered(0U), m_fneOffsetMs(0U) { /* stub */ }

        /**
         * @brief Adds an FNE.
         * @param fne FNE (the caller keeps ownership).
         */
        void addFNE(LoopbackFNE* fne) { m_fnes.push_back(fne); }

        /**
         * @brief Adds a host as a client of its FNE.
         * @param host Host (the caller keeps ownership).
         */
        void addHost(LoopbackHost* host)
        {
            Client client;
            client.network = host->network;
            client.socket = host->network->loopback();
            client.port = host->port;
            client.host = host;
            m_clients.push_back(client);
        }

        /**
         * @brief Adds an upstream peer link of an FNE as a client of the upstream FNE.
         * @param link Upstream peer link (owned by the downstream FNE).
         * @param port Loopback port of the link.
         */
        void addLink(LoopbackPeerNetwork* link, uint16_t port)
        {
            Client client;
            client.network = link;
            client.socket = link->loopback();
            client.port = port;
            client.host = nullptr;
            m_clients.push_back(client);
        }

        /**
         * @brief Moves frames until no endpoint has anything in flight.
         * @returns bool True if the network became quiescent; false on a message storm.
         */
        bool pump()
        {
            for (uint32_t pass = 0U; pass < MAX_PUMP_PASSES; pass++) {
                bool progress = false;

                // client to FNE
                for (Client& client : m_clients) {
                    for (LoopbackSocket::Datagram& datagram : client.socket->takeOutbound()) {
                        const uint16_t dst = network::udp::Socket::port(datagram.address);
                        for (LoopbackFNE* fne : m_fnes) {
                            if (dst != fne->port && dst != fne->port + 1U) {
                                continue;
                            }

                            datagram.address = endpointAddress(client.port, datagram.addrLen);
                            if (discards(Trace{ client.port, dst, datagram.data })) {
                                continue;
                            }

                            trace.push_back(Trace{ client.port, dst, datagram.data });
                            fne->socket->deliver(datagram);
                            FNETestHooks::processLoopbackFrame(fne->traffic, &fne->metadata, dst == fne->port + 1U);
                            m_delivered++;
                        }

                        progress = true;
                    }
                }

                // FNE to client
                for (LoopbackFNE* fne : m_fnes) {
                    for (LoopbackSocket::Datagram& datagram : fne->socket->takeOutbound()) {
                        const uint16_t dst = network::udp::Socket::port(datagram.address);
                        for (Client& client : m_clients) {
                            if (dst != client.port) {
                                continue;
                            }

                            datagram.address = endpointAddress(fne->port, datagram.addrLen);
                            if (discards(Trace{ fne->port, dst, datagram.data })) {
                                continue;
                            }

                            trace.push_back(Trace{ fne->port, dst, datagram.data });
                            client.socket->deliver(datagram);
                            m_delivered++;
                        }

                        progress = true;
                    }
                }

                // each client reads one frame per network clock, then its controller takes what was queued: one
                //  queued frame for each frame read, as a host's main loop takes each frame before the next one of a
                //  call arrives
                for (Client& client : m_clients) {
                    uint32_t read = 0U;
                    while (client.socket->hasInbound()) {
                        if (client.host != nullptr) {
                            client.host->select();
                        }

                        client.network->clock(0U);
                        read++;
                    }

                    if (read > 0U) {
                        progress = true;
                        for (uint32_t i = 0U; client.host != nullptr && i < read; i++) {
                            client.host->processNetwork();
                        }
                    }
                }

                for (LoopbackFNE* fne : m_fnes) {
                    FNETestHooks::updateUpstreamRoamingLinks(fne->traffic);
                }

                if (!progress) {
                    return true;
                }
            }

            return false;
        }

        /**
         * @brief Advances every host's timers and every FNE's roaming service clock in steps, pumping after each step.
         *  A timer an FNE roaming service arms while handling a message counts from the wall clock reading at that moment,
         *  which the advanced time is not added to: it fires when the total time advanced with the FNE clock reaches its
         *  duration, however much of that time came before the message. A test of such a timer's duration therefore
         *  advances the FNE clock only from the message that arms it, and ticks the hosts alone before it.
         * @param ms Milliseconds to advance.
         * @param step Step size in milliseconds.
         * @param clockFnes Flag indicating the FNE roaming service clocks advance too; if false only the hosts' timers do.
         * @returns bool True if the network became quiescent after every step.
         */
        bool advance(uint32_t ms, uint32_t step = 100U, bool clockFnes = true)
        {
            bool quiet = true;
            for (uint32_t elapsed = 0U; elapsed < ms; elapsed += step) {
                for (Client& client : m_clients) {
                    if (client.host != nullptr) {
                        client.host->tick(step);
                    }
                }

                // the FNE roaming services stamp what they receive with the wall clock; their timers run on the wall
                //  clock plus the time advanced so far
                if (clockFnes) {
                    m_fneOffsetMs += step;
                    const uint64_t now = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count() + m_fneOffsetMs;
                    for (LoopbackFNE* fne : m_fnes) {
                        FNETestHooks::clockRoamingServices(fne->traffic, now);
                    }
                }

                quiet = pump() && quiet;
            }

            return quiet;
        }

        /**
         * @brief Gets the number of datagrams delivered so far.
         * @returns uint32_t Datagram count.
         */
        uint32_t delivered() const { return m_delivered; }

    private:
        /**
         * @brief Applies the loss rule to a datagram.
         * @param datagram Datagram about to be delivered.
         * @returns bool True if the datagram was discarded (and recorded in lost); otherwise, false.
         */
        bool discards(const Trace& datagram)
        {
            if (!loses || !loses(datagram)) {
                return false;
            }

            lost.push_back(datagram);
            return true;
        }

        /**
         * @brief One endpoint that logs in to an FNE.
         * @ingroup host_p25
         */
        struct Client {
            network::Network* network = nullptr;    //!< Real network stack.
            LoopbackSocket* socket = nullptr;       //!< Its loopback socket.
            uint16_t port = 0U;                     //!< Its loopback port.
            LoopbackHost* host = nullptr;           //!< Host owning the stack, or nullptr for an upstream peer link.
        };

        std::vector<LoopbackFNE*> m_fnes;           //!< FNEs, by traffic port.
        std::vector<Client> m_clients;              //!< Hosts and FNE upstream links.
        uint32_t m_delivered;                       //!< Number of datagrams delivered.
        uint64_t m_fneOffsetMs;                     //!< Virtual time advanced so far, added to the FNE wall clock (ms).
    };
} // namespace roamloop

#endif // __ROAMING_LOOPBACK_H__
