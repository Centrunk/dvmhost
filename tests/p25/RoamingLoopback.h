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
#include "common/network/udp/Socket.h"
#include "common/Utils.h"
#include "common/p25/P25Defines.h"
#include "common/p25/P25Utils.h"
#include "common/p25/data/Assembler.h"
#include "common/p25/data/DataHeader.h"
#include "common/p25/SiteData.h"
#include "common/p25/lc/TDULC.h"
#include "common/p25/lc/TSBK.h"
#include "common/p25/lc/tsbk/TSBKFactory.h"
#include "common/yaml/Yaml.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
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
         */
        LoopbackHost(const std::string& name, uint32_t peerId, uint16_t port, uint16_t fnePort, const p25::SiteData& site) :
            name(name),
            peerId(peerId),
            port(port),
            site(site),
            rpc(ADDRESS, 1U, 0U, "test", false),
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
            air()
        {
            g_RPC = &rpc;
            modem.setModeParams(false, true, false);
            ridAliasLookup.clear();
            control = new p25::Control(true, 0x293U, 1U, 4096U, &modem, network, 5U, 2U, true, &chLookup, &ridLookup,
                &ridAliasLookup, &tidLookup, &idenLookup, &rssiMapper, false, false, false, false, false);
            select();
        }
        /**
         * @brief Finalizes an instance of the LoopbackHost class.
         */
        ~LoopbackHost()
        {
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
         */
        void configureRoamingControl(const std::vector<uint32_t>& sysIds = {}, uint32_t wuidStart = WUID_START,
            uint32_t wuidEnd = WUID_END)
        {
            select();
            chLookup.setRFChData(1U, lookups::VoiceChData(1U, 1U, "", 0U, ""));
            chLookup.initializeRFCh(1U);
            HostTestHooks::p25ConfigureRoaming(*control, true, sysIds, wuidStart, wuidEnd);
            HostTestHooks::p25SetRoamingAllowUnverified(*control, false);
            HostTestHooks::p25InstallUnitDeregCallback(*control);
            HostTestHooks::p25ConfigureU2U(*control, true);
            HostTestHooks::p25SetRFPDUPacing(*control, 0U);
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
                    air_.duid = p25::defines::DUID::LDU1;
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
                if (frame.duid == p25::defines::DUID::LDU1) {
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

        /**
         * @brief Initializes a new instance of the LoopbackFabric class.
         */
        LoopbackFabric() : trace(), m_fnes(), m_clients(), m_delivered(0U), m_fneOffsetMs(0U) { /* stub */ }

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
                            trace.push_back(Trace{ fne->port, dst, datagram.data });
                            client.socket->deliver(datagram);
                            m_delivered++;
                        }

                        progress = true;
                    }
                }

                // each client reads one frame per network clock, then its controller takes what was queued
                for (Client& client : m_clients) {
                    bool read = false;
                    while (client.socket->hasInbound()) {
                        if (client.host != nullptr) {
                            client.host->select();
                        }

                        client.network->clock(0U);
                        read = true;
                    }

                    if (read) {
                        progress = true;
                        if (client.host != nullptr) {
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
         * @param ms Milliseconds to advance.
         * @param step Step size in milliseconds.
         * @returns bool True if the network became quiescent after every step.
         */
        bool advance(uint32_t ms, uint32_t step = 100U)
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
                m_fneOffsetMs += step;
                const uint64_t now = (uint64_t)std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count() + m_fneOffsetMs;
                for (LoopbackFNE* fne : m_fnes) {
                    FNETestHooks::clockRoamingServices(fne->traffic, now);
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
